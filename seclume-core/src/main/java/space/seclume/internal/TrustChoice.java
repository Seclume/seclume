package space.seclume.internal;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest; // seclume-allow: digests of public keys and pins only
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.util.Base64; // seclume-allow: pins are public by design
import java.util.Properties;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import space.seclume.tls.CertificateTrust;

/**
 * Whom one connection trusts, when it is not the JVM's trust store: a CA file
 * of its own ({@code tlsRootCert}), or the server's key itself ({@code tlsPin}).
 *
 * <p><b>The alternative to turning the check off.</b> "PKIX path building
 * failed" is what a server certificate from an internal CA, a cloud
 * provider's CA or a self-signed one gets against the JVM's trust store - and
 * the answer found on the first search result is {@code trustServerCertificate
 * =true}, which encrypts and authenticates nobody. {@code tlsRootCert=/path/ca.pem}
 * names the CA for this connection alone, as libpq's {@code sslrootcert} does,
 * without touching the JVM's store and every other connection with it.
 * {@code tlsPin=sha256/<base64>} goes further: the server's public key is the
 * trust, compared byte for byte - no CA, no chain, no host name - for the
 * self-signed certificate that has no CA to name. The value is what
 * {@code seclume-verify --print-pin} prints, and what curl's
 * {@code --pinnedpubkey} takes.
 *
 * <p>A choice holds for the opens on the thread that made it, like
 * {@link Transports#using} - the option belongs to one connection.
 */
public final class TrustChoice {

    /** The URL option naming a CA file, PEM or DER, one or more certificates. */
    public static final String ROOT_CERT = "tlsRootCert";
    /** The URL option pinning the server's key: {@code sha256/<base64>}. */
    public static final String PIN = "tlsPin";

    private static final ThreadLocal<Choice> CHOSEN = new ThreadLocal<>();

    private TrustChoice() {
    }

    /**
     * One connection's trust.
     *
     * @param rootCert     a CA file, or null
     * @param pin          the SHA-256 of the server's public key, or null
     * @param certificates the CA certificates themselves, as PEM, or null -
     *                     see {@link #ofCertificates}; with neither this nor
     *                     a file, the JVM's trust store
     */
    public record Choice(String rootCert, byte[] pin, String certificates) {

        /** A CA file or the JVM's trust store, and perhaps a pin. */
        public Choice(String rootCert, byte[] pin) {
            this(rootCert, pin, null);
        }

        /** Whether anything but the JVM's trust store was chosen to check a chain against. */
        boolean namesAnchors() {
            return rootCert != null || certificates != null;
        }

        /**
         * The same trust: the same CA file, the same certificates and the same
         * pin by its bytes. A record compares an array by identity, so two
         * registrations of one server with the same pin were taken for two
         * different trusts.
         */
        @Override
        public boolean equals(Object other) {
            return other instanceof Choice that && java.util.Objects.equals(rootCert, that.rootCert)
                    && java.util.Arrays.equals(pin, that.pin)
                    && java.util.Objects.equals(certificates, that.certificates);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(rootCert, java.util.Arrays.hashCode(pin), certificates);
        }

        @Override
        public String toString() {
            return "Choice[rootCert=" + rootCert + ", pin="
                    + (pin == null ? "none"
                    : "sha256/" + Base64.getEncoder().encodeToString(pin)) // seclume-allow: a pin, public by design
                    + ", certificates="
                    + (certificates == null ? "none" : "given") + "]";
        }
    }

    /**
     * Trust in the CA certificates of {@code pem} themselves, held in memory -
     * for a caller that has them from somewhere a file path cannot name: a
     * JKS or PKCS12 store, a configuration value. A file would be read again
     * at every connection, which is right for one the operator keeps and
     * wrong for a copy written to a temporary directory, where a cleaner
     * removes it and anybody may put another in its place.
     *
     * @param pin {@code sha256/...} as {@code tlsPin} takes it, or null
     * @throws IllegalArgumentException if {@code pem} holds no certificate
     */
    public static Choice ofCertificates(String pem, String pin) {
        try {
            store(null, pem);                                   // refused here, not at the first connection
            return new Choice(null, pin == null ? null : parsePin(pin), pem);
        } catch (IOException | GeneralSecurityException | SQLException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    /**
     * What a URL or its properties choose - the properties winning, as for
     * every option.
     *
     * @return null when neither option is there
     */
    public static Choice of(String url, Properties properties) throws SQLException {
        String root = option(url, properties, ROOT_CERT);
        String pin = option(url, properties, PIN);
        if (root == null && pin == null) {
            return null;
        }
        return new Choice(root, pin == null ? null : parsePin(pin));
    }

    /** What a settings map chooses - for a secret provider that dials TLS itself. */
    public static Choice of(java.util.Map<String, String> options) {
        String root = mapOption(options, ROOT_CERT);
        String pin = mapOption(options, PIN);
        if (root == null && pin == null) {
            return null;
        }
        try {
            return new Choice(root, pin == null ? null : parsePin(pin));
        } catch (SQLException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    /**
     * Takes {@value #ROOT_CERT} and {@value #PIN} out of the options of a URL whose others are
     * mostly a secret provider's, however they are spelt. What looks like one and is none is
     * refused: handed on, nobody knew it, and a pin that was thought to be set was not.
     *
     * @param prefix what stands ahead of the names, as {@code token-}; empty for nothing
     * @return null when neither is there
     */
    public static Choice take(java.util.Map<String, String> options, String prefix) {
        String root = null;
        String pin = null;
        String ours = JdbcUrl.normalize(prefix + "tls");
        for (var each = options.entrySet().iterator(); each.hasNext(); ) {
            java.util.Map.Entry<String, String> option = each.next();
            String name = JdbcUrl.normalize(option.getKey());
            if (!name.startsWith(ours)) {
                continue;
            }
            boolean isPin = name.equals(JdbcUrl.normalize(prefix + PIN));
            if (!isPin && !name.equals(JdbcUrl.normalize(prefix + ROOT_CERT))) {
                throw new IllegalArgumentException("there is no option '" + option.getKey()
                        + "' - whom to trust is " + prefix + ROOT_CERT + " or " + prefix + PIN);
            }
            String value = option.getValue();
            if (value == null || value.isBlank() || (isPin ? pin : root) != null) {
                throw new IllegalArgumentException(option.getKey() + (value == null
                        || value.isBlank() ? " is empty" : " is given twice"));
            }
            if (isPin) {
                pin = value.trim();
            } else {
                root = value.trim();
            }
            each.remove();
        }
        if (root == null && pin == null) {
            return null;
        }
        try {
            return new Choice(root, pin == null ? null : parsePin(pin));
        } catch (SQLException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    private static String mapOption(java.util.Map<String, String> options, String name) {
        if (options == null) {
            return null;
        }
        for (java.util.Map.Entry<String, String> entry : options.entrySet()) {
            if (entry.getKey().replace("-", "").equalsIgnoreCase(name)) {
                UrlOptions.asked(options, entry.getKey());
                String value = entry.getValue();
                return value == null ? null : notEmpty(entry.getKey(), value);
            }
        }
        return null;
    }

    /**
     * The CA file of the secret manager's own certificate, or {@value #JVM} for the JVM's
     * trust store. Without it and {@link #SECRET_PIN} the secret manager is checked against
     * what the connection trusts: {@code tlsRootCert} where that is set. Whoever runs one CA
     * for both names it once; whoever does not can keep the two apart, so that the database's
     * CA cannot vouch for a Vault.
     */
    public static final String SECRET_ROOT_CERT = "secret-tlsRootCert";
    /** The secret manager's public key, as {@code tlsPin} names the server's. */
    public static final String SECRET_PIN = "secret-tlsPin";
    /** The JVM's trust store, named: a public CA for the secret manager, a private one for the server. */
    static final String JVM = "jvm";

    private static final ThreadLocal<Choice> FOR_SECRETS = new ThreadLocal<>();

    /**
     * Whom a provider's settings choose for the secret manager: the options of its own, or
     * the connection's CA - never the connection's pin, which is another server's key.
     *
     * <p>The connection's CA is named here as well as in {@link #using}, because not every
     * read happens while a connection is opened: a watch for rotated secrets asks on a thread
     * of its own, and was refused by a Vault whose CA only {@code tlsRootCert} names.
     *
     * @return null when none of the options is there
     * @throws IllegalArgumentException for a pin that is none
     */
    public static Choice ofSecrets(java.util.Map<String, String> settings) {
        String root = mapOption(settings, SECRET_ROOT_CERT.replace("-", ""));
        String pin = mapOption(settings, SECRET_PIN.replace("-", ""));
        String shared = mapOption(settings, ROOT_CERT);     // known, also where another counts
        if (root == null && pin == null) {
            return shared == null ? null : new Choice(shared, null);
        }
        try {
            return new Choice(JVM.equalsIgnoreCase(root) ? null : root,
                    pin == null ? null : parsePin(pin));
        } catch (SQLException e) {
            throw new IllegalArgumentException(SECRET_PIN + ": " + e.getMessage(), e);
        }
    }

    /**
     * Hands the choice in {@code settings} down to {@code inner}, the settings of one of its
     * parts - a client key in a key service, say - which would not see it otherwise.
     */
    public static void handDown(java.util.Map<String, String> settings,
            java.util.Map<String, String> inner) {
        if (inner.isEmpty() || ofSecrets(inner) != null) {
            return;
        }
        for (String name : new String[] {ROOT_CERT, SECRET_ROOT_CERT, SECRET_PIN}) {
            String value = mapOption(settings, name.replace("-", ""));
            if (value != null) {
                inner.put(name, value);
            }
        }
    }

    /** The same from a connection's URL, for a provider that is configured beside it. */
    public static void handDown(String url, java.util.Map<String, String> inner) {
        java.util.Map<String, String> settings = new java.util.HashMap<>();
        for (String name : new String[] {ROOT_CERT, SECRET_ROOT_CERT, SECRET_PIN}) {
            String value = read(url, null, name);
            if (value != null) {
                settings.put(name, value);
            }
        }
        handDown(settings, inner);
    }

    /** What reads a secret, or asks a key service. */
    @FunctionalInterface
    public interface Reading<T, E extends Exception> {

        T read() throws E;
    }

    /** Runs {@code reading} with {@code choice} for the secret managers it asks; null changes nothing. */
    public static <T, E extends Exception> T forSecrets(Choice choice, Reading<T, E> reading)
            throws E {
        return choice == null ? reading.read() : with(FOR_SECRETS, choice, reading);
    }

    /**
     * The choice for a secret manager asked now: the provider's, or the CA of the connection
     * being opened, or null for the JVM's trust store.
     */
    static Choice forSecrets() {
        Choice provider = FOR_SECRETS.get();
        Choice connection = CHOSEN.get();
        return provider != null || connection == null ? provider
                : new Choice(connection.rootCert(), null, connection.certificates());
    }

    /** A handshake with {@code choice}, whatever the connection being opened has. */
    static <T> T during(Choice choice, Reading<T, IOException> handshake) throws IOException {
        return with(CHOSEN, choice, handshake);
    }

    private static <T, E extends Exception> T with(ThreadLocal<Choice> where, Choice choice,
            Reading<T, E> reading) throws E {
        Choice before = where.get();
        where.set(choice);
        try {
            return reading.read();
        } finally {
            if (before == null) {
                where.remove();
            } else {
                where.set(before);
            }
        }
    }

    /**
     * The choice of the connection being opened on this thread, or null. For a session that
     * opens another connection to the same server later, on another thread - to cancel a
     * statement: that one is to trust whom this one does, and no more.
     */
    public static Choice current() {
        return CHOSEN.get();
    }

    /**
     * Refuses a pin for a connection that may do without TLS. The pin is compared in the
     * handshake: under {@code tls=prefer} a server that offers none - or somebody in front of
     * one - got the login with nothing compared, and under {@code off} there never was one.
     *
     * @throws IllegalArgumentException with what to set
     */
    public static void requireTlsForPin(java.util.Map<String, String> options,
            space.seclume.internal.jdbc.TlsMode mode) {
        if (!mode.demands() && mapOption(options, PIN) != null) {
            throw new IllegalArgumentException(PIN + " names the server's key, which is compared "
                    + "in the TLS handshake, and tls=" + mode.name().toLowerCase(java.util.Locale.ROOT)
                    + " goes on without one. Use tls=require, or verify-full");
        }
    }

    /** Runs an open with {@code choice} for the handshakes on this thread; null changes nothing. */
    public static <T> T using(Choice choice, Transports.Opening<T> opening) throws SQLException {
        if (choice == null) {
            return opening.open();
        }
        Choice before = CHOSEN.get();
        CHOSEN.set(choice);
        try {
            return opening.open();
        } finally {
            if (before == null) {
                CHOSEN.remove();
            } else {
                CHOSEN.set(before);
            }
        }
    }

    /** Set while {@link #certificateOnly} runs: what the next handshake on this thread presents. */
    private static final ThreadLocal<java.util.concurrent.atomic.AtomicReference<X509Certificate>>
            LOOK_ONLY = new ThreadLocal<>();

    /**
     * Thrown by a handshake under {@link #certificateOnly}, once the server's
     * certificate is taken: the connection ends there, before a byte of the
     * protocol - before a login, before the secret is read.
     */
    public static final class CertificateTaken extends IOException {
        private static final long serialVersionUID = 1L;

        CertificateTaken(String message) {
            super(message);
        }
    }

    /**
     * The certificate the server presents to {@code opening}, which is cut
     * short right after its TLS handshake. For {@code seclume-verify
     * --print-pin}, which connects without checking the certificate because
     * the pin is what it wants to find out: a whole login there sent the
     * password to whoever answered - and an unchecked server is anyone.
     *
     * @return the certificate, or null when no handshake took place
     * @throws SQLException when the connection failed before the handshake
     *         finished
     */
    public static X509Certificate certificateOnly(Transports.Opening<?> opening)
            throws SQLException {
        java.util.concurrent.atomic.AtomicReference<X509Certificate> seen =
                new java.util.concurrent.atomic.AtomicReference<>();
        LOOK_ONLY.set(seen);
        try {
            Object opened = opening.open();
            // A connection that came back had no handshake to stop: in the clear.
            if (opened instanceof AutoCloseable closeable) {
                try {
                    closeable.close();
                } catch (Exception ignored) {
                    // nothing of it is used
                }
            }
            return seen.get();
        } catch (SQLException e) {
            if (seen.get() != null) {
                return seen.get();
            }
            throw e;
        } finally {
            LOOK_ONLY.remove();
        }
    }

    private static final String TAKEN = "stopped at the TLS handshake: only the server's "
            + "certificate was wanted, nothing else is sent";

    /**
     * After a handshake of the JDK's stack: under {@link #certificateOnly}, takes the
     * certificate and ends the connection; otherwise nothing. Seclume's own ends as soon as the
     * certificate is there - see {@link #certificateTrust}.
     */
    static void certificateOnly(TlsLayer layer) throws IOException {
        java.util.concurrent.atomic.AtomicReference<X509Certificate> seen = LOOK_ONLY.get();
        if (seen != null) {
            seen.compareAndSet(null, layer.peerCertificate());
            throw new CertificateTaken(TAKEN);
        }
    }

    /**
     * A pin as written, checked, in the form {@link #pinOf} gives - for a key
     * pinned outside a connection's options, as the ONS's.
     */
    public static String canonicalPin(String text) throws SQLException {
        return "sha256/" + Base64.getEncoder().encodeToString(parsePin(text)); // seclume-allow: a pin, public by design
    }

    /** {@code sha256/<base64>} - or {@code sha256//<base64>}, the way curl writes it. */
    static byte[] parsePin(String text) throws SQLException {
        String value = text.trim();
        if (!value.startsWith("sha256/")) {
            throw new SQLException("tlsPin is sha256/<base64 of the key's SHA-256>, and this "
                    + "one is '" + value + "'", "08001");
        }
        value = value.substring(7);
        // Base64 has '+', which a URL decoder turns into a blank: the pin is
        // taken as written, and a blank in it can only have been a '+'.
        value = value.replace(' ', '+').replace("%2B", "+").replace("%2b", "+")
                .replace("%2F", "/").replace("%2f", "/").replace("%3D", "=")
                .replace("%3d", "=");
        byte[] pin;
        try {
            pin = space.seclume.internal.Base64Text.decode(value); // seclume-allow: a pin, public by design
        } catch (IllegalArgumentException e) {
            if (!value.startsWith("/")) {
                throw new SQLException("tlsPin is not base64: " + e.getMessage(), "08001");
            }
            pin = new byte[0];                  // tried again without the '/' below
        }
        // One key in 64 has a base64 that starts with '/', so a leading '/'
        // is only curl's extra slash when the pin does not stand without it.
        if (pin.length != 32 && value.startsWith("/")) {
            try {
                pin = space.seclume.internal.Base64Text.decode(value.substring(1)); // seclume-allow: a pin, public by design
            } catch (IllegalArgumentException e) {
                throw new SQLException("tlsPin is not base64: " + e.getMessage(), "08001");
            }
        }
        if (pin.length != 32) {
            throw new SQLException("tlsPin has " + pin.length + " bytes, a SHA-256 has 32",
                    "08001");
        }
        return pin;
    }

    /** The pin of a certificate's key, as {@code tlsPin} takes it. */
    public static String pinOf(X509Certificate certificate) {
        try {
            return "sha256/" + Base64.getEncoder().encodeToString(MessageDigest // seclume-allow: the digest of a public key
                    .getInstance("SHA-256").digest(certificate.getPublicKey().getEncoded()));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("every JDK has SHA-256", e);
        }
    }

    /**
     * Whether seclume's own stack has something to check when the server's certificate arrives:
     * its chain and name, its key against the pin - or it is only looked at.
     */
    static boolean checkedOnArrival(boolean verify) {
        return verify || pinned() || LOOK_ONLY.get() != null;
    }

    /** The trust for seclume's own stack: the pinned key, the CA file, or the JVM's store. */
    static CertificateTrust certificateTrust() throws IOException {
        java.util.concurrent.atomic.AtomicReference<X509Certificate> seen = LOOK_ONLY.get();
        if (seen != null) {
            return CertificateTrust.ofKey(leaf -> {
                seen.compareAndSet(null, leaf);
                throw new java.security.cert.CertificateException(TAKEN);
            });
        }
        if (pinned()) {
            return CertificateTrust.ofKey(leaf -> {
                try {
                    checkPin(leaf);
                } catch (IOException another) {
                    throw new java.security.cert.CertificateException(another.getMessage());
                }
            });
        }
        Choice choice = current();
        try {
            return choice == null || !choice.namesAnchors()
                    ? CertificateTrust.ofDefaultTrustStore()
                    : anchoredAt(choice.rootCert(), choice.certificates());
        } catch (GeneralSecurityException e) {
            throw new IOException("cannot read the trust store, so no certificate could be "
                    + "checked: " + e.getMessage(), e);
        }
    }

    /** A CA file as it was read, with what tells whether it has been replaced since. */
    private record Anchors(CertificateTrust trust, java.nio.file.attribute.FileTime modified,
            long size, Object file) {

        boolean stillAt(java.nio.file.attribute.BasicFileAttributes now) {
            return now.lastModifiedTime().equals(modified) && now.size() == size
                    && java.util.Objects.equals(now.fileKey(), file);
        }
    }

    /** How long a file has to have been left alone before what was read of it is kept. */
    static final long SETTLED_MILLIS = 2_000;

    private static final java.util.Map<String, Anchors> READ =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * The anchors at {@code path}, read once and again when the file is replaced. They were
     * parsed for every connection: 5 ms of it for {@code aws-rds}, more than the handshake.
     * A file written within the last two seconds is not kept - it could be written again
     * without its time or its size telling.
     */
    private static CertificateTrust anchoredAt(String path, String pem)
            throws IOException, GeneralSecurityException {
        if (pem != null) {
            return CertificateTrust.of(store(path, pem));
        }
        boolean shipped = BUNDLES.containsKey(path);
        java.nio.file.attribute.BasicFileAttributes now = null;
        if (!shipped) {
            try {
                now = java.nio.file.Files.readAttributes(java.nio.file.Path.of(path),
                        java.nio.file.attribute.BasicFileAttributes.class);
            } catch (IOException | java.nio.file.InvalidPathException e) {
                return CertificateTrust.of(store(path));        // which says what is wrong with it
            }
        }
        Anchors read = READ.get(path);
        if (read != null && (shipped || read.stillAt(now))) {
            return read.trust();
        }
        CertificateTrust trust = CertificateTrust.of(store(path));
        if (shipped) {
            READ.put(path, new Anchors(trust, null, 0, null));
        } else if (System.currentTimeMillis() - now.lastModifiedTime().toMillis() > SETTLED_MILLIS) { // seclume-allow: compared with a file's time stamp; mutation-equivalent: the boundary is one millisecond of the wall clock
            READ.put(path, new Anchors(trust, now.lastModifiedTime(), now.size(), now.fileKey()));
        }
        return trust;
    }

    /**
     * The JDK's TLS context for the chosen trust - the tlsRootCert, a bundle,
     * or the JVM's store. Public for SQL Server's TDS 7.4 handshake, which
     * runs inside TDS packets and cannot go through TlsLayers.
     */
    public static SSLContext sslContext() throws IOException {
        Choice choice = current();
        try {
            if (choice == null || !choice.namesAnchors()) {
                return SSLContext.getDefault();
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store(choice.rootCert(), choice.certificates()));
            SSLContext context = SSLContext.getInstance("TLSv1.3");
            context.init(null, factory.getTrustManagers(), null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IOException("cannot set up TLS with " + ROOT_CERT + ": " + e.getMessage(),
                    e);
        }
    }

    /** Whether the connection being opened has a tlsPin - which then is the trust. */
    public static boolean pinned() {
        Choice choice = current();
        return choice != null && choice.pin() != null;
    }

    /**
     * After a handshake that checked nothing: the server's key has to be the
     * pinned one, or the connection is closed before a byte of the protocol.
     */
    static void checkPin(TlsLayer layer) throws IOException {
        checkPin(layer.peerCertificate());
    }

    /** The server's certificate against the tlsPin; refused with both named. */
    public static void checkPin(X509Certificate presented) throws IOException {
        Choice choice = current();
        if (presented == null) {
            throw new IOException("the server presented no certificate to compare with tlsPin");
        }
        String got = pinOf(presented);
        String wanted = "sha256/" + Base64.getEncoder().encodeToString(choice.pin()); // seclume-allow: a pin, public by design
        if (!got.equals(wanted)) {                  // both public: nothing to time
            throw new IOException("the server's key is not the pinned one - tlsPin is " + wanted
                    + ", the server presented " + got + " (" + presented
                    .getSubjectX500Principal().getName() + ")");
        }
    }

    /**
     * CA bundles that ship with seclume, named instead of a path:
     * {@code tlsRootCert=aws-rds} is Amazon RDS's global bundle, every region's
     * root and intermediate CAs, and the four Amazon Trust Services roots that
     * an Aurora express cluster's relay and RDS Proxy chain to (found against a
     * live cluster, 26.09.2026). Azure Database chains to a root the JVM
     * already trusts, and Cloud SQL has a CA per instance, so neither needs one.
     */
    static final java.util.Map<String, String> BUNDLES =
            java.util.Map.of("aws-rds", "aws-rds-global-bundle.pem");

    static KeyStore store(String path) throws IOException, GeneralSecurityException {
        return store(path, null);
    }

    /** The anchors: the certificates of {@code pem} when given, else those of the file at {@code path}. */
    static KeyStore store(String path, String pem) throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        int n = 0;
        String bundled = pem != null ? null : BUNDLES.get(path);
        try (InputStream in = pem != null
                ? new java.io.ByteArrayInputStream(pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII)) // seclume-allow: CA certificates - public
                : bundled != null ? TrustChoice.class.getResourceAsStream(bundled)
                : Files.newInputStream(Path.of(path))) {
            if (in == null) {
                throw new IOException("the bundled CA file " + bundled + " is missing");
            }
            for (Certificate certificate : CertificateFactory.getInstance("X.509")
                    .generateCertificates(in)) {
                store.setCertificateEntry("root-" + n++, certificate);
            }
        }
        if (n == 0) {
            throw new GeneralSecurityException((pem != null ? "the trusted certificates given"
                    : path) + " holds no certificate");
        }
        return store;
    }

    /**
     * One that is there and empty is refused, not taken for one that is not: a placeholder that
     * came to nothing left a connection without its pin, and nobody was told.
     */
    private static String notEmpty(String name, String value) {
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " is empty - whom to trust is a file or a "
                    + "pin; leave the option out for the JVM's trust store");
        }
        return value.trim();
    }

    private static String option(String url, Properties properties, String name)
            throws SQLException {
        try {
            return read(url, properties, name);
        } catch (IllegalArgumentException empty) {
            throw new SQLException(empty.getMessage(), "08001", empty);
        }
    }

    private static String read(String url, Properties properties, String name) {
        if (properties != null) {
            // A Path, a StringBuilder: Properties does not give it out, and it was no choice.
            properties.forEach((key, value) -> {
                if (key instanceof String text && !(value instanceof String)
                        && JdbcUrl.normalize(text.trim()).equals(JdbcUrl.normalize(name))) {
                    throw new IllegalArgumentException(name + " in the properties is no String");
                }
            });
        }
        String given = JdbcUrl.given(properties, name);
        if (given != null || url == null) {
            return given == null ? null : notEmpty(name, given);
        }
        int hash = url.indexOf('#', Math.max(0, url.indexOf('?')));
        String written = JdbcUrl.written(hash == -1 ? url : url.substring(0, hash), name);
        if (written == null && hash != -1) { // mutation-equivalent: (true for the second) without a # it finds none again
            // Behind the # as well: for the drivers it belongs to the value it is in. A user "app#1"
            // took the pin behind it along, and the connection was one to anybody.
            written = JdbcUrl.written(url, name);
        }
        // A pin is taken as written (see parsePin); a path may be escaped.
        if (written == null) {
            return null;
        }
        return notEmpty(name, name.endsWith(PIN) ? written : java.net.URLDecoder.decode(written,
                java.nio.charset.StandardCharsets.UTF_8));
    }
}
