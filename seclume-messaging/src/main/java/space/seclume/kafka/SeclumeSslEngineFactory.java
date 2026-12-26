package space.seclume.kafka;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.sql.SQLException;
import java.util.Base64; // seclume-allow: encoding CA certificates - public
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLEngine;

import org.apache.kafka.common.config.types.Password;
import org.apache.kafka.common.security.auth.SslEngineFactory;

import space.seclume.internal.SeclumeSslEngine;
import space.seclume.internal.TrustChoice;

/**
 * Kafka's TLS on seclume's own stack - and the place where the
 * PLAIN password and the OAUTHBEARER token enter the connection:
 *
 * <pre>
 * security.protocol=SASL_SSL
 * ssl.engine.factory.class=space.seclume.kafka.SeclumeSslEngineFactory
 * sasl.mechanism=PLAIN
 * sasl.jaas.config=space.seclume.kafka.SeclumePlainLoginModule required \
 *     username="orders" provider="file" path="/run/secrets/kafka";
 * </pre>
 *
 * <p>With the JDK's engine the SASL message - the password itself for PLAIN,
 * the token for OAUTHBEARER - passes through Kafka's request buffers and then
 * through JSSE's, all of them heap, none of them wiped. The login modules of
 * this package give Kafka a placeholder instead, and the engine made here
 * writes the secret, from native memory, into the SaslAuthenticate request as
 * it is encrypted (see {@link SaslAuthenticateRewriter}). SCRAM needs none of
 * this, and works over it as well.
 *
 * <p>The broker's certificate is always checked, its host name included:
 * against {@code ssl.truststore.location} (PEM, JKS or PKCS12) or
 * {@code ssl.truststore.certificates} when given, else against the JVM's trust
 * store; {@code seclume.tls.pin=sha256/...} pins the broker's key instead. A
 * PEM file is read at every connection, so a renewed CA is taken up; the
 * certificates of a JKS or PKCS12 store and those given inline are read once
 * and kept in memory.
 *
 * <p>TLS 1.3, and a broker that has nothing newer than TLS 1.2 gets the small
 * profile TLS.md describes - Kafka's own default allows both;
 * {@code ssl.enabled.protocols=TLSv1.3} refuses it. A choice of
 * {@code ssl.cipher.suites} that leaves one of this stack's out is refused,
 * and so are client certificates ({@code ssl.keystore.*}).
 */
public final class SeclumeSslEngineFactory implements SslEngineFactory {

    /** The broker's key, pinned: {@code sha256/<base64>}, as {@code tlsPin} takes it. */
    public static final String PIN = "seclume.tls.pin";

    private static final AtomicBoolean CONFIGURED = new AtomicBoolean();

    private TrustChoice.Choice trust;
    /** ssl.enabled.protocols, or null for all this stack has. */
    private String[] protocols;

    /**
     * Brokers outside the domains of {@code bootstrap.servers} that may get
     * the credential as well - suffixes: {@code seclume.kafka.allowed-brokers=kafka.example}.
     */
    public static final String ALLOWED_BROKERS = "seclume.kafka.allowed-brokers";
    /** The hosts of bootstrap.servers - the seeds, see SeedDomains. */
    private List<String> seeds = List.of();
    private List<String> allowedBrokers = List.of();

    /** For Kafka, which makes one per client from its class name. */
    public SeclumeSslEngineFactory() {
    }

    /** What a broker's certificate is checked against - for the tests. */
    TrustChoice.Choice trust() {
        return trust;
    }

    /** Whether any Kafka client in this JVM encrypts through this factory. */
    static boolean configured() {
        return CONFIGURED.get();
    }

    @Override
    public void configure(Map<String, ?> configs) {
        String identification = string(configs, "ssl.endpoint.identification.algorithm");
        if (identification != null && identification.isEmpty()) {
            throw new IllegalArgumentException("ssl.endpoint.identification.algorithm is empty, "
                    + "which turns the check of the broker's host name off. seclume always "
                    + "checks it - a certificate for another name would get the secret");
        }
        for (String key : new String[] {"ssl.keystore.location", "ssl.keystore.key",
                "ssl.keystore.certificate.chain"}) {
            if (configs.get(key) != null) {
                throw new IllegalArgumentException(key + " is set: client certificates do not "
                        + "go through SeclumeSslEngineFactory yet - its private key would be "
                        + "read by the JDK onto the heap");
            }
        }
        protocols = list(configs, "ssl.enabled.protocols");
        // Said now, and not at the first connection.
        String[] offered = SeclumeSslEngine.suites(protocols == null
                || SeclumeSslEngine.withTls12(protocols));
        String[] suites = list(configs, "ssl.cipher.suites");
        if (suites != null && !List.of(suites).containsAll(List.of(offered))) {
            throw new IllegalArgumentException("ssl.cipher.suites leaves out one of "
                    + String.join(", ", offered) + ", which SeclumeSslEngineFactory offers - "
                    + "leave the option out, or TLS 1.2 with ssl.enabled.protocols=TLSv1.3");
        }
        String pin = string(configs, PIN);
        String certificates = trustedCertificates(configs);
        String file = certificates != null ? null : pemFile(configs);
        if (certificates != null) {
            trust = TrustChoice.ofCertificates(certificates, pin);
        } else if (file != null || pin != null) {
            Properties named = new Properties();
            if (file != null) {
                named.setProperty(TrustChoice.ROOT_CERT, file);
            }
            if (pin != null) {
                named.setProperty(TrustChoice.PIN, pin);
            }
            try {
                trust = TrustChoice.of(null, named);
            } catch (SQLException e) {
                throw new IllegalArgumentException(e.getMessage(), e);
            }
        }
        seeds = space.seclume.internal.SeedDomains.hostsOf(bootstrapServers(configs));
        allowedBrokers = space.seclume.internal.SeedDomains.suffixes(string(configs, ALLOWED_BROKERS));
        CONFIGURED.set(true);
    }

    /** bootstrap.servers as Kafka passes it: a list, or a comma-separated string. */
    private static List<String> bootstrapServers(Map<String, ?> configs) {
        String[] servers = list(configs, "bootstrap.servers");
        return servers == null ? List.of() : List.of(servers);
    }

    /** An option that is a list, or one written with commas; null when it is not set or empty. */
    private static String[] list(Map<String, ?> configs, String key) {
        Object value = configs.get(key);
        String[] all = (value instanceof Collection<?> several
                ? several.stream().map(String::valueOf)
                : java.util.Arrays.stream(value == null ? new String[0]
                        : value.toString().split(","))).map(String::trim)
                .filter(one -> !one.isEmpty()).toArray(String[]::new);
        return all.length == 0 ? null : all;
    }

    /**
     * Why this broker gets no credential, or null when it may: one the
     * cluster's metadata announced beyond bootstrap.servers' domains - a
     * compromised broker, a changed advertised.listeners - would collect the
     * PLAIN password or the bearer token.
     */
    String refusalFor(String peerHost) {
        if (seeds.isEmpty() && allowedBrokers.isEmpty()) {
            return "the credential goes only to brokers in the domains of bootstrap.servers, "
                    + "and they were not seen - set " + ALLOWED_BROKERS + "=<suffix>";
        }
        if (space.seclume.internal.SeedDomains.admits(peerHost, seeds, allowedBrokers)) {
            return null;
        }
        return "not sending the credential to broker " + peerHost + ": it is outside the "
                + "domains of bootstrap.servers " + seeds + " - the cluster announced it. "
                + ALLOWED_BROKERS + "=<suffix> admits a domain where it belongs";
    }

    @Override
    public SSLEngine createClientSslEngine(String peerHost, int peerPort,
                                           String endpointIdentification) {
        SeclumeSslEngine engine = new SeclumeSslEngine(peerHost, peerPort, trust,
                new SaslAuthenticateRewriter(peerHost + ":" + peerPort, refusalFor(peerHost)));
        if (protocols != null) {
            engine.setEnabledProtocols(protocols);
        }
        return engine;
    }

    @Override
    public SSLEngine createServerSslEngine(String peerHost, int peerPort) {
        throw new UnsupportedOperationException("SeclumeSslEngineFactory is for Kafka clients; "
                + "a broker keeps its own TLS");
    }

    @Override
    public boolean shouldBeRebuilt(Map<String, Object> nextConfigs) {
        return false;
    }

    @Override
    public Set<String> reconfigurableConfigs() {
        return Set.of();
    }

    @Override
    public KeyStore keystore() {
        return null;
    }

    @Override
    public KeyStore truststore() {
        return null;
    }

    @Override
    public void close() {
        // nothing is held but the trusted certificates, which are public
    }

    /** A PEM trust store's file - the operator's own, read at every connection as {@code tlsRootCert} is. */
    private static String pemFile(Map<String, ?> configs) {
        String type = string(configs, "ssl.truststore.type");
        String location = string(configs, "ssl.truststore.location");
        return location != null && (type == null || type.equalsIgnoreCase("PEM")) ? location : null;
    }

    /**
     * The CA certificates of {@code ssl.truststore.certificates}, or of a
     * JKS or PKCS12 store, as PEM - public, and kept in memory: null when
     * there is neither. Not written out for {@code tlsRootCert} to read, as
     * they were until 11.11.2026: a file in the temporary directory is one a
     * cleaner removes and anybody else may write.
     */
    private static String trustedCertificates(Map<String, ?> configs) {
        String type = string(configs, "ssl.truststore.type");
        String location = string(configs, "ssl.truststore.location");
        Object inline = configs.get("ssl.truststore.certificates");
        if (inline != null) {
            return inline instanceof Password p ? p.value() : inline.toString();
        }
        if (location == null || type == null || type.equalsIgnoreCase("PEM")) {
            return null;
        }
        Object password = configs.get("ssl.truststore.password");
        char[] storePassword = password == null ? null // seclume-allow: a trust store's integrity password, which Kafka's configuration holds as a String anyway
                : (password instanceof Password p ? p.value() : password.toString()).toCharArray();
        try (InputStream in = Files.newInputStream(Path.of(location))) {
            KeyStore store = KeyStore.getInstance(type.toUpperCase(Locale.ROOT));
            store.load(in, storePassword);
            StringBuilder pem = new StringBuilder();
            for (String alias : Collections.list(store.aliases())) {
                if (!store.isCertificateEntry(alias)) {
                    // A key entry's certificate is that key's own, not a
                    // trust anchor - JSSE's trust manager takes only
                    // certificate entries, and so does this now.
                    continue;
                }
                Certificate certificate = store.getCertificate(alias);
                if (certificate != null) {
                    pem.append("-----BEGIN CERTIFICATE-----\n")
                            .append(Base64.getMimeEncoder(64, new byte[] {'\n'}) // seclume-allow: a CA certificate - public
                                    .encodeToString(certificate.getEncoded()))
                            .append("\n-----END CERTIFICATE-----\n");
                }
            }
            if (pem.isEmpty()) {
                throw new IllegalArgumentException(location + " holds no certificate");
            }
            return pem.toString();
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalArgumentException("cannot read the trust store " + location + ": "
                    + e.getMessage(), e);
        } finally {
            if (storePassword != null) {
                java.util.Arrays.fill(storePassword, '\0');
            }
        }
    }

    private static String string(Map<String, ?> configs, String key) {
        Object value = configs.get(key);
        return value == null ? null : value.toString().trim();
    }
}
