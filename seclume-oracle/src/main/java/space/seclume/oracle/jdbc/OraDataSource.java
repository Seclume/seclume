package space.seclume.oracle.jdbc;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Logger;

import javax.sql.DataSource;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import java.time.Instant;

import space.seclume.secret.ExpiringCredentials;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;
import space.seclume.oracle.OracleSession;

/**
 * A {@link DataSource} without a pool - one connection per call.
 *
 * <p>This is the way Spring and other frameworks tie a driver in. The pool sits
 * on top of it; this class then stays what the pool uses to get a new
 * connection.
 *
 * <p>There is deliberately no {@code setPassword} here. A setter for a password
 * would be a {@code String} living as long as the {@code DataSource} - that is,
 * the whole application. Instead:
 * {@link #setSecretProvider(SecretProvider)} or {@link #setProperty} with
 * {@code provider} and {@code path}.
 */
public final class OraDataSource implements DataSource, ExpiringCredentials {

    private final Map<String, String> properties = new LinkedHashMap<>();
    private String host = "127.0.0.1";
    private int port = OraUrl.DEFAULT_PORT;
    private String service;
    private String user;
    private int connectTimeoutMillis = 10_000;
    private SecretProvider secret;
    private space.seclume.tls.ClientIdentity identity;
    private PrintWriter logWriter;
    private HostList hosts;
    private long maxResultBytes;
    private long maxResultRows;

    /** Frameworks build a DataSource through the no-argument constructor. */
    public OraDataSource() {
    }

    public void setHost(String host) {
        this.host = host;
    }

    public void setPort(int port) {
        this.port = port;
    }

    /**
     * Several servers for the same database: {@code db1:1521,db2:1521}.
     *
     * <p>Failover at the moment of connecting - if a server cannot be reached,
     * the next one is asked, and the one that answered is asked first next
     * time. A rejected password is <b>not</b> a reason to move on; see
     * {@link HostList}.
     *
     * <p>Off unless it is set: one host, one server, exactly as before.
     */
    public void setHosts(String list) {
        this.hosts = HostList.parse(list, port);
        this.host = hosts.first().host();
        this.port = hosts.first().port();
    }

    /** Oracle connects to a service, not to a database. */
    public void setService(String service) {
        this.service = service;
    }

    public void setUser(String user) {
        this.user = user;
    }

    public void setConnectTimeoutMillis(int millis) {
        this.connectTimeoutMillis = millis;
    }

    /**
     * How large a single result may get before the driver refuses it.
     *
     * <p>Off by default. Set it, and a forgotten {@code where} ends in a
     * {@link java.sql.SQLException} that names the statement instead of an
     * {@code OutOfMemoryError} that takes the whole application with it. See
     * {@link ResultLimit}.
     */
    public void setMaxResultBytes(long maxResultBytes) {
        this.maxResultBytes = maxResultBytes;
    }

    /** The same for the number of rows - unlike {@code setMaxRows} it says so. */
    public void setMaxResultRows(long maxResultRows) {
        this.maxResultRows = maxResultRows;
    }


    /** The provider directly, when the application builds it itself. */
    public void setSecretProvider(SecretProvider secret) {
        if (space.seclume.oracle.OracleOsLogin.of(this.secret) != null) {
            throw new IllegalStateException("the URL asks for a login by the operating system "
                    + "(authentication=kerberos or nts), which takes no secret provider - with one "
                    + "it would log in by password instead. Leave one of the two out");
        }
        this.secret = secret;
    }

    /** Whether the URL asks for a login by the process's Kerberos ticket or Windows session. */
    public boolean isIntegratedLogin() {
        return space.seclume.oracle.OracleOsLogin.of(secret) != null;
    }

    /**
     * A client identity directly, when the application builds it itself.
     *
     * <p>The alternative is to describe one in the properties -
     * {@code clientCert} plus {@code clientKey-provider} and its settings -
     * which is what {@link space.seclume.tls.ClientIdentities} reads.
     */
    public void setClientIdentity(space.seclume.tls.ClientIdentity identity) {
        this.identity = identity;
    }

    /** Provider settings as in {@code application.properties}. */
    public void setProperty(String key, String value) {
        properties.put(key, value);
    }

    /**
     * The transport this data source's connections run on, as the URL option
     * {@code transport} names it - null for the system property's choice.
     */
    private String transport;

    /** The trust the URL chose - {@code tlsRootCert}, {@code tlsPin} - or null for the JVM's. */
    private space.seclume.internal.TrustChoice.Choice trust;

    public void setTransport(String transport) {
        this.transport = transport == null || transport.isBlank() ? null : transport.trim();
    }

    public String getTransport() {
        return transport;
    }

    /**
     * Takes over a whole URL, so that the same text means the same thing in
     * the driver and in the {@code DataSource}.
     *
     * <p><b>Every</b> setting the URL can carry, not the ones that happened to
     * exist when this was written: a {@code tls=verify-full} that the driver
     * honoured and this method dropped would connect without checking the
     * server, through exactly the door Spring Boot uses.
     */
    public void setUrl(String url) throws SQLException {
        setUrl(url, null);
    }

    /**
     * The same, with settings beside the URL - the user and the secret
     * provider, when the configuration keeps them apart from it.
     */
    public void setUrl(String url, java.util.Properties properties) throws SQLException {
        OracleSession.Settings settings = OraUrl.settings(url, properties);
        this.transport = space.seclume.internal.Transports.option(url, properties);
        this.trust = space.seclume.internal.TrustChoice.of(url, properties);
        this.host = settings.host();
        this.port = settings.port();
        this.user = settings.user();
        this.secret = settings.secret();
        this.connectTimeoutMillis = settings.connectTimeoutMillis();
        this.hosts = settings.hosts();
        this.maxResultBytes = settings.resultLimit().maxBytes();
        this.maxResultRows = settings.resultLimit().maxRows();
        this.tlsStack = settings.tlsStack();
        this.identity = settings.identity();
        this.service = settings.service();
        this.tls = settings.tls();
        this.nativeEncryption = settings.nativeEncryption();
        this.legacyVerifier11g = settings.legacyVerifier11g();
        this.sessionUser = settings.sessionUser();
        this.j2ee13Compliant = OraUrl.j2ee13Compliant(url, properties);
        this.commitOutcome = OraUrl.commitOutcome(url, properties).toString();
    }

    /** ojdbc's {@code oracle.jdbc.J2EE13Compliant}; the system property when null. */
    private String j2ee13Compliant;

    private String commitOutcome;

    /** What is done about a lost COMMIT: ask (the default), table or off - see {@code commitOutcome} in the URL. */
    public void setCommitOutcome(String commitOutcome) {
        this.commitOutcome = commitOutcome;
    }

    public String getCommitOutcome() {
        return commitOutcome;
    }

    /**
     * {@code true}: a {@code FLOAT} column is a {@code Double} to getObject
     * and {@code Types.FLOAT} to the metadata, as in ojdbc - see
     * OraUrl#j2ee13Compliant. Null leaves it to the system property of the
     * same name.
     */
    public void setJ2EE13Compliant(String value) throws SQLException {
        OraUrl.j2ee13Compliant(value == null ? "false" : value);    // refused now, not later
        this.j2ee13Compliant = value;
    }

    public String getJ2EE13Compliant() {
        return j2ee13Compliant;
    }

    /**
     * The user every session runs as, opened through the login of
     * {@code user} - see {@code sessionUser} in the URL. Null: the sessions
     * are the login's own.
     */
    private String sessionUser;

    public void setSessionUser(String sessionUser) {
        this.sessionUser = sessionUser == null || sessionUser.isBlank() ? null : sessionUser;
    }

    public String getSessionUser() {
        return sessionUser;
    }

    /** Whether an account with only the 11g verifier may log in - see OraUrl. */
    private boolean legacyVerifier11g;

    public void setLegacyVerifier(String value) throws SQLException {
        try {
            this.legacyVerifier11g = OraUrl.legacyVerifier(value);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getLegacyVerifier() {
        return legacyVerifier11g ? "11g" : null;
    }

    /**
     * Oracle's native network encryption: {@code accepted} (the default -
     * negotiated when the server requires it), {@code off}, {@code requested}
     * or {@code required}. See AdvancedNegotiation.Mode.
     */
    private space.seclume.oracle.net.AdvancedNegotiation.Mode nativeEncryption =
            space.seclume.oracle.net.AdvancedNegotiation.Mode.ACCEPTED;

    public void setNativeEncryption(String mode) throws SQLException {
        try {
            this.nativeEncryption = space.seclume.oracle.net.AdvancedNegotiation.Mode.of(mode);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getNativeEncryption() {
        return nativeEncryption.name().toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * Whether the listener is a TCPS one; {@code off} by default.
     *
     * <p>Oracle decides this by the endpoint and not by a negotiation, so
     * {@code prefer} means the same as {@code off} here. See {@link TlsMode}.
     */
    private TlsMode tls = TlsMode.VERIFY_FULL;

    public void setTls(String mode) throws SQLException {
        this.tls = TlsMode.of(mode);
    }

    public String getTls() {
        return tls.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
    }

    /**
     * Which TLS implementation carries the connection; {@code jsse} by
     * default.
     *
     * <p>A separate decision from {@link #setTls}, which says how much
     * encryption is asked for rather than who provides it. See
     * {@link space.seclume.internal.jdbc.TlsStack}.
     */
    private space.seclume.internal.jdbc.TlsStack tlsStack =
            space.seclume.internal.jdbc.TlsStack.AUTO;

    public void setTlsStack(String stack) throws SQLException {
        this.tlsStack = space.seclume.internal.jdbc.TlsStack.of(stack);
    }

    public String getTlsStack() {
        return tlsStack.name().toLowerCase(java.util.Locale.ROOT);
    }

    @Override
    public Connection getConnection() throws SQLException {
        if (user == null || user.isBlank()) {
            throw new SQLException("no user configured - seclume does not guess it");
        }
        SecretProvider provider = resolvedSecret();
        if (service == null || service.isBlank()) {
            throw new SQLException("no service configured - Oracle connects to a service");
        }
        OracleSession.Settings settings;
        try {
            settings = new OracleSession.Settings(host, port, service,
                    user, provider, connectTimeoutMillis,
                    hosts != null ? hosts : HostList.of(host, port),
                    ResultLimit.of(maxResultBytes, maxResultRows), tls, tlsStack,
                    resolvedIdentity(), nativeEncryption, legacyVerifier11g, sessionUser);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        boolean j2ee13 = OraUrl.j2ee13Compliant(j2ee13Compliant);
        space.seclume.internal.TrustChoice.Choice chosen = trust;
        String through = transport;
        OraConnection.SessionOpener opener = () -> space.seclume.internal.TrustChoice.using(chosen,
                () -> space.seclume.internal.Transports.using(through,
                        () -> OracleSession.open(settings)));
        OraConnection connection = new OraConnection(opener.open(),
                OraUrl.PREFIX + "//" + host + ":" + port + "/" + service);
        connection.j2ee13Compliant(j2ee13);
        connection.outcome(space.seclume.internal.jdbc.OutcomeMode.of(commitOutcome, true), opener,
                settings);
        return connection;
    }

    /**
     * The path with user and password - refused, and with the reason given.
     * Anyone who needs it needs a different library.
     */
    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        throw new SQLFeatureNotSupportedException(
                "getConnection(user, password) takes the password as a String, which stays "
                + "in the heap until the garbage collector happens to overwrite it - the one "
                + "thing seclume exists to prevent. Configure a secret provider and call "
                + "getConnection().");
    }

    @Override
    public PrintWriter getLogWriter() {
        return logWriter;
    }

    @Override
    public void setLogWriter(PrintWriter out) {
        this.logWriter = out;
    }

    @Override
    public void setLoginTimeout(int seconds) {
        this.connectTimeoutMillis = seconds * 1000;
    }

    @Override
    public int getLoginTimeout() {
        return connectTimeoutMillis / 1000;
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException("seclume does not use java.util.logging");
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        if (iface.isInstance(this)) {
            return iface.cast(this);
        }
        throw new SQLException("not a wrapper for " + iface.getName());
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) {
        return iface.isInstance(this);
    }

    /**
     * When the credential this data source hands out stops working.
     *
     * <p>Only passed on: the answer belongs to the secret provider, and only a
     * dynamic one has an answer at all. A password in a file says
     * {@code null}, which every caller has to read as "it does not expire".
     *
     * <p>It exists so a pool can retire connections before their credential
     * lapses rather than after. The pool itself knows nothing about secret
     * providers and is not going to; the Spring starter joins the two.
     */
    @Override
    public Instant credentialsValidUntil() {
        SecretProvider provider = resolvedSecret();
        return provider instanceof ExpiringCredentials expiring
                ? expiring.credentialsValidUntil() : null;
    }

    /**
     * The provider in use, built from the properties if none was set.
     *
     * <p>Built <b>once</b> and kept. It used to be built inside
     * {@code getConnection}, which was harmless for a file and wrong for
     * anything with a lease: a fresh Vault provider per connection means a
     * fresh database user per connection, each with a lease of its own, and a
     * pool of sixteen leaves hundreds behind. One provider per data source is
     * also what the Spring path always did.
     */
    private synchronized SecretProvider resolvedSecret() {
        if (secret == null) {
            secret = SecretProviders.of(properties);
        }
        return secret;
    }

    /**
     * The client identity in use, built from the properties if none was set.
     *
     * <p>Built once, like the secret provider and for a sharper version of
     * the same reason: the private key is loaded into native memory and held
     * there, so one per data source rather than one per connection.
     */
    private synchronized space.seclume.tls.ClientIdentity resolvedIdentity() {
        if (identity == null) {
            identity = space.seclume.tls.ClientIdentities.of(properties);
        }
        return identity;
    }

}
