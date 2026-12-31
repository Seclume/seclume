package space.seclume.sqlserver.jdbc;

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
import java.time.Instant;

import space.seclume.secret.ExpiringCredentials;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;
import space.seclume.sqlserver.tds.TdsSession;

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
public final class TdsDataSource implements DataSource, ExpiringCredentials {

    private final Map<String, String> properties = new LinkedHashMap<>();
    private String host = "127.0.0.1";
    private int port = TdsUrl.DEFAULT_PORT;
    private String database = "master";
    private String user;
    private String applicationName = "seclume";
    private int connectTimeoutMillis = 10_000;
    private boolean trustServerCertificate;
    /** The password into TLS that checked nothing - see allowCleartextOverUnverifiedTls. */
    private boolean allowCleartextOverUnverifiedTls = TdsSession.Settings.cleartextByDefault();
    private SecretProvider secret;
    private space.seclume.tls.ClientIdentity identity;
    /**
     * Which TDS version, and therefore where TLS sits. {@code 7.4} wraps the
     * handshake inside TDS packets; {@code 8.0} is TLS from the first byte,
     * which is the only version this library's own TLS stack can carry.
     */
    private space.seclume.sqlserver.tds.TdsVersion tdsVersion =
            space.seclume.sqlserver.tds.TdsVersion.TDS_7_4;
    /**
     * Which TLS implementation carries the connection; {@code jsse} by
     * default. A separate decision from how much encryption is asked for -
     * see {@link space.seclume.internal.jdbc.TlsStack}.
     */
    private space.seclume.internal.jdbc.TlsStack tlsStack =
            space.seclume.internal.jdbc.TlsStack.AUTO;
    private PrintWriter logWriter;
    private HostList hosts;
    private long maxResultBytes;
    private long maxResultRows;

    /** Frameworks build a DataSource through the no-argument constructor. */
    public TdsDataSource() {
    }

    public void setHost(String host) {
        this.host = host;
    }

    public void setPort(int port) {
        this.port = port;
    }

    /**
     * Several servers for the same database: {@code db1:1433,db2:1433}.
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

    public void setDatabase(String database) {
        this.database = database;
    }

    public void setUser(String user) {
        this.user = user;
    }

    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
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


    /**
     * Accepts any TLS certificate. Only for a test server with a self-signed
     * one - it gives up the protection against a man in the middle, and the
     * name says so plainly so that nobody switches it on by accident.
     */
    public void setTrustServerCertificate(boolean trust) {
        this.trustServerCertificate = trust;
    }

    /**
     * Sends a SQL login's password even under trustServerCertificate=true,
     * where TLS checks nothing and LOGIN7's scrambling is all that is left.
     * Off; for a test server only, as its name says.
     */
    public void setAllowCleartextOverUnverifiedTls(boolean allow) {
        this.allowCleartextOverUnverifiedTls = allow;
    }

    public boolean isAllowCleartextOverUnverifiedTls() {
        return allowCleartextOverUnverifiedTls;
    }

    /** mssql-jdbc's {@code applicationIntent}: ReadOnly or ReadWrite (null). */
    private String applicationIntent;

    public void setApplicationIntent(String applicationIntent) {
        this.applicationIntent = applicationIntent;
    }

    public String getApplicationIntent() {
        return applicationIntent;
    }

    /** mssql-jdbc's {@code multiSubnetFailover}: every address of the host dialled at once. */
    private boolean multiSubnetFailover;

    public void setMultiSubnetFailover(boolean multiSubnetFailover) {
        this.multiSubnetFailover = multiSubnetFailover;
    }

    public boolean getMultiSubnetFailover() {
        return multiSubnetFailover;
    }

    /**
     * Always Encrypted, as the URL's {@code columnEncryptionSetting} and
     * {@code columnMasterKey-} settings say; null for off.
     */
    private space.seclume.sqlserver.tds.ColumnEncryption columnEncryption;

    public void setColumnEncryption(space.seclume.sqlserver.tds.ColumnEncryption columnEncryption) {
        this.columnEncryption = columnEncryption;
    }

    /** The provider directly, when the application builds it itself. */
    public void setSecretProvider(SecretProvider secret) {
        if (space.seclume.sqlserver.tds.Kerberos.is(this.secret)) {
            throw new IllegalStateException("the URL asks for an integrated login "
                    + "(authentication=kerberos or integratedSecurity=true), which takes no secret "
                    + "provider - with one it would log in by password instead. Leave one of the "
                    + "two out");
        }
        // authentication=token stays what the URL says: replaced by the bare provider, the access
        // token went out as a SQL login's password.
        this.secret = secret != null && space.seclume.sqlserver.tds.AccessToken.is(this.secret)
                ? space.seclume.sqlserver.tds.AccessToken.of(secret) : secret;
    }

    /** Whether the URL asks for a login by the process's Kerberos ticket or Windows session. */
    public boolean isIntegratedLogin() {
        return space.seclume.sqlserver.tds.Kerberos.is(secret);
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

    /** {@code 7.4} or {@code 8.0} - see the field. */
    public void setTds(String version) throws SQLException {
        this.tdsVersion = space.seclume.sqlserver.tds.TdsVersion.of(version);
    }

    public String getTds() {
        return tdsVersion == space.seclume.sqlserver.tds.TdsVersion.TDS_8_0 ? "8.0" : "7.4";
    }

    public void setTlsStack(String stack) throws SQLException {
        try {
            this.tlsStack = space.seclume.internal.jdbc.TlsStack.of(stack);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getTlsStack() {
        return tlsStack.name().toLowerCase(java.util.Locale.ROOT);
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

    private String commitOutcome;

    /** What is done about a lost COMMIT: table or off, the default - see {@code commitOutcome} in the URL. */
    public void setCommitOutcome(String commitOutcome) {
        this.commitOutcome = commitOutcome;
    }

    public String getCommitOutcome() {
        return commitOutcome;
    }

    /** Batches of plain inserts as multi-row inserts; off by default. */
    private boolean rewriteBatchedInserts;

    public void setRewriteBatchedInserts(boolean rewriteBatchedInserts) {
        this.rewriteBatchedInserts = rewriteBatchedInserts;
    }

    public boolean isRewriteBatchedInserts() {
        return rewriteBatchedInserts;
    }

    /** Whether ASCII text may go as varchar - see VarcharParameters; on by default. */
    private boolean varcharParameters = true;

    public void setVarcharParameters(boolean varcharParameters) {
        this.varcharParameters = varcharParameters;
    }

    public boolean isVarcharParameters() {
        return varcharParameters;
    }

    /** mssql-jdbc's sendTimeAsDatetime - see TdsUrl#sendTimeAsDatetime; on by default. */
    private boolean sendTimeAsDatetime = true;

    public void setSendTimeAsDatetime(boolean value) {
        this.sendTimeAsDatetime = value;
    }

    public boolean isSendTimeAsDatetime() {
        return sendTimeAsDatetime;
    }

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
     *
     * <p>The other way round as well: what the URL does not say is set back
     * to its default, so a {@code setTrustServerCertificate(true)} or
     * {@code setAllowCleartextOverUnverifiedTls(true)} made before is gone -
     * call those after this.
     */
    public void setUrl(String url) throws SQLException {
        setUrl(url, null);
    }

    /**
     * The same, with settings beside the URL - the user and the secret
     * provider, when the configuration keeps them apart from it.
     */
    public void setUrl(String url, java.util.Properties properties) throws SQLException {
        TdsSession.Settings settings = TdsUrl.settings(url, properties);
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
        this.database = settings.database();
        this.applicationName = settings.applicationName();
        this.trustServerCertificate = settings.trustServerCertificate();
        this.allowCleartextOverUnverifiedTls = settings.allowCleartextOverUnverifiedTls();
        this.applicationIntent = settings.intent().readOnly() ? "ReadOnly" : null;
        this.multiSubnetFailover = settings.intent().multiSubnet();
        this.columnEncryption = settings.columnEncryption();
        this.tdsVersion = settings.tdsVersion();
        this.varcharParameters = TdsUrl.varcharParameters(url, properties);
        this.commitOutcome = TdsUrl.commitOutcome(url, properties).toString();
        this.rewriteBatchedInserts = TdsUrl.rewriteBatchedInserts(url, properties);
        this.sendTimeAsDatetime = TdsUrl.sendTimeAsDatetime(url, properties);
    }

    /** What a connection is opened with - every setting, the URL's and the setters'. */
    TdsSession.Settings settings() throws SQLException {
        SecretProvider provider = resolvedSecret();
        if ((user == null || user.isBlank())
                && !space.seclume.sqlserver.tds.AccessToken.is(provider)
                && !space.seclume.sqlserver.tds.Kerberos.is(provider)) {
            throw new SQLException("no user configured - seclume does not guess it");
        }
        TdsSession.Settings.Intent intent;
        try {
            intent = new TdsSession.Settings.Intent(TdsUrl.readOnlyIntent(applicationIntent),
                    multiSubnetFailover);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        return new TdsSession.Settings(host, port, database, user,
                provider, applicationName, connectTimeoutMillis, trustServerCertificate,
                hosts != null ? hosts : HostList.of(host, port),
                ResultLimit.of(maxResultBytes, maxResultRows), tdsVersion, tlsStack,
                resolvedIdentity(), allowCleartextOverUnverifiedTls, intent, columnEncryption);
    }

    @Override
    public Connection getConnection() throws SQLException {
        return open(space.seclume.internal.jdbc.OutcomeMode.of(commitOutcome, false));
    }

    private Connection open(space.seclume.internal.jdbc.OutcomeMode outcome) throws SQLException {
        TdsSession.Settings settings = settings();
        TdsSession session = space.seclume.internal.TrustChoice.using(
                trust, () -> space.seclume.internal.Transports.using(transport,
                        () -> TdsSession.open(settings)));
        // A recovery opens its connection the way this one was opened.
        space.seclume.internal.TrustChoice.Choice chosen = trust;
        String through = transport;
        session.recoverWith((again, data) -> space.seclume.internal.TrustChoice.using(chosen,
                () -> space.seclume.internal.Transports.using(through,
                        () -> TdsSession.open(again, data))));
        TdsConnection connection = new TdsConnection(session,
                TdsUrl.PREFIX + "//" + host + ":" + port + "/" + database);
        connection.varcharParameters(varcharParameters);
        connection.rewriteBatchedInserts(rewriteBatchedInserts);
        connection.sendTimeAsDatetime(sendTimeAsDatetime);
        connection.outcome(outcome, settings, () -> open(space.seclume.internal.jdbc.OutcomeMode.OFF));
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
     * <p>Built once, like the secret provider and for a sharper version of the
     * same reason: the private key is loaded into native memory and held
     * there, so one per data source rather than one per connection.
     */
    private synchronized space.seclume.tls.ClientIdentity resolvedIdentity() {
        if (identity == null) {
            identity = space.seclume.tls.ClientIdentities.of(properties);
        }
        return identity;
    }
}
