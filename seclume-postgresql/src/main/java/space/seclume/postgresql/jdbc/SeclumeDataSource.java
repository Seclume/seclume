package space.seclume.postgresql.jdbc;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Logger;

import javax.sql.DataSource;

import space.seclume.postgresql.PgSession;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import java.time.Instant;

import space.seclume.secret.ExpiringCredentials;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * A {@link DataSource} without a pool - one connection per call.
 *
 * <p>This is the way Spring and other frameworks tie a driver in. The pool
 * comes on top of it in stage 7; this class then stays what the pool uses to
 * get a new connection.
 *
 * <p>There is deliberately no {@code setPassword} here. A setter for a password
 * would be a {@code String} living as long as the {@code DataSource} - that is,
 * the whole application. Instead:
 * {@link #setSecretProvider(SecretProvider)} or {@link #setProperty} with
 * {@code provider} and {@code path}.
 */
public final class SeclumeDataSource implements DataSource, ExpiringCredentials {

    private final Map<String, String> properties = new LinkedHashMap<>();
    private String host = "127.0.0.1";
    private int port = 5432;
    private String database;
    private String user;
    private String applicationName = "seclume";
    private int connectTimeoutMillis = 10_000;
    private int statementCacheSize = SeclumeUrl.DEFAULT_STATEMENT_CACHE;
    private boolean deferSessionState = true;

    /** A transaction pooler in front - see PgConnection#transactionPooler. */
    private boolean transactionPooler;

    public void setProxyMode(String mode) {
        this.transactionPooler = "transaction".equalsIgnoreCase(mode == null ? "" : mode.trim());
    }
    private SecretProvider secret;
    private space.seclume.tls.ClientIdentity identity;
    private PrintWriter logWriter;
    private HostList hosts;
    private long maxResultBytes;
    private long maxResultRows;

    /** Frameworks build a DataSource through the no-argument constructor. */
    public SeclumeDataSource() {
    }

    public void setHost(String host) {
        this.host = host;
    }

    public void setPort(int port) {
        this.port = port;
    }

    /**
     * Several servers for the same database: {@code db1:5432,db2:5432}.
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

    /**
     * Whether settings and preparations may wait until first use. By default
     * settings are confirmed together and Parse shares the execution's Sync.
     *
     * <p>Switching it off costs a round trip per setting and gives back the
     * strict order: a syntax error then shows at {@code prepareStatement}
     * instead of at the first execution.
     */
    public void setDeferSessionState(boolean deferSessionState) {
        this.deferSessionState = deferSessionState;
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

    /** The provider directly, when the application builds it itself. */
    public void setSecretProvider(SecretProvider secret) {
        this.secret = secret;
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

    /** PostgreSQL 17's direct TLS - {@code tlsNegotiation=direct} in the URL. */
    private boolean directTls;

    /** The login methods the server may ask for - {@code requireAuth} in the URL. */
    private space.seclume.postgresql.RequireAuth requireAuth =
            space.seclume.postgresql.RequireAuth.ANY;

    /** The trust the URL chose - {@code tlsRootCert}, {@code tlsPin} - or null for the JVM's. */
    private space.seclume.internal.TrustChoice.Choice trust;

    /**
     * libpq's {@code require_auth}: {@code scram-sha-256}, or {@code !md5,!password}
     * - see {@link space.seclume.postgresql.RequireAuth}.
     */
    public void setRequireAuth(String methods) throws SQLException {
        try {
            this.requireAuth = space.seclume.postgresql.RequireAuth.of(methods);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getRequireAuth() {
        return requireAuth.toString();
    }

    /** md5 answered to a server that has not proved who it is - see allowLegacyHashOverUnverifiedTls. */
    private boolean allowLegacyHashOverUnverifiedTls =
            space.seclume.postgresql.PgSession.Settings.legacyHashByDefault();

    /**
     * Answers md5 over a connection that did not check the server's
     * certificate. Off: md5's answer is a fast hash a server in the middle can
     * guess the password against; it goes only to a server that proved who it
     * is (tls=verify-full or tlsPin).
     */
    public void setAllowLegacyHashOverUnverifiedTls(boolean allow) {
        this.allowLegacyHashOverUnverifiedTls = allow;
    }

    public boolean isAllowLegacyHashOverUnverifiedTls() {
        return allowLegacyHashOverUnverifiedTls;
    }

    /** pgjdbc's {@code currentSchema}: the search path to start with; the server's when null. */
    private String currentSchema;

    public void setCurrentSchema(String schema) {
        this.currentSchema = schema;
    }

    public String getCurrentSchema() {
        return currentSchema;
    }

    /** pgjdbc's {@code options}: startup settings, {@code -c name=value}; none when null. */
    private String options;

    public void setOptions(String options) {
        this.options = options;
    }

    public String getOptions() {
        return options;
    }

    /**
     * pgjdbc's {@code replication}: {@code database} for a logical
     * replication connection - see {@link space.seclume.postgresql.PgReplicationStream}.
     */
    private boolean replication;

    public void setReplication(String replication) throws SQLException {
        try {
            this.replication = SeclumeUrl.replication(replication);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getReplication() {
        return replication ? "database" : "false";
    }

    /**
     * pgjdbc's {@code stringtype}: only {@code unspecified}, which is what
     * seclume does anyway - see SeclumeUrl#stringType for why
     * {@code varchar} is refused rather than ignored.
     */
    public void setStringType(String value) throws SQLException {
        SeclumeUrl.stringType(value);
    }

    public String getStringType() {
        return "unspecified";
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
     */
    public void setUrl(String url) throws SQLException {
        setUrl(url, null);
    }

    /**
     * The same, with settings beside the URL - the user and the secret
     * provider, when the configuration keeps them apart from it.
     */
    public void setUrl(String url, java.util.Properties properties) throws SQLException {
        PgSession.Settings settings = SeclumeUrl.settings(url, properties);
        this.commitOutcome = SeclumeUrl.commitOutcome(url, properties).toString();
        this.transactionPooler = SeclumeUrl.transactionPooler(url, properties);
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
        this.directTls = settings.directTls();
        this.requireAuth = settings.requireAuth();
        this.allowLegacyHashOverUnverifiedTls = settings.allowLegacyHashOverUnverifiedTls();
        this.currentSchema = settings.currentSchema();
        this.options = settings.options();
        this.replication = settings.replication();
        this.database = settings.database();
        this.applicationName = settings.applicationName();
        this.tls = settings.tls();
        this.statementCacheSize = SeclumeUrl.statementCacheSize(url, properties);
        this.rewriteBatchedInserts = SeclumeUrl.rewriteBatchedInserts(url, properties);
        this.autosave = SeclumeUrl.autosave(url, properties);
        this.parameterTypes = SeclumeUrl.parameterTypes(url, properties);
    }

    /**
     * How much encryption the connection asks for; {@code prefer} by default.
     *
     * <p>Named rather than a boolean, because „encrypted" and „authenticated"
     * are two different promises: only {@code verify-full} checks who is at the
     * other end. See {@link TlsMode}.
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
        if (database == null || database.isBlank()) {
            throw new SQLException("no database configured");
        }
        if (user == null || user.isBlank()) {
            throw new SQLException("no user configured - seclume does not guess it");
        }
        // Refused before a connection is opened for it.
        space.seclume.internal.jdbc.OutcomeMode outcome =
                space.seclume.internal.jdbc.OutcomeMode.of(commitOutcome, true);
        PgSession.Autosave autosaveMode = SeclumeUrl.autosaveMode(autosave);
        boolean typed = SeclumeUrl.typedParameters(parameterTypes);
        SecretProvider provider = resolvedSecret();
        PgSession.Settings settings = new PgSession.Settings(host, port, database, user,
                provider, applicationName, connectTimeoutMillis,
                hosts != null ? hosts : HostList.of(host, port),
                ResultLimit.of(maxResultBytes, maxResultRows), tls, tlsStack,
                resolvedIdentity(), directTls, requireAuth, allowLegacyHashOverUnverifiedTls,
                currentSchema, options, replication);
        space.seclume.internal.TrustChoice.Choice chosen = trust;
        String through = transport;
        PgCommitOutcome.SessionOpener opener = () -> space.seclume.internal.TrustChoice.using(chosen,
                () -> space.seclume.internal.Transports.using(through,
                        () -> PgSession.open(settings)));
        PgSession session = opener.open();
        // Off only for whoever asks: it decides whether a syntax error shows
        // up at prepareStatement or at the first execution. See
        // PgSession#setDeferSessionState.
        session.setDeferSessionState(deferSessionState);
        PgConnection connection = new PgConnection(session,
                SeclumeUrl.PREFIX + "//" + host + ":" + port + "/" + database,
                statementCacheSize);
        connection.transactionPooler(transactionPooler);
        connection.rewriteBatchedInserts(rewriteBatchedInserts);
        connection.typedParameters(typed);
        session.autosave(autosaveMode);
        connection.outcome(outcome, opener, settings);
        return connection;
    }

    private String commitOutcome;

    /** What is done about a lost COMMIT: ask (the default), table or off - see {@code commitOutcome} in the URL. */
    public void setCommitOutcome(String commitOutcome) {
        this.commitOutcome = commitOutcome;
    }

    public String getCommitOutcome() {
        return commitOutcome;
    }

    /** pgjdbc's {@code autosave}: never (null), always or conservative. */
    private String autosave;

    public void setAutosave(String autosave) {
        this.autosave = autosave;
    }

    public String getAutosave() {
        return autosave;
    }

    /** {@code java} (null) or {@code unspecified} - see {@code parameterTypes} in the URL. */
    private String parameterTypes;

    public void setParameterTypes(String parameterTypes) {
        this.parameterTypes = parameterTypes;
    }

    public String getParameterTypes() {
        return parameterTypes;
    }

    private boolean rewriteBatchedInserts;

    /**
     * Whether a batch of plain {@code INSERT ... VALUES (?, ...)} goes out as
     * multi-row inserts - see {@code rewriteBatchedInserts} in the URL.
     */
    public void setRewriteBatchedInserts(boolean rewriteBatchedInserts) {
        this.rewriteBatchedInserts = rewriteBatchedInserts;
    }

    public boolean isRewriteBatchedInserts() {
        return rewriteBatchedInserts;
    }

    /**
     * How many server-side plans a connection keeps for reuse; 0 switches it
     * off.
     *
     * <p>On by default. Without it every {@code prepareStatement} parses and
     * plans afresh on the server, which is what the prepare-run-close shape
     * does all day. Switch it off for a connection that sees thousands of
     * distinct statements and would only ever fill the cache.
     */
    public void setStatementCacheSize(int statementCacheSize) {
        if (statementCacheSize < 0) {
            throw new IllegalArgumentException(
                    "the statement cache size cannot be negative: " + statementCacheSize);
        }
        this.statementCacheSize = statementCacheSize;
    }

    public int getStatementCacheSize() {
        return statementCacheSize;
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
