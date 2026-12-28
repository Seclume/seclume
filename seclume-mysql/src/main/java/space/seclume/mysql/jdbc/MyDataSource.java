package space.seclume.mysql.jdbc;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Logger;

import javax.sql.DataSource;

import space.seclume.mysql.MySession;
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
public final class MyDataSource implements DataSource, ExpiringCredentials {

    private final Map<String, String> properties = new LinkedHashMap<>();
    private String host = "127.0.0.1";
    private int port = 3306;
    private String database;
    private String user;
    private String applicationName = "seclume";
    private int connectTimeoutMillis = 10_000;
    private boolean allowPublicKeyRetrieval;
    private java.util.Set<String> disabledAuthenticationPlugins = java.util.Set.of();
    private boolean allowCleartextOverUnverifiedTls = MySession.Settings.cleartextByDefault();
    private boolean allowLegacyHashOverUnverifiedTls = MySession.Settings.legacyHashByDefault();
    private boolean useAffectedRows;
    private SecretProvider secret;
    private space.seclume.tls.ClientIdentity identity;
    private PrintWriter logWriter;
    private HostList hosts;
    private long maxResultBytes;
    private long maxResultRows;

    /** Frameworks build a DataSource through the no-argument constructor. */
    public MyDataSource() {
    }

    public void setHost(String host) {
        this.host = host;
    }

    public void setPort(int port) {
        this.port = port;
    }

    /**
     * Several servers for the same database: {@code db1:3306,db2:3306}.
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
     * Allows asking an unencrypted server for its public key
     * ({@code caching_sha2_password}, full path). Defaulted to {@code false}
     * for good reason: a man in the middle would answer that question just as
     * happily.
     */
    public void setAllowPublicKeyRetrieval(boolean allow) {
        this.allowPublicKeyRetrieval = allow;
    }

    /**
     * Sends the password itself - caching_sha2_password's full path,
     * sha256_password, mysql_clear_password - over TLS that did not check the
     * server's certificate. Off: it goes only to a server that proved who it
     * is (tls=verify-full or tlsPin).
     */
    public void setAllowCleartextOverUnverifiedTls(boolean allow) {
        this.allowCleartextOverUnverifiedTls = allow;
    }

    public boolean isAllowCleartextOverUnverifiedTls() {
        return allowCleartextOverUnverifiedTls;
    }

    /**
     * Answers mysql_native_password over a connection that did not check the
     * server's certificate. Off: its answer is a fast hash of the password a
     * server in the middle can guess against; it goes only to a server that
     * proved who it is (tls=verify-full or tlsPin).
     */
    public void setAllowLegacyHashOverUnverifiedTls(boolean allow) {
        this.allowLegacyHashOverUnverifiedTls = allow;
    }

    public boolean isAllowLegacyHashOverUnverifiedTls() {
        return allowLegacyHashOverUnverifiedTls;
    }

    /**
     * Connector/J's {@code useAffectedRows}: an {@code UPDATE} counts the rows
     * it changed. Off: it counts the rows it matched, as with Connector/J.
     */
    public void setUseAffectedRows(boolean value) {
        this.useAffectedRows = value;
    }

    public boolean isUseAffectedRows() {
        return useAffectedRows;
    }

    /**
     * Connector/J's {@code disabledAuthenticationPlugins}: plugin names a login
     * may never use, {@code mysql_native_password} above all.
     */
    public void setDisabledAuthenticationPlugins(String plugins) throws SQLException {
        try {
            this.disabledAuthenticationPlugins = MyUrl.disabledPlugins(plugins);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    public String getDisabledAuthenticationPlugins() {
        return String.join(",", disabledAuthenticationPlugins);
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

    /** Whether sessions offer LOCAL INFILE - see MySession#loadData; off by default. */
    private boolean loadDataLocal;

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

    /** Connector/J's {@code sessionVariables}: set at the login and after every reset. */
    private String sessionVariables;

    public void setSessionVariables(String sessionVariables) {
        this.sessionVariables = sessionVariables;
    }

    public String getSessionVariables() {
        return sessionVariables;
    }

    /** Connector/J's {@code connectionTimeZone}; the JVM's zone when not set. */
    private String connectionTimeZone;

    /** Connector/J's {@code serverTimezone}: connectionTimeZone's older name. */
    private String serverTimezone;

    /**
     * The zone a {@code DATETIME} or {@code TIMESTAMP} is a point in time in -
     * an {@code Instant}, {@code OffsetDateTime} or {@code Timestamp} written
     * or read: {@code LOCAL} (the JVM's, the default), {@code UTC} or a zone
     * id.
     */
    public void setConnectionTimeZone(String zone) {
        this.connectionTimeZone = zone;
    }

    public String getConnectionTimeZone() {
        return connectionTimeZone;
    }

    /**
     * {@code connectionTimeZone} under its older name, as Connector/J still
     * takes it; {@code connectionTimeZone} wins when both are set.
     */
    public void setServerTimezone(String zone) {
        this.serverTimezone = zone;
    }

    public String getServerTimezone() {
        return serverTimezone;
    }

    /** Connector/J's {@code zeroDateTimeBehavior}; EXCEPTION when not set. */
    private String zeroDateTimeBehavior;

    /**
     * What a date getter makes of {@code 0000-00-00}: {@code EXCEPTION} (the
     * default), {@code CONVERT_TO_NULL} or {@code ROUND} (0001-01-01). Any
     * other value is refused when a connection is made.
     */
    public void setZeroDateTimeBehavior(String behaviour) {
        this.zeroDateTimeBehavior = behaviour;
    }

    public String getZeroDateTimeBehavior() {
        return zeroDateTimeBehavior;
    }

    public void setLoadDataLocal(boolean loadDataLocal) {
        this.loadDataLocal = loadDataLocal;
    }

    /**
     * The same, with settings beside the URL - the user and the secret
     * provider, when the configuration keeps them apart from it.
     */
    public void setUrl(String url, java.util.Properties properties) throws SQLException {
        MySession.Settings settings = MyUrl.settings(url, properties);
        this.loadDataLocal = MyUrl.loadDataLocal(url, properties);
        this.commitOutcome = MyUrl.commitOutcome(url, properties).toString();
        this.rewriteBatchedInserts = MyUrl.rewriteBatchedInserts(url, properties);
        this.sessionVariables = MyUrl.sessionVariables(url, properties);
        // serverTimezone folded in already: connectionTimeZone, or its older name.
        this.connectionTimeZone = MyUrl.connectionTimeZone(url, properties);
        this.zeroDateTimeBehavior = MyUrl.zeroDateTimeBehavior(url, properties);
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
        this.allowPublicKeyRetrieval = settings.allowPublicKeyRetrieval();
        this.disabledAuthenticationPlugins = settings.disabledAuthenticationPlugins();
        this.allowCleartextOverUnverifiedTls = settings.allowCleartextOverUnverifiedTls();
        this.allowLegacyHashOverUnverifiedTls = settings.allowLegacyHashOverUnverifiedTls();
        this.useAffectedRows = settings.useAffectedRows();
        this.tls = settings.tls();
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
        return open(space.seclume.internal.jdbc.OutcomeMode.of(commitOutcome, false));
    }

    private MyConnection open(space.seclume.internal.jdbc.OutcomeMode outcome) throws SQLException {
        if (database == null || database.isBlank()) {
            throw new SQLException("no database configured");
        }
        if (user == null || user.isBlank()) {
            throw new SQLException("no user configured - seclume does not guess it");
        }
        SecretProvider provider = resolvedSecret();
        java.time.ZoneId zone = MyUrl.zone(connectionTimeZone != null ? connectionTimeZone
                : serverTimezone);
        MyResultSet.ZeroDates zeroDates = MyUrl.zeroDates(zeroDateTimeBehavior);
        // Refused before a connection is opened for it.
        String variables = SessionVariables.statement(sessionVariables);
        MySession.Settings settings = new MySession.Settings(host, port, database, user,
                provider, applicationName, connectTimeoutMillis, allowPublicKeyRetrieval,
                hosts != null ? hosts : HostList.of(host, port),
                ResultLimit.of(maxResultBytes, maxResultRows), tls, tlsStack,
                resolvedIdentity(), true, disabledAuthenticationPlugins,
                allowCleartextOverUnverifiedTls, allowLegacyHashOverUnverifiedTls,
                useAffectedRows);
        space.seclume.internal.TrustChoice.Choice chosen = trust;
        String through = transport;
        space.seclume.internal.jdbc.CommitMarker.Opener opener = () -> open(space.seclume.internal.jdbc.OutcomeMode.OFF);
        return new MyConnection(space.seclume.internal.TrustChoice.using(chosen,
                () -> space.seclume.internal.Transports.using(through,
                        () -> MySession.allowingLocalData(loadDataLocal,
                                () -> MySession.open(settings)))),
                MyUrl.PREFIX + "//" + host + ":" + port + "/" + database)
                .rewriteBatchedInserts(rewriteBatchedInserts)
                .timeZone(zone)
                .zeroDates(zeroDates)
                .sessionVariables(variables)
                .outcome(outcome, settings, opener)
                .loggedIn();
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
