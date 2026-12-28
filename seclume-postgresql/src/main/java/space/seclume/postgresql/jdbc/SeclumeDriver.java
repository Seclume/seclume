package space.seclume.postgresql.jdbc;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

import space.seclume.postgresql.PgSession;

/**
 * The JDBC driver.
 *
 * <p>It registers with the {@link DriverManager} as soon as the class is
 * loaded - through {@code META-INF/services/java.sql.Driver} that happens by
 * itself.
 *
 * <p>{@link #connect(String, Properties)} deliberately does not accept a
 * {@code password}. The signature of the JDBC interface allows it, this driver
 * does not: a password inside a {@code Properties} object is a {@code String}
 * on the heap, and this library is built against exactly that. Instead the URL
 * says where the password comes from.
 */
public final class SeclumeDriver implements Driver {

    private static final SeclumeDriver INSTANCE = new SeclumeDriver();

    /** The ServiceLoader needs it public; the one instance is what gets used. */
    public SeclumeDriver() {
    }

    static {
        try {
            DriverManager.registerDriver(INSTANCE);
        } catch (SQLException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Override
    public Connection connect(String url, Properties properties) throws SQLException {
        if (!acceptsURL(url)) {
            // The DriverManager asks around; null means "not mine".
            return null;
        }
        // A provider's or a URL's unchecked failure, as the SQLException
        // every pool and retry catches.
        return space.seclume.internal.jdbc.ConnectFailures.translated(() -> open(url, properties));
    }

    private Connection open(String url, Properties properties) throws SQLException {
        PgSession.Settings settings = SeclumeUrl.settings(url, properties);
        boolean pooler = SeclumeUrl.transactionPooler(url, properties);
        PgSession.Autosave autosave = SeclumeUrl.autosaveMode(SeclumeUrl.autosave(url, properties));
        boolean typed = SeclumeUrl.typedParameters(SeclumeUrl.parameterTypes(url, properties));
        space.seclume.internal.jdbc.OutcomeMode outcome = SeclumeUrl.commitOutcome(url, properties);
        space.seclume.internal.TrustChoice.Choice trust =
                space.seclume.internal.TrustChoice.of(url, properties);
        String through = space.seclume.internal.Transports.option(url, properties);
        PgCommitOutcome.SessionOpener opener = () -> space.seclume.internal.TrustChoice.using(trust,
                () -> space.seclume.internal.Transports.using(through,
                        () -> PgSession.open(settings)));
        PgConnection connection = new PgConnection(opener.open(), url,
                SeclumeUrl.statementCacheSize(url, properties));
        connection.transactionPooler(pooler);
        connection.rewriteBatchedInserts(SeclumeUrl.rewriteBatchedInserts(url, properties));
        connection.typedParameters(typed);
        connection.session().autosave(autosave);
        connection.outcome(outcome, opener, settings);
        return connection;
    }

    @Override
    public boolean acceptsURL(String url) {
        return SeclumeUrl.accepts(url);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties properties) {
        return space.seclume.internal.jdbc.DriverOptions.complete(
            space.seclume.internal.jdbc.DriverOptions.Db.POSTGRESQL,
            info("user", "the database user", true),
            info("provider", "where the password comes from: file, env-file, unix-socket, "
                    + "process, dpapi, credential-manager", true),
            info("path", "file or socket the provider reads", false),
            info("key", "entry name for the env-file provider", false),
            info("target", "target name for the Windows credential manager", false),
            info("entropy", "second factor for DPAPI", false),
            info("command", "command for the process provider", false),
            info("applicationName", "shown in pg_stat_activity", false),
            info("connectTimeout", "milliseconds to wait for the socket", false),
            info("currentSchema", "the search path to start with, as pgjdbc's", false),
            info("autosave", "never (the default), always or conservative, as pgjdbc's: what a "
                    + "failed statement in a transaction takes back - itself, or only a plan the "
                    + "server no longer runs, which then runs again", false),
            info("parameterTypes", "java (the default): numbers, booleans, bytes and UUIDs are "
                    + "announced as what they are, as pgjdbc does; unspecified: the server says "
                    + "what a parameter is", false),
            info("options", "startup settings, -c name=value, as pgjdbc's: the session's own "
                    + "defaults, kept by a pool's RESET ALL", false),
            info("replication", "database for a logical replication connection - see "
                    + "PgReplicationStream; false otherwise", false),
            info("stringtype", "unspecified, as seclume always sends a string parameter: its "
                    + "type is left to the server; varchar is refused", false));
    }

    private static DriverPropertyInfo info(String name, String description, boolean required) {
        DriverPropertyInfo property = new DriverPropertyInfo(name, null);
        property.description = description;
        property.required = required;
        return property;
    }

    @Override
    public int getMajorVersion() {
        return 0;
    }

    @Override
    public int getMinorVersion() {
        return 1;
    }

    /**
     * No - and that is not modesty. The driver covers a part of JDBC and
     * refuses the rest openly; reporting {@code true} would mean claiming the
     * opposite.
     */
    @Override
    public boolean jdbcCompliant() {
        return false;
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException("seclume does not use java.util.logging");
    }
}
