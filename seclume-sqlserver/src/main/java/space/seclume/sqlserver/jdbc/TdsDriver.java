package space.seclume.sqlserver.jdbc;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

import space.seclume.sqlserver.tds.TdsSession;

/**
 * The JDBC driver for SQL Server.
 *
 * <p>It registers with the {@link DriverManager} as soon as the class is
 * loaded - through {@code META-INF/services/java.sql.Driver} that happens by
 * itself.
 *
 * <p>{@link #connect(String, Properties)} deliberately does not accept a
 * {@code password}. The signature allows it, this driver does not: a password
 * inside a {@code Properties} object is a {@code String} on the heap.
 */
public final class TdsDriver implements Driver {

    private static final TdsDriver INSTANCE = new TdsDriver();

    /** The ServiceLoader needs it public; the one instance is what gets used. */
    public TdsDriver() {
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

    private static Connection open(String url, Properties properties) throws SQLException {
        return open(url, properties, TdsUrl.commitOutcome(url, properties));
    }

    private static Connection open(String url, Properties properties, space.seclume.internal.jdbc.OutcomeMode outcome)
            throws SQLException {
        TdsSession.Settings settings = TdsUrl.settings(url, properties);
        boolean varchar = TdsUrl.varcharParameters(url, properties);
        boolean rewrite = TdsUrl.rewriteBatchedInserts(url, properties);
        boolean timeAsDatetime = TdsUrl.sendTimeAsDatetime(url, properties);
        space.seclume.internal.TrustChoice.Choice trust =
                space.seclume.internal.TrustChoice.of(url, properties);
        String transport = space.seclume.internal.Transports.option(url, properties);
        TdsSession session = space.seclume.internal.TrustChoice.using(trust,
                () -> space.seclume.internal.Transports.using(transport,
                        () -> TdsSession.open(settings)));
        // A recovery opens its connection the way this one was opened.
        session.recoverWith((again, data) -> space.seclume.internal.TrustChoice.using(trust,
                () -> space.seclume.internal.Transports.using(transport,
                        () -> TdsSession.open(again, data))));
        TdsConnection connection = new TdsConnection(session, url);
        connection.varcharParameters(varchar);
        connection.rewriteBatchedInserts(rewrite);
        connection.sendTimeAsDatetime(timeAsDatetime);
        connection.outcome(outcome, settings, () -> open(url, properties, space.seclume.internal.jdbc.OutcomeMode.OFF));
        return connection;
    }

    @Override
    public boolean acceptsURL(String url) {
        return TdsUrl.accepts(url);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties properties) {
        return space.seclume.internal.jdbc.DriverOptions.complete(
            space.seclume.internal.jdbc.DriverOptions.Db.SQLSERVER,
            info("user", "the database user", true),
            info("provider", "where the password comes from: file, env-file, unix-socket, "
                    + "process, dpapi, credential-manager", true),
            info("path", "file or socket the provider reads", false),
            info("key", "entry name for the env-file provider", false),
            info("target", "target name for the Windows credential manager", false),
            info("entropy", "second factor for DPAPI", false),
            info("command", "command for the process provider", false),
            info("applicationName", "shown in the server's session list", false),
            info("connectTimeout", "milliseconds to wait for the socket", false),
            info("trustServerCertificate",
                    "accept any TLS certificate - for a test server with a self-signed "
                    + "one. It makes encryption worthless against a man in the middle, "
                    + "which is why the name says so", false),
            info("applicationIntent", "ReadOnly or ReadWrite (the default), as mssql-jdbc's: a "
                    + "read-only login, which an availability group's listener routes to a "
                    + "readable secondary", false),
            info("multiSubnetFailover", "dial every address of the host name at once and take "
                    + "the first to answer, as mssql-jdbc's - for a listener across subnets",
                    false),
            info("allowCleartextOverUnverifiedTls",
                    "send a SQL login's password even under trustServerCertificate=true - off "
                    + "by default: LOGIN7 only scrambles it, and that TLS ends at whoever "
                    + "answered", false),
            info("sendTimeAsDatetime", "send a java.sql.Time as a datetime on 1970-01-01, as "
                    + "mssql-jdbc does - on by default; false sends a time", false));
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
     * refuses the rest openly.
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
