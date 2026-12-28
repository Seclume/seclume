package space.seclume.mysql.jdbc;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

import space.seclume.mysql.MySession;

/**
 * The JDBC driver for MySQL and MariaDB.
 *
 * <p>It registers with the {@link DriverManager} as soon as the class is
 * loaded - through {@code META-INF/services/java.sql.Driver} that happens by
 * itself.
 *
 * <p>{@link #connect(String, Properties)} deliberately does not accept a
 * {@code password}. The signature allows it, this driver does not: a password
 * inside a {@code Properties} object is a {@code String} on the heap.
 */
public final class MyDriver implements Driver {

    private static final MyDriver INSTANCE = new MyDriver();

    /** The ServiceLoader needs it public; the one instance is what gets used. */
    public MyDriver() {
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
        return open(url, properties, MyUrl.commitOutcome(url, properties));
    }

    private static MyConnection open(String url, Properties properties, space.seclume.internal.jdbc.OutcomeMode outcome)
            throws SQLException {
        MySession.Settings settings = MyUrl.settings(url, properties);
        boolean loadDataLocal = MyUrl.loadDataLocal(url, properties);
        java.time.ZoneId zone = MyUrl.zone(MyUrl.connectionTimeZone(url, properties));
        MyResultSet.ZeroDates zeroDates = MyUrl.zeroDates(
                MyUrl.zeroDateTimeBehavior(url, properties));
        // Refused before a connection is opened for it.
        String variables = SessionVariables.statement(MyUrl.sessionVariables(url, properties));
        return new MyConnection(space.seclume.internal.TrustChoice.using(
                space.seclume.internal.TrustChoice.of(url, properties),
                () -> space.seclume.internal.Transports.using(
                        space.seclume.internal.Transports.option(url, properties),
                        () -> MySession.allowingLocalData(loadDataLocal,
                                () -> MySession.open(settings)))), url)
                .rewriteBatchedInserts(MyUrl.rewriteBatchedInserts(url, properties))
                .timeZone(zone)
                .zeroDates(zeroDates)
                .sessionVariables(variables)
                .outcome(outcome, settings, () -> open(url, properties, space.seclume.internal.jdbc.OutcomeMode.OFF))
                .loggedIn();
    }

    @Override
    public boolean acceptsURL(String url) {
        return MyUrl.accepts(url);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties properties) {
        return space.seclume.internal.jdbc.DriverOptions.complete(
            space.seclume.internal.jdbc.DriverOptions.Db.MYSQL,
            info("user", "the database user", true),
            info("provider", "where the password comes from: file, env-file, unix-socket, "
                    + "process, dpapi, credential-manager", true),
            info("path", "file or socket the provider reads", false),
            info("key", "entry name for the env-file provider", false),
            info("target", "target name for the Windows credential manager", false),
            info("entropy", "second factor for DPAPI", false),
            info("command", "command for the process provider", false),
            info("applicationName", "shown in the connection attributes", false),
            info("connectTimeout", "milliseconds to wait for the socket", false),
            info("allowPublicKeyRetrieval",
                    "let the driver ask an unencrypted server for its RSA public key "
                    + "(caching_sha2_password full authentication) - off by default, because "
                    + "a man in the middle would answer that question too", false),
            info("allowCleartextOverUnverifiedTls",
                    "send the password itself (caching_sha2_password full authentication, "
                    + "sha256_password, mysql_clear_password) over TLS that did not check the "
                    + "server's certificate - off by default: it goes only to a server that "
                    + "proved who it is, tls=verify-full or tlsPin", false),
            info("allowLegacyHashOverUnverifiedTls",
                    "answer mysql_native_password over a connection that did not check the "
                    + "server's certificate - off by default: its answer is a fast hash a server "
                    + "in the middle can guess the password against", false),
            info("useAffectedRows", "an UPDATE counts the rows it changed rather than the "
                    + "rows it matched - off by default, as in Connector/J", false),
            info("connectionTimeZone", "the zone a DATETIME or TIMESTAMP is a point in time in, "
                    + "for an Instant, OffsetDateTime or Timestamp written or read: LOCAL (the "
                    + "JVM's, the default), UTC or a zone id", false),
            info("serverTimezone", "connectionTimeZone under its older name, as in Connector/J; "
                    + "connectionTimeZone wins when both are given", false),
            info("zeroDateTimeBehavior", "what a date getter makes of 0000-00-00: EXCEPTION "
                    + "(the default), CONVERT_TO_NULL or ROUND (0001-01-01), as in Connector/J",
                    false),
            info("sessionVariables", "name=value pairs, separated by commas or semicolons, set "
                    + "at the login and again after every session reset, as in Connector/J; a "
                    + "value is a quoted string, a number or a word", false));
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
