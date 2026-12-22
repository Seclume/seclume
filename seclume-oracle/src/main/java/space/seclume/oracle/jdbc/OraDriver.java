package space.seclume.oracle.jdbc;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

import space.seclume.oracle.OracleSession;

/**
 * The JDBC driver for Oracle.
 *
 * <p>It registers with the {@link DriverManager} as soon as the class is
 * loaded - through {@code META-INF/services/java.sql.Driver} that happens by
 * itself.
 *
 * <p>{@link #connect(String, Properties)} deliberately does not accept a
 * {@code password}. The signature allows it, this driver does not: a password
 * inside a {@code Properties} object is a {@code String} on the heap.
 */
public final class OraDriver implements Driver {

    private static final OraDriver INSTANCE = new OraDriver();

    /** The ServiceLoader needs it public; the one instance is what gets used. */
    public OraDriver() {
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
        OracleSession.Settings settings = OraUrl.settings(url, properties);
        boolean j2ee13 = OraUrl.j2ee13Compliant(OraUrl.j2ee13Compliant(url, properties));
        boolean askOutcome = OraUrl.commitOutcome(url, properties);
        space.seclume.internal.TrustChoice.Choice trust =
                space.seclume.internal.TrustChoice.of(url, properties);
        String transport = space.seclume.internal.Transports.option(url, properties);
        OraConnection.SessionOpener opener = () -> space.seclume.internal.TrustChoice.using(trust,
                () -> space.seclume.internal.Transports.using(transport,
                        () -> OracleSession.open(settings)));
        OraConnection connection = new OraConnection(opener.open(), url);
        connection.j2ee13Compliant(j2ee13);
        if (askOutcome) {
            // The question about a lost COMMIT goes over a session opened
            // exactly like this one - see CommitOutcome.
            connection.outcomeAsker(opener);
        }
        return connection;
    }

    @Override
    public boolean acceptsURL(String url) {
        return OraUrl.accepts(url);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties properties) {
        return space.seclume.internal.jdbc.DriverOptions.complete(
            space.seclume.internal.jdbc.DriverOptions.Db.ORACLE,
            info("user", "the database user", true),
            info("provider", "where the password comes from: file, env-file, unix-socket, "
                    + "process, dpapi, credential-manager", true),
            info("path", "file or socket the provider reads", false),
            info("key", "entry name for the env-file provider", false),
            info("target", "target name for the Windows credential manager", false),
            info("entropy", "second factor for DPAPI", false),
            info("command", "command for the process provider", false),
            info("connectTimeout", "milliseconds to wait for the socket", false),
            info(OraUrl.J2EE13_COMPLIANT, "true: a FLOAT column is a Double to getObject and "
                    + "Types.FLOAT to the metadata, as in ojdbc; the system property of the same "
                    + "name when not given", false));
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
