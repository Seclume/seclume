package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * pgjdbc's {@code options}: {@code -c name=value} settings in the startup
 * message. The server makes them the session's own defaults, so a pool's
 * reset keeps them - and the values the driver reads the session by
 * (DateStyle, client_encoding, TimeZone) still win over them.
 */
@Timeout(60)
class LocalStartupOptionsTest {

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no " + TestHosts.postgresPasswordFile());
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(
                    TestHosts.postgres(), TestHosts.postgresPort()), 2000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on " + TestHosts.postgres()
                    + ":" + TestHosts.postgresPort());
        }
        url = "jdbc:seclume:postgresql://" + TestHosts.postgres()
                + ":" + TestHosts.postgresPort() + "/seclume_test"
                + "?tls=prefer&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    private static String url(String options) {
        return url + "&options=" + java.net.URLEncoder.encode(options,
                java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String show(Connection connection, String setting) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("show " + setting)) {
            row.next();
            return row.getString(1);
        }
    }

    @Test
    void theyAreTheSessionsDefaultsAndOutliveAReset() throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                url("-c statement_timeout=4321 -c application_name=ignored "
                        + "-c work_mem=8MB"))) {
            assertEquals("4321ms", show(connection, "statement_timeout"));
            assertEquals("8MB", show(connection, "work_mem"));
            try (Statement statement = connection.createStatement()) {
                statement.execute("set statement_timeout = 99");
            }
            connection.unwrap(space.seclume.SessionReset.class).resetSessionState();
            assertEquals("4321ms", show(connection, "statement_timeout"));
        }
    }

    /** What the driver reads the session by stays as it asked for it. */
    @Test
    void theDriversOwnValuesWin() throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                url("-c DateStyle=German -c client_encoding=LATIN1 -c extra_float_digits=0"))) {
            // The output the driver reads is ISO; the order of an ambiguous
            // date typed as text stays the option's.
            assertEquals("ISO, DMY", show(connection, "DateStyle"));
            assertEquals("UTF8", show(connection, "client_encoding"));
            assertEquals("3", show(connection, "extra_float_digits"));
        }
    }

    @Test
    void oneTheServerRefusesIsAFailedLogin() {
        SQLException refused = null;
        // PostgreSQL on Windows closes the socket right behind its answer, and
        // the reset sometimes overtakes it: asked again then, a few times.
        for (int i = 0; i < 5 && (refused == null || "08001".equals(refused.getSQLState())); i++) {
            refused = assertThrows(SQLException.class,
                    () -> DriverManager.getConnection(url("-c no_such.thing=1 -c work_mem=bogus"))
                            .close());
        }
        assertEquals("22023", refused.getSQLState(), refused.getMessage());
    }

    @Test
    void theUrlAndTheDataSourceCarryThem() throws Exception {
        String base = "jdbc:seclume:postgresql://db/app?user=u&provider=file&path=/x";
        assertEquals(null, SeclumeUrl.settings(base, null).options());
        assertEquals("-c a=b", SeclumeUrl.settings(base + "&options=-c%20a%3Db", null).options());
        SeclumeDataSource source = new SeclumeDataSource();
        source.setUrl(base + "&options=-c%20a%3Db");
        assertEquals("-c a=b", source.getOptions());
    }
}
