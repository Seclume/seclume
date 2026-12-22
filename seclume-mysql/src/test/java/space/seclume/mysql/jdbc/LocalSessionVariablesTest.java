package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

/**
 * {@code sessionVariables}, as Connector/J sets them: at the login - and, since
 * a session reset takes every session variable back to the server's default,
 * again behind every reset, or a pooled connection kept them for its first
 * borrower only.
 */
@Timeout(60)
class LocalSessionVariablesTest {

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);
    private static final String VARIABLES =
            "sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE',@tenant='t-1';wait_timeout=600";

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mysql-password"),
                Path.of("..", ".local-mysql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mysql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no MySQL on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:mysql://" + HOST + ":" + PORT + "/seclume_test"
                + "?tls=prefer&user=seclume_test&allowPublicKeyRetrieval=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    private static String url(String variables) {
        return url + "&sessionVariables=" + java.net.URLEncoder.encode(variables,
                java.nio.charset.StandardCharsets.UTF_8);
    }

    private static void assertSet(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("select @@sql_mode, @tenant, @@wait_timeout")) {
            row.next();
            assertEquals("STRICT_TRANS_TABLES,NO_ZERO_DATE", row.getString(1));
            assertEquals("t-1", row.getString(2));
            assertEquals(600, row.getInt(3));
        }
    }

    @Test
    void theyAreSetAtTheLoginAndAgainBehindEveryReset() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(VARIABLES))) {
            assertSet(connection);
            try (Statement statement = connection.createStatement()) {
                statement.execute("set @@session.sql_mode = 'ANSI', @tenant = 'someone else'");
            }
            // The pool's reset: deferred, answered before the next command.
            assertTrue(connection.unwrap(space.seclume.SessionReset.class).resetSessionState());
            assertSet(connection);
            // The reset that waits for its answer.
            connection.unwrap(MyConnection.class).reset();
            assertSet(connection);
        }
    }

    /** A variable the server does not have: no connection without what was configured. */
    @Test
    void oneTheServerRefusesEndsTheConnection() {
        SQLException refused = assertThrows(SQLException.class,
                () -> DriverManager.getConnection(url("no_such_variable=1")).close());
        assertTrue(refused.getMessage().contains("sessionVariables")
                || refused.getMessage().contains("no_such_variable"), refused.getMessage());
    }

    @Test
    void oneThatReadsAsSqlIsRefusedBeforeTheLogin() {
        SQLException refused = assertThrows(SQLException.class,
                () -> DriverManager.getConnection(url("sql_mode=ANSI; drop table t")).close());
        assertEquals("08001", refused.getSQLState());
    }
}
