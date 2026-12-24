package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A procedure that hands results back, against a real MySQL: its answer is several, one behind
 * the other, and the last says how the call itself went. Only the first was read, so every
 * statement behind a call got the answer of the one before it.
 */
@Timeout(300)
class LocalCallResultsTest {

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);
    private static final String USER = "seclume_test";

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
                + "?tls=prefer&user=" + USER + "&allowPublicKeyRetrieval=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    private static Connection connect() throws SQLException {
        return DriverManager.getConnection(url);
    }

    @Test
    void theStatementAfterACallReadsItsOwnAnswer() throws Exception {
        try (Connection connection = connect(); Statement statement = connection.createStatement()) {
            statement.execute("drop procedure if exists seclume_two_results");
            statement.execute("drop table if exists seclume_call");
            statement.execute("create table seclume_call (id int primary key)");
            statement.execute("create procedure seclume_two_results() begin "
                    + "select 1 as a union select 2; insert ignore into seclume_call values (7); "
                    + "select 'second' as b; end");
            try {
                for (int round = 0; round < 3; round++) {
                    try (ResultSet rows = statement.executeQuery("call seclume_two_results()")) {
                        assertEquals("1 2 ", all(rows));
                    }
                    assertNotNull(statement.getWarnings(), "the second result went unsaid");
                    ownAnswers(statement);
                    assertNull(statement.getWarnings());
                    try (PreparedStatement call = connection.prepareStatement(
                            "call seclume_two_results()"); ResultSet rows = call.executeQuery()) {
                        assertEquals("1 2 ", all(rows));
                    }
                    ownAnswers(statement);
                    try (CallableStatement call = connection.prepareCall(
                            "{call seclume_two_results()}")) {
                        assertEquals("1 2 ", all(call.executeQuery()));
                        assertTrue(call.execute());
                        assertEquals("1 2 ", all(call.getResultSet()));
                        assertNotNull(call.getWarnings());
                    }
                    ownAnswers(statement);
                }
            } finally {
                statement.execute("drop procedure seclume_two_results");
                statement.execute("drop table seclume_call");
            }
        }
    }

    /** A refused insert is refused, and a query's rows are its own. */
    private static void ownAnswers(Statement statement) throws SQLException {
        assertEquals("23000", assertThrows(SQLException.class, () -> statement.executeUpdate(
                "insert into seclume_call values (7)")).getSQLState());
        try (ResultSet rows = statement.executeQuery("select 'mine' from seclume_call")) {
            assertEquals("mine ", all(rows));
        }
    }

    private static String all(ResultSet rows) throws SQLException {
        StringBuilder text = new StringBuilder();
        while (rows.next()) {
            text.append(rows.getString(1)).append(' ');
        }
        assertFalse(rows.next());
        return text.toString();
    }
}
