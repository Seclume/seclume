package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * Results with a fetch size, and other statements while they are read. All of them came from
 * the one unnamed portal, and the session kept whether rows were left: a query in between
 * ended the outer result after its first block, without an error, and two results read in
 * turns got each other's rows.
 */
@Timeout(120)
class LocalResultsInTurnsTest {

    private static String url;

    @BeforeAll
    static void findTheServer() throws Exception {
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

    private static Connection connect(String more) throws SQLException {
        return DriverManager.getConnection(url + more);
    }

    private static Statement streaming(Connection connection, int fetchSize) throws SQLException {
        Statement statement = connection.createStatement();
        statement.setFetchSize(fetchSize);
        return statement;
    }

    private static int count(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            assertTrue(rows.next());
            return rows.getInt(1);
        }
    }

    private static int portals(Connection connection) throws SQLException {
        return count(connection, "select count(*) from pg_cursors where name like 'seclume%'");
    }

    @Test
    void aStatementInBetweenDoesNotEndTheResult() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);
            try (Statement ddl = connection.createStatement()) {
                ddl.execute("create temp table zl_turns (id int primary key, seen int)");
                ddl.execute("insert into zl_turns select g, 0 from generate_series(1, 95) g");
            }
            try (Statement outer = streaming(connection, 10);
                 PreparedStatement inner = connection.prepareStatement(
                         "select seen from zl_turns where id = ?");
                 PreparedStatement update = connection.prepareStatement(
                         "update zl_turns set seen = 1 where id = ?");
                 ResultSet rows = outer.executeQuery("select id from zl_turns order by id")) {
                int read = 0;
                while (rows.next()) {
                    read++;
                    assertEquals(read, rows.getInt(1));
                    inner.setInt(1, read);
                    try (ResultSet found = inner.executeQuery()) {
                        assertTrue(found.next());
                    }
                    update.setInt(1, read);
                    assertEquals(1, update.executeUpdate());
                    assertEquals(read, count(connection, "select sum(seen) from zl_turns"));
                }
                assertEquals(95, read);
            }
            connection.rollback();
        }
    }

    @Test
    void twoResultsReadInTurnsKeepTheirRows() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);
            try (Statement one = streaming(connection, 3);
                 PreparedStatement two = connection.prepareStatement(
                         "select 'B' || g, g, g * 1.5 from generate_series(1, ?) g")) {
                two.setFetchSize(4);
                two.setInt(1, 11);
                List<String> first = new ArrayList<>();
                List<String> second = new ArrayList<>();
                try (ResultSet a = one.executeQuery("select 'A' || g from generate_series(1, 10) g");
                     ResultSet b = two.executeQuery()) {
                    boolean more = true;
                    while (more) {
                        more = false;
                        if (a.next()) {
                            first.add(a.getString(1));
                            more = true;
                        }
                        if (b.next()) {
                            second.add(b.getString(1) + "/" + b.getInt(2) + "/" + b.getDouble(3));
                            more = true;
                        }
                    }
                }
                List<String> expected = new ArrayList<>();
                List<String> expectedToo = new ArrayList<>();
                for (int i = 1; i <= 11; i++) {
                    if (i <= 10) {
                        expected.add("A" + i);
                    }
                    expectedToo.add("B" + i + "/" + i + "/" + i * 1.5);
                }
                assertEquals(expected, first);
                assertEquals(expectedToo, second);
            }
            assertEquals(0, portals(connection), "a portal read to its end was left open");
            connection.rollback();
        }
    }

    @Test
    void maxRowsCountsOverTheBlocks() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);
            for (int[] sizes : new int[][] {{25, 10, 25}, {20, 10, 20}, {5, 10, 5}, {0, 10, 100},
                    {200, 30, 100}}) {
                try (Statement statement = streaming(connection, sizes[1])) {
                    statement.setMaxRows(sizes[0]);
                    int read = 0;
                    try (ResultSet rows = statement.executeQuery(
                            "select g from generate_series(1, 100) g")) {
                        while (rows.next()) {
                            read++;
                            assertEquals(read, rows.getInt(1));
                        }
                    }
                    assertEquals(sizes[2], read, sizes[0] + " by " + sizes[1]);
                }
            }
            connection.rollback();
        }
    }

    /** What nobody reads on is closed with the next statement, whichever way it was given up. */
    @Test
    void aResultGivenUpClosesItsPortal() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);
            String sql = "select g from generate_series(1, 9) g";
            try (Statement statement = streaming(connection, 2)) {
                try (ResultSet closed = statement.executeQuery(sql)) {
                    assertTrue(closed.next());
                }
                assertEquals(0, portals(connection), "the result was closed");
                try (ResultSet first = statement.executeQuery(sql)) {
                    assertTrue(first.next());
                    assertEquals(1, portals(connection), "this one is being read");
                    try (ResultSet next = statement.executeQuery(sql)) {
                        assertTrue(next.next());
                        assertTrue(first.isClosed());
                        assertEquals(1, portals(connection), "the statement ran again");
                        closeWithOpenResult(statement, connection);
                    }
                }
            }
            connection.rollback();
        }
    }

    private static void closeWithOpenResult(Statement statement, Connection connection) throws SQLException {
        statement.close();
        assertEquals(0, portals(connection), "the statement was closed");
    }

    /** The transaction took the rest with it; to end there without a word would be a short answer. */
    @Test
    void aResultReadBehindItsTransactionFails() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);
            try (Statement statement = streaming(connection, 2);
                 ResultSet rows = statement.executeQuery("select g from generate_series(1, 9) g")) {
                assertTrue(rows.next());
                connection.commit();
                assertTrue(rows.next(), "it is here already");
                assertEquals("34000", assertThrows(SQLException.class, rows::next).getSQLState());
            }
            connection.rollback();
            assertEquals(1, count(connection, "select 1"));
            assertFalse(connection.getAutoCommit());
            connection.rollback();
        }
    }
}
