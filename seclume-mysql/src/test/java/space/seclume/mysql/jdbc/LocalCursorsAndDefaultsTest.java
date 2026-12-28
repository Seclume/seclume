package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Cursors that are read in turns, and a server that is not set up as MySQL comes: what
 * review round 23 found in both.
 */
@Timeout(300)
class LocalCursorsAndDefaultsTest {

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);
    private static final String USER = "seclume_test";

    private static String url;

    @BeforeAll
    static void theServerAndTwoTables() throws SQLException {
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
        try (Connection connection = connect(""); Statement statement =
                connection.createStatement()) {
            statement.execute("drop table if exists zl_orders, zl_items, zl_keyed");
            statement.execute("create table zl_orders (id int primary key)");
            statement.execute("create table zl_items (name varchar(20), id int)");
            statement.execute("create table zl_keyed (id bigint primary key auto_increment, "
                    + "name varchar(20))");
            try (PreparedStatement order = connection.prepareStatement(
                    "insert into zl_orders values (?)");
                 PreparedStatement item = connection.prepareStatement(
                         "insert into zl_items values (?, ?)")) {
                for (int i = 1; i <= 25; i++) {
                    order.setInt(1, i);
                    order.addBatch();
                    item.setString(1, "item " + i);
                    item.setInt(2, 1000 + i);
                    item.addBatch();
                }
                order.executeBatch();
                item.executeBatch();
            }
        }
    }

    @AfterAll
    static void dropThem() throws SQLException {
        if (url == null) {
            return;
        }
        try (Connection connection = connect(""); Statement statement =
                connection.createStatement()) {
            statement.execute("drop table zl_orders, zl_items, zl_keyed");
        }
    }

    private static Connection connect(String more) throws SQLException {
        return DriverManager.getConnection(url + more);
    }

    /** A query between two blocks left its columns, and the next block was read by them. */
    @Test
    void anInnerQueryPerRowDoesNotEndTheOuterResult() throws Exception {
        try (Connection connection = connect("");
             PreparedStatement orders = connection.prepareStatement(
                     "select id from zl_orders order by id");
             PreparedStatement item = connection.prepareStatement(
                     "select name, id from zl_items where id = ?")) {
            orders.setFetchSize(10);
            int rows = 0;
            try (ResultSet order = orders.executeQuery()) {
                while (order.next()) {
                    assertEquals(++rows, order.getInt(1));
                    item.setInt(1, 1000 + rows);
                    try (ResultSet found = item.executeQuery()) {
                        assertTrue(found.next());
                        assertEquals("item " + rows, found.getString(1));
                    }
                }
            }
            assertEquals(25, rows);
        }
    }

    /**
     * MariaDB opens no cursor for some statements with columns and sends their rows at once.
     * With a fetch size, as frameworks set it on everything, they ran and then failed.
     */
    @Test
    void aStatementTheServerOpensNoCursorForHasItsRowsAllTheSame() throws Exception {
        try (Connection connection = connect("")) {
            for (String sql : new String[] {"explain select * from zl_orders",
                "analyze table zl_orders", "check table zl_orders", "show tables",
                "select id from zl_orders where id = 1"}) {
                for (int again = 0; again < 2; again++) {
                    try (PreparedStatement statement = connection.prepareStatement(sql)) {
                        statement.setFetchSize(1);
                        try (ResultSet rows = statement.executeQuery()) {
                            assertTrue(rows.next(), sql);
                        }
                    }
                }
            }
        }
    }

    @Test
    void twoCursorsAreReadInTurns() throws Exception {
        for (String second : new String[] {"select name, id from zl_items order by id",
            "select id from zl_orders order by id"}) {
            try (Connection connection = connect("");
                 PreparedStatement one = connection.prepareStatement(
                         "select id from zl_orders order by id");
                 PreparedStatement two = connection.prepareStatement(second)) {
                one.setFetchSize(4);
                two.setFetchSize(7);
                ResultSet first = one.executeQuery();
                ResultSet other = two.executeQuery();
                for (int i = 1; i <= 25; i++) {
                    assertTrue(first.next());
                    assertEquals(i, first.getInt(1));
                    assertTrue(other.next(), second);
                    assertEquals(second.contains("items") ? 1000 + i : i, other.getInt("id"));
                }
                assertFalse(first.next());
                assertFalse(other.next());
            }
        }
    }

    @Test
    void aCursorLeftEarlyIsClosedAndTheStatementRunsAgain() throws Exception {
        try (Connection connection = connect("");
             PreparedStatement orders = connection.prepareStatement(
                     "select id from zl_orders order by id")) {
            orders.setFetchSize(5);
            int before = open(connection);
            for (int i = 0; i < 10; i++) {
                try (ResultSet order = orders.executeQuery()) {
                    assertTrue(order.next());
                    assertEquals(1, order.getInt(1));
                }
            }
            assertTrue(open(connection) <= before + 1, "statements left open at the server");
            orders.setMaxRows(12);
            int rows = 0;
            try (ResultSet order = orders.executeQuery()) {
                while (order.next()) {
                    rows++;
                }
            }
            assertEquals(12, rows);
        }
    }

    /** The prepared statements this session holds at the server. */
    private static int open(Connection connection) throws SQLException {
        int count = 0;
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "show session status like 'Com_stmt_%'")) {
            while (rows.next()) {
                switch (rows.getString(1)) {
                    case "Com_stmt_prepare" -> count += rows.getInt(2);
                    case "Com_stmt_close" -> count -= rows.getInt(2);
                    default -> { }
                }
            }
        }
        return count;
    }

    @Test
    void theIsolationLevelIsTheServersUntilItIsSet() throws Exception {
        try (Connection connection = connect(
                "&sessionVariables=transaction_isolation='READ-COMMITTED'")) {
            assertEquals(Connection.TRANSACTION_READ_COMMITTED,
                    connection.getTransactionIsolation());
        }
        try (Connection connection = connect(
                "&sessionVariables=transaction_isolation='READ-COMMITTED'")) {
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            assertEquals("REPEATABLE-READ", ask(connection, "@@transaction_isolation"));
            // Behind a pool's reset the session is as the server makes them, and the level
            // that was set is set again.
            assertTrue(connection.unwrap(space.seclume.SessionReset.class).resetSessionState());
            assertEquals("REPEATABLE-READ", ask(connection, "@@transaction_isolation"));
        }
    }

    /** JDBC begins with auto-commit on; the server's {@code autocommit=0} was believed over it. */
    @Test
    void aServerThatCommitsByHandIsToldNotTo() throws Exception {
        try (Connection connection = connect("&sessionVariables=autocommit=0")) {
            assertTrue(connection.getAutoCommit());
            assertEquals("1", ask(connection, "@@autocommit"));
            assertTrue(connection.unwrap(space.seclume.SessionReset.class).resetSessionState());
            assertEquals("1", ask(connection, "@@autocommit"));
        }
    }

    private static String ask(Connection connection, String what) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select " + what)) {
            rows.next();
            return rows.getString(1);
        }
    }

    /** A key for each row of a batch, none where none was made - and none costs a query. */
    @Test
    void theKeysOfABatch() throws Exception {
        try (Connection connection = connect("");
             PreparedStatement insert = connection.prepareStatement(
                     "insert into zl_keyed (name) values (?)", Statement.RETURN_GENERATED_KEYS)) {
            for (int i = 0; i < 3; i++) {
                insert.setString(1, "n" + i);
                insert.addBatch();
            }
            insert.executeBatch();
            long previous = 0;
            int before = questions(connection);
            try (ResultSet keys = insert.getGeneratedKeys()) {
                for (int i = 0; i < 3; i++) {
                    assertTrue(keys.next());
                    assertTrue(keys.getLong(1) > previous);
                    previous = keys.getLong("GENERATED_KEY");
                }
                assertFalse(keys.next());
            }
            assertEquals(before + 1, questions(connection), "asked the server for them");
            try (Statement update = connection.createStatement()) {
                update.executeUpdate("update zl_keyed set name = 'x'");
                assertFalse(update.getGeneratedKeys().next());
            }
        }
    }

    /** As text, both sides were made a double, and the seventeenth digit was not compared. */
    @Test
    void aDecimalIsComparedToItsLastDigit() throws Exception {
        try (Connection connection = connect("");
             PreparedStatement same = connection.prepareStatement(
                     "select cast('12345678901234567.89' as decimal(30, 2)) = ?")) {
            for (String[] one : new String[][] {{"12345678901234567.89", "1"},
                {"12345678901234567.88", "0"}, {"12345678901234567.890", "1"}}) {
                same.setBigDecimal(1, new java.math.BigDecimal(one[0]));
                try (ResultSet answer = same.executeQuery()) {
                    assertTrue(answer.next());
                    assertEquals(one[1], answer.getString(1), one[0]);
                }
            }
        }
    }

    private static int questions(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("show session status like 'Questions'")) {
            rows.next();
            return rows.getInt(2);
        }
    }
}
