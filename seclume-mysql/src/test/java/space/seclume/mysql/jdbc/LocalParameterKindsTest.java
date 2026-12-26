package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigDecimal;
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

/**
 * One statement run with a number and then with a text, against a real MySQL. The server makes
 * the parameter a number and the plan is reused: {@code "007"} found the rows of 7 and was
 * stored as 7, on that connection, for as long as the plan was in the cache.
 */
@Timeout(300)
class LocalParameterKindsTest {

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

    private static void table(Statement statement) throws SQLException {
        statement.execute("drop table if exists seclume_kinds");
        statement.execute("create table seclume_kinds (id int auto_increment primary key, "
                + "v varchar(120), d double)");
    }

    private static int found(Connection connection, Object value, int fetchSize)
            throws SQLException {
        try (PreparedStatement search = connection.prepareStatement(
                "select v from seclume_kinds where v = ?")) {
            search.setFetchSize(fetchSize);
            search.setObject(1, value);
            try (ResultSet rows = search.executeQuery()) {
                int count = 0;
                while (rows.next()) {
                    count++;
                }
                return count;
            }
        }
    }

    @Test
    void aTextIsATextAfterANumberToo() throws Exception {
        try (Connection connection = connect(); Statement statement = connection.createStatement()) {
            table(statement);
            statement.execute("insert into seclume_kinds (v) values ('007'), ('7'), ('7abc'), ('70')");
            for (int fetchSize : new int[] {0, 1}) {
                long before = prepared(statement);
                for (int round = 0; round < 4; round++) {
                    assertEquals(3, found(connection, 7L, fetchSize), "a number compares as one");
                    assertEquals(1, found(connection, "007", fetchSize), "round " + round);
                    assertEquals(1, found(connection, "7abc", fetchSize), "round " + round);
                }
                // One for each kind, and one MySQL counts when it takes the first for a number.
                assertTrue(prepared(statement) - before <= 3, "prepared for every execution");
            }
            statement.execute("drop table seclume_kinds");
        }
    }

    private static long prepared(Statement statement) throws SQLException {
        try (ResultSet status = statement.executeQuery(
                "show session status like 'Com_stmt_prepare'")) {
            assertTrue(status.next());
            return Long.parseLong(status.getString(2));
        }
    }

    @Test
    void theRowsOfABatchAreStoredAsTheyWereSet() throws Exception {
        for (String option : new String[] {"", "&rewriteBatchedInserts=true"}) {
            try (Connection connection = DriverManager.getConnection(url + option);
                 Statement statement = connection.createStatement()) {
                table(statement);
                Object[] rows = {7L, "007", 1.5, "0001", new BigDecimal("2.50"), "02.5", null, "x"};
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into seclume_kinds (v) values (?)")) {
                    for (Object row : rows) {
                        insert.setObject(1, row);
                        insert.addBatch();
                    }
                    assertEquals(rows.length, insert.executeBatch().length);
                }
                List<String> stored = new ArrayList<>();
                try (ResultSet values = statement.executeQuery(
                        "select v from seclume_kinds order by id")) {
                    while (values.next()) {
                        stored.add(values.getString(1));
                    }
                }
                assertEquals(java.util.Arrays.asList("7", "007", "1.5", "0001", "2.50", "02.5",
                        null, "x"), stored, option);
                statement.execute("drop table seclume_kinds");
            }
        }
    }

    /** MySQL's decimal ends at 65 digits, and it cut what was larger without an error. */
    @Test
    void aNumberLargerThanADecimalArrivesWhole() throws Exception {
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             PreparedStatement insert = connection.prepareStatement(
                     "insert into seclume_kinds (v, d) values (?, ?)")) {
            table(statement);
            for (String number : new String[] {"1E+100", "-1E+90", "1E-100", "1E+64"}) {
                BigDecimal value = new BigDecimal(number);
                insert.setBigDecimal(1, value);
                insert.setBigDecimal(2, value);
                insert.executeUpdate();
                try (ResultSet row = statement.executeQuery(
                        "select v, d from seclume_kinds order by id desc limit 1")) {
                    assertTrue(row.next());
                    assertEquals(0, value.compareTo(new BigDecimal(row.getString(1))), number);
                    assertEquals(value.doubleValue(), row.getDouble(2), number);
                }
            }
            statement.execute("drop table seclume_kinds");
        }
    }

    /**
     * A column of texts and numbers in turns, as values out of JSON are: a number was sent to
     * the plan of the texts, which then took none any more, and each change cost a prepare.
     */
    @Test
    void kindsInTurnsNeedAPlanEachAndNoMore() throws Exception {
        Object[][] turns = {{"007", 7L}, {7L, 0.5}, {"007", 7L, new BigDecimal("2.50"), 0.5},
            {0.5, new BigDecimal("2.50"), 7L, "007", null}};
        try (Connection connection = connect(); Statement statement = connection.createStatement()) {
            for (Object[] kinds : turns) {
                table(statement);
                long before = prepared(statement);
                long trips = connection.unwrap(space.seclume.RoundTrips.class).roundTrips();
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into seclume_kinds (v, d) values (?, " + kinds.length + ")")) {
                    for (int i = 0; i < 200; i++) {
                        insert.setObject(1, kinds[i % kinds.length]);
                        insert.addBatch();
                    }
                    insert.executeBatch();
                    trips = connection.unwrap(space.seclume.RoundTrips.class).roundTrips() - trips;
                    assertTrue(trips <= 12, trips + " round trips");
                    for (int i = 0; i < 20; i++) {
                        insert.setObject(1, kinds[i % kinds.length]);
                        insert.executeUpdate();
                    }
                }
                // MySQL counts one more where it takes a plan's first number for one.
                assertTrue(prepared(statement) - before <= 8, "prepared "
                        + (prepared(statement) - before) + " times");
                for (int k = 0; k < kinds.length; k++) {
                    String stored = kinds[k] == null ? null : kinds[k].toString();
                    try (ResultSet rows = statement.executeQuery("select v, count(*) from "
                            + "seclume_kinds where mod(id - 1, " + kinds.length + ") = " + k
                            + " group by v")) {
                        assertTrue(rows.next());
                        assertEquals(stored, rows.getString(1));
                        assertEquals(220 / kinds.length, rows.getInt(2));
                    }
                }
            }
            statement.execute("drop table seclume_kinds");
        }
    }
}
