package space.seclume.postgresql.jdbc;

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
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.math.BigDecimal;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * What a parameter is where no column stands beside it. The server was told of none, took
 * each for a text and compared numbers as texts: {@code greatest(9, 10)} was 9. The expected
 * values are pgjdbc's.
 */
@Timeout(120)
class LocalParameterTypesTest {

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

    private static String ask(Connection connection, String sql, Object... values)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                statement.setObject(i + 1, values[i]);
            }
            try (ResultSet rows = statement.executeQuery()) {
                StringBuilder all = new StringBuilder();
                while (rows.next()) {
                    all.append(all.isEmpty() ? "" : " ").append(rows.getString(1));
                }
                return all.toString();
            }
        }
    }

    @Test
    void numbersAreComparedAsNumbers() throws Exception {
        try (Connection connection = connect("")) {
            assertEquals("10", ask(connection, "select greatest(?, ?)", 10, 9));
            assertEquals("t", ask(connection, "select ? > ?", 10, 9));
            assertEquals("t", ask(connection, "select ? between ? and ?", 10L, 9L, 100L));
            assertEquals("9 10 100", ask(connection,
                    "select v from (values (?), (?), (?)) t(v) order by v", 10, 9, 100));
            assertEquals("19", ask(connection, "select ? + ?", 10, 9));
            assertEquals("2.75", ask(connection, "select ? + ?", new BigDecimal("1.25"),
                    new BigDecimal("1.5")));
            assertEquals("20", ask(connection, "select '[10,20,30]'::jsonb -> ?", 1));
            assertEquals("3", ask(connection, "select length(?)", (Object) new byte[] {1, 2, 3}));
            assertEquals("2026-01-11", ask(connection, "select date '2026-01-01' + ?", 10));
        }
    }

    /** What the server refused, not knowing what the parameter is. */
    @Test
    void aParameterWithNothingBesideItIsAText() throws Exception {
        try (Connection connection = connect("")) {
            connection.setAutoCommit(false);               // where a refusal ends the transaction
            String optional = "select count(*) from (values ('a'), ('b')) t(s) "
                    + "where (? is null or s = ?) and (? IS  NOT NULL or s <> ?)";
            assertEquals("1", ask(connection, optional, "a", "a", "x", "x"));
            assertEquals("2", ask(connection, optional, null, null, null, "c"));
            assertEquals("%a%", ask(connection, "select concat('%', ?, '%')", "a"));
            assertEquals("a-b", ask(connection, "select concat_ws( ? , ?, ?)", "-", "a", "b"));
            assertEquals("{\"k\": \"v\"}", ask(connection, "select jsonb_build_object(?, ?)", "k",
                    "v"));
            assertEquals("a|b", ask(connection, "select ?||'|'||?", "a", "b"));
            connection.rollback();
            connection.setAutoCommit(true);
            // One nobody can tell from its text alone: refused by the server, and told then.
            for (int i = 0; i < 2; i++) {
                assertEquals("text", ask(connection, "select pg_typeof(?)", "a"));
            }
            connection.setAutoCommit(false);
            assertEquals("text", ask(connection, "select pg_typeof(?)", "a"),
                    "found out once, known from then on");
            connection.rollback();
        }
    }

    /** One text, and a plan for each set of types: none is asked to take what it cannot. */
    @Test
    void valuesOfAnotherTypeGetAnotherPlan() throws Exception {
        try (Connection connection = connect("")) {
            for (int round = 0; round < 3; round++) {
                assertEquals("integer", ask(connection, "select pg_typeof(coalesce(?, ?))", 1, 2));
                assertEquals("numeric", ask(connection, "select pg_typeof(coalesce(?, ?))",
                        BigDecimal.ONE, BigDecimal.TEN));
                assertEquals("text", ask(connection, "select pg_typeof(coalesce(?, ?))", "007",
                        "b"));
                assertEquals("007", ask(connection, "select coalesce(?, ?)", "007", "b"));
                assertEquals("7", ask(connection, "select coalesce(?, ?)", 7, 8));
            }
            try (PreparedStatement statement = connection.prepareStatement("select ?::text")) {
                statement.setInt(1, 7);
                assertEquals("7", one(statement));
                statement.setString(1, "007");
                assertEquals("007", one(statement));
                statement.setBoolean(1, true);
                assertEquals("true", one(statement));
            }
        }
    }

    private static String one(PreparedStatement statement) throws SQLException {
        try (ResultSet rows = statement.executeQuery()) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    /** NULL has no type; a plan for every combination of them would be one too many. */
    @Test
    void nullsNeedNoPlansOfTheirOwn() throws Exception {
        try (Connection connection = connect(""); Statement statement = connection.createStatement()) {
            statement.execute("create temp table zl_nulls (a int, b bigint, c boolean, d text)");
            for (int i = 0; i < 32; i++) {
                try (PreparedStatement insert = connection.prepareStatement(
                        "insert into zl_nulls values (?, ?, ?, ?)")) {
                    insert.setObject(1, (i & 1) == 0 ? 1 : null);
                    insert.setObject(2, (i & 2) == 0 ? 2L : null);
                    insert.setObject(3, (i & 4) == 0 ? true : null);
                    insert.setObject(4, (i & 8) == 0 ? "d" : null);
                    assertEquals(1, insert.executeUpdate());
                }
            }
            try (ResultSet plans = statement.executeQuery("select count(*) from "
                    + "pg_prepared_statements where statement like 'insert into zl_nulls%'")) {
                assertTrue(plans.next());
                assertEquals(1, plans.getInt(1));
            }
        }
    }

    @Test
    void theRowsOfABatchMayDiffer() throws Exception {
        try (Connection connection = connect(""); Statement statement = connection.createStatement()) {
            statement.execute("create temp table zl_mixed (id serial, v text, n numeric)");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into zl_mixed (v, n) values (?, ?)")) {
                Object[][] rows = {{"007", 1}, {null, 2L}, {"x", new BigDecimal("2.50")}, {"y", null}};
                for (Object[] row : rows) {
                    insert.setObject(1, row[0]);
                    insert.setObject(2, row[1]);
                    insert.addBatch();
                }
                insert.executeBatch();
            }
            assertEquals("007/1 -/2 x/2.50 y/-", ask(connection, "select coalesce(v, '-') || '/' "
                    + "|| coalesce(n::text, '-') from zl_mixed order by id"));
        }
    }

    /** As it was: an int beside a text column is a text. */
    @Test
    void unspecifiedLeavesEveryParameterToTheServer() throws Exception {
        try (Connection connection = connect("&parameterTypes=unspecified")) {
            assertEquals("7", ask(connection, "select v from (values ('7'), ('8')) t(v) where v = ?",
                    7));
            assertEquals("9", ask(connection, "select greatest(?, ?)", 10, 9));
        }
        try (Connection connection = connect("")) {
            assertEquals("42883", assertThrows(SQLException.class, () -> ask(connection,
                    "select v from (values ('7'), ('8')) t(v) where v = ?", 7)).getSQLState());
        }
        assertEquals("08001", assertThrows(SQLException.class,
                () -> connect("&parameterTypes=none")).getSQLState());
    }

    /**
     * A number of one kind in one row and another in the next is a number in both: said to be
     * nothing, 9 was more than 10. And a rewritten batch says the types as well.
     */
    @Test
    void theNumbersOfABatchAreComparedAsNumbers() throws Exception {
        Object[][][] batches = {{{9, 10}, {9L, 10L}, {100, 20}},
            {{9, 10}, {new BigDecimal("9"), new BigDecimal("10")}, {(short) 100, (short) 20}},
            {{9.0, 10.0}, {9, 10}, {100L, 20L}}, {{9f, 10f}, {9.0, 10.0}, {100f, 20f}},
            {{null, null}, {9, 10}, {100, 20}}, {{9, 10}, {9, 10}, {100, 20}}};
        for (String option : new String[] {"", "&rewriteBatchedInserts=true"}) {
            for (Object[][] rows : batches) {
                try (Connection connection = connect(option)) {
                    try (Statement create = connection.createStatement()) {
                        create.execute("create temp table compared (id serial, n numeric)");
                    }
                    try (PreparedStatement insert = connection.prepareStatement(
                            "insert into compared (n) values (greatest(?, ?))")) {
                        for (Object[] row : rows) {
                            insert.setObject(1, row[0]);
                            insert.setObject(2, row[1]);
                            insert.addBatch();
                        }
                        insert.executeBatch();
                    }
                    assertEquals((rows[0][0] == null ? "-1" : "10") + " 10 100", ask(connection,
                            "select string_agg(trim_scale(coalesce(n, -1))::text, ' ' order by id) "
                            + "from compared"), option + java.util.Arrays.deepToString(rows));
                }
            }
        }
    }

    /** What pgjdbc says of the java.time types, where no column stands beside them. */
    @Test
    void aDateIsOneWhereNothingElseSaysSo() throws Exception {
        try (Connection connection = connect("")) {
            assertEquals("date time without time zone timestamp without time zone "
                    + "timestamp with time zone", ask(connection, "select pg_typeof(?) || ' ' "
                    + "|| pg_typeof(?) || ' ' || pg_typeof(?) || ' ' || pg_typeof(?)",
                    java.time.LocalDate.of(2026, 12, 25), java.time.LocalTime.NOON,
                    java.time.LocalDateTime.of(2026, 12, 25, 1, 2),
                    java.time.OffsetDateTime.parse("2026-12-25T01:02Z")));
        }
    }

    /** A boolean in a text column is the word, whether it is said to be one or not. */
    @Test
    void aBooleanInATextIsTheWord() throws Exception {
        for (String option : new String[] {"", "&parameterTypes=unspecified"}) {
            try (Connection connection = connect(option)) {
                assertEquals("true false", ask(connection, "with t(a, b) as (values ('', '')), "
                        + "x as (select 1) select cast(? as text) || ' ' || cast(? as text) from t",
                        true, false));
            }
        }
    }
}
