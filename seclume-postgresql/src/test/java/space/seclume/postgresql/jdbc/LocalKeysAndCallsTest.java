package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.BatchUpdateException;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Generated keys, calls, arrays and other things an application takes for granted because
 * pgjdbc does them. Each of these did something else.
 */
@Timeout(120)
class LocalKeysAndCallsTest {

    private static String url;

    @BeforeAll
    static void theServer() {
        url = LocalServer.url();
    }

    private static Connection connect(String... first) throws SQLException {
        Connection connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            for (String sql : first) {
                statement.execute(sql);
            }
        }
        return connection;
    }

    private static List<String> texts(Connection connection, String sql) throws SQLException {
        try (Statement query = connection.createStatement();
             ResultSet rows = query.executeQuery(sql)) {
            return readTexts(rows);
        }
    }

    private static List<String> texts(ResultSet rows) throws SQLException {
        try (rows) {
            return readTexts(rows);
        }
    }

    private static List<String> readTexts(ResultSet rows) throws SQLException {
        List<String> all = new ArrayList<>();
        while (rows.next()) {
            all.add(rows.getString(1));
        }
        return all;
    }

    /** The same answer twice in a row is read once, another one is not taken for it. */
    @Test
    void aBatchCountsEachRowByItself() throws Exception {
        try (Connection c = connect("create temp table counted as select n, n % 7 as g from "
                + "generate_series(1, 100) n", "create temp table filled (v text)")) {
            try (PreparedStatement update = c.prepareStatement(
                    "update counted set n = n where n <= ?")) {
                int[] rows = {3, 3, 12, 12, 0, 2, 2, 99, 100, 100, 3};
                for (int round = 0; round < 2; round++) {
                    for (int row : rows) {
                        update.setInt(1, row);
                        update.addBatch();
                    }
                    assertArrayEquals(rows, update.executeBatch());
                }
            }
            try (PreparedStatement insert = c.prepareStatement("insert into filled values (?)")) {
                insert.setString(1, "a");
                insert.addBatch();
                insert.setNull(1, Types.VARCHAR);
                insert.addBatch();
                insert.setString(1, "c");
                insert.addBatch();
                insert.setString(1, "the statement's own");
                assertArrayEquals(new int[] {1, 1, 1}, insert.executeBatch());
                assertEquals(1, insert.executeUpdate());
            }
            assertEquals(List.of("a", "null", "c", "the statement's own"),
                    texts(c, "select coalesce(v, 'null') from filled"));
            // Said twice, and each time every statement at the server is gone.
            try (PreparedStatement kept = c.prepareStatement("select ?::int");
                 PreparedStatement drop = c.prepareStatement("deallocate all")) {
                for (int i = 0; i < 3; i++) {
                    kept.setInt(1, i);
                    assertEquals(List.of("" + i), texts(kept.executeQuery()));
                    drop.addBatch();
                    drop.executeBatch();
                }
            }
        }
    }

    /** One key for each row of a batch, on the first execution of the plan and later ones. */
    @Test
    void aBatchReportsTheKeyOfEveryRow() throws Exception {
        try (Connection c = connect("create temp table keyed (id serial, v int unique)");
             PreparedStatement insert = c.prepareStatement("insert into keyed (v) values (?)",
                     Statement.RETURN_GENERATED_KEYS)) {
            for (int round = 0; round < 3; round++) {
                for (int i = 0; i < 3; i++) {
                    insert.setInt(1, round * 10 + i);
                    insert.addBatch();
                }
                assertArrayEquals(new int[] {1, 1, 1}, insert.executeBatch());
                int first = round * 3 + 1;
                assertEquals(List.of("" + first, "" + (first + 1), "" + (first + 2)),
                        texts(insert.getGeneratedKeys()));
            }
            insert.setInt(1, 100);
            insert.addBatch();
            insert.setInt(1, 0);                    // is there
            insert.addBatch();
            assertThrows(BatchUpdateException.class, insert::executeBatch);
            insert.setInt(1, 101);
            assertEquals(1, insert.executeUpdate());
            assertEquals(1, texts(insert.getGeneratedKeys()).size());
        }
    }

    /**
     * A session context waits for the next statement and answers with a column of its own. In
     * front of a batch whose plan was known the keys were read with that column: the connection
     * was closed, or the keys were a column "set_config".
     */
    @Test
    void theKeysOfABatchBehindAContextAreItsKeys() throws Exception {
        for (String keys : List.of("id", "id, v, note")) {
            try (Connection c = connect(
                    "create temp table keyed (id serial, v int, note text default 'n')");
                 PreparedStatement insert = c.prepareStatement("insert into keyed (v) values (?)",
                         keys.split(", "))) {
                for (int round = 0; round < 4; round++) {
                    if (round == 3) {
                        // A rollback takes the context back, and it is owed again.
                        c.setAutoCommit(false);
                        texts(c, "select 1");
                        ((space.seclume.SessionContext) c).setSessionContext("app.tenant", "x");
                        texts(c, "select 1");
                        c.rollback();
                    } else {
                        ((space.seclume.SessionContext) c).setSessionContext("app.tenant", "t" + round);
                    }
                    for (int i = 0; i < 2; i++) {
                        insert.setInt(1, i);
                        insert.addBatch();
                    }
                    assertArrayEquals(new int[] {1, 1}, insert.executeBatch());
                    ResultSet given = insert.getGeneratedKeys();
                    assertEquals("id", given.getMetaData().getColumnName(1));
                    assertTrue(given.next());
                    assertEquals(round * 2 + 1, given.getInt("id"));
                    assertEquals(List.of("" + (round * 2 + 2)), texts(given));
                }
            }
        }
    }

    /** A COPY run in a batch did its work and changed nothing, it said, and gave nothing back. */
    @Test
    void aCopyInABatchIsRefused() throws Exception {
        try (Connection c = connect("create temp table copied (v int)",
                "insert into copied values (1), (2)")) {
            for (String copy : List.of("copy copied to stdout", "copy copied from stdin",
                    "/* load */ -- all\n COPY copied\n FROM  STDIN with (format csv)")) {
                for (int rows : new int[] {1, 2, 300}) {
                    try (PreparedStatement s = c.prepareStatement(copy)) {
                        for (int i = 0; i < rows; i++) {
                            s.addBatch();
                        }
                        BatchUpdateException refused = assertThrows(BatchUpdateException.class,
                                s::executeBatch, copy);
                        assertEquals("0A000", refused.getSQLState());
                        assertTrue(refused.getMessage().contains("copyIn or copyOut"));
                        assertArrayEquals(new int[0], s.executeBatch(), "nothing of it is left");
                    }
                    assertEquals(List.of("2"), texts(c, "select count(*) from copied"),
                            "and the connection goes on");
                }
            }
            try (PreparedStatement s = c.prepareStatement("copy copied to stdout")) {
                c.setAutoCommit(false);
                space.seclume.Pipeline unit = space.seclume.Pipeline.open(c);
                s.executeUpdate();
                SQLException refused = assertThrows(SQLException.class, unit::close);
                assertEquals("0A000", refused.getSQLState());
                assertTrue(refused.getMessage().contains("copyIn or copyOut"),
                        refused.getMessage());
                c.rollback();
            }
            assertEquals(List.of("2"), texts(c, "select count(*) from copied"));
        }
    }

    /**
     * A savepoint of the transaction before is refused, and the transaction announced since
     * stays one: the work after it had committed by itself, with auto-commit off.
     */
    @Test
    void anOldSavepointDoesNotSwitchAutoCommitOn() throws Exception {
        try (Connection c = connect("create temp table saved (v int)")) {
            c.setAutoCommit(false);
            try (Statement s = c.createStatement()) {
                s.execute("insert into saved values (1)");
                java.sql.Savepoint old = c.setSavepoint();
                c.commit();
                assertEquals("25P01", assertThrows(SQLException.class, () -> c.rollback(old))
                        .getSQLState());
                s.execute("insert into saved values (2)");
                c.rollback();
                assertEquals(List.of("1"), texts(s.executeQuery("select v from saved")));
                // Within its own transaction it works as ever.
                java.sql.Savepoint own = c.setSavepoint("own");
                s.execute("insert into saved values (3)");
                c.rollback(own);
                assertEquals(List.of("1"), texts(s.executeQuery("select v from saved")));
            }
        }
    }

    /** Begun by a statement it is a transaction as well: nothing is run again in a failed one. */
    @Test
    void theReasonIsToldInATransactionBegunAsText() throws Exception {
        try (Connection c = connect("create temp table shaped (v int)");
             Statement s = c.createStatement();
             PreparedStatement read = c.prepareStatement("select * from shaped")) {
            texts(read.executeQuery());
            texts(read.executeQuery());
            s.execute("alter table shaped add column w int");
            s.execute("begin");
            assertEquals("0A000", assertThrows(SQLException.class, read::executeQuery)
                    .getSQLState(), "cached plan must not change result type");
            s.execute("rollback");
            assertEquals(2, read.executeQuery().getMetaData().getColumnCount());
        }
    }

    @Test
    void aStatementWithoutRowsToWriteIsRunAsItIs() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            assertFalse(s.execute("create temp table plain (id serial, v int)",
                    Statement.RETURN_GENERATED_KEYS));
            assertTrue(s.execute("select 7", Statement.RETURN_GENERATED_KEYS));
            assertEquals(List.of("7"), texts(s.getResultSet()));
            assertEquals(1, s.executeUpdate("insert into plain (v) values (1) -- by hand",
                    new String[] {"id"}));
            assertEquals(List.of("1"), texts(s.getGeneratedKeys()));
        }
    }

    /** Most code from before PostgreSQL 11 calls its functions so. */
    @Test
    void aFunctionIsCalledLikeAProcedure() throws Exception {
        try (Connection c = connect(
                "create or replace function pg_temp.twice(a int, out b int, out c text) "
                        + "language sql as $$ select a * 2, 'x' || a $$",
                "create or replace procedure pg_temp.half(a int, inout b int) "
                        + "language plpgsql as $$ begin b := a / 2; end $$")) {
            for (int round = 0; round < 2; round++) {
                try (CallableStatement call = c.prepareCall("{call pg_temp.twice(?, ?, ?)}")) {
                    call.registerOutParameter(2, Types.INTEGER);
                    call.registerOutParameter(3, Types.VARCHAR);
                    for (int i = 1; i <= 3; i++) {
                        call.setInt(1, i);
                        call.execute();
                        assertEquals(2 * i, call.getInt(2));
                        assertEquals("x" + i, call.getString(3));
                    }
                    assertThrows(SQLException.class, () -> call.setInt(2, 1));
                }
                try (CallableStatement call = c.prepareCall("{call pg_temp.half(?, ?)}")) {
                    call.setInt(1, 10);
                    call.registerOutParameter(2, Types.INTEGER);
                    call.execute();
                    assertEquals(5, call.getInt(2));
                }
                try (CallableStatement call = c.prepareCall("{call upper(?)}")) {
                    call.setString(1, "abc");
                    assertTrue(call.execute());
                    assertEquals(List.of("ABC"), texts(call.getResultSet()));
                }
            }
            try (CallableStatement none = c.prepareCall("{call no_such_routine(?)}")) {
                none.setInt(1, 1);
                assertEquals("42883", assertThrows(SQLException.class, none::execute).getSQLState());
            }
        }
    }

    @Test
    void severalStatementsRunWithAFetchSizeToo() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            c.setAutoCommit(false);
            s.setFetchSize(2);
            assertTrue(s.execute("select 1; select 2"));
            assertEquals(List.of("1"), texts(s.getResultSet()));
            assertTrue(s.getMoreResults());
            assertEquals(List.of("2"), texts(s.getResultSet()));
            assertEquals(List.of("1", "2", "3", "4", "5"),
                    texts(s.executeQuery("select generate_series(1, 5);")));
        }
    }

    @Test
    void twoQuestionMarksAreAnOperatorWithAndWithoutParameters() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement();
             PreparedStatement p = c.prepareStatement("select '{\"a\":1}'::jsonb ?? ?")) {
            assertEquals(List.of("t"), texts(s.executeQuery("select '{\"a\":1}'::jsonb ?? 'a'")));
            assertEquals(List.of("f"), texts(s.executeQuery("select '{\"a\":1}'::jsonb ? 'b'")));
            p.setString(1, "a");
            assertEquals(List.of("t"), texts(p.executeQuery()));
        }
    }

    @Test
    void setObjectMakesTheTypeItIsTold() throws Exception {
        try (Connection c = connect();
             PreparedStatement p = c.prepareStatement("select pg_typeof(?), ?")) {
            p.setObject(1, "5", Types.INTEGER);
            p.setObject(2, 5.7, Types.INTEGER);
            try (ResultSet rows = p.executeQuery()) {
                assertTrue(rows.next());
                assertEquals("integer", rows.getString(1));
                assertEquals("5", rows.getString(2));
            }
            assertThrows(SQLException.class, () -> p.setObject(1, "x", Types.INTEGER));
        }
    }

    @Test
    void anUpdateThatReturnsRowsIsRefused() throws Exception {
        try (Connection c = connect("create temp table answering (v int)");
             PreparedStatement p = c.prepareStatement("insert into answering values (1) returning v")) {
            assertThrows(SQLException.class, p::executeUpdate);
            assertTrue(p.execute());
            assertEquals(List.of("1"), texts(p.getResultSet()));
        }
    }

    @Test
    void arraysAreTypedAllTheWayDown() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement();
             ResultSet row = s.executeQuery("select array[[1,2],[3,null]], array[1,2]::oid[], "
                     + "array['2024-01-02'::date], array['2024-01-02 03:04:05'::timestamp], "
                     + "array['(1,2),(3,4)'::box, '(5,6),(7,8)'::box], '1 2'::int2vector, "
                     + "array[1.5, null]::numeric[], array[true,false], "
                     + "array['a','NULL',null]")) {
            assertTrue(row.next());
            assertArrayEquals(new Integer[][] {{1, 2}, {3, null}},
                    (Integer[][]) row.getArray(1).getArray());
            assertArrayEquals(new Long[] {1L, 2L}, (Object[]) row.getArray(2).getArray());
            assertArrayEquals(new java.sql.Date[] {java.sql.Date.valueOf("2024-01-02")},
                    (Object[]) row.getArray(3).getArray());
            assertArrayEquals(new java.sql.Timestamp[] {
                java.sql.Timestamp.valueOf("2024-01-02 03:04:05")},
                    (Object[]) row.getArray(4).getArray());
            assertEquals(2, ((Object[]) row.getArray(5).getArray()).length);
            assertEquals(2, java.lang.reflect.Array.getLength(row.getArray(6).getArray()));
            assertEquals(java.sql.Types.OTHER, row.getMetaData().getColumnType(6));
            assertEquals("int2vector", row.getMetaData().getColumnTypeName(6));
            assertArrayEquals(new java.math.BigDecimal[] {new java.math.BigDecimal("1.5"), null},
                    (Object[]) row.getArray(7).getArray());
            assertArrayEquals(new Boolean[] {true, false}, (Object[]) row.getArray(8).getArray());
            assertArrayEquals(new String[] {"a", "NULL", null},
                    (Object[]) row.getArray(9).getArray());
        }
    }

    /**
     * The first run fails, and what the plan answers was never told. Another statement runs,
     * and then the batch again: its keys were read with the other one's columns.
     */
    @Test
    void theKeysAreItsOwnAfterAFirstRunThatFailed() throws Exception {
        try (Connection c = connect("create temp table keyed (id serial, code text unique)",
                "insert into keyed (code) values ('taken')");
             Statement other = c.createStatement();
             PreparedStatement insert = c.prepareStatement("insert into keyed (code) values (?)",
                     Statement.RETURN_GENERATED_KEYS)) {
            insert.setString(1, "taken");
            insert.addBatch();
            assertEquals("23505", assertThrows(SQLException.class, insert::executeBatch)
                    .getSQLState());
            for (String code : new String[] {"a", "b"}) {
                other.executeQuery("select 5 as five, 6 as six, 7 as seven").close();
                insert.setString(1, code);
                insert.addBatch();
                assertArrayEquals(new int[] {1}, insert.executeBatch());
                try (ResultSet keys = insert.getGeneratedKeys()) {
                    assertTrue(keys.next());
                    assertEquals(2, keys.getMetaData().getColumnCount());
                    assertEquals(code, keys.getString("code"));
                }
            }
        }
    }

    /** A column more, and the plan the server has is of no use: a batch is sent again, too. */
    @Test
    void aBatchFollowsATableThatChanged() throws Exception {
        try (Connection c = connect("create temp table keyed (id serial, v int)");
             Statement other = c.createStatement();
             PreparedStatement insert = c.prepareStatement("insert into keyed (v) values (?)",
                     Statement.RETURN_GENERATED_KEYS);
             PreparedStatement own = c.prepareStatement("insert into keyed (v) values (?) "
                     + "returning *")) {
            for (int columns = 2; columns < 5; columns++) {
                for (PreparedStatement each : new PreparedStatement[] {insert, own}) {
                    each.setInt(1, columns);
                    each.addBatch();
                    each.addBatch();
                    assertArrayEquals(new int[] {1, 1}, each.executeBatch(), "columns " + columns);
                }
                try (ResultSet keys = insert.getGeneratedKeys()) {
                    assertEquals(columns, keys.getMetaData().getColumnCount());
                }
                other.execute("alter table keyed add column c" + columns + " int");
            }
            c.setAutoCommit(false);
            insert.setInt(1, 9);
            insert.addBatch();
            assertEquals("0A000", assertThrows(SQLException.class, insert::executeBatch)
                    .getSQLState(), "in a transaction its owner decides");
            c.rollback();
            insert.setInt(1, 9);
            insert.addBatch();
            assertArrayEquals(new int[] {1}, insert.executeBatch());
            c.rollback();
            assertEquals(List.of("12"), texts(other.executeQuery("select count(*) from keyed")));
        }
    }

    /** All keys of what was written: neither a fetch size nor a limit of rows cuts them. */
    @Test
    void theKeysAreNotCutOff() throws Exception {
        try (Connection c = connect("create temp table keyed (id serial, v int)");
             PreparedStatement insert = c.prepareStatement("insert into keyed (v) "
                     + "select generate_series(1, ?)", Statement.RETURN_GENERATED_KEYS);
             Statement plain = c.createStatement()) {
            for (boolean autoCommit : new boolean[] {true, false}) {
                c.setAutoCommit(autoCommit);
                for (Statement each : new Statement[] {insert, plain}) {
                    each.setFetchSize(3);
                    each.setMaxRows(4);
                }
                insert.setInt(1, 10);
                assertEquals(10, insert.executeUpdate());
                assertEquals(10, texts(insert.getGeneratedKeys()).size());
                insert.addBatch();
                insert.addBatch();
                assertArrayEquals(new int[] {10, 10}, insert.executeBatch());
                assertEquals(20, texts(insert.getGeneratedKeys()).size());
                assertEquals(10, plain.executeUpdate("insert into keyed (v) "
                        + "select generate_series(1, 10)", Statement.RETURN_GENERATED_KEYS));
                assertEquals(10, texts(plain.getGeneratedKeys()).size());
                assertEquals(4, texts(plain.executeQuery("select id from keyed")).size(),
                        "a result has its limit");
            }
        }
    }

    /** Calls of a function in a batch, and a name that is a procedure from one day on. */
    @Test
    void aFunctionIsCalledInABatchAndMayBecomeAProcedure() throws Exception {
        String create = "() language plpgsql as $$ begin insert into called values (1); end $$";
        try (Connection c = connect("create temp table called (v int)",
                "create function pg_temp.noted(n int) returns void language sql as "
                + "$$ insert into called values (n) $$",
                "create function pg_temp.either() returns void"
                + create.substring(2));
             Statement other = c.createStatement()) {
            try (var call = c.prepareCall("{call pg_temp.noted(?)}")) {
                for (int i = 1; i <= 3; i++) {
                    call.setInt(1, i);
                    call.addBatch();
                }
                call.executeBatch();
            }
            assertEquals(List.of("1", "2", "3"), texts(other.executeQuery("select v from called")));
            try (var call = c.prepareCall("{call pg_temp.either()}")) {
                call.execute();
            }
            other.execute("drop function pg_temp.either()");
            other.execute("create procedure pg_temp.either" + create);
            try (var call = c.prepareCall("{call pg_temp.either()}")) {
                assertEquals("42809", assertThrows(SQLException.class, call::execute).getSQLState());
            }
            try (var call = c.prepareCall("{call pg_temp.either()}")) {
                call.execute();
            }
            assertEquals(List.of("5"), texts(other.executeQuery("select count(*) from called")));
        }
    }
}
