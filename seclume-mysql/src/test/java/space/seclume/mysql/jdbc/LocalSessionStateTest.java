package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.Date;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.SessionContext;
import space.seclume.SessionReset;
import space.seclume.mysql.MySession;

/** Which database, which transaction and which keys: what a session has to know about itself. */
@Timeout(300)
class LocalSessionStateTest {

    private static String url;

    @BeforeAll
    static void theServer() {
        url = LocalMySqlServer.url();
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

    private static List<String> all(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            return texts(rows);
        }
    }

    private static List<String> texts(ResultSet rows) throws SQLException {
        List<String> texts = new ArrayList<>();
        while (rows.next()) {
            texts.add(rows.getString(1));
        }
        return texts;
    }

    // ---- the database -----------------------------------------------------

    /** A plan is of the database it was prepared in; the same text read the old one's tables. */
    @Test
    void aStatementKnownAlreadyIsOfTheDatabaseTheSessionIsIn() throws Exception {
        String text = "select database() where 1 = ?";
        try (Connection c = connect(); PreparedStatement kept = c.prepareStatement(text)) {
            for (String[] step : new String[][] {{null, "seclume_test"},
                {"information_schema", "information_schema"}, {"seclume_test", "seclume_test"}}) {
                if (step[0] != null) {
                    c.setCatalog(step[0]);
                }
                kept.setInt(1, 1);
                try (ResultSet rows = kept.executeQuery()) {
                    assertEquals(List.of(step[1]), texts(rows));
                }
                try (PreparedStatement again = c.prepareStatement(text)) {
                    again.setInt(1, 1);
                    again.setFetchSize(2);
                    ResultSet open = again.executeQuery();
                    assertTrue(open.next());
                    assertEquals(step[1], open.getString(1));
                }
            }
            try (Statement s = c.createStatement()) {
                s.execute("use information_schema");
            }
            kept.setInt(1, 1);
            try (ResultSet rows = kept.executeQuery()) {
                assertEquals(List.of("information_schema"), texts(rows));
            }
        }
    }

    /** A result being read as the session moves is read to its end, and its plan not kept. */
    @Test
    void aCursorFromTheDatabaseBeforeGoesOn() throws Exception {
        String text = "select n from (select 1 n union select 2 union select 3) t, "
                + "(select database() d) d where d.d is not null";
        try (Connection c = connect(); PreparedStatement kept = c.prepareStatement(text)) {
            kept.setFetchSize(1);
            ResultSet open = kept.executeQuery();
            assertTrue(open.next());
            c.setCatalog("information_schema");
            assertTrue(open.next());
            assertTrue(open.next());
            assertFalse(open.next());
            assertEquals(List.of("1", "2", "3"), texts(kept.executeQuery()));
        }
    }

    /** {@code COM_RESET_CONNECTION} keeps the database a borrower chose; the reset goes back. */
    @Test
    void aResetGoesBackToTheDatabaseOfTheLogin() throws Exception {
        try (Connection c = connect("use information_schema")) {
            SessionReset session = c.unwrap(SessionReset.class);
            assertTrue(session.resetSessionState());
            session.settleReset();
            assertEquals(List.of("seclume_test"), all(c, "select database()"));
            c.setCatalog("information_schema");
            ((MyConnection) c).reset();
            assertEquals(List.of("seclume_test"), all(c, "select database()"));
        }
        // A login without a database cannot get back to none.
        try (Connection c = DriverManager.getConnection(url.replace("/seclume_test?", "/?"))) {
            SessionReset session = c.unwrap(SessionReset.class);
            assertTrue(session.resetSessionState());
            session.settleReset();
            c.setCatalog("information_schema");
            assertFalse(session.resetSessionState());
            assertThrows(SQLException.class, ((MyConnection) c)::reset);
            assertTrue(c.isClosed());
        }
    }

    /**
     * An error says nothing of the database, so a procedure that chose another one and then
     * failed left the plans of the one before and, behind the pool's reset, the next borrower
     * in the other tenant's tables.
     */
    @Test
    void theDatabaseIsFollowedBehindAnErrorToo() throws Exception {
        String text = "select database() where 1 = ?";
        try (Connection c = connect()) {
            org.junit.jupiter.api.Assumptions.assumeTrue(c.getMetaData()
                    .getDatabaseProductVersion().contains("MariaDB"),
                    "MySQL refuses USE in a prepared statement");
            try (Statement s = c.createStatement()) {
                s.execute("create or replace procedure moves_and_fails(n int) begin if n > 0 then "
                        + "execute immediate 'use information_schema'; "
                        + "signal sqlstate '45000'; end if; end");
            }
            for (String how : new String[] {"text", "prepared", "batch", "block"}) {
                try (PreparedStatement kept = c.prepareStatement(text)) {
                    kept.setInt(1, 1);
                    assertEquals(List.of("seclume_test"), texts(kept.executeQuery()));
                    assertThrows(SQLException.class, () -> fail(c, how));
                    assertEquals(List.of("information_schema"), texts(kept.executeQuery()), how);
                }
                SessionReset session = c.unwrap(SessionReset.class);
                assertTrue(session.resetSessionState());
                session.settleReset();
                assertEquals(List.of("seclume_test"), all(c, "select database()"),
                        "after the reset behind a " + how + " that failed");
            }
            // One that says what it does has not been anywhere: its plan stays.
            try (PreparedStatement kept = c.prepareStatement(text)) {
                kept.setInt(1, 1);
                texts(kept.executeQuery());
                assertThrows(SQLException.class, () -> all(c, "select no_such_column"));
                long before = c.unwrap(space.seclume.RoundTrips.class).roundTrips();
                assertEquals(List.of("seclume_test"), texts(kept.executeQuery()));
                assertEquals(1, c.unwrap(space.seclume.RoundTrips.class).roundTrips() - before);
            }
            all(c, "select 1");
            try (Statement s = c.createStatement()) {
                s.execute("drop procedure moves_and_fails");
            }
        }
        // No database to go back to: not lent again.
        try (Connection c = DriverManager.getConnection(url.replace("/seclume_test?", "/?"));
             Statement s = c.createStatement()) {
            assertThrows(SQLException.class, () -> s.execute("begin not atomic "
                    + "execute immediate 'use information_schema'; signal sqlstate '45000'; end"));
            assertFalse(c.unwrap(SessionReset.class).resetSessionState());
        }
    }

    private static void fail(Connection c, String how) throws SQLException {
        if (how.equals("text") || how.equals("block")) {
            try (Statement s = c.createStatement()) {
                s.execute(how.equals("text") ? "call moves_and_fails(1)" : "begin not atomic "
                        + "execute immediate 'use information_schema'; "
                        + "signal sqlstate '45000'; end");
            }
            return;
        }
        try (PreparedStatement p = c.prepareStatement("call seclume_test.moves_and_fails(?)")) {
            if (how.equals("prepared")) {
                p.setInt(1, 1);
                p.execute();
            }
            for (int i = 0; i < 700; i++) {              // more than go out together
                p.setInt(1, i == 3 ? 1 : 0);
                p.addBatch();
            }
            try {
                p.executeBatch();
            } catch (java.sql.BatchUpdateException e) {
                assertEquals("45000", e.getSQLState());
                int[] counts = e.getUpdateCounts();
                assertEquals(1, java.util.Arrays.stream(counts)
                        .filter(n -> n == Statement.EXECUTE_FAILED).count());
                throw e;
            }
        }
    }

    /**
     * A procedure of another database runs there and comes back. What it says while its results
     * arrive was taken for a change: the plans went at every call, and behind a login without a
     * database the pool closed the connection.
     */
    @Test
    void aProcedureOfAnotherDatabaseComesBack() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            org.junit.jupiter.api.Assumptions.assumeTrue(c.getMetaData()
                    .getDatabaseProductVersion().contains("MariaDB"), "MySQL says nothing here");
            try {
                s.execute("create or replace procedure seclume_spring.reads() begin "
                        + "select 'one'; select 'two'; end");
            } catch (SQLException denied) {
                org.junit.jupiter.api.Assumptions.abort("no other database here: " + denied);
            }
            try (PreparedStatement kept = c.prepareStatement("select database() where 1 = ?")) {
                kept.setInt(1, 1);
                texts(kept.executeQuery());
                s.execute("call seclume_spring.reads()");
                long before = c.unwrap(space.seclume.RoundTrips.class).roundTrips();
                assertEquals(List.of("seclume_test"), texts(kept.executeQuery()));
                assertEquals(1, c.unwrap(space.seclume.RoundTrips.class).roundTrips() - before,
                        "prepared again");
            }
            try (Connection none = DriverManager.getConnection(
                    url.replace("/seclume_test?", "/?")); Statement t = none.createStatement()) {
                t.execute("call seclume_spring.reads()");
                assertTrue(none.unwrap(SessionReset.class).resetSessionState(), "closed by the pool");
                none.unwrap(SessionReset.class).settleReset();
            } finally {
                s.execute("drop procedure seclume_spring.reads");
            }
        }
    }

    /**
     * MariaDB lets dynamic SQL choose the database. No text says so: the plans at hand went on
     * reading the tables of the one before, and after the reset the next borrower was where
     * the last one had gone.
     */
    @Test
    void theDatabaseIsFollowedWhereNoTextSaysIt() throws Exception {
        String text = "select database() where 1 = ?";
        try (Connection c = connect()) {
            org.junit.jupiter.api.Assumptions.assumeTrue(c.getMetaData()
                    .getDatabaseProductVersion().contains("MariaDB"),
                    "MySQL refuses USE in a prepared statement");
            try (Statement s = c.createStatement()) {
                s.execute("create or replace procedure moves_away() begin "
                        + "execute immediate 'use information_schema'; end");
                s.execute("create or replace procedure moves_and_reads() begin "
                        + "select 'rows'; execute immediate 'use information_schema'; "
                        + "select 'more'; end");
            }
            for (String moves : new String[] {"execute immediate 'use information_schema'",
                "call moves_away()", "call moves_and_reads()",
                "begin not atomic execute immediate 'use information_schema'; end"}) {
                for (boolean prepared : new boolean[] {false, true}) {
                    if (prepared && !moves.startsWith("call")) {
                        continue;                        // refused in a prepared statement
                    }
                    try (PreparedStatement kept = c.prepareStatement(text)) {
                        kept.setInt(1, 1);
                        assertEquals(List.of("seclume_test"), texts(kept.executeQuery()));
                        if (prepared) {
                            try (PreparedStatement p = c.prepareStatement(moves)) {
                                p.execute();
                            }
                        } else {
                            try (Statement s = c.createStatement()) {
                                s.execute(moves);
                            }
                        }
                        assertEquals(List.of("information_schema"), texts(kept.executeQuery()),
                                moves);
                        assertEquals("information_schema", c.getCatalog());
                    }
                    SessionReset session = c.unwrap(SessionReset.class);
                    assertTrue(session.resetSessionState());
                    session.settleReset();
                    assertEquals(List.of("seclume_test"), all(c, "select database()"),
                            "after the reset behind " + moves);
                }
            }
            // It goes along with a hand-over, on whose other end the reset is.
            try (Statement s = c.createStatement()) {
                s.execute("call moves_away()");
            }
            try (Connection taken = handedOver(c)) {
                assertEquals(List.of("information_schema"), all(taken, "select database()"));
                SessionReset session = taken.unwrap(SessionReset.class);
                assertTrue(session.resetSessionState());
                session.settleReset();
                assertEquals(List.of("seclume_test"), all(taken, "select database()"));
                try (Statement s = taken.createStatement()) {
                    s.execute("call moves_away()");
                    s.execute("drop procedure seclume_test.moves_away");
                    s.execute("drop procedure seclume_test.moves_and_reads");
                }
                assertEquals("information_schema", taken.getCatalog());
            }
        }
    }

    /** The end of an OK that says what changed is read to its end and no further. */
    @Test
    void whatElseChangesOfTheSessionIsPassedOver() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            for (String sql : List.of("set session time_zone = '+03:00'", "set names utf8mb4",
                    "set session autocommit = 1", "set session time_zone = default")) {
                s.execute(sql);
                assertEquals(List.of("7"), all(c, "select 7"), sql);
            }
            assertEquals("seclume_test", c.getCatalog());
        }
    }

    /**
     * A server that begins its sessions without auto-commit does so after each reset as well.
     * Whoever took the session over did not know: getAutoCommit() said true, and what the
     * pool's borrowers wrote was committed by nobody.
     */
    @Test
    void aServerThatCommitsByHandIsKnownAfterAHandOver() throws Exception {
        try (Connection c = DriverManager.getConnection(
                url + "&sessionVariables=autocommit=0")) {
            java.lang.reflect.Field byHand = MyConnection.class.getDeclaredField(
                    "serverCommitsByHand");
            byHand.setAccessible(true);
            assertEquals(true, byHand.get(c), "the setting stands for the server's own");
            assertEquals(List.of("1"), all(c, "select @@autocommit"));
            try (Connection taken = handedOver(c)) {
                assertEquals(true, byHand.get(taken));
                SessionReset session = taken.unwrap(SessionReset.class);
                assertTrue(session.resetSessionState());
                session.settleReset();
                assertTrue(taken.getAutoCommit());
                assertEquals(List.of("1"), all(taken, "select @@autocommit"));
            }
        }
    }

    @Test
    void anyNameOfADatabaseCanBeChosen() throws Exception {
        try (Connection c = connect()) {
            SQLException none = assertThrows(SQLException.class, () -> c.setCatalog("no-such `db"));
            assertTrue(none.getErrorCode() == 1049 || none.getErrorCode() == 1044, none.toString());
            assertThrows(SQLException.class, () -> c.setCatalog(""));
            assertThrows(SQLException.class, () -> c.setCatalog(null));
            assertThrows(SQLException.class, () -> c.setCatalog("a\0b"));
        }
    }

    // ---- the transaction, and a session handed over in it ---------------------

    private static Connection handedOver(Connection from) throws SQLException {
        var facts = from.unwrap(MyConnection.class).facts();
        MySession.Detached session = from.unwrap(MySession.class).detach();
        return MyConnection.resume(MySession.resume(session.stream(), session.capabilities(),
                session.connectionId(), session.tls(), session.plans(), session.answerOwed()),
                facts);
    }

    /** With a setting waiting, commit() took the open transaction for none and sent nothing. */
    @Test
    void aTransactionHandedOverIsStillOne() throws Exception {
        try (Connection watch = connect("drop table if exists seclume_moved",
                "create table seclume_moved (id int primary key)")) {
            Connection c = connect();
            c.setAutoCommit(false);
            insert(c, 1);
            c = handedOver(c);
            c.unwrap(SessionContext.class).setSessionContext("app.tenant", "one");
            c.commit();
            assertEquals(List.of("1"), all(watch, "select id from seclume_moved"));
            insert(c, 2);
            c = handedOver(c);
            c.setReadOnly(true);
            c.rollback();
            c.setReadOnly(false);
            insert(c, 3);
            c = handedOver(c);
            c.setAutoCommit(true);
            assertEquals(List.of("1", "3"),
                    all(watch, "select id from seclume_moved order by id"));
            c = handedOver(c);
            insert(c, 4);
            assertEquals(List.of("4"), all(watch, "select id from seclume_moved where id = 4"));
            c.close();
        } finally {
            connect("drop table if exists seclume_moved").close();
        }
    }

    private static void insert(Connection connection, int id) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("insert into seclume_moved values (" + id + ")");
        }
    }

    @Test
    void whatIsConfiguredAndKnownGoesAlong() throws Exception {
        try (Connection first = DriverManager.getConnection(url
                + "&maxResultRows=2&tinyInt1isBit=false")) {
            first.setNetworkTimeout(Runnable::run, 30_000);
            first.setCatalog("information_schema");
            String version = first.getMetaData().getDatabaseProductVersion();
            Connection c = handedOver(first);
            assertEquals(30_000, c.getNetworkTimeout());
            assertEquals(version, c.getMetaData().getDatabaseProductVersion());
            assertEquals("54001", assertThrows(SQLException.class, () -> all(c,
                    "select 1 union select 2 union select 3")).getSQLState());
            SessionReset session = c.unwrap(SessionReset.class);
            assertTrue(session.resetSessionState());
            session.settleReset();
            assertEquals(List.of("seclume_test"), all(c, "select database()"));
            c.close();
        }
    }

    /** An error says nothing of the transaction it began: its lock stayed for good. */
    @Test
    void autoCommitEndsATransactionThatAFailedStatementBegan() throws Exception {
        try (Connection c = connect("drop table if exists seclume_locked",
                "create table seclume_locked (id int primary key, v int)",
                "insert into seclume_locked values (1, 0)");
             Connection other = connect("set innodb_lock_wait_timeout = 2")) {
            c.setAutoCommit(false);
            try (Statement s = c.createStatement(); Statement o = other.createStatement()) {
                assertThrows(SQLException.class,
                        () -> s.execute("insert into seclume_locked values (1, 1)"));
                c.setAutoCommit(true);
                assertEquals(1, o.executeUpdate("update seclume_locked set v = 2 where id = 1"));
            }
        } finally {
            connect("drop table if exists seclume_locked").close();
        }
    }

    // ---- keys, calls and texts ----------------------------------------------

    @Test
    void anInsertOfSeveralRowsHasSeveralKeys() throws Exception {
        try (Connection c = connect("create temporary table keyed (id int auto_increment primary "
                + "key, v int unique)"); Statement s = c.createStatement()) {
            assertEquals(3, s.executeUpdate("insert into keyed (v) values (5), (6), (7)",
                    Statement.RETURN_GENERATED_KEYS));
            assertEquals(List.of("1", "2", "3"), texts(s.getGeneratedKeys()));
            assertEquals(List.of("1", "2", "3"), texts(s.getGeneratedKeys()), "asked again");
            try (PreparedStatement p = c.prepareStatement("insert into keyed (v) values (?), (?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                p.setInt(1, 8);
                p.setInt(2, 9);
                assertEquals(2, p.executeUpdate());
                assertEquals(List.of("4", "5"), texts(p.getGeneratedKeys()));
            }
            // Ids of its own: the answer names one of them, and it is not the first of a series.
            s.executeUpdate("insert into keyed (id, v) values (100, 10), (200, 11)");
            assertEquals(1, texts(s.getGeneratedKeys()).size());
            s.execute("set @@auto_increment_increment = 5");
            s.executeUpdate("insert into keyed (v) values (12), (13)");
            List<String> apart = texts(s.getGeneratedKeys());
            assertEquals(all(c, "select id from keyed where v in (12, 13) order by id"), apart);
            s.execute("set @@auto_increment_increment = 1");
            // Some were there: which of the others is which nobody says.
            s.executeUpdate("insert ignore into keyed (v) values (12), (14), (15)");
            assertEquals(1, texts(s.getGeneratedKeys()).size());
        }
    }

    @Test
    void aCallsOutputsAreWhatTheyWereRegisteredAs() throws Exception {
        try (Connection c = connect("drop procedure if exists seclume_typed",
                "create procedure seclume_typed(in n int, inout s varchar(20), out d date, "
                        + "out t datetime, out b bit, out m decimal(6,2)) begin "
                        + "set s = concat(coalesce(s, 'none'), n), d = '2024-01-02', "
                        + "t = '2024-01-02 03:04:05', b = 1, m = 12.50; end")) {
            try (CallableStatement call = c.prepareCall("{call seclume_typed(?, ?, ?, ?, ?, ?)}")) {
                int[] types = {Types.VARCHAR, Types.DATE, Types.TIMESTAMP, Types.BIT, Types.DECIMAL};
                for (int i = 0; i < types.length; i++) {
                    call.registerOutParameter(i + 2, types[i]);
                }
                call.setInt(1, 7);
                call.setString(2, "a");
                call.execute();
                assertEquals("a7", call.getObject(2));
                assertEquals(Date.valueOf("2024-01-02"), call.getObject(3));
                assertEquals(Timestamp.valueOf("2024-01-02 03:04:05"), call.getObject(4));
                assertEquals(true, call.getObject(5));
                assertEquals(new java.math.BigDecimal("12.50"), call.getObject(6));
                call.clearParameters();
                call.setInt(1, 8);
                call.execute();
                assertEquals("none8", call.getString(2), "and not the output of the call before");
            } finally {
                try (Statement s = c.createStatement()) {
                    s.execute("drop procedure seclume_typed");
                }
            }
        }
    }

    @Test
    void aCallSaysHowManyRowsItChanged() throws Exception {
        try (Connection c = connect("drop procedure if exists seclume_counted",
                "create procedure seclume_counted() update seclume_counted_t set v = v + 1",
                "create temporary table seclume_counted_t (v int)",
                "insert into seclume_counted_t values (1), (2), (3)");
             CallableStatement call = c.prepareCall("{call seclume_counted()}")) {
            assertEquals(3, call.executeUpdate());
            assertFalse(call.execute());
            assertEquals(3, call.getUpdateCount());
            try (Statement s = c.createStatement()) {
                s.execute("drop procedure seclume_counted");
            }
        }
    }

    /** The server refuses to prepare these (1295) and runs them as they are. */
    @Test
    void whatCannotBePreparedRunsAsAText() throws Exception {
        try (Connection c = connect("create temporary table plain (v int)")) {
            for (String sql : new String[] {"use information_schema", "use seclume_test",
                "start transaction", "savepoint a", "rollback to savepoint a", "commit"}) {
                try (PreparedStatement p = c.prepareStatement(sql)) {
                    assertFalse(p.execute(), sql);
                }
            }
            try (PreparedStatement p = c.prepareStatement("use ?")) {
                p.setString(1, "seclume_test");
                assertThrows(SQLException.class, p::execute);
            }
        }
    }

    /** The time limit held for a single statement only. */
    @Test
    void aBatchAndACallHaveTheirTimeLimit() throws Exception {
        try (Connection c = connect("drop procedure if exists seclume_slow",
                "create procedure seclume_slow() begin do sleep(20); end")) {
            try (CallableStatement call = c.prepareCall("{call seclume_slow()}")) {
                call.setQueryTimeout(1);
                assertThrows(java.sql.SQLTimeoutException.class, call::execute);
            }
            try (Statement s = c.createStatement()) {
                s.execute("drop procedure seclume_slow");
            }
        }
        try (Connection c = connect("create temporary table waits (v int)");
             PreparedStatement p = c.prepareStatement("insert into waits select sleep(?)")) {
            p.setQueryTimeout(1);
            for (int i = 0; i < 2; i++) {
                p.setInt(1, 20);
                p.addBatch();
            }
            long before = System.nanoTime();
            assertThrows(SQLException.class, p::executeBatch);
            assertTrue(System.nanoTime() - before < 15_000_000_000L);
        }
    }

    /** A value of 16 MB comes in several packets; one of just that size ends with an empty one. */
    @Test
    void aValueLongerThanAPacketIsRead() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement();
             ResultSet limit = s.executeQuery("select @@max_allowed_packet")) {
            assertTrue(limit.next());
            org.junit.jupiter.api.Assumptions.assumeTrue(limit.getLong(1) >= 40 << 20);
            for (int length : new int[] {0xffffff - 5, 0xffffff - 4, 0xffffff - 3, 20_000_000,
                2 * 0xffffff - 4, 35_000_000}) {
                try (PreparedStatement p = c.prepareStatement("select repeat('x', ?), 'end'")) {
                    p.setInt(1, length);
                    try (ResultSet rows = p.executeQuery()) {
                        assertTrue(rows.next());
                        byte[] value = rows.getBytes(1);
                        assertEquals(length, value.length);
                        for (int i = 0; i < length; i += 4096) {
                            assertEquals('x', value[i]);
                        }
                        assertEquals('x', value[length - 1]);
                        assertEquals("end", rows.getString(2));
                        assertFalse(rows.next());
                    }
                }
                assertEquals(List.of("7"), all(c, "select 7"));
            }
        }
    }

    @Test
    void theCountsOfABatchAreKept() throws Exception {
        try (Connection c = connect("create temporary table counted (v int)");
             PreparedStatement p = c.prepareStatement("insert into counted values (?)")) {
            p.setQueryTimeout(30);
            for (int i = 0; i < 3; i++) {
                p.setInt(1, i);
                p.addBatch();
            }
            assertArrayEquals(new int[] {1, 1, 1}, p.executeBatch());
        }
    }

    /** A pool's tenant chosen at each borrow is often the one before: its plans stay. */
    @Test
    void thePlansStayInTheSameDatabase() throws Exception {
        try (Connection c = connect(); Statement s = c.createStatement()) {
            String home = c.getCatalog();
            String query = "select database(), 1";
            for (String[] step : new String[][] {{home, "1"}, {home, "0"}, {home, "0"},
                {"information_schema", "1"}, {"information_schema", "0"}, {home, "1"},
                {home, "0"}}) {
                c.setCatalog(step[0]);
                long before = prepared(s);
                try (PreparedStatement p = c.prepareStatement(query)) {
                    try (ResultSet rows = p.executeQuery()) {
                        assertTrue(rows.next());
                        assertEquals(step[0], rows.getString(1));
                    }
                }
                assertEquals(Long.parseLong(step[1]), prepared(s) - before, step[0]);
            }
            // As text it is not read: the plans are prepared again, and chosen again they stay.
            s.execute("use information_schema");
            c.setCatalog(home);
            long before = prepared(s);
            try (PreparedStatement p = c.prepareStatement(query)) {
                try (ResultSet rows = p.executeQuery()) {
                    assertTrue(rows.next());
                    assertEquals(home, rows.getString(1));
                }
            }
            assertEquals(1, prepared(s) - before);
        }
    }

    private static long prepared(Statement statement) throws SQLException {
        try (ResultSet status = statement.executeQuery(
                "show session status like 'Com_stmt_prepare'")) {
            assertTrue(status.next());
            return Long.parseLong(status.getString(2));
        }
    }

    /** The word "select" in a value makes no insert from a query of it. */
    @Test
    void theKeysOfRowsWhoseTextSaysSelect() throws Exception {
        for (String none : new String[] {"insert into t values ('select')", "insert into `table` "
                + "values (1)", "insert into t values (\"a \\\" select\", 'it''s a table')",
            "/* select */ insert into t values (selected, tables)", "insert into t values ('open",
            "/* open"}) {
            org.junit.jupiter.api.Assertions.assertFalse(MyStatement.reads(none), none);
        }
        for (String one : new String[] {"insert into t select 1", "insert into t TABLE u",
            "insert into t values ('a') , ((select 1))", "insert into t(a)select 1",
            "/* a */insert into t /* b */ select 1"}) {
            assertTrue(MyStatement.reads(one), one);
        }
        try (Connection c = connect(); Statement s = c.createStatement()) {
            s.execute("create temporary table keyed (id int auto_increment primary key, "
                    + "v varchar(40))");
            s.executeUpdate("insert into keyed (v) values ('please select one'), ('b'), ('c')",
                    Statement.RETURN_GENERATED_KEYS);
            assertEquals(List.of("1", "2", "3"), texts(s.getGeneratedKeys()));
        }
    }
}
