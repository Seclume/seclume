package space.seclume.oracle.jdbc;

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
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.oracle.OracleSession;

/**
 * PL/SQL that hands cursors to {@code DBMS_SQL.RETURN_RESULT} - Oracle's
 * implicit results, from 12c on.
 *
 * <p>The server sends them in a message of their own, type 27, inside the
 * answer to the block: a count, then per cursor its description and its
 * number - the shape a {@code REF CURSOR} bind carries, without the rows. It
 * does so unasked: nothing in what this driver announces at login mentions
 * them, and a 23ai server sent them all the same. Until this was read the
 * walk stopped at that message, which threw away the cursors and also the
 * status behind them - so the block looked like it had done nothing, and
 * each run left its cursors open on the server.
 *
 * <p>How they are handed out is ojdbc's shape, held to it by
 * {@code OracleImplicitResultsTest} in seclume-diff: the block's own outcome
 * first, with no update count, then each cursor in turn through
 * {@code getMoreResults}.
 */
class LocalImplicitResultsTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String USER =
            System.getProperty("seclume.oracle.user", "seclume_test");
    private static final String SERVICE =
            System.getProperty("seclume.oracle.service", "FREEPDB1");

    /** Unique per run: other builds use the same server at the same time. */
    private static final String SUFFIX =
            Long.toString(System.nanoTime() % 1_000_000_000L, 36);
    private static final String WITH_OUTPUTS = "zl_impl_out_" + SUFFIX;
    private static final String WITH_CURSOR_OUT = "zl_impl_cur_" + SUFFIX;
    private static final String TABLE = "zl_impl_t_" + SUFFIX;

    private static String url;

    private static final String THREE = """
            declare
                a sys_refcursor;
                b sys_refcursor;
                c sys_refcursor;
            begin
                open a for select 1 as n, 'alpha' as t from dual
                           union all select 2, 'beta' from dual order by 1;
                dbms_sql.return_result(a);
                open b for select 7 as k from dual where 1 = 0;
                dbms_sql.return_result(b);
                open c for select 'last' as w from dual;
                dbms_sql.return_result(c);
            end;""";

    @BeforeAll
    static void findTheServerAndCreateTheProcedures() throws Exception {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/" + SERVICE
                + "?tls=off&user=" + USER + "&provider=file&path="
                + password.toString().replace('\\', '/');
        try (Connection connection = connect();
             Statement ddl = connection.createStatement()) {
            ddl.execute("create or replace procedure " + WITH_OUTPUTS
                    + "(factor in number, total out number, label out varchar2) as\n"
                    + "    c sys_refcursor;\n"
                    + "    d sys_refcursor;\n"
                    + "begin\n"
                    + "    open c for select level * factor as scaled from dual"
                    + " connect by level <= 3;\n"
                    + "    dbms_sql.return_result(c);\n"
                    + "    open d for select 'second' as which from dual;\n"
                    + "    dbms_sql.return_result(d);\n"
                    + "    total := 6 * factor;\n"
                    + "    label := 'done';\n"
                    + "end;");
            // An OUT cursor and an implicit result in the same call: two
            // different ways back for a cursor, in the same answer.
            ddl.execute("create or replace procedure " + WITH_CURSOR_OUT
                    + "(result out sys_refcursor) as\n"
                    + "    c sys_refcursor;\n"
                    + "begin\n"
                    + "    open result for select 'bound' as how from dual;\n"
                    + "    open c for select 'returned' as how from dual;\n"
                    + "    dbms_sql.return_result(c);\n"
                    + "end;");
            ddl.execute("create table " + TABLE + " (n number)");
        }
    }

    @AfterAll
    static void dropThem() throws Exception {
        if (url == null) {
            return;
        }
        try (Connection connection = connect();
             Statement ddl = connection.createStatement()) {
            for (String drop : List.of("drop procedure " + WITH_OUTPUTS,
                    "drop procedure " + WITH_CURSOR_OUT, "drop table " + TABLE + " purge")) {
                try {
                    ddl.execute(drop);
                } catch (SQLException gone) {
                    // Never created.
                }
            }
        }
    }

    private static Connection connect() throws SQLException {
        return DriverManager.getConnection(url);
    }

    /** Every row of the current result, columns joined by '|'. */
    private static List<String> rows(ResultSet rows) throws SQLException {
        List<String> out = new ArrayList<>();
        int columns = rows.getMetaData().getColumnCount();
        while (rows.next()) {
            StringBuilder line = new StringBuilder();
            for (int i = 1; i <= columns; i++) {
                line.append(i == 1 ? "" : "|").append(rows.getString(i));
            }
            out.add(line.toString());
        }
        return out;
    }

    @Test
    void oneReturnedCursor() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            assertTrue(statement.execute("""
                    declare
                        c sys_refcursor;
                    begin
                        open c for select 42 as answer from dual;
                        dbms_sql.return_result(c);
                    end;"""));
            assertEquals(-1, statement.getUpdateCount());
            assertTrue(statement.getMoreResults());
            ResultSet rows = statement.getResultSet();
            assertEquals("ANSWER", rows.getMetaData().getColumnLabel(1));
            assertEquals(List.of("42"), rows(rows));
            assertFalse(statement.getMoreResults());
            assertEquals(-1, statement.getUpdateCount());
            assertNull(statement.getResultSet());
        }
    }

    /** Several, one of them over nothing - which is still a result, with columns. */
    @Test
    void severalInTheirOrderAndAnEmptyOne() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute(THREE);
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1|alpha", "2|beta"), rows(statement.getResultSet()));
            assertTrue(statement.getMoreResults());
            ResultSet empty = statement.getResultSet();
            assertEquals("K", empty.getMetaData().getColumnLabel(1));
            assertEquals(List.of(), rows(empty));
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("last"), rows(statement.getResultSet()));
            assertFalse(statement.getMoreResults());
        }
    }

    /**
     * Before the first getMoreResults the first result is not current - as
     * with ojdbc, where Oracle's documented loop is
     * {@code while (getMoreResults())}. Handing it out here would make that
     * loop skip it.
     */
    @Test
    void theFirstResultIsReachedWithGetMoreResults() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute(THREE);
            SQLException refused = assertThrows(SQLException.class, statement::getResultSet);
            assertTrue(refused.getMessage().contains("getMoreResults"), refused.getMessage());
            List<String> firsts = new ArrayList<>();
            while (statement.getMoreResults()) {
                List<String> rows = rows(statement.getResultSet());
                firsts.add(rows.isEmpty() ? "-" : rows.get(0));
            }
            assertEquals(List.of("1|alpha", "-", "last"), firsts);
        }
    }

    /** Output parameters and implicit results of the same call, both intact. */
    @Test
    void aCallWithOutputsAndReturnedCursors() throws Exception {
        try (Connection connection = connect();
             CallableStatement call =
                     connection.prepareCall("{call " + WITH_OUTPUTS + "(?, ?, ?)}")) {
            for (int factor : new int[] {5, 2}) {
                call.setInt(1, factor);
                call.registerOutParameter(2, Types.INTEGER);
                call.registerOutParameter(3, Types.VARCHAR);
                assertFalse(call.execute(), "a call answers false, as ojdbc's does");
                assertEquals(6 * factor, call.getInt(2));
                assertEquals("done", call.getString(3));
                assertTrue(call.getMoreResults());
                assertEquals(List.of(Integer.toString(factor), Integer.toString(2 * factor),
                        Integer.toString(3 * factor)), rows(call.getResultSet()));
                assertTrue(call.getMoreResults());
                assertEquals(List.of("second"), rows(call.getResultSet()));
                assertFalse(call.getMoreResults());
            }
        }
    }

    /** A REF CURSOR output and a returned cursor: each lands where it belongs. */
    @Test
    void aCursorOutputAndAReturnedCursor() throws Exception {
        try (Connection connection = connect();
             CallableStatement call = connection.prepareCall("{call " + WITH_CURSOR_OUT + "(?)}")) {
            call.registerOutParameter(1, Types.REF_CURSOR);
            call.execute();
            assertEquals(List.of("bound"), rows((ResultSet) call.getObject(1)));
            assertTrue(call.getMoreResults());
            assertEquals(List.of("returned"), rows(call.getResultSet()));
            assertFalse(call.getMoreResults());
        }
    }

    /** With binds, through a PreparedStatement, run twice. */
    @Test
    void aPreparedBlock() throws Exception {
        try (Connection connection = connect();
             PreparedStatement statement = connection.prepareStatement("""
                     declare
                         c sys_refcursor;
                     begin
                         open c for select ? * 2 as twice from dual;
                         dbms_sql.return_result(c);
                     end;""")) {
            for (int value : new int[] {21, 4}) {
                statement.setInt(1, value);
                assertFalse(statement.execute(), "as ojdbc's PreparedStatement answers");
                assertTrue(statement.getMoreResults());
                assertEquals(List.of(Integer.toString(value * 2)),
                        rows(statement.getResultSet()));
                assertFalse(statement.getMoreResults());
            }
        }
    }

    /** More rows than one fetch brings: the loop is proven, not assumed. */
    @Test
    void aResultLongerThanOneFetch() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute("""
                    declare
                        c sys_refcursor;
                    begin
                        open c for select level as n, rpad('x', 60, 'x') as pad
                                   from dual connect by level <= 2500;
                        dbms_sql.return_result(c);
                    end;""");
            assertTrue(statement.getMoreResults());
            ResultSet rows = statement.getResultSet();
            int seen = 0;
            while (rows.next()) {
                seen++;
                assertEquals(seen, rows.getInt(1));
                assertEquals(60, rows.getString(2).length());
            }
            assertEquals(2500, seen);
        }
    }

    /**
     * Closed unread, passed over unread, and run again with results left:
     * none of it disturbs the next result or the connection.
     */
    @Test
    void closingEarly() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute(THREE);
            assertTrue(statement.getMoreResults());
            ResultSet first = statement.getResultSet();
            first.close();
            assertTrue(statement.getMoreResults());
            assertTrue(first.isClosed());
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("last"), rows(statement.getResultSet()));

            // Again, leaving all three unread.
            statement.execute(THREE);
            statement.execute(THREE);
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1|alpha", "2|beta"), rows(statement.getResultSet()));

            try (Statement other = connection.createStatement();
                 ResultSet one = other.executeQuery("select 7 from dual")) {
                assertTrue(one.next());
                assertEquals(7, one.getInt(1));
            }
        }
        // And a statement closed with its results unread.
        try (Connection connection = connect()) {
            Statement statement = connection.createStatement();
            statement.execute(THREE);
            statement.getMoreResults();
            ResultSet open = statement.getResultSet();
            statement.close();
            assertTrue(open.isClosed());
        }
    }

    @Test
    void keepCurrentAndCloseAll() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.execute(THREE);
            assertTrue(statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
            ResultSet first = statement.getResultSet();
            assertTrue(first.next());
            assertTrue(statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
            ResultSet second = statement.getResultSet();
            // The first is still open, and reads on where it was.
            assertFalse(first.isClosed());
            assertTrue(first.next());
            assertEquals(2, first.getInt(1));
            assertFalse(second.next());

            assertTrue(statement.getMoreResults(Statement.CLOSE_ALL_RESULTS));
            assertTrue(first.isClosed());
            assertTrue(second.isClosed(), "CLOSE_ALL_RESULTS closes the one being left too");
            assertEquals(List.of("last"), rows(statement.getResultSet()));

            // CLOSE_CURRENT_RESULT closes the one being left.
            statement.execute(THREE);
            statement.getMoreResults();
            ResultSet left = statement.getResultSet();
            statement.getMoreResults(Statement.CLOSE_CURRENT_RESULT);
            assertTrue(left.isClosed());

            assertThrows(SQLException.class, () -> statement.getMoreResults(42));
        }
    }

    /** setMaxRows bounds each returned result, as it bounds a query. */
    @Test
    void maxRowsCountsPerResult() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.setMaxRows(2);
            statement.execute("""
                    declare
                        c sys_refcursor;
                        d sys_refcursor;
                    begin
                        open c for select level from dual connect by level <= 5;
                        dbms_sql.return_result(c);
                        open d for select level from dual connect by level <= 3;
                        dbms_sql.return_result(d);
                    end;""");
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1", "2"), rows(statement.getResultSet()));
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1", "2"), rows(statement.getResultSet()));
            assertFalse(statement.getMoreResults());
        }
    }

    /**
     * Each returned cursor goes back to the server once it is read. Left
     * open, a few hundred runs exhaust {@code open_cursors} and the
     * connection ends in ORA-01000 - which is what this loop would reach.
     */
    @Test
    void theCursorsGoBackToTheServer() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            for (int run = 0; run < 400; run++) {
                statement.execute(THREE);
            }
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1|alpha", "2|beta"), rows(statement.getResultSet()));
        }
    }

    /** A block that fails after returning a cursor fails, and the connection goes on. */
    @Test
    void aBlockThatFailsAfterReturning() throws Exception {
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            SQLException failed = assertThrows(SQLException.class, () -> statement.execute("""
                    declare
                        c sys_refcursor;
                    begin
                        open c for select 1 from dual;
                        dbms_sql.return_result(c);
                        raise_application_error(-20042, 'after the result');
                    end;"""));
            assertEquals(20042, failed.getErrorCode(), failed.getMessage());
            assertFalse(statement.getMoreResults());
            statement.execute(THREE);
            assertTrue(statement.getMoreResults());
            assertEquals(List.of("1|alpha", "2|beta"), rows(statement.getResultSet()));
        }
    }

    /**
     * The session moves in the middle of a transaction with results in
     * hand: what was read stays readable, the transaction stays open on the
     * other side, and the returned cursors do not stand in the way of the
     * hand-over - they went back to the server with the release.
     */
    @Test
    void theSessionMovesWithResultsInHand() throws Exception {
        Connection connection = connect();
        connection.setAutoCommit(false);
        Statement statement = connection.createStatement();
        statement.executeUpdate("insert into " + TABLE + " values (1)");
        statement.execute(THREE);
        assertTrue(statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
        ResultSet first = statement.getResultSet();
        assertTrue(statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
        assertTrue(statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
        ResultSet third = statement.getResultSet();

        ConnectionFacts facts = connection.unwrap(OraConnection.class).facts();
        OracleSession session = connection.unwrap(OracleSession.class);
        session.releaseCursors();
        OracleSession.Detached detached = session.detach();
        try (Connection resumed = OraConnection.resume(OracleSession.resume(detached.stream(),
                detached.protocolVersion(), detached.sequence(), detached.inTransaction(),
                detached.tls(), detached.ttcFieldVersion()), facts)) {
            assertEquals(List.of("1|alpha", "2|beta"), rows(first));
            assertEquals(List.of("last"), rows(third));
            try (Statement after = resumed.createStatement()) {
                ResultSet count = after.executeQuery("select count(*) from " + TABLE);
                assertTrue(count.next());
                assertEquals(1, count.getInt(1), "the transaction did not travel");
                after.execute(THREE);
                assertTrue(after.getMoreResults());
                assertNotNull(after.getResultSet());
            }
            resumed.rollback();
        }
    }
}
