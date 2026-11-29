package space.seclume.diff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.TestHosts;

/**
 * {@code DBMS_SQL.RETURN_RESULT}, seclume against ojdbc.
 *
 * <p>Implicit results are a sequence of calls more than a value: what
 * {@code execute} answers, what the update count is before the first cursor
 * and after the last, what {@code getMoreResults} does with the result it
 * leaves under each of its three modes. Each scenario below is played on both
 * drivers and written down as a transcript of every answer, and the two
 * transcripts have to be the same line for line - so a difference shows up as
 * the first call the drivers disagree on, not as a value that came out wrong
 * three calls later.
 */
@Timeout(300)
class OracleImplicitResultsTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);

    /** Unique per run: other builds share the server. */
    private static final String PROCEDURE =
            "diff_ora_impl_" + Long.toString(System.nanoTime() % 1_000_000_000L, 36);

    private static boolean ready;

    @BeforeAll
    static void findTheServer() throws Exception {
        Assumptions.assumeTrue(OracleDifferentialTest.locate() != null,
                "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        OracleDifferentialTest.findTheServer();
        try (Connection connection = OracleDifferentialTest.seclume();
             Statement ddl = connection.createStatement()) {
            ddl.execute("create or replace procedure " + PROCEDURE
                    + "(factor in number, total out number) as\n"
                    + "    c sys_refcursor;\n"
                    + "begin\n"
                    + "    open c for select level * factor as scaled from dual"
                    + " connect by level <= 3;\n"
                    + "    dbms_sql.return_result(c);\n"
                    + "    total := 6 * factor;\n"
                    + "end;");
        }
        ready = true;
    }

    @AfterAll
    static void dropTheProcedure() throws Exception {
        if (!ready) {
            return;
        }
        try (Connection connection = OracleDifferentialTest.seclume();
             Statement ddl = connection.createStatement()) {
            ddl.execute("drop procedure " + PROCEDURE);
        }
    }

    private static final String TWO_AND_AN_EMPTY_ONE = """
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

    private static final String MANY_ROWS = """
            declare
                c sys_refcursor;
            begin
                open c for select level as n, rpad('x', 60, 'x') as pad
                           from dual connect by level <= 2500;
                dbms_sql.return_result(c);
            end;""";

    // ------------------------------------------------------------ scenarios --

    @Test
    void severalResultsAndAnEmptyOneAgree() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                log.add("execute=" + statement.execute(TWO_AND_AN_EMPTY_ONE));
                walk(statement, Statement.CLOSE_CURRENT_RESULT, log);
            }
            return log;
        });
    }

    @Test
    void theNoArgumentFormAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                log.add("execute=" + statement.execute(TWO_AND_AN_EMPTY_ONE));
                for (int i = 0; i < 6; i++) {
                    boolean more = statement.getMoreResults();
                    log.add("more=" + more + " count=" + statement.getUpdateCount());
                    if (more) {
                        log.add(rows(statement.getResultSet()));
                    }
                }
            }
            return log;
        });
    }

    @Test
    void aResultLongerThanOneFetchAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                log.add("execute=" + statement.execute(MANY_ROWS));
                log.add("more=" + statement.getMoreResults());
                try (ResultSet rows = statement.getResultSet()) {
                    long sum = 0;
                    int count = 0;
                    while (rows.next()) {
                        sum += rows.getLong(1);
                        count++;
                        if (rows.getString(2).length() != 60) {
                            log.add("short pad in row " + count);
                        }
                    }
                    log.add("rows=" + count + " sum=" + sum);
                }
                log.add("more=" + statement.getMoreResults());
            }
            return log;
        });
    }

    @Test
    void keepingTheCurrentResultAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                statement.execute(TWO_AND_AN_EMPTY_ONE);
                log.add("more=" + statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
                ResultSet first = statement.getResultSet();
                log.add("first.next=" + first.next() + " n=" + first.getInt(1));
                log.add("more=" + statement.getMoreResults(Statement.KEEP_CURRENT_RESULT));
                ResultSet second = statement.getResultSet();
                log.add("first.closed=" + first.isClosed());
                // The first, read on after the statement moved past it.
                log.add("first.next=" + first.next() + " n=" + first.getInt(1));
                log.add("second.next=" + second.next());
                log.add("more=" + statement.getMoreResults(Statement.CLOSE_ALL_RESULTS));
                log.add("first.closed=" + first.isClosed());
                log.add("second.closed=" + second.isClosed());
                log.add(rows(statement.getResultSet()));
                log.add("more=" + statement.getMoreResults(Statement.CLOSE_ALL_RESULTS)
                        + " count=" + statement.getUpdateCount());
            }
            return log;
        }, java.util.Map.of("second.closed=false", "second.closed=true"));
    }

    @Test
    void closingEarlyAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                statement.execute(TWO_AND_AN_EMPTY_ONE);
                statement.getMoreResults();
                // Closed unread, by the application.
                statement.getResultSet().close();
                log.add("more=" + statement.getMoreResults());
                log.add(rows(statement.getResultSet()));
                // And the statement runs again with results left unread: the
                // new execution starts from its own first result.
                log.add("execute=" + statement.execute(TWO_AND_AN_EMPTY_ONE));
                walk(statement, Statement.CLOSE_CURRENT_RESULT, log);
            }
            // The connection is in step afterwards.
            try (Statement after = connection.createStatement();
                 ResultSet one = after.executeQuery("select 42 from dual")) {
                log.add("after=" + one.next() + " " + one.getInt(1));
            }
            return log;
        });
    }

    @Test
    void aCallWithAnOutParameterAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (CallableStatement call =
                         connection.prepareCall("{call " + PROCEDURE + "(?, ?)}")) {
                call.setInt(1, 5);
                call.registerOutParameter(2, Types.INTEGER);
                log.add("execute=" + call.execute());
                log.add("total=" + call.getInt(2));
                walk(call, Statement.CLOSE_CURRENT_RESULT, log);
                // Twice on the same statement.
                call.setInt(1, 2);
                log.add("execute=" + call.execute());
                log.add("total=" + call.getInt(2));
                walk(call, Statement.CLOSE_CURRENT_RESULT, log);
            }
            return log;
        });
    }

    @Test
    void aPreparedStatementAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    declare
                        c sys_refcursor;
                    begin
                        open c for select ? * 2 as twice from dual;
                        dbms_sql.return_result(c);
                    end;""")) {
                for (int value : new int[] {21, 4}) {
                    statement.setInt(1, value);
                    log.add("execute=" + statement.execute());
                    walk(statement, Statement.CLOSE_CURRENT_RESULT, log);
                }
            }
            return log;
        });
    }

    @Test
    void executeUpdateAgrees() throws Exception {
        agree(connection -> {
            List<String> log = new ArrayList<>();
            try (Statement statement = connection.createStatement()) {
                try {
                    log.add("executeUpdate=" + statement.executeUpdate(TWO_AND_AN_EMPTY_ONE));
                } catch (SQLException refused) {
                    log.add("executeUpdate refused");
                }
                walk(statement, Statement.CLOSE_CURRENT_RESULT, log);
            }
            return log;
        });
    }

    @Test
    void theMetaDataAgrees() throws Exception {
        agree(connection -> List.of(
                "multipleResultSets="
                        + connection.getMetaData().supportsMultipleResultSets(),
                "multipleOpenResults="
                        + connection.getMetaData().supportsMultipleOpenResults()),
                // ojdbc answers false to both and still does both - the
                // scenarios above are the proof. seclume answers what it does.
                java.util.Map.of("multipleResultSets=false", "multipleResultSets=true",
                        "multipleOpenResults=false", "multipleOpenResults=true"));
    }

    // -------------------------------------------------------------- helpers --

    /** getMoreResults until there is nothing, writing down every answer. */
    private static void walk(Statement statement, int mode, List<String> log)
            throws SQLException {
        log.add("count=" + statement.getUpdateCount());
        log.add("rs=" + current(statement));
        for (int i = 0; i < 8; i++) {
            boolean more = statement.getMoreResults(mode);
            log.add("more=" + more + " count=" + statement.getUpdateCount());
            if (!more && statement.getUpdateCount() == -1) {
                return;
            }
            if (more) {
                log.add(rows(statement.getResultSet()));
            }
        }
        log.add("did not end");
    }

    /** What getResultSet answers: a result, none, or a refusal and its code. */
    private static String current(Statement statement) {
        try {
            ResultSet rows = statement.getResultSet();
            return rows == null ? "null" : "a result";
        } catch (SQLException refused) {
            // Refused by both; the codes are each driver's own - ojdbc's is
            // 17283 in 99999, a client-side number of its own catalogue.
            return "refused";
        }
    }

    /** The columns and every row of a result, as one line. */
    private static String rows(ResultSet rows) throws SQLException {
        if (rows == null) {
            return "no result set";
        }
        StringBuilder line = new StringBuilder();
        ResultSetMetaData meta = rows.getMetaData();
        for (int i = 1; i <= meta.getColumnCount(); i++) {
            line.append(i == 1 ? "[" : ",").append(meta.getColumnLabel(i));
        }
        line.append("]");
        while (rows.next()) {
            line.append(" (");
            for (int i = 1; i <= meta.getColumnCount(); i++) {
                line.append(i == 1 ? "" : ",").append(rows.getString(i));
            }
            line.append(")");
        }
        return line.toString();
    }

    @FunctionalInterface
    private interface Scenario {
        List<String> play(Connection connection) throws SQLException;
    }

    private static void agree(Scenario scenario) throws Exception {
        agree(scenario, java.util.Map.of());
    }

    /**
     * @param allowed lines where the two may differ, ojdbc's line to
     *                seclume's, each named on MIGRATING.md under "What your
     *                code may notice". Besides the metadata answers, one in
     *                behaviour:
     *                <p>{@code CLOSE_ALL_RESULTS} leaves the result being
     *                left <b>open</b> in ojdbc and closes only those kept
     *                before. The JDBC javadoc has the mode act on "current
     *                ResultSet objects", and seclume closes the one being
     *                left as well, so "all" means all. Code that reads
     *                a result after moving past it with CLOSE_ALL_RESULTS
     *                works on ojdbc only - see MIGRATING.md.
     */
    private static void agree(Scenario scenario, java.util.Map<String, String> allowed)
            throws Exception {
        List<String> theirs;
        try (Connection vendor = OracleDifferentialTest.vendor()) {
            theirs = scenario.play(vendor);
        }
        List<String> mine;
        try (Connection seclume = OracleDifferentialTest.seclume()) {
            mine = scenario.play(seclume);
        }
        List<String> expected = new ArrayList<>(theirs.size());
        for (String line : theirs) {
            expected.add(allowed.getOrDefault(line, line));
        }
        // An allowance nobody needs any more is a difference that went away:
        // it goes, here and from MIGRATING.md.
        for (String line : allowed.keySet()) {
            assertTrue(theirs.contains(line),
                    () -> "ojdbc no longer answers \"" + line + "\" - take the allowance out");
        }
        assertEquals(String.join("\n", expected), String.join("\n", mine),
                "seclume and ojdbc disagree on implicit results");
    }
}
