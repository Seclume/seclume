package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.sqlserver.tds.Tds;

/**
 * {@link ResultOrder} on token sequences written out by hand, the way SQL
 * Server sends them - without a server, so that each rule has a case of its
 * own. What the server really sends is {@code SqlServerResultSequenceTest}'s,
 * against mssql-jdbc.
 */
class ResultOrderTest {

    private static final int MORE = 0x01;
    private static final int COUNT = 0x10;
    private static final int ERROR = 0x02;
    private static final int SELECT = 0xc1;
    private static final int INSERT = 0xc3;
    private static final int UPDATE = 0xc5;
    private static final int CREATE_TABLE = 0xc6;
    private static final int SET = 0xb9;
    private static final int EXECUTE = 0xe0;

    /** A token: DONE kind, status, command, rows; or "R" for a result's columns. */
    private record T(int token, int status, int command, long rows) {
    }

    private static final T ROWS = new T(0, 0, 0, 0);

    private static T done(int status, int command, long rows) {
        return new T(Tds.TOKEN_DONE, status, command, rows);
    }

    private static T inProc(int status, int command, long rows) {
        return new T(Tds.TOKEN_DONE_IN_PROC, status, command, rows);
    }

    private static T proc(int status) {
        return new T(Tds.TOKEN_DONE_PROC, status, EXECUTE, 0);
    }

    private static List<String> walk(ResultOrder order, T... tokens) {
        List<String> out = new ArrayList<>();
        for (T t : tokens) {
            long count = t == ROWS ? order.columns()
                    : order.done(t.token(), t.status(), t.command(), t.rows());
            if (count != ResultOrder.NOTHING) {
                out.add(count == ResultOrder.FAILED ? "failed" : String.valueOf(count));
            }
            if (t == ROWS) {
                out.add("rows");
            }
        }
        long last = order.end();
        if (last != ResultOrder.NOTHING) {
            out.add(String.valueOf(last));
        }
        return out;
    }

    private static ResultOrder statement(ResultOrder.Method method) {
        return new ResultOrder(method, false, true, false);
    }

    @Test
    void aBatchIsCountRowsCountRows() {
        assertEquals(List.of("2", "rows", "2", "rows"), walk(statement(ResultOrder.Method.EXECUTE),
                done(MORE | COUNT, INSERT, 2), ROWS, done(MORE | COUNT, SELECT, 2),
                done(MORE | COUNT, UPDATE, 2), ROWS, done(COUNT, SELECT, 1)));
    }

    @Test
    void ddlCountsZeroAndSetAndAnAssignmentNothing() {
        assertEquals(List.of("0", "1"), walk(statement(ResultOrder.Method.EXECUTE),
                done(MORE, CREATE_TABLE, 0), done(MORE, SET, 0),
                done(MORE | COUNT, SELECT, 1), done(COUNT, INSERT, 1)));
    }

    @Test
    void noCountTakesTheCountsAwayButNotTheirPlaceInABatch() {
        assertEquals(List.of(), walk(statement(ResultOrder.Method.EXECUTE),
                done(MORE, INSERT, 0), done(0, UPDATE, 0)));
        assertEquals(List.of("-1", "-1"), walk(statement(ResultOrder.Method.BATCH),
                done(MORE, INSERT, 0), done(0, UPDATE, 0)));
    }

    @Test
    void aBatchStatementWithoutACountHasItsPlace() {
        assertEquals(List.of("1", "-1", "2"), walk(statement(ResultOrder.Method.BATCH),
                done(MORE | COUNT, INSERT, 1), done(MORE, SET, 0),
                done(COUNT, INSERT, 2)));
    }

    @Test
    void aFailedBatchStatementIsMarked() {
        assertEquals(List.of("1", "failed", "2"), walk(statement(ResultOrder.Method.BATCH),
                done(MORE | COUNT, INSERT, 1), done(MORE | ERROR, INSERT, 0),
                done(COUNT, INSERT, 2)));
    }

    /** A trigger's insert runs as a procedure of its own: held back, the statement's count stands. */
    @Test
    void aTriggersInsertIsHeldBackForAStatement() {
        assertEquals(List.of("1"), walk(statement(ResultOrder.Method.EXECUTE),
                inProc(MORE | COUNT, INSERT, 2), done(COUNT, INSERT, 1)));
        // ... but not for a prepared statement, which runs inside sp_executesql.
        assertEquals(List.of("2", "1"), walk(new ResultOrder(ResultOrder.Method.EXECUTE, false,
                false, false), inProc(MORE | COUNT, INSERT, 2), inProc(MORE | COUNT, INSERT, 1),
                proc(0)));
    }

    /** A held-back insert followed by rows was the statement's own: it goes. */
    @Test
    void anInsertBeforeRowsInsideAProcedureGoes() {
        assertEquals(List.of("rows", "1"), walk(statement(ResultOrder.Method.EXECUTE),
                inProc(MORE | COUNT, INSERT, 2), ROWS, inProc(MORE | COUNT, SELECT, 2),
                inProc(MORE | COUNT, UPDATE, 1), proc(MORE), done(0, SELECT, 0)));
    }

    @Test
    void aCalledProcedureHandsOutEveryCount() {
        assertEquals(List.of("2", "rows", "1"), walk(new ResultOrder(ResultOrder.Method.EXECUTE,
                true, false, false), inProc(MORE | COUNT, INSERT, 2), ROWS,
                inProc(MORE | COUNT, SELECT, 2), inProc(MORE | COUNT, UPDATE, 1),
                inProc(MORE | COUNT, SELECT, 1), proc(0)));
    }

    /** executeUpdate inside a procedure: the last count before the end stands. */
    @Test
    void executeUpdateTakesTheLastCountFromInsideACall() {
        assertEquals(List.of("2"), walk(new ResultOrder(ResultOrder.Method.UPDATE, false, true,
                false), inProc(MORE | COUNT, INSERT, 1), inProc(MORE | COUNT, INSERT, 2),
                proc(0)));
    }

    @Test
    void executeQueryHasNoCounts() {
        assertEquals(List.of("rows", "rows"), walk(statement(ResultOrder.Method.QUERY),
                done(MORE | COUNT, INSERT, 2), ROWS, done(MORE | COUNT, SELECT, 2),
                done(MORE, CREATE_TABLE, 0), ROWS, done(COUNT, SELECT, 1)));
    }

    /** The DONE behind an OUTPUT clause's rows is theirs, not a count. */
    @Test
    void anOutputClauseIsRowsOnly() {
        assertEquals(List.of("rows"), walk(statement(ResultOrder.Method.EXECUTE),
                ROWS, done(COUNT, INSERT, 2)));
    }

    /** With generated keys the insert's count stays in front of the key select. */
    @Test
    void generatedKeysKeepTheInsertsCount() {
        assertEquals(List.of("1", "rows"), walk(new ResultOrder(ResultOrder.Method.EXECUTE,
                false, true, true), inProc(MORE | COUNT, INSERT, 1), ROWS,
                inProc(MORE | COUNT, SELECT, 1), proc(0)));
    }
}
