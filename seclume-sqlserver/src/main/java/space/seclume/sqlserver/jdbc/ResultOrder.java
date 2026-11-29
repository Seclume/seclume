package space.seclume.sqlserver.jdbc;

import java.util.BitSet;

import space.seclume.sqlserver.tds.Tds;
import space.seclume.sqlserver.tds.TokenStream;

/**
 * Which {@code DONE} tokens of an answer are update counts of their own, and
 * where among the results they stand.
 *
 * <p>TDS closes every statement with a {@code DONE} - every insert, every
 * select, every {@code set}, every statement inside a procedure (as
 * {@code DONE_IN_PROC}) and every procedure (as {@code DONE_PROC}). Most of
 * them are not results: the {@code DONE} behind a select carries the number of
 * rows it returned, a {@code set} has nothing to say, and a procedure's own
 * statements have reported already. JDBC hands out update counts through
 * {@code getUpdateCount} and {@code getMoreResults}, one per statement that
 * changed something, in their place among the result sets - and which tokens
 * those are is a decision every driver makes for itself.
 *
 * <p>seclume makes it the way mssql-jdbc does, because an application moving
 * from mssql-jdbc has been written against those answers: a loop over
 * {@code getMoreResults} that expects a count first, a framework that reads
 * the second count of a procedure. Measured against mssql-jdbc on the same
 * server by {@code SqlServerResultSequenceTest} in seclume-diff, shape by
 * shape. In short:
 *
 * <ul>
 *   <li>Only a {@code DONE} of a statement that changes rows or the schema is
 *       a count: insert, update, delete, merge, {@code select into}, bulk
 *       insert - and DDL, which counts 0. A select's {@code DONE}, also that of
 *       {@code select @x = ...}, is none.</li>
 *   <li>{@code SET NOCOUNT ON} takes the counts away, except in a batch,
 *       where the statement still has its place, as
 *       {@code SUCCESS_NO_INFO}.</li>
 *   <li>A count from inside a procedure: always, for a procedure the
 *       application called through {@code {call ...}}. Through
 *       {@code execute} otherwise too, except for an insert - that one is
 *       taken for a trigger's (a trigger runs as a procedure of its own) and
 *       held back: it is handed out only if nothing else of the statement
 *       follows. A plain {@code Statement} holds them back, a prepared one
 *       only when it carries generated keys. Through {@code executeUpdate}
 *       every count from inside a procedure is held back, and the last one
 *       stands.</li>
 *   <li>{@code executeQuery} hands out no counts at all.</li>
 * </ul>
 *
 * <p>One instance per execution; it is told of every {@code DONE} and every
 * new result, in order, and says what to hand out at that point.
 */
final class ResultOrder {

    /** How the statement was run - the counts depend on it. */
    enum Method {
        /** {@code execute}: every result, in order. */
        EXECUTE,
        /** {@code executeUpdate}: the first result is the one returned. */
        UPDATE,
        /** {@code executeQuery}: rows only. */
        QUERY,
        /** {@code Statement.executeBatch}: one result per statement of the batch. */
        BATCH
    }

    /** Nothing to hand out at this point. */
    static final long NOTHING = Long.MIN_VALUE;
    /** A statement of a batch failed: {@code Statement.EXECUTE_FAILED} in its place. */
    static final long FAILED = Long.MIN_VALUE + 1;
    /** A statement of a batch that ran and said nothing: {@code SUCCESS_NO_INFO}. */
    static final long NO_INFO = -1;

    private static final int INSERT = 0xc3;
    /** DONE status: this statement was one RPC of several in one request. */
    private static final int DONE_RPC_IN_BATCH = 0x0080;
    /** DONE status: the server failed the statement, beyond the statement's own error. */
    private static final int DONE_SERVER_ERROR = 0x0100;

    /** The statements whose row count is one: insert, delete, update, merge, select into, bulk insert. */
    private static final BitSet DML = codes(0xc3, 0xc4, 0xc5, 0x117, 0xc2, 0xf0);

    /**
     * The statements that change the schema or the server's catalogue - their
     * {@code DONE} counts 0, whatever it carries. The kinds of statement
     * ({@code curCmd}) that mssql-jdbc reads as DDL, so that both drivers
     * agree on which of them is a result.
     */
    private static final BitSet DDL = codes(
            0x2e, 0x99, 0xb0, 0xb2, 0xb3, 0xb5, 0xb6, 0xc6, 0xc7, 0xc8, 0xc9, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf, 0xd0, 0xd7, 0xd8, 0xdd, 0xde, 0xdf, 0xe1, 0xe6, 0xe9, 0xec, 0xed, 0xee,
            0x100, 0x10e, 0x10f, 0x110, 0x111, 0x112, 0x113, 0x114, 0x115, 0x116, 0x119, 0x11a,
            0x11b, 0x11c, 0x11d, 0x11e, 0x11f, 0x126, 0x127, 0x128, 0x129, 0x12a, 0x12b, 0x12c,
            0x130, 0x131, 0x132, 0x135, 0x136, 0x137, 0x138, 0x139, 0x13a, 0x13b, 0x13c, 0x13d,
            0x13f, 0x140, 0x141, 0x142, 0x143, 0x144, 0x145, 0x146, 0x147, 0x148, 0x149, 0x14a,
            0x14b, 0x14c, 0x14d, 0x14e, 0x14f, 0x150, 0x151, 0x157, 0x158, 0x15a, 0x160, 0x161,
            0x162, 0x166, 0x167, 0x168, 0x16e, 0x170, 0x171, 0x172, 0x17d, 0x17e, 0x17f, 0x182,
            0x183, 0x184, 0x18c, 0x198, 0x199, 0x19a, 0x19b, 0x19c, 0x1a1, 0x1a3, 0x1a4, 0x1a9);

    private final Method method;
    /** The application called a procedure through {@code {call ...}}. */
    private final boolean call;
    /** An insert's count from inside a procedure is held back - see the class comment. */
    private final boolean holdInserts;
    /** The statement carries its own {@code scope_identity()} select. */
    private final boolean generatedKeys;

    /** A count that is a result once something ends it; NOTHING when there is none. */
    private long pending = NOTHING;
    private int pendingCommand;
    /** A result's rows are arriving; the next DONE closes it. */
    private boolean resultOpen;

    /**
     * @param holdInserts   whether an insert's count from inside a procedure
     *                      waits - for a plain statement always, for a
     *                      prepared one with generated keys, or in
     *                      {@code executeUpdate}
     * @param generatedKeys whether the answer ends in the driver's own key select
     */
    ResultOrder(Method method, boolean call, boolean holdInserts, boolean generatedKeys) {
        this.method = method;
        this.call = call;
        this.holdInserts = holdInserts;
        this.generatedKeys = generatedKeys;
    }

    Method method() {
        return method;
    }

    /**
     * A result begins: the count held back so far, if any, comes before it.
     *
     * <p>Except an insert's held back for a trigger: a statement whose next
     * thing is a result set is taken to have been that insert's own
     * statement, so the count goes - as in mssql-jdbc. With generated keys it
     * stays, because the result is the driver's key select and the count the
     * insert's.
     */
    long columns() {
        if (pending != NOTHING && pendingCommand == INSERT && holdInserts && !generatedKeys) {
            pending = NOTHING;
        }
        long out = pending == NOTHING ? NOTHING : handOut(false);
        resultOpen = true;
        return out;
    }

    /**
     * One {@code DONE}, {@code DONE_PROC} or {@code DONE_IN_PROC}.
     *
     * @return the count to hand out here, {@link #FAILED}, or {@link #NOTHING}
     */
    long done(int token, int status, int command, long rows) {
        if ((status & TokenStream.DONE_ATTENTION) != 0) {
            return NOTHING;                 // the cancellation's - raised by the statement
        }
        if (resultOpen) {
            // The DONE that closes a result belongs to it: the rows of a
            // select, and also those of an insert with an OUTPUT clause, whose
            // count is the number of rows it returned - mssql-jdbc's result
            // set reads that token as its end, so it is no count of its own.
            resultOpen = false;
            return NOTHING;
        }
        boolean error = (status & (TokenStream.DONE_ERROR | DONE_SERVER_ERROR)) != 0;
        if (DML.get(command) || DDL.get(command)) {
            long count = DML.get(command)
                    ? ((status & TokenStream.DONE_COUNT) != 0 ? rows : NO_INFO)
                    : 0;
            if (count == NO_INFO && method != Method.BATCH && !error) {
                return NOTHING;             // NOCOUNT: no count, and no place either
            }
            if (count != NO_INFO && method == Method.QUERY) {
                return NOTHING;
            }
            pending = count;
            pendingCommand = command;
            if (token != Tds.TOKEN_DONE_IN_PROC) {
                return handOut(error);      // a statement of the batch itself
            }
            if (method != Method.BATCH) {
                if (call) {
                    return handOut(error);  // the procedure the application called
                }
                if (command == INSERT && count != NO_INFO && method == Method.EXECUTE
                        && holdInserts) {
                    return NOTHING;         // a trigger's, perhaps: held back
                }
                if (method == Method.EXECUTE) {
                    return handOut(error);
                }
                // executeUpdate: held back - the last one before the end stands.
            }
        } else if ((status & TokenStream.DONE_MORE) == 0) {
            return handOut(error);          // the end of the answer
        } else if (method == Method.BATCH
                && (token != Tds.TOKEN_DONE_IN_PROC || (status & DONE_RPC_IN_BATCH) != 0)) {
            return handOut(error);          // a statement of the batch without a count
        }
        return error ? handOut(true) : NOTHING;
    }

    /** The answer is through: what is still held back is the last result. */
    long end() {
        return pending == NOTHING ? NOTHING : handOut(false);
    }

    private long handOut(boolean error) {
        long out = pending;
        pending = NOTHING;
        if (method == Method.BATCH) {
            // In a batch every end of a statement is a place in the counts.
            return error ? FAILED : out == NOTHING ? NO_INFO : out;
        }
        // Elsewhere a failure is raised by the statement once the answer is
        // read, and a statement without a count has no place of its own.
        return error || out == NO_INFO ? NOTHING : out;
    }

    private static BitSet codes(int... codes) {
        BitSet set = new BitSet(0x200);
        for (int code : codes) {
            set.set(code);
        }
        return set;
    }
}
