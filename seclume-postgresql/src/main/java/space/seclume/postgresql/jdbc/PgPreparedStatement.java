package space.seclume.postgresql.jdbc;

import java.io.InputStream;
import java.io.Reader;
import java.math.BigDecimal;
import java.net.URL;
import java.sql.Array;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.Date;
import java.sql.NClob;
import java.sql.ParameterMetaData;
import java.sql.PreparedStatement;
import java.sql.Ref;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.RowId;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLXML;
import java.sql.Time;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;

import space.seclume.internal.jdbc.JdbcDates;
import space.seclume.internal.jdbc.PostgresTime;
import space.seclume.internal.jdbc.StreamValues;
import space.seclume.postgresql.PgParameters;
import space.seclume.postgresql.PgSession;

/**
 * A prepared statement in the extended protocol.
 *
 * <p>{@code Parse} runs once, {@code Bind}/{@code Execute} on every execution.
 * The server keeps the plan for as long as the statement is open.
 *
 * <p>Parameters go over the wire as parameters, never as text inside the SQL.
 * With that there is no SQL injection here - not because something gets
 * escaped, but because values and statement are separate fields of the same
 * message.
 */
/*
 * Not final: PgCallableStatement is the same statement with a call in front of
 * it and output parameters behind it, and everything in between - parse, bind,
 * execute, the plan cache - is this class's and should stay in one place.
 */
class PgPreparedStatement extends PgStatement
        implements PreparedStatement, space.seclume.SensitiveParameters {

    private String sql;
    /** As the caller wrote it. */
    private String originalSql;
    /**
     * The text of the plan this statement holds, in the caller's spelling -
     * the key the connection caches it under. The caller's text, or its form
     * for the lists bound to {@code in (?)}.
     */
    private String planSql;
    /** Lists bound to {@code in (?)}, by parameter index - see InLists; null for none. */
    private space.seclume.internal.jdbc.InLists.Bound[] lists;
    private String name;
    private final PgParameters parameters;
    private int expectedParameters;
    private final space.seclume.internal.jdbc.Given given = new space.seclume.internal.jdbc.Given();
    private List<PgSession.Field> described;
    private List<Object[]> batch;
    private boolean prepared;
    private boolean released;
    /** The session's deallocation count when the plan was parsed - see PgSession#deallocations. */
    private long parsedIn;
    /** The plan is of an execution before, of this statement or another with its text. */
    private boolean parsedBefore;

    /** What the parameters of the plan are to the server - see {@link PgParameters#types}. */
    private int[] types;
    /** The parameters nothing beside them says the type of - see {@link PgSqlRewriter}. */
    private java.util.BitSet alone;

    PgPreparedStatement(PgConnection connection, String sql) throws SQLException {
        super(connection);
        // PostgreSQL knows no question marks; $1, $2 ... are its placeholders.
        PgSqlRewriter.Rewritten rewritten = connection.rewritten(sql);
        this.originalSql = sql;
        this.planSql = sql;
        this.sql = rewritten.sql();
        this.expectedParameters = rewritten.parameters();
        this.alone = rewritten.alone();
        this.parameters = new PgParameters(Math.max(rewritten.parameters(), 8));
    }

    /**
     * Announces the plan; the server parses it with the first execution.
     *
     * <p>A {@code Parse} of its own would be a round trip whose answer nobody
     * needs yet - sent together with the first {@code Bind} and
     * {@code Execute}, it costs nothing. Whoever asks for the column
     * description before running the statement gets it, and pays the round
     * trip then; see {@link #getMetaData()}.
     *
     * <p>A plan belongs to the types its parameters were announced with. Values of others get
     * a plan of their own, from the connection's cache where one is idle.
     */
    private void prepare() throws SQLException {
        prepare(said(parameters.types(expectedParameters)));
    }

    private void prepare(int[] wanted) throws SQLException {
        followLists();
        PgSession session = connection.session();
        // A reset the pool sent at the last return is answered first, so that
        // the count below is the one this plan's Parse will meet.
        session.settleDiscard();
        if (prepared && parsedIn != session.deallocations()) {
            // The application's DISCARD ALL or DEALLOCATE ALL took the plan.
            // Parsed again under a new name; the Close is for a plan the
            // server no longer has, which it does not mind.
            session.closeStatementLater(name);
            described = null;
            prepared = false;
        }
        int[] before = types;
        if (prepared && !PgConnection.Idle.fits(types, wanted)) {
            connection.releasePlan(planSql, name, described, parsedIn, types);
            described = null;
            prepared = false;
        }
        parsedBefore = prepared;
        if (prepared) {
            parameters.announced(types);
            return;
        }
        PgConnection.Idle idle = connection.takePlan(planSql, wanted);
        if (idle != null) {
            // The plan is on the server and its shape is known. Nothing has to
            // be announced and nothing has to be described - the Bind can go
            // straight out.
            parsedBefore = true;
            name = idle.name();
            described = idle.described();
            parsedIn = idle.parsedIn();
            types = idle.types();
        } else {
            name = connection.newStatementName();
            types = announced(wanted, before != null ? before : connection.latestTypes(planSql));
            session.parseLater(name, sql, types);
            parsedIn = session.deallocations();
        }
        parameters.announced(types);
        prepared = true;
    }

    /** {@code types} with a text for a parameter the server cannot tell the type of. */
    private int[] said(int[] types) {
        if (!connection.typedParameters()) {
            java.util.Arrays.fill(types, PgParameters.ANY);
            return types;
        }
        boolean all = connection.saysTexts(originalSql);
        for (int i = 0; i < types.length; i++) {
            if (types[i] == PgParameters.UNSAID && (all || alone.get(i))) {
                types[i] = PgParameters.TEXT;
            }
        }
        return types;
    }

    /**
     * What a new plan is announced with. A NULL has no type to say, and is what the parameter
     * was the last time: announced with none, a column that is NULL now and then had a plan
     * for every combination of NULLs.
     */
    private int[] announced(int[] wanted, int[] before) {
        int[] announced = wanted.clone();
        for (int i = 0; i < announced.length; i++) {
            if (announced[i] == PgParameters.ANY) {
                announced[i] = before != null ? before[i]
                        : alone.get(i) && connection.typedParameters() ? PgParameters.TEXT
                        : PgParameters.UNSAID;
            }
        }
        return announced;
    }

    /** The types of a batch's rows - see {@link PgParameters#common}. */
    private int[] typesOf(List<Object[]> rows) {
        int[] types = new int[expectedParameters];
        java.util.Arrays.fill(types, PgParameters.ANY);
        // The type is the class's, and a column has the same one all the way down as a rule.
        Class<?>[] before = new Class<?>[types.length];
        for (Object[] row : rows) {
            for (int i = 0; i < Math.min(types.length, row.length); i++) {
                Object value = row[i];
                if (value != null && value.getClass() != before[i]) {
                    before[i] = value.getClass();
                    types[i] = PgParameters.common(types[i], PgParameters.typeOf(value));
                }
            }
        }
        return said(types);
    }

    /**
     * Switches to the plan for the lists now bound, when that is another text
     * than the plan held - {@code = any(cast(? as bigint[]))} where the caller
     * wrote {@code in (?)}. The plan held goes back to the connection's cache
     * under its own text, so switching back and forth parses nothing twice.
     */
    private void followLists() throws SQLException {
        String wanted = space.seclume.internal.jdbc.InLists.apply(originalSql, lists,
                space.seclume.internal.jdbc.InLists.Dialect.POSTGRESQL);
        if (wanted.equals(planSql)) {
            return;
        }
        if (prepared) {
            connection.releasePlan(planSql, name, described, parsedIn, types);
        }
        planSql = wanted;
        sql = PgSqlRewriter.rewrite(wanted).sql();
        prepared = false;
        described = null;
    }

    /** Forces the announced plan to be parsed now, because somebody asks. */
    private void describeNow() throws SQLException {
        prepare();
        PgSession session = connection.session();
        if (described == null && session.hasPendingParse(name)) {
            described = session.aheadOfTransaction(() -> session.parse(name, sql, types));
        }
    }

    // ---- executing -------------------------------------------------------

    @Override
    public boolean execute() throws SQLException {
        runPrepared();
        if (wantsGeneratedKeys()) {
            // The rows of the rewritten statement are the keys, and JDBC says
            // what execute() reports then: false, and the count through
            // getUpdateCount. It reported true and -1, so MyBatis - which
            // calls execute() and reads the count - saw an insert that had
            // changed nothing. executeUpdate() already did this. Found by the
            // frameworks suite.
            keepAsGeneratedKeys();
            return false;
        }
        return currentResultSet() != null;
    }

    @Override
    public ResultSet executeQuery() throws SQLException {
        runPrepared();
        ResultSet result = currentResultSet();
        if (result == null) {
            throw new SQLException("the statement returned no rows: " + shape(sql)
                    + " - use executeUpdate for statements that do not select");
        }
        return result;
    }

    @Override
    public int executeUpdate() throws SQLException {
        return (int) Math.min(executeLargeUpdate(), Integer.MAX_VALUE);
    }

    @Override
    public long executeLargeUpdate() throws SQLException {
        checkOpen();
        PgSession session = connection.session();
        if (session.isPipelining()) {
            // Inside a pipeline block: written now, sent later. The answer is
            // SUCCESS_NO_INFO because the count really is not known yet - see
            // space.seclume.Pipeline.
            return buffered(session);
        }
        runPrepared();
        if (wantsGeneratedKeys()) {
            // The rewritten statement answered with rows; they are the keys,
            // not a result the caller iterates.
            keepAsGeneratedKeys();
        } else {
            refuseRows(sql);
        }
        return Math.max(updateCountValue(), 0);
    }

    /** One query into the block - see {@link space.seclume.Pipeline#query}. */
    PgDeferredQuery deferred() throws SQLException {
        checkOpen();
        PgSession session = connection.session();
        space.seclume.internal.jdbc.Deadline.refuseWhenPassed();
        prepare();
        given.all(expectedParameters);
        connection.sessionState().note(originalSql);
        PgDeferredQuery later = new PgDeferredQuery(this, connection, session, originalSql);
        keepDeferred(later);
        session.pipelineQuery(name, parameters, sql, later);
        return later;
    }

    /** One execution into the block, without waiting for its count. */
    private long buffered(PgSession session) throws SQLException {
        space.seclume.internal.jdbc.Deadline.refuseWhenPassed();
        prepare();
        given.all(expectedParameters);
        connection.sessionState().note(originalSql);
        aheadOf(sql);
        return session.pipelineBindAndExecute(name, parameters, sql);
    }

    private void runPrepared() throws SQLException {
        underDeadline(sql, this::runPreparedNow);
    }

    private void runPreparedNow() throws SQLException {
        checkOpen();
        prepare();
        given.all(expectedParameters);
        PgSession session = connection.session();
        decideStreaming(true);
        // The first execution asks the server what the result looks like; every
        // one after it already knows. That saves a DESCRIBE message, the whole
        // row description coming back, and rebuilding the Field objects and
        // column names from it - measured at some five hundred bytes per
        // execution on a one-row query.
        try {
            beginExecution(session, parameters, name, executeLimit(), sql, described);
        } catch (SQLException e) {
            if (!again(e)) {
                throw e;
            }
            prepare();
            beginExecution(session, parameters, name, executeLimit(), sql, null);
        }
        if (described == null) {
            // Empty counts as known: a statement that returns no rows has no
            // description, and there is no point asking again for that either.
            described = session.fields();
        }
    }

    /**
     * Whether the plan is to blame for {@code failure}, and the statement can run again now.
     *
     * <p>"cached plan must not change result type": the table under the plan changed -
     * dropped and re-created, a column added - since it was parsed, and the server will not
     * run it in the old shape. The plan is useless from now on, on this statement and in the
     * connection's cache, so it goes and a new one takes its name.
     *
     * <p>Outside a transaction nothing was spoilt and the statement runs again at once, as
     * pgjdbc does with autosave; inside one the transaction is aborted and only its owner can
     * decide, so the error goes out - and the retry after the rollback parses afresh. With
     * autosave the savepoint before it takes the failure back, and the statement runs again
     * in the same transaction.
     */
    private boolean again(SQLException failure) throws SQLException {
        if (!"42P18".equals(failure.getSQLState()) && !"0A000".equals(failure.getSQLState())) {
            return false;       // ahead of session(): of a lost connection it says only "closed"
        }
        PgSession session = connection.session();
        if ("42P18".equals(failure.getSQLState()) && connection.typedParameters()
                && !connection.saysTexts(originalSql)) {
            // "could not determine data type of parameter": said to be a text from now on,
            // in this statement and the next with this text.
            connection.sayTexts(originalSql);
        } else if (!"0A000".equals(failure.getSQLState()) || !parsedBefore) {
            return false;
        }
        if (prepared) {
            session.closeStatementLater(name);
        }
        connection.dropPlans(planSql);
        described = null;
        prepared = false;
        types = null;
        // Asked of the server, not of getAutoCommit(): a transaction may have been begun by a
        // statement, and run again in it, this one failed over the failed transaction and hid
        // the reason.
        return session.transactionStatus() == 'I'
                || session.autosave() != PgSession.Autosave.NEVER && session.rollBackToAutosave();
    }

    // ---- batches ---------------------------------------------------------

    @Override
    public void addBatch() throws SQLException {
        checkOpen();
        space.seclume.internal.jdbc.InLists.refuseInBatch(lists);
        if (batch == null) {
            batch = new ArrayList<>();
        }
        given.all(expectedParameters);
        Object[] snapshot = new Object[parameters.count()];
        for (int i = 0; i < snapshot.length; i++) {
            snapshot[i] = space.seclume.internal.jdbc.BatchValues.detached(
                    parameters.get(i + 1));
        }
        batch.add(snapshot);
    }

    @Override
    public void clearBatch() throws SQLException {
        checkOpen();
        batch = null;
        super.clearBatch();
    }

    @Override
    public long[] executeLargeBatch() throws SQLException {
        checkOpen();
        if (batch == null || batch.isEmpty()) {
            return super.executeLargeBatch();
        }
        // Under the statement's time limit and the request's deadline, like a
        // single execute: a request past its deadline sends no batch.
        long[][] counts = new long[1][];
        underDeadline(null, () -> {
            aheadOf(sql);
            counts[0] = executeLargeBatchNow();
        });
        return counts[0];
    }

    /** Comments, {@code copy}, and somewhere behind it where the data is to come from. */
    private static final java.util.regex.Pattern COPY_FROM_STDIN = java.util.regex.Pattern.compile(
            "(?is)(?:\\s++|--[^\\n]*+|/\\*.*?\\*/)*+copy\\b.*\\bfrom\\s+stdin\\b");

    private long[] executeLargeBatchNow() throws SQLException {
        if (batch.size() > 1 && COPY_FROM_STDIN.matcher(originalSql).lookingAt()) {
            // The second row reaches the server while it waits for the first one's data, and it
            // ends the connection over that.
            batch = null;
            SQLException refused = PgSession.notACopy();
            throw new java.sql.BatchUpdateException(refused.getMessage(), refused.getSQLState(), 0,
                    new long[0], refused); // seclume-allow: update counts, not a secret
        }
        // Noted like every statement that runs - see collect.
        connection.sessionState().note(originalSql);
        InsertBatch shape = connection.rewriteBatchedInserts() && batch.size() > 1
                ? InsertBatch.parse(originalSql) : null;
        boolean rewritten = shape != null && shape.parameters() == expectedParameters;
        if (!rewritten) {
            prepare(typesOf(batch));
        }
        closeResult();
        List<Object[]> rows = batch;
        batch = null;
        try {
            return rewritten ? executeRewritten(shape, rows) : executeRows(rows);
        } catch (SQLException failed) {
            if (noRowOf(failed) && again(failed)) {
                try {
                    return rewritten ? executeRewritten(shape, rows) : executeRows(rows);
                } catch (SQLException failedAgain) {
                    throw outOf(failedAgain, rewritten);
                }
            }
            throw outOf(failed, rewritten);
        }
    }

    private SQLException outOf(SQLException failed, boolean rewritten) {
        return rewritten ? connection.afterFailure(failed) : inDoubt(failed, null);
    }

    /** Whether a batch failed with none of its rows done: it can be sent again as a whole. */
    private static boolean noRowOf(SQLException failed) {
        return failed instanceof java.sql.BatchUpdateException batch
                && java.util.Arrays.stream(batch.getLargeUpdateCounts())
                        .allMatch(count -> count == java.sql.Statement.EXECUTE_FAILED);
    }

    private long[] executeRows(List<Object[]> rows) throws SQLException {
        prepare(typesOf(rows));
        // Pipelined, not one round trip per row: the whole point of a batch.
        // Sent row by row, five hundred inserts cost five hundred times the
        // latency of the network while the database waits - measured at fifty
        // times the pipelined path on a loopback connection, and the gap grows
        // with every millisecond of distance to the server.
        // A batch in auto-commit mode commits as it goes, so a lost answer
        // here is a lost commit - see inDoubt.
        // The rows go out through parameters of their own: the statement's
        // are the application's, and after the batch they are what it set
        // last - not the batch's last row, sent again by the next execute.
        PgParameters sending = new PgParameters(Math.max(parameters.count(), 8));
        sending.announced(types);
        PgSession.BatchBinder binder = index -> sending.take(rows.get(index));
        long[] counts;
        PgSession session = connection.session();
        if (wantsGeneratedKeys()) {
            counts = withKeys(session, handler -> session.bindAndExecuteBatch(name, sending,
                    rows.size(), binder, handler, described));
            if (described == null) {
                described = session.fields();
            }
        } else {
            counts = session.bindAndExecuteBatch(name, sending, rows.size(), binder, null,
                    described);
        }
        for (int i = 0; i < counts.length; i++) {
            counts[i] = Math.max(counts[i], 0);
        }
        return counts;
    }

    /** A batch whose executions answer with rows: they are the keys of all of them. */
    private long[] withKeys(PgSession session, KeyBatch batch) throws SQLException {
        long[][] counts = new long[1][]; // seclume-allow: update counts, not a secret
        collect(session, handler -> counts[0] = batch.run(handler));
        keepAsGeneratedKeys();
        return counts[0];
    }

    @FunctionalInterface
    private interface KeyBatch {
        long[] run(PgSession.RowHandler handler) throws SQLException;
    }

    /** At most this many rows in one multi-row insert. */
    private static final int MOST_ROWS = 128;
    /** What a Bind can number: an Int16 count of parameters. */
    private static final int MOST_PLACEHOLDERS = 32767;

    /**
     * A batch of a plain insert as multi-row inserts: blocks of the most rows
     * that fit - {@link #MOST_ROWS}, fewer when the placeholders would pass
     * what a Bind can carry - and the rest in powers of two, so a statement
     * has at most eight shapes in the plan cache, and the rows keep their
     * order. Each shape's blocks are pipelined like single rows.
     *
     * <p>What changes against row by row, and why it is not the default: a
     * block is one statement, so it succeeds or fails as a whole. The
     * {@link java.sql.BatchUpdateException} carries a count for every row
     * sent - {@code EXECUTE_FAILED} for the rows of a failed block. The count
     * per row is 1 when a block's rows add up to its row count, and
     * {@code SUCCESS_NO_INFO} otherwise ({@code ON CONFLICT DO NOTHING}
     * skipping a row).
     */
    private long[] executeRewritten(InsertBatch shape, List<Object[]> rows) throws SQLException {
        int width = shape.parameters();
        int most = Integer.highestOneBit(Math.max(1, Math.min(MOST_ROWS,
                MOST_PLACEHOLDERS / width)));
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).length != width) {
                throw new SQLException("batch row " + (i + 1) + " has " + rows.get(i).length
                        + " values, the insert takes " + width, "07001");
            }
        }
        // The blocks: full ones of the most rows, then the rest in falling
        // powers of two. All of them go out pipelined together - see
        // PgSession.bindAndExecuteMixed - not one group per shape.
        List<Integer> sizes = new java.util.ArrayList<>();
        for (int left = rows.size(); left > 0; ) {
            int size = Integer.highestOneBit(Math.min(most, left));
            sizes.add(size);
            left -= size;
        }
        int blocks = sizes.size();
        String[] names = new String[blocks];
        space.seclume.postgresql.PgParameters[] parameterSets =
                new space.seclume.postgresql.PgParameters[blocks];
        int[] firstRow = new int[blocks]; // seclume-allow: row positions, not a secret
        java.util.Map<Integer, PgPreparedStatement> statements = new java.util.HashMap<>();
        int[] types = typesOf(rows);
        long[] counts = new long[rows.size()]; // seclume-allow: update counts, not a secret
        try {
            int row = 0;
            for (int b = 0; b < blocks; b++) {
                int size = sizes.get(b);
                PgPreparedStatement statement = statements.get(size);
                if (statement == null) {
                    statement = (PgPreparedStatement) connection.prepareStatement(shape.sql(size));
                    statements.put(size, statement);
                    int[] all = new int[size * width];
                    for (int i = 0; i < all.length; i++) {
                        all[i] = types[i % width];
                    }
                    statement.prepare(all);
                }
                names[b] = statement.name;
                parameterSets[b] = statement.parameters;
                firstRow[b] = row;
                row += size;
            }
            long[] affected;
            java.sql.BatchUpdateException failed = null;
            try {
                affected = connection.session().bindAndExecuteMixed(names, parameterSets, b -> {
                    space.seclume.postgresql.PgParameters target = parameterSets[b];
                    target.clear();
                    int size = sizes.get(b);
                    for (int r = 0; r < size; r++) {
                        Object[] values = rows.get(firstRow[b] + r);
                        for (int p = 0; p < width; p++) {
                            target.set(r * width + p + 1, values[p]);
                        }
                    }
                });
            } catch (java.sql.BatchUpdateException blockFailed) {
                failed = blockFailed;
                affected = blockFailed.getLargeUpdateCounts();
            }
            if (failed == null) {
                // Parsed and run: the plans are on the server and answer no
                // columns - InsertBatch takes no RETURNING. Said here, they
                // go back into the connection's cache on close; unsaid, every
                // batch parsed its blocks again (server log: a Parse for
                // seven of ten Executes).
                for (PgPreparedStatement statement : statements.values()) {
                    if (statement.described == null) {
                        statement.described = List.of();
                    }
                }
            }
            int done = Math.min(blocks, affected.length);
            int sentRows = 0;
            for (int b = 0; b < done; b++) {
                int size = sizes.get(b);
                long each = affected[b] == java.sql.Statement.EXECUTE_FAILED
                        ? java.sql.Statement.EXECUTE_FAILED
                        : affected[b] == size ? 1 : java.sql.Statement.SUCCESS_NO_INFO;
                java.util.Arrays.fill(counts, firstRow[b], firstRow[b] + size, each);
                sentRows = firstRow[b] + size;
            }
            if (failed != null) {
                // Per row, and only the rows that were sent: the rest never ran.
                throw new java.sql.BatchUpdateException(failed.getMessage(),
                        failed.getSQLState(), failed.getErrorCode(),
                        java.util.Arrays.copyOf(counts, sentRows), failed.getCause());
            }
            return counts;
        } finally {
            for (PgPreparedStatement statement : statements.values()) {
                statement.close();
            }
        }
    }

    @Override
    public void addBatch(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use addBatch() without SQL");
    }

    @Override
    public boolean execute(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use execute() without SQL");
    }

    @Override
    public ResultSet executeQuery(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeQuery() without SQL");
    }

    @Override
    public int executeUpdate(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeUpdate() without SQL");
    }

    @Override
    public long executeLargeUpdate(String otherSql) throws SQLException {
        throw new SQLException("this is a prepared statement - use executeLargeUpdate() without SQL");
    }

    // ---- parameters ------------------------------------------------------

    @Override
    public void clearParameters() throws SQLException {
        checkOpen();
        parameters.clear();
        given.clear();
        lists = null;
    }

    @Override
    public void setNull(int index, int sqlType) throws SQLException {
        set(index, null);
    }

    @Override
    public void setNull(int index, int sqlType, String typeName) throws SQLException {
        set(index, null);
    }

    @Override
    public void setBoolean(int index, boolean value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setByte(int index, byte value) throws SQLException {
        set(index, (short) value);
    }

    @Override
    public void setShort(int index, short value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setInt(int index, int value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setLong(int index, long value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setFloat(int index, float value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setDouble(int index, double value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setBigDecimal(int index, BigDecimal value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setString(int index, String value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setBytes(int index, byte[] value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setDate(int index, Date value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setTime(int index, Time value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setTimestamp(int index, Timestamp value) throws SQLException {
        set(index, value);
    }

    /**
     * The three with a calendar: the value is shifted into that zone rather
     * than the calendar being refused.
     *
     * <p>This class writes out the setters itself instead of inheriting
     * {@code ParameterSetters}, so the rule lives in two places - and it is
     * the same rule, with the same reason: a calendar in UTC is how
     * Hibernate writes an {@code Instant}, and refusing it made such an
     * entity unsaveable.
     */
    @Override
    public void setDate(int index, Date value, Calendar calendar) throws SQLException {
        if (value == null || JdbcDates.isDefault(calendar) || JdbcDates.infinite(value.getTime())) {
            set(index, value);
            return;
        }
        set(index, JdbcDates.dayIn(value, calendar));
    }

    /** With the offset, as {@link #setTimestamp(int, Timestamp, Calendar)} has it. */
    @Override
    public void setTime(int index, Time value, Calendar calendar) throws SQLException {
        if (value == null || JdbcDates.isDefault(calendar)) {
            set(index, value);
            return;
        }
        set(index, PostgresTime.of(java.time.Instant.ofEpochMilli(value.getTime())
                .atZone(calendar.getTimeZone().toZoneId()).toOffsetDateTime().toOffsetTime()));
    }

    /**
     * With the offset written out, not as bare fields, and as text.
     *
     * <p>PostgreSQL reads a value without a zone into a
     * {@code timestamptz} column <b>in the session's time zone</b>, so
     * sending the UTC fields of an {@code Instant} without saying they are
     * UTC moves the value by the machine's offset - a point in time written
     * at 09:29Z came back as 07:29Z on a machine two hours ahead. With the
     * offset there is nothing to guess; a column without a zone takes the
     * fields and drops it, which is what the calendar asked for anyway.
     *
     * <p><b>But only from a text.</b> Of a parameter that is said to be a {@code timestamptz}
     * a column without a zone takes the wall clock of the <i>session's</i> zone: 10:00 with a
     * calendar in UTC was stored as 12:00 by a JVM in Berlin. That is how Hibernate writes
     * with {@code hibernate.jdbc.time_zone}. So the type is left to the server, as pgjdbc
     * leaves it.
     */
    @Override
    public void setTimestamp(int index, Timestamp value, Calendar calendar) throws SQLException {
        if (value == null || JdbcDates.isDefault(calendar) || JdbcDates.infinite(value.getTime())) {
            set(index, value);
            return;
        }
        set(index, PostgresTime.of(JdbcDates.momentIn(value, calendar)));
    }

    @Override
    public void setObject(int index, Object value) throws SQLException {
        set(index, value);
    }

    @Override
    public void setObject(int index, Object value, int targetSqlType) throws SQLException {
        set(index, PgTarget.of(value, targetSqlType));
    }

    @Override
    public void setObject(int index, Object value, int targetSqlType, int scale) throws SQLException {
        set(index, space.seclume.internal.jdbc.ParameterSetters.scaled(
                PgTarget.of(value, targetSqlType), targetSqlType, scale));
    }

    /** JDBC 4.2's form with a {@code JDBCType}; the interface's default refuses it. */
    @Override
    public void setObject(int index, Object value, java.sql.SQLType targetSqlType)
            throws SQLException {
        setObject(index, value, space.seclume.internal.jdbc.ParameterSetters.typeNumber(
                targetSqlType));
    }

    @Override
    public void setObject(int index, Object value, java.sql.SQLType targetSqlType,
                          int scaleOrLength) throws SQLException {
        setObject(index, value, space.seclume.internal.jdbc.ParameterSetters.typeNumber(
                targetSqlType), scaleOrLength);
    }

    /**
     * Every one of the forty-eight setters above ends here, which is what
     * makes a subclass able to renumber them: a call written
     * {@code {? = call f(?)}} counts its return value as parameter 1, and the
     * statement underneath has only the one placeholder.
     */
    @Override
    public void setSensitive(int parameterIndex, java.lang.foreign.MemorySegment value)
            throws SQLException {
        set(parameterIndex, new space.seclume.internal.jdbc.NativeValue(value));
    }

    void set(int index, Object value) throws SQLException {
        checkOpen();
        space.seclume.internal.jdbc.InLists.Bound list = space.seclume.internal.jdbc.InLists.of(
                value, space.seclume.internal.jdbc.InLists.Dialect.POSTGRESQL);
        lists = space.seclume.internal.jdbc.InLists.note(lists, index, list);
        parameters.set(index, list == null ? value : list.payload());
        given.at(index);
    }

    /** Whether the caller has set this placeholder. */
    boolean given(int index) {
        return given.has(index);
    }

    /**
     * Another text for the same statement, with some of its placeholders.
     *
     * @param keep the placeholders of the text so far, from 1, in the order of the new one's
     */
    void retext(String text, int[] keep) throws SQLException {
        PgSqlRewriter.Rewritten rewritten = PgSqlRewriter.rewrite(text);
        if (prepared) {
            connection.releasePlan(planSql, name, described, parsedIn, types);
        }
        prepared = false;
        described = null;
        types = null;
        originalSql = text;
        planSql = text;
        sql = rewritten.sql();
        expectedParameters = rewritten.parameters();
        alone = rewritten.alone();
        Object[] held = new Object[keep.length]; // seclume-allow: statement parameters, user payload and never a secret
        boolean[] set = new boolean[keep.length];
        for (int i = 0; i < keep.length; i++) {
            held[i] = parameters.get(keep[i]);
            set[i] = given.has(keep[i]);
        }
        parameters.clear();
        given.clear();
        for (int i = 0; i < keep.length; i++) {
            if (set[i]) {
                parameters.set(i + 1, held[i]);
                given.at(i + 1);
            }
        }
    }

    /** What has been bound so far - the callable checks its outputs against it. */
    PgParameters parameters() {
        return parameters;
    }

    // ---- metadata --------------------------------------------------------

    @Override
    public ResultSetMetaData getMetaData() throws SQLException {
        checkOpen();
        prepare();
        describeNow();
        return described == null || described.isEmpty() ? null : new PgResultSetMetaData(described);
    }

    @Override
    public ParameterMetaData getParameterMetaData() throws SQLException {
        checkOpen();
        return space.seclume.internal.jdbc.PlaceholderMetaData.ofText(originalSql);
    }

    // ---- streams: read to the end, then sent as a value ------------------

    /*
     * The same rule as ParameterSetters, which this class does not implement:
     * the stream is read here, a given length is held to, and the value goes
     * out as text or bytea like any other. See StreamValues.
     */

    @Override
    public void setAsciiStream(int index, InputStream stream, int length) throws SQLException {
        setAsciiStream(index, stream, (long) length);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void setUnicodeStream(int index, InputStream stream, int length) throws SQLException {
        throw new SQLFeatureNotSupportedException("setUnicodeStream is deprecated since "
                + "JDBC 2.0 - use setCharacterStream");
    }

    @Override
    public void setBinaryStream(int index, InputStream stream, int length) throws SQLException {
        setBinaryStream(index, stream, (long) length);
    }

    @Override
    public void setAsciiStream(int index, InputStream stream, long length) throws SQLException {
        setString(index, StreamValues.ascii(stream, length));
    }

    @Override
    public void setBinaryStream(int index, InputStream stream, long length) throws SQLException {
        setBytes(index, StreamValues.bytes(stream, length));
    }

    @Override
    public void setAsciiStream(int index, InputStream stream) throws SQLException {
        setAsciiStream(index, stream, StreamValues.UNKNOWN);
    }

    @Override
    public void setBinaryStream(int index, InputStream stream) throws SQLException {
        setBinaryStream(index, stream, StreamValues.UNKNOWN);
    }

    @Override
    public void setCharacterStream(int index, Reader reader, int length) throws SQLException {
        setCharacterStream(index, reader, (long) length);
    }

    @Override
    public void setCharacterStream(int index, Reader reader, long length) throws SQLException {
        setString(index, StreamValues.text(reader, length));
    }

    @Override
    public void setCharacterStream(int index, Reader reader) throws SQLException {
        setCharacterStream(index, reader, StreamValues.UNKNOWN);
    }

    @Override
    public void setNCharacterStream(int index, Reader reader, long length) throws SQLException {
        setCharacterStream(index, reader, length);
    }

    @Override
    public void setNCharacterStream(int index, Reader reader) throws SQLException {
        setCharacterStream(index, reader);
    }

    // ---- the unsupported remainder ---------------------------------------

    @Override
    public void setRef(int index, Ref value) throws SQLException {
        if (value == null) {
            set(index, null);
            return;
        }
        throw unsupported("REF");
    }

    // ---- Blob and Clob: a large object, and its oid as the value ---------

    /*
     * On PostgreSQL a LOB column is an oid, and the value it holds is the
     * number of a large object. So a Blob or Clob parameter creates one and
     * binds its oid - what pgjdbc does, and what Hibernate's @Lob mapping on
     * PostgreSQL depends on.
     *
     * Only inside a transaction. There the large object and the row that
     * points at it commit or roll back together; under auto-commit the object
     * would be committed on its own before the statement runs, and a failed
     * insert would leave it behind. pgjdbc refuses the same.
     *
     * What remains is PostgreSQL's model, not the driver's: a large object
     * outlives the row that pointed at it. Deleting or updating the row leaves
     * the old one in pg_largeobject until something unlinks it - the lo
     * extension's lo_manage trigger, or vacuumlo. See PgLargeObjects.
     */

    @Override
    public void setBlob(int index, Blob value) throws SQLException {
        setLargeObject(index, value == null ? null
                : StreamValues.bytes(value.getBinaryStream(), value.length()), "Blob");
    }

    @Override
    public void setBlob(int index, InputStream stream, long length) throws SQLException {
        setLargeObject(index, StreamValues.bytes(stream, length), "Blob");
    }

    @Override
    public void setBlob(int index, InputStream stream) throws SQLException {
        setBlob(index, stream, StreamValues.UNKNOWN);
    }

    @Override
    public void setClob(int index, Clob value) throws SQLException {
        setClobText(index, value == null ? null
                : StreamValues.text(value.getCharacterStream(), value.length()));
    }

    @Override
    public void setClob(int index, Reader reader, long length) throws SQLException {
        setClobText(index, StreamValues.text(reader, length));
    }

    @Override
    public void setClob(int index, Reader reader) throws SQLException {
        setClob(index, reader, StreamValues.UNKNOWN);
    }

    @Override
    public void setNClob(int index, NClob value) throws SQLException {
        setClob(index, value);
    }

    @Override
    public void setNClob(int index, Reader reader, long length) throws SQLException {
        setClob(index, reader, length);
    }

    @Override
    public void setNClob(int index, Reader reader) throws SQLException {
        setClob(index, reader);
    }

    /** A Clob's text is stored as UTF-8 - the encoding this driver talks. */
    private void setClobText(int index, String text) throws SQLException {
        setLargeObject(index, text == null ? null
                : text.getBytes(java.nio.charset.StandardCharsets.UTF_8), "Clob"); // seclume-allow: user payload on its way into a large object, not a secret
    }

    private void setLargeObject(int index, byte[] content, String kind) throws SQLException {
        checkOpen();
        if (content == null) {
            setNull(index, java.sql.Types.BIGINT);
            return;
        }
        if (connection.getAutoCommit()) {
            throw new SQLException("a " + kind + " parameter on PostgreSQL creates a large "
                    + "object, and outside a transaction it would outlive a statement that "
                    + "fails - call setAutoCommit(false) first, or map the column as bytea "
                    + "or text and use setBytes or setString", "25P01");
        }
        setLong(index, new PgLargeObjects(connection).create(content));
    }

    @Override
    public void setArray(int index, Array value) throws SQLException {
        if (value == null) {
            set(index, null);
            return;
        }
        throw unsupported("ARRAY");
    }

    @Override
    public void setRowId(int index, RowId value) throws SQLException {
        if (value == null) {
            set(index, null);
            return;
        }
        throw unsupported("ROWID");
    }

    @Override
    public void setSQLXML(int index, SQLXML value) throws SQLException {
        // As its text; the server parses it into the xml column.
        set(index, value == null ? null : value.getString());
    }

    @Override
    public void setNString(int index, String value) throws SQLException {
        // PostgreSQL has no separate N-character format; text is always Unicode.
        set(index, value);
    }

    @Override
    public void setURL(int index, URL value) throws SQLException {
        // As its text: PostgreSQL has no type of its own for a URL.
        set(index, value == null ? null : value.toString());
    }

    private static SQLFeatureNotSupportedException unsupported(String type) {
        return new SQLFeatureNotSupportedException(
                "seclume does not send " + type + " parameters yet");
    }

    @Override
    public void close() {
        if (!isClosed() && prepared && !released) {
            released = true;
            try {
                // Back to the connection rather than to the server. It keeps
                // the plan for the next caller who asks for the same SQL, or
                // releases it when the cache is full or switched off - and
                // releasing rides along with the next statement, so nobody
                // waits for it either way.
                //
                // described is the condition, not a convenience: it is set once
                // the statement has run, so a plan whose Parse failed is never
                // offered to anybody.
                connection.releasePlan(planSql, name, described, parsedIn, types);
            } catch (SQLException ignored) {
                // On close the server plan is the lesser problem; it goes
                // away with the connection at the latest anyway.
            }
        }
        super.close();
    }

    /**
     * A statement named in a message, with its values taken out.
     *
     * <p>The text must not travel: a literal in it can be a password, a card
     * number or a person, and an exception message is precisely what ends up
     * in a log. The shape says which statement it was and carries none of
     * that - see {@link space.seclume.QueryFingerprint}.
     */
    private static String shape(String sql) {
        return space.seclume.QueryFingerprint.of(sql,
                space.seclume.QueryFingerprint.Dialect.POSTGRESQL);
    }

}
