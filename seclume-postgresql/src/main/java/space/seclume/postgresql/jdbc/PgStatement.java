package space.seclume.postgresql.jdbc;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;

import space.seclume.internal.jdbc.ResultLimit;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLWarning;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import space.seclume.postgresql.PgSession;

/**
 * A statement without parameters, in the simple protocol.
 *
 * <p>While being read the rows move straight into a {@link ResultBlock}, that
 * is into one native block instead of objects per cell. The session's receive
 * buffer is free again afterwards, and the {@code ResultSet} holds on to
 * nothing that belongs to the session - only that way may it survive the next
 * query.
 */
class PgStatement implements Statement, PgSession.RowHandler {

    final PgConnection connection;
    /** The connection this was made through, as the application sees it - see {@link space.seclume.internal.jdbc.Fronted}. */
    private final Connection owner;
    private ResultBlock block;
    private ResultBlock reusable;
    /** Only set while a statement is being read - see {@link #collect}. */
    private PgSession collecting;
    private ResultBlock collected;
    private int collectedRows;
    /** The statement being read, for the message of a result-limit failure. */
    private String collectingSql;

    /** Where this statement was made, when the connection traces that - see OpenStatements. */
    final StackTraceElement[] createdAt;

    /** What it last ran, as text - for the fingerprint in OpenStatements. */
    String lastSql() {
        return collectingSql;
    }

    private String fingerprintedSql;
    private String lastFingerprint;

    /**
     * The fingerprint of {@link #lastSql()}, computed once per text: the
     * pool asks for every open statement on every return, and a cached
     * statement is open and runs the same text each time - normalising it
     * again was a few per cent of a borrow's CPU under R2dbcPoolBenchmark.
     */
    String lastFingerprint() {
        String sql = collectingSql;
        if (sql == null) {
            return null;
        }
        if (!sql.equals(fingerprintedSql)) {
            lastFingerprint = space.seclume.QueryFingerprint.of(sql);
            fingerprintedSql = sql;
        }
        return lastFingerprint;
    }
    private PgResultSet resultSet;
    private long updateCount = -1;
    private int maxRows;
    private int fetchSize;
    private boolean closed;
    private List<String> batch;
    /** {@code setQueryTimeout}, in seconds; 0 is no limit. */
    private int queryTimeout;

    PgStatement(PgConnection connection) {
        this.connection = connection;
        this.owner = connection.frontOrSelf();
        this.createdAt = connection.creationTrace();
    }

    // ---- executing -------------------------------------------------------

    @Override
    public boolean execute(String text) throws SQLException {
        String sql = escaped(text);
        run(sql);
        return resultSet != null;
    }

    @Override
    public ResultSet executeQuery(String text) throws SQLException {
        String sql = escaped(text);
        run(sql);
        if (resultSet == null) {
            throw new SQLException("the statement returned no rows: " + shape(sql)
                    + " - use executeUpdate for statements that do not select");
        }
        return resultSet;
    }

    @Override
    public int executeUpdate(String sql) throws SQLException {
        // Through executeLargeUpdate, the way the other three drivers do it,
        // so the refusal of a select lives in one place rather than two.
        return (int) Math.min(executeLargeUpdate(sql), Integer.MAX_VALUE);
    }

    @Override
    public long executeLargeUpdate(String text) throws SQLException {
        String sql = escaped(text);
        run(sql);
        if (resultSet != null) {
        // JDBC requires a SQLException when the statement produced rows:
        // executeUpdate promises a count, and a caller that gets 0 back from a
        // select believes the statement ran and changed nothing. The rows are
        // closed first, because leaving a cursor open on the way out of an
        // error is how the next call on this connection finds the stream mid
        // answer.
            closeCurrentRows();
            throw new SQLException("this statement returned rows: " + shape(sql)
                    + " - use executeQuery or execute for statements that select", "0100E");
        }
        return Math.max(updateCount, 0);
    }

    /** The rows of a statement that should not have produced any. */
    private void closeCurrentRows() {
        if (resultSet != null) {
            resultSet.discard();
        }
    }

    private void run(String sql) throws SQLException {
        underDeadline(sql, () -> runNow(sql));
    }

    /**
     * Runs one statement under this statement's time limit.
     *
     * <p>Here rather than in each caller because every execution path needs
     * it and there are four of them per driver. The body is what used to be
     * the method; the wrapper starts a clock, stops it whatever happens, and
     * turns a cancellation that the clock caused into a
     * {@link java.sql.SQLTimeoutException} - see
     * {@link space.seclume.internal.jdbc.Deadline}.
     */
    final void underDeadline(String sql, Work body) throws SQLException {
        try (space.seclume.internal.jdbc.Deadline deadline =
                     space.seclume.internal.jdbc.Deadline.forStatement(queryTimeout, this::stopNow,
                             () -> connection.session().transport().close())) {
            try {
                body.run();
            } catch (SQLException failed) {
                throw inDoubt(deadline.explain(failed), sql);
            }
            // And the statement that came back without failing: on MySQL a
            // cancelled SLEEP() succeeds, so a check only on the failure path
            // would let a timed-out statement through as a short answer.
            deadline.check();
        }
    }

    /**
     * A lost answer in auto-commit mode is a lost commit.
     *
     * <p>Every statement commits itself there, so a write whose answer never
     * arrived may have been applied - see
     * {@link space.seclume.TransactionResolutionUnknownException}. Inside a
     * transaction the same failure is not this: the server rolls an abandoned
     * transaction back, and the outcome is known.
     *
     * @param sql the statement, or {@code null} for a batch, which is always a
     *            write
     */
    final SQLException inDoubt(SQLException failure, String sql) {
        return connection.autoCommitNow()
                ? space.seclume.TransactionResolutionUnknownException.duringAutoCommit(failure, sql)
                : connection.afterFailure(failure);
    }

    /** One execution, for {@link #underDeadline}. */
    @FunctionalInterface
    interface Work {
        void run() throws SQLException;
    }

    /** What the deadline runs when the time is up. */
    private void stopNow() throws SQLException {
        connection.session().cancel();
    }

    private void runNow(String sql) throws SQLException {
        checkOpen();
        PgSession session = connection.session();
        collectingSql = sql;
        if (wantsBlocks()) {
            runInBlocks(session, sql);
            return;
        }
        decideStreaming(false);
        collect(session, handler -> session.statementQuery(sql, handler));
    }

    /**
     * Whether this plain statement should go the long way round.
     *
     * <p>Only when the caller asked for a fetch size and there is a
     * transaction to hold the portal. With the default of zero nothing here
     * changes, which is the point: the simple protocol stays the fast path
     * for the overwhelming majority of statements.
     */
    private boolean wantsBlocks() throws SQLException {
        return blockSize() > 0 && !connection.getAutoCommit();
    }

    /**
     * A plain statement, executed through the extended protocol so that a
     * fetch size can mean something.
     *
     * <p>The simple protocol has no row limit: the server sends every row of
     * the result and the driver has to take them all. So a
     * {@code createStatement()} with a fetch size used to read a whole table
     * into memory, where pgjdbc, Connector/J and ojdbc all hand back bounded
     * memory - measured, not assumed, in {@code FetchSizeProbe}. An
     * application that reads a large table the ordinary way would have had to
     * find that out for itself, which is not a thing a drop-in replacement
     * may ask of anybody.
     *
     * <p>The unnamed statement is used, so no plan is left on the server: this
     * is a one-shot execution. The portal has a name of its own, because other
     * statements run while its rows are read. The blocks themselves are fetched by {@code fetchNextBlock}, the same code
     * a prepared statement uses.
     */
    private void runInBlocks(PgSession session, String sql) throws SQLException {
        session.parseLater(UNNAMED, sql);
        decideStreaming(true);
        beginExecution(session, NO_PARAMETERS, UNNAMED, executeLimit(), sql);
    }

    /** PostgreSQL's unnamed prepared statement and portal - not kept by the server. */
    private static final String UNNAMED = "";

    /** A plain statement has none, and the object is immutable in practice. */
    private static final space.seclume.postgresql.PgParameters NO_PARAMETERS =
            new space.seclume.postgresql.PgParameters(0);

    /** What the caller issues themselves - simple or extended protocol. */
    @FunctionalInterface
    interface Execution {
        void run(PgSession.RowHandler handler) throws SQLException;
    }

    /**
     * Whether this result is being read in blocks - see {@link #setFetchSize}.
     *
     * <p>One condition from the protocol: only <b>inside a transaction</b>,
     * because outside it the {@code Sync} ends the implicit transaction and
     * takes the portal with it. A fetch size outside a transaction therefore
     * cannot be honoured by anyone, and is ignored here as it is everywhere
     * else.
     *
     * <p>It used to need a <b>prepared</b> statement as well, on the grounds
     * that only the extended protocol has a row limit. That is true of the
     * protocol and was the wrong conclusion for the driver: the answer is to
     * take a plain statement through the extended protocol rather than to
     * ignore what the caller asked for. See {@code runInBlocks}.
     */
    private boolean streaming;

    /** The row limit for the next execution: a block, or the whole result. */
    int executeLimit() throws SQLException {
        int max = getMaxRows();
        if (!streaming) {
            return max;
        }
        return max > 0 ? Math.min(max, fetchSize) : fetchSize;
    }

    /** The portal the rows come from, a block at a time; null when none is open. */
    private String portal;
    private PgSession portalOn;
    /** The server has more rows in {@link #portal}. */
    private boolean suspended;
    /** The rows of the blocks read so far - {@link #setMaxRows} counts over all of them. */
    private long blockRows;

    /** What the last execute of {@link #portal} came to. */
    private void blockRead(PgSession session) {
        blockRows += collectedRows;
        suspended = portal != null && session.isPortalSuspended();
        if (!suspended) {
            releasePortal();
        }
    }

    /** Lets go of the portal: read to its end, or nobody reads on. */
    void releasePortal() {
        if (portal != null) {
            portalOn.closePortalLater(portal);
            portal = null;
            portalOn = null;
        }
        suspended = false;
    }

    /** Decides once per execution whether the rows come in blocks. */
    void decideStreaming(boolean prepared) throws SQLException {
        streaming = prepared && blockSize() > 0 && !connection.getAutoCommit();
    }

    /** Whether {@link #fetchNextBlock} may still bring rows - the server has not said the result ended. */
    boolean mayFetchNextBlock() throws SQLException {
        // A portal is suspended when the row limit was reached - also when no
        // row is left: PostgreSQL does not look ahead.
        return block != null && suspended && !enough();
    }

    private boolean enough() throws SQLException {
        int max = getMaxRows();
        return max > 0 && blockRows >= max;
    }

    /**
     * Brings the next block of rows into the block the result set reads from.
     *
     * <p>The buffer is swapped, not copied: what the session read into becomes
     * the memory of the result again, and the memory the result had - whose
     * rows are read and done with - goes back to the session. A million rows
     * therefore cost the memory of one block, not of a million rows.
     */
    boolean fetchNextBlock() throws SQLException {
        if (!mayFetchNextBlock()) {
            return false;
        }
        PgSession session = connection.session();
        int max = getMaxRows();
        int limit = max > 0 ? (int) Math.min(max - blockRows, executeLimit()) : executeLimit();
        collecting = session;
        collected = block;
        collectedRows = 0;
        block.reset(block.fields());
        session.beginCollect();
        try {
            session.executeMore(portal, block.fields(), limit, this);
            blockRead(session);
        } finally {
            session.endCollect();
            if (session.isOpen()) {
                // A connection that broke while the rows arrived has freed
                // its buffers: swapping would read freed memory and replace
                // the real failure with "Already closed".
                collected.adopt(session::exchangeBuffer);
            }
            collected = null;
            collecting = null;
        }
        return block.rowCount() > 0;
    }

    /**
     * Executes and puts the rows straight into the native block along the way.
     *
     * <p>Both protocols end up here. The rows are <b>not</b> copied out: while
     * the answer is being read the receive buffer stays still, the reader only
     * writes down where each value is, and at the end this result takes the
     * whole buffer over and gives the session its own in exchange. A thousand
     * rows of three columns cost three thousand pairs of numbers instead of
     * three thousand copies.
     */

    void collect(PgSession session, Execution execution) throws SQLException {
        // Every statement this driver runs passes here, both protocols, which
        // is why the recording hangs off this method and not off the several
        // entry points above it. See space.seclume.jfr.
        space.seclume.jfr.Observed.Statement event =
                space.seclume.jfr.Observed.beginQuery("postgresql");
        connection.sessionState().note(collectingSql);
        boolean failed = true;
        try {
            collectInto(session, execution);
            failed = false;
        } finally {
            space.seclume.jfr.Observed.endQuery(event, "postgresql", collectingSql,
                    space.seclume.QueryFingerprint.Dialect.POSTGRESQL,
                    block != null ? rowsCollected : Math.max(0, updateCount), failed);
        }
    }

    /** How many rows the last collect took over - for the recording. */
    private long rowsCollected;

    private void collectInto(PgSession session, Execution execution) throws SQLException {
        closeResult();
        dropMoreResults();
        answers = 0;
        firstDescribed = false;
        // The statement is the handler itself. A lambda here would capture the
        // session, a one-element array for the block and another for the
        // counter - four objects per query, and a query that returns one row
        // should not allocate four objects before the row arrives.
        collecting = session;
        collected = null;
        collectedRows = 0;
        session.beginCollect();
        try {
            execution.run(this);
            blockRead(session);
        } catch (SQLException | RuntimeException e) {
            dropMoreResults();
            throw e;
        } finally {
            session.endCollect();
            if (collected != null && session.isOpen()) {
                // The buffer that holds the rows becomes the memory of this
                // result; the session gets the empty one in exchange.
                collected.adopt(session::exchangeBuffer);
            }
        }
        // A text of several statements answers once per statement; this
        // result is the first one's, and the session by now describes the
        // last. The others wait in moreResults - see getMoreResults.
        List<PgSession.Field> fields = answers > 0 ? firstFields : session.fields();
        String tag = answers > 0 ? firstTag : session.lastCommandTag();
        if (collected == null && !fields.isEmpty()) {
            collected = blockFor(fields);
        }
        block = collected;
        rowsCollected = collectedRows;
        collecting = null;
        collected = null;
        firstFields = null;
        resultSet = block == null ? null : new PgResultSet(block, this);
        updateCount = block != null ? -1 : affectedRows(tag);
    }

    // ---- several statements in one text --------------------------------------

    /**
     * The results after the first, in order: a {@link ResultBlock} for one
     * with rows, a {@code Long} for an update count. Only a plain statement
     * whose text holds several statements has any; the simple protocol
     * answers each of them on its own.
     *
     * <p>Before, the rows of every statement went into one block under the
     * first one's columns - {@code select 1; select 'a', 'b'} came back as
     * one result, the second statement's row read with the first one's
     * description.
     */
    private java.util.ArrayDeque<Object> moreResults;
    /** How many statements of the text have answered so far. */
    private int answers;
    private boolean firstDescribed;
    private List<PgSession.Field> firstFields;
    private String firstTag;
    /** The block of a later result being filled, or null. */
    private ResultBlock laterBlock;
    private int laterRows;
    /** A later result's block on show; it is this statement's to close. */
    private ResultBlock shownLater;

    @Override
    public void described() {
        if (answers == 0) {
            firstDescribed = true;
            return;
        }
        if (laterBlock != null) {
            laterBlock.close();
        }
        laterBlock = new ResultBlock(collecting.fields());
        laterRows = 0;
    }

    @Override
    public void completed(String commandTag) {
        if (answers == 0) {
            firstTag = commandTag;
            firstFields = firstDescribed ? collecting.fields() : List.of();
        } else {
            if (moreResults == null) {
                moreResults = new java.util.ArrayDeque<>();
            }
            moreResults.add(laterBlock != null ? laterBlock : (Object) affectedRows(commandTag));
            laterBlock = null;
        }
        answers++;
    }

    /** The queries this statement buffered in a pipeline block, closed with it. */
    private java.util.List<PgDeferredQuery> deferred;

    void keepDeferred(PgDeferredQuery query) {
        if (deferred == null) {
            deferred = new java.util.ArrayList<>();
        }
        deferred.add(query);
    }

    /** A pipelined query whose result was closed: it holds nothing any more. */
    void forgetDeferred(PgDeferredQuery query) {
        if (deferred != null) {
            deferred.remove(query);
        }
    }

    /** Ends the pipelined queries of this statement, sent or not, and frees their rows. */
    private void dropDeferred() {
        java.util.List<PgDeferredQuery> dropping = deferred;
        deferred = null;                 // a discard below closes a result, which forgets its query
        if (dropping != null) {
            for (PgDeferredQuery query : dropping) {
                query.discard();
            }
        }
    }

    /** How many pipelined queries this statement holds - for tests. */
    int deferredHeld() {
        return deferred == null ? 0 : deferred.size();
    }

    /** Frees the later results that are waiting or being filled. */
    private void dropMoreResults() {
        if (laterBlock != null) {
            laterBlock.close();
            laterBlock = null;
        }
        if (moreResults != null) {
            for (Object waiting : moreResults) {
                if (waiting instanceof ResultBlock later) {
                    later.close();
                }
            }
            moreResults.clear();
        }
    }

    /**
     * Takes one row over - called from inside the protocol read, once per row.
     *
     * <p>The row is a window onto the receive buffer and is gone as soon as
     * the next message is read, so it has to be copied here and not later.
     */
    @Override
    public void row(space.seclume.postgresql.Row row) throws SQLException {
        if (answers > 0) {
            if (laterBlock == null) {
                // A DataRow with no RowDescription before it: not PostgreSQL.
                throw new SQLException("the server sent a row for a result it never described",
                        "08P01");
            }
            // A later statement of the text: its own block, copied - the
            // receive buffer goes to the first result.
            if (maxRows == 0 || laterRows < maxRows) {
                laterBlock.appendCopy(row);
                laterRows++;
                ResultLimit limit = collecting.resultLimit();
                if (limit.isSet()) {
                    limit.check(laterBlock.bytes(), laterRows, collectingSql);
                }
            }
            return;
        }
        if (collected == null) {
            collected = blockFor(collecting.fields());
        }
        if (maxRows == 0 || collectedRows < maxRows) {
            collected.append(row);
            collectedRows++;
            // One comparison against a field that is zero when nothing is
            // configured - and the difference between an error that names the
            // query and an OutOfMemoryError that names nothing.
            ResultLimit limit = collecting.resultLimit();
            if (limit.isSet()) {
                limit.check(collected.bytes(), collectedRows, collectingSql);
            }
        }
    }

    /** Runs a prepared plan; the rows land the same way as above. */
    void beginExecution(PgSession session, space.seclume.postgresql.PgParameters params,
                        String statementName, int limit, String sql) throws SQLException {
        beginExecution(session, params, statementName, limit, sql, null);
    }

    /**
     * The same, for a statement whose result shape is already known - then the
     * {@code DESCRIBE} is left out. See {@code PgSession.bindAndExecute}.
     */
    void beginExecution(PgSession session, space.seclume.postgresql.PgParameters params,
                        String statementName, int limit, String sql,
                        java.util.List<PgSession.Field> known) throws SQLException {
        collectingSql = sql;
        String opened = streaming ? PgSession.newPortalName() : null;
        collect(session, handler -> {
            portal = opened;                    // the one before has been let go of by now
            portalOn = session;
            blockRows = 0;
            session.bindAndExecute(statementName, params, limit, handler, known,
                    opened == null ? PgSession.UNNAMED_PORTAL : opened);
        });
    }

    ResultSet currentResultSet() {
        return resultSet;
    }

    long updateCountValue() {
        return updateCount;
    }

    /**
     * The row count from the command tag - {@code "INSERT 0 2"},
     * {@code "UPDATE 7"}, {@code "SELECT 3"}. With {@code INSERT} the OID comes
     * before it, which has always been 0 since PostgreSQL 12.
     */
    static long affectedRows(String tag) {
        if (tag == null || tag.isEmpty()) {
            return 0;
        }
        int space = tag.lastIndexOf(' ');
        if (space < 0) {
            return 0;
        }
        try {
            return Long.parseLong(tag.substring(space + 1));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    // ---- results ---------------------------------------------------------

    @Override
    public ResultSet getResultSet() throws SQLException {
        checkOpen();
        return resultSet;
    }

    @Override
    public int getUpdateCount() throws SQLException {
        checkOpen();
        return (int) Math.min(updateCount, Integer.MAX_VALUE);
    }

    @Override
    public long getLargeUpdateCount() throws SQLException {
        checkOpen();
        return updateCount;
    }

    /**
     * The next result of a text of several statements - or none, which is
     * what every other execution has.
     */
    @Override
    public boolean getMoreResults() throws SQLException {
        checkOpen();
        closeCurrentResult();
        updateCount = -1;
        Object next = moreResults == null ? null : moreResults.poll();
        if (next instanceof ResultBlock later) {
            shownLater = later;
            block = later;
            resultSet = new PgResultSet(later, this);
            return true;
        }
        if (next instanceof Long count) {
            updateCount = count;
        }
        return false;
    }

    @Override
    public boolean getMoreResults(int current) throws SQLException {
        if (current == CLOSE_ALL_RESULTS) {
            // The pipelined queries' results too: a pool gives a kept statement
            // back with this call, and they belong to the borrower that ran them.
            checkOpen();
            dropDeferred();
        }
        return getMoreResults();
    }

    /**
     * The block of this statement, ready for a new result.
     *
     * <p>One per statement, reused - a new one would mean a native allocation
     * and a free for every single query.
     */
    private ResultBlock blockFor(List<PgSession.Field> fields) {
        if (reusable == null) {
            // A block another statement of this connection left behind, if
            // there is one: allocating and freeing one per statement is the
            // most expensive thing a shared arena can be asked to do.
            reusable = connection.takeSpareBlock();
        }
        if (reusable == null) {
            reusable = new ResultBlock(fields);
        } else {
            reusable.reset(fields);
        }
        return reusable;
    }

    /**
     * Ends the current result - without freeing the block, which the next
     * execution reuses. The memory goes back when the statement closes.
     */
    void closeResult() {
        if (generatedKeys != null) {
            generatedKeys.discard();
            generatedKeys = null;
        }
        closeCurrentResult();
    }

    private void closeCurrentResult() {
        releasePortal();
        if (resultSet != null) {
            resultSet.discard();
            resultSet = null;
        }
        block = null;
        if (shownLater != null) {
            shownLater.close();
            shownLater = null;
        }
    }

    // ---- batches ---------------------------------------------------------

    @Override
    public void addBatch(String text) throws SQLException {
        String sql = escaped(text);
        checkOpen();
        if (batch == null) {
            batch = new ArrayList<>();
        }
        batch.add(sql);
    }

    @Override
    public void clearBatch() throws SQLException {
        checkOpen();
        batch = null;
    }

    @Override
    public int[] executeBatch() throws SQLException {
        long[] counts = executeLargeBatch();
        int[] small = new int[counts.length];
        for (int i = 0; i < counts.length; i++) {
            small[i] = (int) Math.min(counts[i], Integer.MAX_VALUE);
        }
        return small;
    }

    @Override
    public long[] executeLargeBatch() throws SQLException {
        checkOpen();
        if (batch == null || batch.isEmpty()) {
            return new long[0];
        }
        // A failure can follow an already committed update. Never send that
        // update again when the caller uses this statement for another batch.
        List<String> pending = batch;
        batch = null;
        long[] counts = new long[pending.size()];
        for (int i = 0; i < counts.length; i++) {
            try {
                counts[i] = executeLargeUpdate(pending.get(i));
            } catch (SQLException failure) {
                throw space.seclume.internal.jdbc.BatchStopped.at(i, counts, failure);
            }
        }
        return counts;
    }

    // ---- settings --------------------------------------------------------

    @Override
    public int getMaxRows() {
        return maxRows;
    }

    @Override
    public void setMaxRows(int max) throws SQLException {
        if (max < 0) {
            throw new SQLException("maxRows must not be negative: " + max);
        }
        this.maxRows = max;
    }

    @Override
    public long getLargeMaxRows() {
        return maxRows;
    }

    @Override
    public void setLargeMaxRows(long max) throws SQLException {
        setMaxRows((int) Math.min(max, Integer.MAX_VALUE));
    }

    @Override
    public int getFetchSize() {
        return fetchSize;
    }

    /**
     * Accepted and remembered, but without effect: this state fetches every
     * result in one go. Reading portals in chunks is recorded in
     * {@code PROVENANCE.md} as an open point - a silent failure
     * would be worse here than an honest "not yet".
     */
    @Override
    public void setFetchSize(int rows) throws SQLException {
        if (rows < 0) {
            throw new SQLException("fetchSize must not be negative: " + rows);
        }
        this.fetchSize = rows;
    }

    @Override
    public int getFetchDirection() {
        return ResultSet.FETCH_FORWARD;
    }

    @Override
    public void setFetchDirection(int direction) throws SQLException {
        // A hint, as JDBC calls it: the rows come in the order the server
        // sends them whatever is hinted. Only a value that is no direction
        // at all is refused.
        space.seclume.internal.jdbc.ResultSetTypes.requireDirection(direction);
    }

    @Override
    public int getResultSetType() {
        return resultSetType;
    }

    /**
     * {@code TYPE_FORWARD_ONLY}, or {@code TYPE_SCROLL_INSENSITIVE}: then the
     * result is read whole and the cursor moves over it in any direction -
     * see {@link space.seclume.internal.jdbc.ResultSetTypes}.
     */
    private int resultSetType = ResultSet.TYPE_FORWARD_ONLY;

    void resultSetType(int type) {
        this.resultSetType = type;
    }

    /**
     * The fetch size that decides whether rows come in blocks: none for a
     * scrollable result, which has to be here whole before the cursor can
     * move back. {@link #getFetchSize} still says what was asked for.
     */
    int blockSize() {
        return resultSetType == ResultSet.TYPE_FORWARD_ONLY ? fetchSize : 0;
    }

    @Override
    public int getResultSetConcurrency() {
        return ResultSet.CONCUR_READ_ONLY;
    }

    @Override
    public int getResultSetHoldability() {
        return ResultSet.CLOSE_CURSORS_AT_COMMIT;
    }

    @Override
    public int getQueryTimeout() {
        return queryTimeout;
    }

    @Override
    public void setQueryTimeout(int seconds) throws SQLException {
        checkOpen();
        if (seconds < 0) {
            throw new SQLException("a query timeout cannot be negative: " + seconds,
                    "22023");
        }
        queryTimeout = seconds;
    }

    @Override
    public int getMaxFieldSize() throws SQLException {
        checkOpen();
        return maxFieldSize;
    }

    /** See {@link #setMaxFieldSize}; 0 for no limit. */
    private int maxFieldSize;

    /**
     * The most characters or bytes a text or binary column of this
     * statement's results hands out; the rest is dropped, as JDBC says. The
     * whole value still crosses the wire - it is cut where it is read.
     */
    @Override
    public void setMaxFieldSize(int max) throws SQLException {
        checkOpen();
        if (max < 0) {
            throw new SQLException("a maximum field size cannot be negative: " + max, "HY024");
        }
        maxFieldSize = max;
    }

    /**
     * Whether JDBC escapes in this statement's text are translated - on by
     * default, as JDBC requires. See
     * {@link space.seclume.internal.jdbc.JdbcEscapes}.
     */
    private boolean escapeProcessing = true;

    @Override
    public void setEscapeProcessing(boolean enable) throws SQLException {
        this.escapeProcessing = enable;
    }

    /** The text as the server has to see it. */
    final String escaped(String sql) {
        return escapeProcessing ? space.seclume.internal.jdbc.JdbcEscapes.translate(sql,
                space.seclume.internal.jdbc.JdbcEscapes.Dialect.POSTGRESQL) : sql;
    }

    @Override
    public void cancel() throws SQLException {
        // Not checkOpen(): JDBC requires a SQLException on a closed statement,
        // and that is what checkOpen throws - but the order matters, because
        // cancel is the one method on this class that is called from another
        // thread, and a closed statement is the ordinary outcome of the race
        // it is in.
        checkOpen();
        connection.session().cancel();
    }

    @Override
    public void setCursorName(String name) throws SQLException {
        // JDBC: where positioned update and delete are not supported, this
        // is a no-op - and seclume has neither.
        checkOpen();
    }

    @Override
    public void setPoolable(boolean poolable) {
        // A hint, not a promise - statement caching is up to the pool.
    }

    @Override
    public boolean isPoolable() {
        return false;
    }

    @Override
    public void closeOnCompletion() throws SQLException {
        checkOpen();
        closeOnCompletion = true;
    }

    /** Set by {@link #closeOnCompletion}: the result closing closes this too. */
    private boolean closeOnCompletion;

    @Override
    public boolean isCloseOnCompletion() throws SQLException {
        checkOpen();
        return closeOnCompletion;
    }

    // ---- generated keys --------------------------------------------------


    /**
     * Turns a statement into one that hands its rows back.
     *
     * <p>PostgreSQL has no separate channel for generated keys, and it does
     * not need one: {@code returning} makes the insert answer with the rows it
     * wrote, keys and all. So "generated keys" here is a rewrite, not a second
     * protocol - and that is also why it is honest: what comes back is what
     * the server really stored, not what the client hoped for.
     *
     * <p>A statement that already says {@code returning} is left alone; asking
     * for keys twice would be a syntax error.
     *
     * @param columns the columns wanted, or {@code null} for all of them
     */
    static String withReturning(String sql, String[] columns) {
        String trimmed = sql.strip();
        while (trimmed.endsWith(";")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1).strip();
        }
        if (saysReturning(trimmed)) {
            return trimmed;
        }
        if (columns == null || columns.length == 0) {
            return trimmed + " returning *";
        }
        StringBuilder text = new StringBuilder(trimmed); // seclume-allow: statement text, never a secret
        text.append(" returning ");
        for (int i = 0; i < columns.length; i++) {
            if (i > 0) {
                text.append(", ");
            }
            text.append(quoteName(columns[i]));
        }
        return text.toString();
    }

    /** Whether the last word outside a literal is already a returning clause. */
    private static boolean saysReturning(String sql) {
        String plain = sql.toLowerCase(java.util.Locale.ROOT);
        int at = plain.lastIndexOf("returning");
        if (at < 0) {
            return false;
        }
        // Only count it when it stands as a word of its own.
        boolean beforeIsSpace = at == 0 || Character.isWhitespace(plain.charAt(at - 1));
        int after = at + "returning".length();
        boolean afterIsSpace = after >= plain.length()
                || Character.isWhitespace(plain.charAt(after));
        return beforeIsSpace && afterIsSpace;
    }

    /** A column name as the server has to read it - quoted, quotes doubled. */
    private static String quoteName(String name) {
        return "\"" + name.replace("\"", "\"\"") + "\"";
    }

    /**
     * The rows the statement wrote back.
     *
     * <p>Empty when the statement was not asked for keys - JDBC wants an empty
     * result set there, not an exception.
     */
    @Override
    public ResultSet getGeneratedKeys() throws SQLException {
        checkOpen();
        if (generatedKeys == null) {
            // The current query owns the reusable block and any suspended portal.
            // Even an empty set of keys must be independent of both.
            generatedKeys = new space.seclume.internal.jdbc.ListResultSet(this);
        }
        return generatedKeys;
    }

    /** Set by the connection when the caller asked for generated keys. */
    void expectGeneratedKeys() {
        this.wantsGeneratedKeys = true;
    }

    boolean wantsGeneratedKeys() {
        return wantsGeneratedKeys;
    }

    /** Takes the result of a rewritten statement over as the keys. */
    void keepAsGeneratedKeys() {
        this.generatedKeys = resultSet;
        this.resultSet = null;
        this.updateCount = Math.max(this.updateCount, block == null ? 0 : block.rowCount());
    }

    private boolean wantsGeneratedKeys;
    private space.seclume.internal.jdbc.ReadOnlyResultSet generatedKeys;

    @Override
    public boolean execute(String sql, int autoGeneratedKeys) throws SQLException {
        return executeWithKeys(sql, autoGeneratedKeys != Statement.NO_GENERATED_KEYS);
    }

    @Override
    public boolean execute(String sql, int[] columnIndexes) throws SQLException {
        return executeWithKeys(sql, true);
    }

    @Override
    public boolean execute(String sql, String[] columnNames) throws SQLException {
        wantsGeneratedKeys = true;
        boolean hasResult = execute(withReturning(sql, columnNames));
        keepAsGeneratedKeys();
        return hasResult && generatedKeys == null;
    }

    @Override
    public int executeUpdate(String sql, int autoGeneratedKeys) throws SQLException {
        return (int) Math.min(executeLargeUpdate(sql, autoGeneratedKeys), Integer.MAX_VALUE);
    }

    @Override
    public int executeUpdate(String sql, int[] columnIndexes) throws SQLException {
        return (int) Math.min(executeLargeUpdate(sql, columnIndexes), Integer.MAX_VALUE);
    }

    @Override
    public int executeUpdate(String sql, String[] columnNames) throws SQLException {
        return (int) Math.min(executeLargeUpdate(sql, columnNames), Integer.MAX_VALUE);
    }

    @Override
    public long executeLargeUpdate(String sql, int autoGeneratedKeys) throws SQLException {
        if (autoGeneratedKeys == Statement.NO_GENERATED_KEYS) {
            return executeLargeUpdate(sql);
        }
        executeWithKeys(sql, true);
        return Math.max(updateCount, 0);
    }

    @Override
    public long executeLargeUpdate(String sql, int[] columnIndexes) throws SQLException {
        execute(sql, columnIndexes);
        return Math.max(updateCount, 0);
    }

    @Override
    public long executeLargeUpdate(String sql, String[] columnNames) throws SQLException {
        execute(sql, columnNames);
        return Math.max(updateCount, 0);
    }

    private boolean executeWithKeys(String sql, boolean wantsKeys) throws SQLException {
        if (!wantsKeys) {
            return execute(sql);
        }
        wantsGeneratedKeys = true;
        boolean hasResult = execute(withReturning(sql, null));
        keepAsGeneratedKeys();
        return hasResult && generatedKeys == null;
    }

    // ---- state -----------------------------------------------------------

    @Override
    public Connection getConnection() throws SQLException {
        checkOpen();
        return owner;
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            closeResult();
            dropMoreResults();
            dropDeferred();
            if (reusable != null) {
                // Not freed: the connection keeps it for the next statement.
                // See PgConnection#takeSpareBlock for what that is worth.
                connection.recycleBlock(reusable);
                reusable = null;
            }
            connection.forget(this);
        }
    }

    @Override
    public boolean isClosed() {
        return closed;
    }

    @Override
    public SQLWarning getWarnings() {
        return null;
    }

    @Override
    public void clearWarnings() {
        // There are no collected warnings, so there is nothing to clear.
    }

    void checkOpen() throws SQLException {
        if (closed) {
            throw new SQLException("this statement is closed");
        }
        connection.checkOpen();
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        if (iface.isInstance(this)) {
            return iface.cast(this);
        }
        throw new SQLException("not a wrapper for " + iface.getName());
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) {
        return iface.isInstance(this);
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

    /** JDBC's own doubles the quotes alone - see {@link PgQuoting}. */
    @Override
    public String enquoteLiteral(String value) throws SQLException {
        return PgQuoting.literal(value);
    }

    /** {@code N'...'} where the value needs no escape string; PostgreSQL has no {@code N E'...'}. */
    @Override
    public String enquoteNCharLiteral(String value) throws SQLException {
        return value.indexOf('\\') < 0 ? "N" + PgQuoting.literal(value) : PgQuoting.literal(value);
    }
}
