package space.seclume.pool;

import java.sql.Array;
import java.sql.Blob;
import java.sql.CallableStatement;
import java.sql.Clob;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.NClob;
import java.sql.PreparedStatement;
import java.sql.SQLClientInfoException;
import java.sql.SQLException;
import java.sql.SQLWarning;
import java.sql.SQLXML;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Struct;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executor;

/**
 * The connection the application holds in its hand.
 *
 * <p>It passes everything through to the real connection, with one difference:
 * {@link #close()} closes nothing but gives back. That is the whole point of a
 * pool - application code writes
 * {@code try (Connection c = dataSource.getConnection())} and does not have to
 * know whether a pool sits behind it.
 *
 * <p>Before it goes back, things are tidied up: an open transaction is rolled
 * back, and settings the application changed return to their starting values.
 * Without that the next application inherits an {@code autoCommit=false} or a
 * {@code readOnly} it never set - and the failure then shows up somewhere else
 * entirely.
 *
 * <p>If something goes wrong while tidying up, the connection is not
 * put back but closed. A connection in an unknown state
 * is worse than a missing one.
 */
final class PooledConnection implements Connection,
        space.seclume.internal.jdbc.FailedTransaction {

    @Override
    public boolean transactionFailed() {
        return delegate instanceof space.seclume.internal.jdbc.FailedTransaction own
                && own.transactionFailed();
    }

    private final SeclumePool pool;
    private final PoolEntry entry;
    /** Not final: a broken connection is replaced underneath the application. */
    private Connection delegate;
    /** Statements this connection keeps between borrows, or {@code null}. */
    private final StatementCache statements;

    /**
     * The yes/no state of this handle, one bit each. As sixteen booleans and
     * three copies of the entry's initial settings the handle was 72 bytes,
     * allocated on every borrow, against HikariCP's 56 - see PoolBenchmark
     * with the GC profiler. A bit costs nothing to test, and a borrow writes
     * two of them.
     */
    private int flags;
    private static final int TOUCHED_AUTO_COMMIT = 1 << 0;
    private static final int TOUCHED_READ_ONLY = 1 << 1;
    private static final int TOUCHED_ISOLATION = 1 << 2;
    private static final int TOUCHED_NETWORK_TIMEOUT = 1 << 3;
    private static final int CLOSED = 1 << 4;
    private static final int BROKEN = 1 << 5;
    private static final int AUTO_COMMIT_ON = 1 << 6;
    private static final int READ_ONLY_ON = 1 << 7;
    private static final int TOUCHED_CATALOG = 1 << 8;
    private static final int TOUCHED_SCHEMA = 1 << 9;
    /** Work done since the last commit, rollback or autocommit change. */
    private static final int WORK_SINCE_BOUNDARY = 1 << 10;
    /** A savepoint stands - then there is a transaction with a shape to it. */
    private static final int SAVEPOINT_STANDING = 1 << 11;
    /** Somebody creates statements without end - then we stop counting and stop rebuilding. */
    private static final int TOO_MANY_STATEMENTS = 1 << 12;
    /** One rebuild per borrow: twice in a row is a server saying no. */
    private static final int RENEWED_ONCE = 1 << 13;
    /** Whether anything at all was asked of the connection while it was out. */
    private static final int USED = 1 << 14;
    /**
     * Whether the driver connection was reached at all - wider than
     * {@link #USED}: a validation or an abort does not make the session need
     * a reset, but either can leave the driver closed underneath.
     */
    private static final int REACHED = 1 << 15;
    /**
     * {@code unwrap} handed out the driver's own connection, its session, or another object
     * of the driver's that no view can stand in for. Nothing can bind such an object to this
     * borrow: kept by the application, it ran in the next borrower's session. The connection
     * is therefore closed at the return rather than lent again (review, 15.12.2026).
     */
    private static final int RAW = 1 << 16;
    private static final int TOUCHED_HOLDABILITY = 1 << 17;
    private static final int TOUCHED_TYPE_MAP = 1 << 18;
    private static final int TOUCHED_CLIENT_INFO = 1 << 19;

    private boolean is(int bit) {
        return (flags & bit) != 0;
    }

    private void set(int bit, boolean on) {
        flags = on ? flags | bit : flags & ~bit;
    }

    /** Set by the first setNetworkTimeout of this borrow, with what was there before. */
    private int initialNetworkTimeout;

    // What a rebuild has to put back, and what forbids one. All of it is
    // written on the calling thread and read on the calling thread: a borrowed
    // connection belongs to one thread at a time.
    private int isolation;

    /**
     * Settings few borrowers touch, each with what it was when this borrow
     * first changed it - asked then, once, not on every handout - so that the
     * return puts it back and a rebuild sets it again. A connection is not
     * lent to the next borrower on another borrower's database or schema - a
     * tenant chosen by {@code setSchema} stays that tenant's - nor with its
     * client identifier, its cursor holdability or its type map: those live
     * in the driver's connection object, and no session reset on the server
     * clears them.
     *
     * <p>In an object of their own, made by the first change: as fields they
     * were paid by every borrow, and most borrows change none of them.
     */
    private static final class Changed {
        String catalog;
        String schema;
        String catalogAtBorrow;
        String schemaAtBorrow;
        int holdability;
        int holdabilityAtBorrow;
        Map<String, Class<?>> typeMap;
        Map<String, Class<?>> typeMapAtBorrow;
        /** The whole client info as it was, and as the borrower made it since. */
        Properties clientInfoAtBorrow;
        Properties clientInfo;
        /** The borrower's network timeout, for a rebuild. */
        int networkTimeout;
        Executor networkExecutor;
    }

    private Changed changed;

    private Changed changed() {
        if (changed == null) {
            changed = new Changed();
        }
        return changed;
    }
    /**
     * Statements handed out during this borrow; a rebuild needs them closed.
     *
     * <p><b>Null until the first one.</b> It used to be allocated eagerly, and
     * an {@code ArrayList} with room for four is some 64 bytes - paid by every
     * borrow, including the many that never create a statement at all. That was
     * the whole difference to HikariCP in allocation: 120 bytes per
     * borrow-and-return against 56. Measured with the GC profiler, which says
     * it to the byte while the timing at this scale says nothing.
     */
    private List<Statement> handedOut;

    /**
     * The state to restore comes from the entry, which read it when the
     * connection was opened - asking the driver here would put a round trip
     * into every handout.
     */
    PooledConnection(SeclumePool pool, PoolEntry entry, StatementCache statements) {
        this.pool = pool;
        this.entry = entry;
        this.statements = statements;
        this.delegate = entry.connection();
        set(AUTO_COMMIT_ON, entry.initialAutoCommit());
        set(READ_ONLY_ON, entry.initialReadOnly());
        this.isolation = entry.initialIsolation();
        front(this);
    }

    /**
     * Tells the driver connection which handle its statements name as their
     * connection - see {@link space.seclume.internal.jdbc.Fronted}. Without
     * it, Spring's {@code queryForStream} closed the driver's connection
     * behind the pool's back and the pool lost one connection per stream.
     */
    private void front(Connection handle) {
        space.seclume.internal.jdbc.Fronted fronted = entry.fronted();
        if (fronted != null) {
            fronted.front(handle);
        }
    }

    /**
     * For a handle over a connection taken over in the middle of its work:
     * whatever differs from the pool's defaults counts as touched, so that the
     * return puts it back - and an open transaction counts as work, so that
     * nothing renews the connection underneath it.
     */
    void adopted() throws SQLException {
        set(AUTO_COMMIT_ON, delegate.getAutoCommit());
        set(TOUCHED_AUTO_COMMIT, is(AUTO_COMMIT_ON) != entry.initialAutoCommit());
        set(READ_ONLY_ON, delegate.isReadOnly());
        set(TOUCHED_READ_ONLY, is(READ_ONLY_ON) != entry.initialReadOnly());
        isolation = delegate.getTransactionIsolation();
        set(TOUCHED_ISOLATION, isolation != entry.initialIsolation());
        set(WORK_SINCE_BOUNDARY, !is(AUTO_COMMIT_ON));
        set(USED, true);
        // A short timeout the giver's borrower chose: kept, it closed the connection under
        // whoever borrowed it here next. The catalog and the schema are the session reset's.
        int timeout = SeclumePool.networkTimeoutOf(delegate);
        if (timeout != pool.ownNetworkTimeout()) {
            initialNetworkTimeout = pool.ownNetworkTimeout();
            set(TOUCHED_NETWORK_TIMEOUT, true);
            changed().networkTimeout = timeout;
            changed().networkExecutor = Runnable::run;
        }
    }

    /**
     * Gives the connection up for good - see {@link SeclumePool#detach}. The
     * handle is closed afterwards; what it handed out goes with it.
     */
    Connection giveUp() {
        set(CLOSED, true);
        if (handedOut != null) {
            for (Statement statement : handedOut) {
                try {
                    statement.close();
                } catch (SQLException ignored) {
                    // it goes either way
                }
            }
            handedOut.clear();
        }
        // The connection is the caller's now: its statements name it, not
        // this closed handle, through which nothing works any more.
        front(null);
        return delegate;
    }

    SeclumePool pool() {
        return pool;
    }

    PoolEntry entry() {
        return entry;
    }

    boolean isGivenUp() {
        return is(CLOSED);
    }

    // ---- Zurueckgeben ----------------------------------------------------

    @Override
    public void close() {
        if (is(CLOSED)) {
            return;      // JDBC requires a second close() to do nothing
        }
        set(CLOSED, true);
        // An Error out of the restore - a StackOverflowError on a hostile
        // rollback answer - is passed on, but only after the connection went
        // back as broken: thrown from here, it left the entry borrowed with
        // its permit for good, and a pool of one never lent again.
        Error fatal = null;
        if (!is(BROKEN)) {
            try {
                restore();
            } catch (SQLException | RuntimeException e) {
                set(BROKEN, true);
            } catch (Error e) {
                set(BROKEN, true);
                fatal = e;
            }
        }
        // Not asked when the driver was never reached: nothing can have closed it.
        if (!is(BROKEN) && (is(USED) || is(REACHED)) && isDelegateGone()) {
            // The statement that killed it ran on the driver's own object and
            // never came through this class, so nothing marked it - see the
            // note on call(). Asking the driver costs nothing: a seclume
            // connection knows its socket is gone without going to the server.
            //
            // Without this the pool parks a dead connection, and the next
            // checkout hands it straight back out because it was returned a
            // moment ago (see the validation window). The application then
            // gets the same failure for as long as requests keep arriving,
            // which is how a database that went away for two seconds took the
            // pool with it. Found by ChaosBenchmark.
            set(BROKEN, true);
        }
        if (is(RAW)) {
            set(BROKEN, true);              // see RAW: never lent again
        }
        front(null);
        if (!is(BROKEN) && settling != null && settling.resetOwed()) {
            // The reset is on its way; its answer is read before the
            // connection is lent again - see SeclumePool.settle.
            entry.owe(settling);
        }
        pool.release(entry, is(BROKEN));
        settling = null;
        if (fatal != null) {
            throw fatal;
        }
    }

    /** The reset sent by the last restore(), whose answer is read before lending. */
    private space.seclume.SessionReset settling;

    /**
     * Statements the borrower left open are closed here, and said so: an
     * unclosed statement holds a cursor on the server - ORA-01000 after
     * enough of them - and outlives the request that forgot it. With leak
     * detection on, the warning says where each one was made.
     */
    private void closeLeftStatements() {
        java.util.List<space.seclume.OpenStatements.Opened> left;
        try {
            if (!delegate.isWrapperFor(space.seclume.OpenStatements.class)) {
                closeHandedOut();
                return;
            }
            left = delegate.unwrap(space.seclume.OpenStatements.class).openStatements();
        } catch (SQLException | RuntimeException notOffered) {
            closeHandedOut();
            return;
        }
        if (left.isEmpty()) {
            return;
        }
        java.util.List<space.seclume.OpenStatements.Opened> leaked = new java.util.ArrayList<>();
        for (space.seclume.OpenStatements.Opened one : left) {
            if (statements == null || !statements.holds(one.statement())
                    && !statements.couldNotClose(one.statement())) {
                leaked.add(one);
            }
        }
        if (leaked.isEmpty()) {
            return;
        }
        for (space.seclume.OpenStatements.Opened one : leaked) {
            try {
                one.statement().close();
            } catch (SQLException ignored) {
                set(BROKEN, true);
            }
        }
        pool.statementsLeaked(leaked);
    }

    /**
     * A driver that cannot list its open statements: the ones this borrow was handed are
     * closed - closing a closed one changes nothing. Kept by the application, they ran on
     * the next borrower's session (review, 15.12.2026); the handed statements refuse after
     * the return anyway, this frees what they hold on the server. When there were more than
     * the list keeps, not all of them are known: the connection is not lent again.
     */
    private void closeHandedOut() {
        if (is(TOO_MANY_STATEMENTS)) {
            set(BROKEN, true);
        }
        if (handedOut == null) {
            return;
        }
        for (Statement statement : handedOut) {
            try {
                statement.close();
            } catch (SQLException | RuntimeException failedClose) {
                // A foreign driver cannot confirm which statements are still open.
                set(BROKEN, true);
            }
        }
    }

    /**
     * The driver's {@link space.seclume.SessionReset}, or null. A foreign
     * driver that does not offer it - or cannot even say so without throwing
     * - is simply not asked: its connection goes back as it always did.
     */
    private space.seclume.SessionReset sessionReset() {
        try {
            return delegate.isWrapperFor(space.seclume.SessionReset.class)
                    ? delegate.unwrap(space.seclume.SessionReset.class) : null;
        } catch (SQLException | RuntimeException notOffered) {
            return null;
        }
    }

    /** Returns the connection to the state it was handed out in. */
    private void restore() throws SQLException {
        // Only when a transaction can actually be open: with autoCommit on
        // there is nothing to roll back, and asking the driver costs more than
        // the flag this class already knows.
        if (is(TOUCHED_AUTO_COMMIT) ? !delegate.getAutoCommit() : !entry.initialAutoCommit()) {
            // What was not committed was not intended.
            delegate.rollback();
        }
        if (is(TOUCHED_AUTO_COMMIT) && delegate.getAutoCommit() != entry.initialAutoCommit()) {
            delegate.setAutoCommit(entry.initialAutoCommit());
        }
        if (is(TOUCHED_READ_ONLY) && delegate.isReadOnly() != entry.initialReadOnly()) {
            delegate.setReadOnly(entry.initialReadOnly());
        }
        if (is(TOUCHED_ISOLATION) && delegate.getTransactionIsolation() != entry.initialIsolation()) {
            delegate.setTransactionIsolation(entry.initialIsolation());
        }
        // The session reset below does not cover these on every database:
        // MySQL's COM_RESET_CONNECTION keeps the current database, and a
        // foreign driver may have no reset at all.
        if (is(TOUCHED_CATALOG) && !java.util.Objects.equals(delegate.getCatalog(),
                changed.catalogAtBorrow)) {
            if (changed.catalogAtBorrow == null) {
                throw new SQLException("the borrower chose a catalog where there was none, and "
                        + "none cannot be chosen again - the connection is closed rather than "
                        + "lent on that catalog");
            }
            delegate.setCatalog(changed.catalogAtBorrow);
        }
        if (is(TOUCHED_SCHEMA) && !java.util.Objects.equals(delegate.getSchema(),
                changed.schemaAtBorrow)) {
            if (changed.schemaAtBorrow == null) {
                throw new SQLException("the borrower chose a schema where there was none, and "
                        + "none cannot be chosen again - the connection is closed rather than "
                        + "lent on that schema");
            }
            delegate.setSchema(changed.schemaAtBorrow);
        }
        // These three live in the driver's connection object: no reset on the
        // server clears them. A cursor held over commits, a client identifier
        // an audit or a row policy reads, a type map - each would be the next
        // borrower's.
        if (is(TOUCHED_HOLDABILITY) && delegate.getHoldability() != changed.holdabilityAtBorrow) {
            delegate.setHoldability(changed.holdabilityAtBorrow);
        }
        if (is(TOUCHED_TYPE_MAP) && !java.util.Objects.equals(delegate.getTypeMap(),
                changed.typeMapAtBorrow)) {
            delegate.setTypeMap(changed.typeMapAtBorrow);
        }
        if (is(TOUCHED_CLIENT_INFO) && !changed.clientInfoAtBorrow.equals(delegate.getClientInfo())) {
            delegate.setClientInfo(changed.clientInfoAtBorrow);
        }
        // A timeout one borrower chose for its own work - HikariCP-style
        // around a validation, or a short one for a quick lookup - would
        // otherwise close the next borrower's long report half way.
        if (is(TOUCHED_NETWORK_TIMEOUT) && delegate.getNetworkTimeout() != initialNetworkTimeout) {
            delegate.setNetworkTimeout(Runnable::run, initialNetworkTimeout);
        }
        // Only when something was actually asked of the connection: if
        // nothing was, nothing can have warned. The call looks free and is
        // not - on several drivers it is a synchronized method, and it sits on
        // the path of every single return.
        if (is(USED)) {
            delegate.clearWarnings();
        }
        // SQL text cannot reveal side effects hidden in functions or procedures.
        // Always reset a used session before another borrower can receive it.
        space.seclume.SessionReset session = is(USED) ? sessionReset() : null;
        if (session != null && statements != null) {
            // Before the driver lists what is open: they go with the reset in any case, and the
            // list names each statement by its fingerprint, worked out anew at every return.
            statements.closeAll();
        }
        if (is(USED)) {
            closeLeftStatements();
            if (statements != null) {
                statements.forgetHandedOut();
            }
        }
        if (session != null) {
            if (statements != null) {
                // Again, so that nothing outlives the reset, whatever closing the others did.
                statements.closeAll(); // mutation-equivalent: a returned connection's statement is not given back to the cache
            }
            if (session instanceof space.seclume.Pipelined block && block.isPipelining()) {
                // The mode lives in the driver, and no reset on the server ends it: the next
                // borrower's updates would be buffered, and sent whenever something asks for
                // an answer - or never.
                throw new SQLException("a pipeline block was left open - "
                        + "the connection is closed rather than lent in it");
            }
            settling = session;
            if (!session.resetSessionState()) {
                throw new SQLException("the session cannot be fully reset - "
                        + "the connection is closed rather than lent again");
            }
        } else if (is(USED) && pool.settings().getResetSql() != null) {
            // A driver without a reset of its own: the configured SQL, or the
            // last borrower's role and settings go to the next one.
            try (java.sql.Statement reset = delegate.createStatement()) {
                reset.execute(pool.settings().getResetSql());
            }
            if (!delegate.getAutoCommit()) {
                delegate.commit();
            }
        } else if (is(USED)) {
            pool.noSessionReset();
        }
    }

    /** Counts as used - see SeclumePool: a session context was set on borrow. */
    void markUsed() {
        set(USED, true);
    }

    @Override
    public boolean isClosed() {
        // Also closed when the pool cut the connection underneath - on
        // shutdown after the drain - without this handle being returned.
        return is(CLOSED) || entry.state() == PoolEntry.State.CLOSED;
    }

    private void checkOpen() throws SQLException {
        if (is(CLOSED)) {
            throw new SQLException(
                    "this connection was already returned to the pool", "08003");
        }
    }

    /**
     * Runs a call, and where it is honest, survives the connection breaking.
     *
     * <p>The SQLState class {@code 08} means "connection". A syntax error says
     * nothing about the connection; throwing it away for that would be waste.
     *
     * <p>A broken connection used to end here: marked, handed on, retired on
     * return. It still does whenever the application could notice the
     * difference. But in the common case it cannot: nothing is open, nothing is
     * half-done, and the call that failed is one the connection itself answers.
     * Then a new connection is opened - the secret source is asked again, which
     * is the whole reason this is possible without keeping a password anywhere -
     * the session settings are put back, and the call is repeated once. The
     * application saw a connection from a pool, and it still has one.
     *
     * <p>Repeated <b>once</b>. A second failure straight after is a server that
     * is gone, not a socket that was dropped, and retrying into that would turn
     * one error into a wait.
     *
     * <p><b>How far this reaches, so that it is not read as more.</b> Only
     * calls on the connection itself come through here. A statement that has
     * already been handed out runs on the driver's own object, so a server
     * that goes away mid-statement is reported to the application and nothing
     * is repeated - which is the right answer twice over: the pool does not
     * know whether the server had already done the work, and repeating a
     * prepared statement would mean having kept its parameter values
     * somewhere, in a library whose whole point is not keeping values
     * anywhere.
     *
     * <p>So the promise is "the next request works, this one fails", and
     * {@code FailoverWithoutClusterTest} pins both halves of it against all
     * four databases. What catches the common case is the check on the way out
     * - see {@link PoolSettings#getValidationBypassWindow()} - which is also
     * why that window is a trade and not an oversight: a connection returned
     * shortly before its server went away goes out unchecked.
     */
    private <T> T call(SqlCall<T> action) throws SQLException {
        return call(action, true);
    }

    private <T> T call(SqlCall<T> action, boolean repeatable) throws SQLException {
        checkOpen();
        set(USED, true);
        try {
            return record(action.run(delegate));
        } catch (SQLException e) {
            if (!isConnectionFailure(e)) {
                throw e;
            }
            if (!repeatable || space.seclume.TransactionResolutionUnknownException.SQL_STATE
                    .equals(e.getSQLState()) || !canRenew()) {
                set(BROKEN, true);
                throw e;
            }
            try {
                renew();
            } catch (SQLException cannot) {
                // No new connection either - then the first failure is the one
                // worth telling, with this one attached to it.
                set(BROKEN, true);
                e.addSuppressed(cannot);
                throw e;
            }
            try {
                return record(action.run(delegate));
            } catch (SQLException again) {
                set(BROKEN, true);
                again.addSuppressed(e);
                throw again;
            }
        }
    }

    /** Whether the driver already knows the connection is gone - no round trip. */
    private boolean isDelegateGone() {
        try {
            return delegate.isClosed();
        } catch (SQLException | RuntimeException cannotEvenSay) {
            // Unchecked too: thrown out of close(), it kept the entry borrowed.
            return true;
        }
    }

    private static boolean isConnectionFailure(SQLException e) {
        return e.getSQLState() != null && e.getSQLState().startsWith("08");
    }

    /**
     * Whether the application could tell the difference.
     *
     * <p>Every one of these says the same thing in a different way: is there
     * something on this connection whose outcome nobody can establish any
     * more? An open transaction, a statement still in the application's hand, a
     * savepoint - each of them would have to be silently dropped, and silently
     * dropping work is how a booking happens twice.
     *
     * <p>And state the session was given beyond JDBC's own settings: those
     * the pool puts back, a {@code SET} it cannot - it never kept the text.
     */
    private boolean canRenew() {
        if (is(BROKEN) || is(RENEWED_ONCE) || is(TOO_MANY_STATEMENTS)
                || is(SAVEPOINT_STANDING) || is(WORK_SINCE_BOUNDARY)) {
            return false;
        }
        if (!pool.settings().isRenewBrokenConnections()) {
            return false;
        }
        // A SET, a temporary table, a session variable since the borrow began:
        // the new connection would run without it, and the application would
        // not be told - its next query against another search_path, in another
        // time zone, for another tenant. The driver noted it as it passed and
        // answers without a round trip, the connection being gone. Its "no" is
        // not proof (a function can set state unseen), its "yes" is enough.
        space.seclume.SessionReset session = sessionReset();
        if (session != null && session.sessionStateChanged()) {
            return false;
        }
        // The driver's "no" is a guess from the SQL text: select
        // app.enter_tenant(42) or a DO block sets a role or a tenant it never
        // sees, and the renewed connection ran the borrower's next statement
        // as the login role. Once a statement was handed out, closed or not,
        // the session may hold what the borrower relies on - only a borrow
        // that has run nothing yet is renewed.
        return handedOut == null || handedOut.isEmpty();
    }

    /** A new connection, set up the way this one was. */
    private void renew() throws SQLException {
        pool.renew(entry);
        delegate = entry.connection();
        // The new connection names this handle too: unfronted, its metadata
        // and results named the driver's own connection, which closed under
        // the pool and outlived the borrow.
        front(this);
        set(RENEWED_ONCE, true);
        if (handedOut != null) {
            handedOut.clear();
        }
        if (is(AUTO_COMMIT_ON) != entry.initialAutoCommit()) {
            delegate.setAutoCommit(is(AUTO_COMMIT_ON));
        }
        if (is(READ_ONLY_ON) != entry.initialReadOnly()) {
            delegate.setReadOnly(is(READ_ONLY_ON));
        }
        if (isolation != entry.initialIsolation()) {
            delegate.setTransactionIsolation(isolation);
        }
        // Catalog and schema only when they were set here: asking a fresh
        // connection to go where it already is costs a round trip for nothing.
        if (is(TOUCHED_CATALOG)) {
            delegate.setCatalog(changed.catalog);
        }
        if (is(TOUCHED_SCHEMA)) {
            delegate.setSchema(changed.schema);
        }
        if (is(TOUCHED_HOLDABILITY)) {
            delegate.setHoldability(changed.holdability);
        }
        if (is(TOUCHED_TYPE_MAP)) {
            delegate.setTypeMap(changed.typeMap);
        }
        if (is(TOUCHED_CLIENT_INFO)) {
            delegate.setClientInfo(changed.clientInfo);
        }
        // Gone silently otherwise: a borrower's short timeout, or a long one
        // for a report, on the old connection only.
        if (is(TOUCHED_NETWORK_TIMEOUT)) {
            delegate.setNetworkTimeout(changed.networkExecutor, changed.networkTimeout);
        }
    }

    /**
     * Notes what came out, because a rebuild depends on it.
     *
     * <p>Centrally rather than in each of the ten methods that hand out a
     * statement - one of them would be forgotten, and forgetting one here means
     * rebuilding under an open statement.
     */
    @SuppressWarnings("unchecked") // each handle implements what it wraps
    private <T> T record(T result) {
        if (result instanceof Statement statement) {
            recordStatement(statement);
            return (T) handed(statement);
        }
        if (result instanceof Savepoint) {
            set(SAVEPOINT_STANDING, true);
        }
        return result;
    }

    /**
     * The statement as the borrower gets it: its getConnection() is this
     * handle, not the driver's connection - closed there it closed under the
     * pool, and kept it outlived the borrow as the next borrower's session.
     */
    private Statement handed(Statement statement) {
        if (statement instanceof CachedPreparedStatement cached) {
            return cached;                               // a handle already
        }
        if (statement instanceof java.sql.CallableStatement call) {
            return new HandedCallableStatement(call, this);
        }
        if (statement instanceof PreparedStatement prepared) {
            return new HandedPreparedStatement(prepared, this);
        }
        return new HandedStatement(statement, this);
    }

    /** Work that ran without a statement of this handle: in a transaction it forbids a rebuild. */
    void worked() {
        if (!is(AUTO_COMMIT_ON)) {
            set(WORK_SINCE_BOUNDARY, true);
        }
    }

    private void recordStatement(Statement statement) {
        {
            // Inside a transaction a statement is work, whether or not it
            // is still open by the time anything breaks.
            worked(); // mutation-equivalent: the statement noted below forbids the rebuild by itself - see canRenew
            if (handedOut == null) {
                handedOut = new ArrayList<>(4);
            }
            if (handedOut.size() >= 64) {
                // Only what is still open has to be closed at the return: a
                // request that ran a hundred statements and closed each cost a
                // new login, and a secret-source call, every time. Asked here,
                // once per 64 statements, not on each one - a statement knows
                // locally whether it is closed. One that cannot say is kept.
                handedOut.removeIf(PooledConnection::isSurelyClosed);
            }
            if (handedOut.size() >= 64) {
                set(TOO_MANY_STATEMENTS, true);
            } else {
                handedOut.add(statement);
            }
        }
    }

    private static boolean isSurelyClosed(Statement statement) {
        try {
            return statement.isClosed();
        } catch (SQLException | RuntimeException cannotSay) {
            return false;
        }
    }

    private void run(SqlAction action) throws SQLException {
        run(action, true);
    }

    private void run(SqlAction action, boolean repeatable) throws SQLException {
        call(c -> {
            action.run(c);
            return null;
        }, repeatable);
    }

    @FunctionalInterface
    private interface SqlCall<T> {
        T run(Connection connection) throws SQLException;
    }

    @FunctionalInterface
    private interface SqlAction {
        void run(Connection connection) throws SQLException;
    }

    // ---- everything else passes through ----------------------------------

    @Override
    public Statement createStatement() throws SQLException {
        return call(Connection::createStatement);
    }

    @Override
    public PreparedStatement prepareStatement(String sql) throws SQLException {
        // Only this plain form is cached. The variants that ask for generated
        // keys or a scrollable result set mean something different every time,
        // and a cache that returns "close enough" is worse than none.
        if (statements == null) {
            return call(c -> c.prepareStatement(sql));
        }
        return call(c -> CachedPreparedStatement.wrap(statements, sql,
                statements.take(c, sql), this));
    }

    @Override
    public CallableStatement prepareCall(String sql) throws SQLException {
        return call(c -> c.prepareCall(sql));
    }

    @Override
    public Statement createStatement(int type, int concurrency) throws SQLException {
        return call(c -> c.createStatement(type, concurrency));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int type, int concurrency)
            throws SQLException {
        return call(c -> c.prepareStatement(sql, type, concurrency));
    }

    @Override
    public CallableStatement prepareCall(String sql, int type, int concurrency)
            throws SQLException {
        return call(c -> c.prepareCall(sql, type, concurrency));
    }

    @Override
    public Statement createStatement(int type, int concurrency, int holdability)
            throws SQLException {
        return call(c -> c.createStatement(type, concurrency, holdability));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int type, int concurrency,
                                              int holdability) throws SQLException {
        return call(c -> c.prepareStatement(sql, type, concurrency, holdability));
    }

    @Override
    public CallableStatement prepareCall(String sql, int type, int concurrency, int holdability)
            throws SQLException {
        return call(c -> c.prepareCall(sql, type, concurrency, holdability));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int autoGeneratedKeys)
            throws SQLException {
        return call(c -> c.prepareStatement(sql, autoGeneratedKeys));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, int[] columnIndexes)
            throws SQLException {
        return call(c -> c.prepareStatement(sql, columnIndexes));
    }

    @Override
    public PreparedStatement prepareStatement(String sql, String[] columnNames)
            throws SQLException {
        return call(c -> c.prepareStatement(sql, columnNames));
    }

    @Override
    public String nativeSQL(String sql) throws SQLException {
        return call(c -> c.nativeSQL(sql));
    }

    @Override
    public void setAutoCommit(boolean autoCommit) throws SQLException {
        set(TOUCHED_AUTO_COMMIT, true);
        boolean changing = autoCommit != is(AUTO_COMMIT_ON);
        // Turning it on commits. Repeating the current mode leaves even
        // work inherited from a previous handle and its savepoints intact.
        run(c -> c.setAutoCommit(autoCommit), !changing || !autoCommit);
        if (changing) {
            set(AUTO_COMMIT_ON, autoCommit);
            set(WORK_SINCE_BOUNDARY, false);
            set(SAVEPOINT_STANDING, false);
        }
    }

    @Override
    public boolean getAutoCommit() throws SQLException {
        return call(Connection::getAutoCommit);
    }

    @Override
    public void commit() throws SQLException {
        run(Connection::commit, false);
        set(WORK_SINCE_BOUNDARY, false);
        set(SAVEPOINT_STANDING, false);
    }

    @Override
    public void rollback() throws SQLException {
        run(Connection::rollback);
        set(WORK_SINCE_BOUNDARY, false);
        set(SAVEPOINT_STANDING, false);
    }

    @Override
    public DatabaseMetaData getMetaData() throws SQLException {
        return call(Connection::getMetaData);
    }

    @Override
    public void setReadOnly(boolean readOnly) throws SQLException {
        set(TOUCHED_READ_ONLY, true);
        run(c -> c.setReadOnly(readOnly));
        set(READ_ONLY_ON, readOnly);
    }

    @Override
    public boolean isReadOnly() throws SQLException {
        return call(Connection::isReadOnly);
    }

    @Override
    public void setCatalog(String catalog) throws SQLException {
        if (!is(TOUCHED_CATALOG)) {
            changed().catalogAtBorrow = call(Connection::getCatalog);
        }
        run(c -> c.setCatalog(catalog));
        changed().catalog = catalog;
        set(TOUCHED_CATALOG, true);
    }

    @Override
    public String getCatalog() throws SQLException {
        return call(Connection::getCatalog);
    }

    @Override
    public void setTransactionIsolation(int level) throws SQLException {
        set(TOUCHED_ISOLATION, true);
        run(c -> c.setTransactionIsolation(level));
        this.isolation = level;
    }

    @Override
    public int getTransactionIsolation() throws SQLException {
        return call(Connection::getTransactionIsolation);
    }

    @Override
    public SQLWarning getWarnings() throws SQLException {
        return call(Connection::getWarnings);
    }

    @Override
    public void clearWarnings() throws SQLException {
        run(Connection::clearWarnings);
    }

    @Override
    public Map<String, Class<?>> getTypeMap() throws SQLException {
        return call(Connection::getTypeMap);
    }

    @Override
    public void setTypeMap(Map<String, Class<?>> map) throws SQLException {
        if (!is(TOUCHED_TYPE_MAP)) {
            // A copy: the driver may hand out the map it keeps, and change it.
            Map<String, Class<?>> before = call(Connection::getTypeMap);
            changed().typeMapAtBorrow = before == null ? null : new java.util.HashMap<>(before);
            changed.typeMap = changed.typeMapAtBorrow;
            // Before the change: one that fails half way is put back too.
            set(TOUCHED_TYPE_MAP, true);
        }
        run(c -> c.setTypeMap(map));
        changed.typeMap = map;
    }

    @Override
    public void setHoldability(int holdability) throws SQLException {
        if (!is(TOUCHED_HOLDABILITY)) {
            changed().holdabilityAtBorrow = call(Connection::getHoldability);
            changed.holdability = changed.holdabilityAtBorrow;
            set(TOUCHED_HOLDABILITY, true);
        }
        run(c -> c.setHoldability(holdability));
        changed.holdability = holdability;
    }

    @Override
    public int getHoldability() throws SQLException {
        return call(Connection::getHoldability);
    }

    @Override
    public Savepoint setSavepoint() throws SQLException {
        return call(Connection::setSavepoint);
    }

    @Override
    public Savepoint setSavepoint(String name) throws SQLException {
        return call(c -> c.setSavepoint(name));
    }

    @Override
    public void rollback(Savepoint savepoint) throws SQLException {
        run(c -> c.rollback(savepoint));
        // Still inside a transaction, and still nothing a new connection could
        // carry over - the savepoint belonged to the session that is gone.
    }

    @Override
    public void releaseSavepoint(Savepoint savepoint) throws SQLException {
        run(c -> c.releaseSavepoint(savepoint));
    }

    @Override
    public Clob createClob() throws SQLException {
        return call(Connection::createClob);
    }

    @Override
    public Blob createBlob() throws SQLException {
        return call(Connection::createBlob);
    }

    @Override
    public NClob createNClob() throws SQLException {
        return call(Connection::createNClob);
    }

    @Override
    public SQLXML createSQLXML() throws SQLException {
        return call(Connection::createSQLXML);
    }

    @Override
    public boolean isValid(int timeout) throws SQLException {
        set(REACHED, true);
        return !is(CLOSED) && delegate.isValid(timeout);
    }

    /**
     * Not through {@link #call}: JDBC lets these throw nothing but a
     * {@link SQLClientInfoException}. A returned handle refuses - the
     * connection behind it is the next borrower's by then, and a client
     * identifier set through it labelled their session in the server's audit.
     */
    @Override
    public void setClientInfo(String name, String value) throws SQLClientInfoException {
        Properties wanted = clientInfoBeforeChange();
        delegate.setClientInfo(name, value);
        if (value == null) {
            wanted.remove(name);
        } else {
            wanted.setProperty(name, value);
        }
    }

    @Override
    public void setClientInfo(Properties properties) throws SQLClientInfoException {
        Properties wanted = clientInfoBeforeChange();
        delegate.setClientInfo(properties);
        // The whole set replaces what was there, JDBC says.
        wanted.clear();
        if (properties != null) {
            properties.stringPropertyNames().forEach(name ->
                    wanted.setProperty(name, properties.getProperty(name)));
        }
    }

    /** Refuses on a returned handle; notes the client info as it was at the first change. */
    private Properties clientInfoBeforeChange() throws SQLClientInfoException {
        if (is(CLOSED)) {
            throw new SQLClientInfoException(
                    "this connection was already returned to the pool", "08003", Map.of());
        }
        set(USED, true);                                 // reached, too: see REACHED
        Changed noted = changed();
        if (!is(TOUCHED_CLIENT_INFO)) {
            Properties before;
            try {
                before = delegate.getClientInfo();
            } catch (SQLException cannotSay) {
                throw new SQLClientInfoException("the client info cannot be read, so it could "
                        + "not be put back for the next borrower - it is not changed",
                        cannotSay.getSQLState(), Map.of(), cannotSay);
            }
            noted.clientInfoAtBorrow = new Properties();
            if (before != null) {
                before.stringPropertyNames().forEach(name ->
                        noted.clientInfoAtBorrow.setProperty(name, before.getProperty(name)));
            }
            noted.clientInfo = (Properties) noted.clientInfoAtBorrow.clone();
            // Before the change: one that fails half way is put back too.
            set(TOUCHED_CLIENT_INFO, true);
        }
        return noted.clientInfo;
    }

    @Override
    public String getClientInfo(String name) throws SQLException {
        return call(c -> c.getClientInfo(name));
    }

    @Override
    public Properties getClientInfo() throws SQLException {
        return call(Connection::getClientInfo);
    }

    @Override
    public Array createArrayOf(String typeName, Object[] elements) throws SQLException {
        return call(c -> c.createArrayOf(typeName, elements));
    }

    @Override
    public Struct createStruct(String typeName, Object[] attributes) throws SQLException {
        return call(c -> c.createStruct(typeName, attributes));
    }

    @Override
    public void setSchema(String schema) throws SQLException {
        if (!is(TOUCHED_SCHEMA)) {
            changed().schemaAtBorrow = call(Connection::getSchema);
        }
        run(c -> c.setSchema(schema));
        changed().schema = schema;
        set(TOUCHED_SCHEMA, true);
    }

    @Override
    public String getSchema() throws SQLException {
        return call(Connection::getSchema);
    }

    /**
     * {@code abort} means: end this connection right now. It does not go back
     * into the pool - a caller who aborts has a reason.
     */
    @Override
    public void abort(Executor executor) throws SQLException {
        if (is(CLOSED)) {
            // JDBC: an abort of a closed connection does nothing. The driver's
            // connection is the next borrower's by now - a late watchdog would
            // end their session in the middle of their transaction.
            return;
        }
        set(BROKEN, true);
        set(REACHED, true);
        delegate.abort(executor);
        close();
    }

    @Override
    public void setNetworkTimeout(Executor executor, int milliseconds) throws SQLException {
        if (!is(TOUCHED_NETWORK_TIMEOUT)) {
            initialNetworkTimeout = call(Connection::getNetworkTimeout);
            set(TOUCHED_NETWORK_TIMEOUT, true);
        }
        run(c -> c.setNetworkTimeout(executor, milliseconds));
        changed().networkTimeout = milliseconds;
        changed().networkExecutor = executor;
    }

    @Override
    public int getNetworkTimeout() throws SQLException {
        return call(Connection::getNetworkTimeout);
    }

    /** A driver object no view stands in for was handed out through {@code handle}: see RAW. */
    static void exposed(Connection handle) {
        if (handle instanceof PooledConnection pooled) {
            pooled.set(RAW, true);
        }
    }

    /**
     * A vendor statement may expose the physical connection through getConnection(), and a
     * vendor result set its statement.
     */
    static <T> T unwrapStatement(Connection handle, Object view, java.sql.Wrapper driver,
                                 Class<T> type) throws SQLException {
        if (type.isInstance(view)) {
            return type.cast(view);
        }
        T extension = driver.unwrap(type);
        if (handle instanceof PooledConnection pooled) {
            pooled.set(RAW, true);
        }
        return extension;
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        checkOpen();
        if (iface.isInstance(this)) {
            return iface.cast(this);
        }
        set(USED, true);
        T found = delegate.unwrap(iface);
        Object view = BorrowViews.view(this, iface, found);
        if (view != null) {
            return iface.cast(view);
        }
        set(RAW, true);
        return found;
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) throws SQLException {
        if (iface.isInstance(this)) {
            return true;
        }
        set(REACHED, true);
        return delegate.isWrapperFor(iface);
    }

    /**
     * The real connection behind it - for tests.
     *
     * <p>Not via {@code unwrap(Connection.class)}: per JDBC that returns this
     * very object, because it is a {@code Connection} itself.
     */
    Connection delegate() {
        return delegate;
    }

    @Override
    public String toString() {
        return "PooledConnection[" + (is(CLOSED) ? "returned" : "in use") + "]";
    }
}
