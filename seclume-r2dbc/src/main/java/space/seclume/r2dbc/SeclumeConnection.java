package space.seclume.r2dbc;

import java.sql.Savepoint;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import io.r2dbc.spi.Batch;
import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionMetadata;
import io.r2dbc.spi.IsolationLevel;
import io.r2dbc.spi.Statement;
import io.r2dbc.spi.TransactionDefinition;
import io.r2dbc.spi.ValidationDepth;
import io.r2dbc.spi.Wrapped;
import reactor.core.publisher.Mono;

/**
 * An R2DBC connection over one seclume JDBC connection, its calls in order on
 * a lane of their own (see {@link Lane}).
 *
 * <p>{@link #unwrap()} hands out the JDBC connection underneath - for what
 * R2DBC has no word for, and for moving the session elsewhere: run that as
 * a task on this connection's lane ({@link #onLane}), where nothing else
 * touches it meanwhile.
 *
 * <p>Closing it closes the JDBC connection, which a seclume pool takes back
 * - with the session reset that comes with every return.
 */
final class SeclumeConnection implements Connection, Wrapped<java.sql.Connection> {

    private final java.sql.Connection jdbc;
    private final Lane lane;
    private final Placeholders.Dialect dialect;
    private final Map<String, Savepoint> savepoints = new HashMap<>();
    private volatile boolean autoCommit = true;
    private volatile IsolationLevel isolation = IsolationLevel.READ_COMMITTED;
    /**
     * What a {@link TransactionDefinition} changed, to be put back when its
     * transaction ends: its isolation level and read-only are the
     * transaction's, as R2DBC has them, not the connection's from then on. A
     * read-only transaction left the connection read-only, and the next one -
     * or the pool's next borrower - failed on its first write. Null for
     * nothing to put back.
     */
    private IsolationLevel isolationBefore;
    private Boolean readOnlyBefore;
    private final ConnectionMetadata metadata;

    /** Made on the lane - it asks the JDBC connection what it is. */
    SeclumeConnection(java.sql.Connection jdbc, Lane lane, Placeholders.Dialect dialect)
            throws java.sql.SQLException {
        this.jdbc = jdbc;
        this.lane = lane;
        this.dialect = dialect;
        this.autoCommit = jdbc.getAutoCommit();
        this.isolation = isolation(jdbc.getTransactionIsolation());
        java.sql.DatabaseMetaData meta = jdbc.getMetaData();
        String product = meta.getDatabaseProductName();
        String version = meta.getDatabaseProductVersion();
        this.metadata = new ConnectionMetadata() {
            @Override
            public String getDatabaseProductName() {
                return product;
            }

            @Override
            public String getDatabaseVersion() {
                return version;
            }
        };
    }

    @Override
    public java.sql.Connection unwrap() {
        return jdbc;
    }

    /**
     * Runs {@code work} on this connection's lane, after everything
     * subscribed to before it and before anything after - the quiet point to
     * act on the JDBC connection directly.
     */
    public <T> Mono<T> onLane(java.util.concurrent.Callable<T> work) {
        return lane.call(work);
    }

    @Override
    public Mono<Void> beginTransaction() {
        return lane.run(() -> {
            jdbc.setAutoCommit(false);
            autoCommit = false;
        });
    }

    @Override
    public Mono<Void> beginTransaction(TransactionDefinition definition) {
        return lane.run(() -> {
            IsolationLevel asked = definition.getAttribute(TransactionDefinition.ISOLATION_LEVEL);
            // Before anything changes: a level that cannot be mapped fails the begin.
            IsolationLevel level = asked == null ? null : standard(asked);
            Boolean readOnly = definition.getAttribute(TransactionDefinition.READ_ONLY);
            Duration lockWait = definition.getAttribute(TransactionDefinition.LOCK_WAIT_TIMEOUT);
            String limit = lockWait == null ? null : lockWaitSql(lockWait);
            if (lockWait != null && limit == null) {
                throw noLockWait();
            }
            // Only a transaction started here may be rolled back by undoTheBegin.
            // A repeated begin with the same settings has nothing to do.
            if (!jdbc.getAutoCommit()) {
                if (limit != null || (level != null && !level.equals(isolation))
                        || (readOnly != null && readOnly != jdbc.isReadOnly())) {
                    throw new java.sql.SQLException("cannot change the definition of an active "
                            + "transaction", "25001");
                }
                return;
            }
            try {
                if (level != null && !level.equals(isolation)) {
                    IsolationLevel before = isolation;
                    jdbc.setTransactionIsolation(jdbcIsolation(level));
                    isolationBefore = before;
                    isolation = level;
                }
                if (readOnly != null) {
                    boolean before = jdbc.isReadOnly();
                    if (readOnly != before) {
                        jdbc.setReadOnly(readOnly);
                        readOnlyBefore = before;
                    }
                }
                if (limit != null && dialect != Placeholders.Dialect.POSTGRESQL) {
                    lockWaitBefore = lockWaitNow();
                    execute(limit);
                }
                jdbc.setAutoCommit(false);
                autoCommit = false;
                if (limit != null && dialect == Placeholders.Dialect.POSTGRESQL) {
                    execute(limit.replace("set ", "set local "));   // over with the transaction
                }
            } catch (java.sql.SQLException | RuntimeException failed) {
                undoTheBegin(failed);
                throw failed;
            }
        });
    }

    /**
     * A begin that failed half way puts back what it had changed.
     *
     * <p>Otherwise the next transaction on this connection - begun without a
     * definition - ran under the isolation and read-only setting of the one
     * that never started. Where putting it back fails as well, the connection
     * is closed: nobody can say what it would run the next transaction under.
     */
    private void undoTheBegin(Exception failed) {
        try {
            if (!jdbc.getAutoCommit()) {
                // The switch went through after all: nothing ran in it yet.
                jdbc.rollback();
                jdbc.setAutoCommit(true);
            }
            autoCommit = true;
            restoreAfterTransaction();
        } catch (java.sql.SQLException | RuntimeException undo) {
            failed.addSuppressed(undo);
            isolationBefore = null;
            readOnlyBefore = null;
            lockWaitBefore = null;
            try {
                jdbc.close();
            } catch (java.sql.SQLException | RuntimeException closing) {
                failed.addSuppressed(closing);
            }
        }
    }

    @Override
    public Mono<Void> commitTransaction() {
        return lane.run(() -> {
            if (!jdbc.getAutoCommit()) {
                boolean failed = hasFailed();
                jdbc.commit();
                afterwards(true);
                refuseIf(failed);
            }
        });
    }

    /**
     * Whether a statement of the transaction failed and PostgreSQL will answer its commit with
     * a rollback. JDBC's commit returns as if nothing were wrong, as pgjdbc's does; who writes
     * for R2DBC and went on after an error is told, as by its own driver for PostgreSQL.
     */
    private boolean hasFailed() throws java.sql.SQLException {
        if (jdbc instanceof space.seclume.internal.jdbc.FailedTransaction own) {
            return own.transactionFailed();
        }
        return jdbc.isWrapperFor(space.seclume.internal.jdbc.FailedTransaction.class)
                && jdbc.unwrap(space.seclume.internal.jdbc.FailedTransaction.class)
                        .transactionFailed();
    }

    private static void refuseIf(boolean failed) throws java.sql.SQLException {
        if (failed) {
            throw new java.sql.SQLException("nothing was committed: a statement of the "
                    + "transaction had failed, and the server rolled it back", "40000");
        }
    }

    @Override
    public Mono<Void> rollbackTransaction() {
        return lane.run(() -> {
            if (!jdbc.getAutoCommit()) {
                jdbc.rollback();
                afterwards(true);
            }
        });
    }

    /**
     * The transaction has ended: auto-commit is on again, and what its definition changed is put
     * back. What fails here is no failure of the commit or the rollback, and is not reported as
     * one - told that a commit had failed, an application would do the work twice. But the
     * connection is no longer what it says it is: read-only or at another isolation level, it
     * ran the next transaction under them. It is closed, for good in a pool too, and whoever
     * uses it next is told so.
     *
     * @param autoCommitToo whether that is still to be done
     */
    private void afterwards(boolean autoCommitToo) {
        try {
            if (autoCommitToo) {
                jdbc.setAutoCommit(true);
            }
            autoCommit = true;
            savepoints.clear();
            restoreAfterTransaction();
        } catch (java.sql.SQLException | RuntimeException failed) {
            autoCommit = true;
            savepoints.clear();
            LOG.log(System.Logger.Level.WARNING, "the transaction ended, and what it had changed "
                    + "on its connection could not be put back ({0}): the connection is closed",
                    failed instanceof java.sql.SQLException sql ? "SQLState " + sql.getSQLState()
                            : failed.getClass().getSimpleName());
            try (jdbc) {
                jdbc.abort(Runnable::run);
            } catch (java.sql.SQLException | RuntimeException closing) {
                // It goes one way or the other.
            }
        }
    }

    private static final System.Logger LOG = System.getLogger(SeclumeConnection.class.getName());

    @Override
    public Mono<Void> createSavepoint(String name) {
        return lane.run(() -> {
            if (jdbc.getAutoCommit()) {
                // R2DBC: a savepoint outside a transaction begins one.
                jdbc.setAutoCommit(false);
                autoCommit = false;
            }
            savepoints.put(name, jdbc.setSavepoint(name));
        });
    }

    @Override
    public Mono<Void> releaseSavepoint(String name) {
        return lane.run(() -> {
            Savepoint savepoint = savepoints.remove(name);
            if (savepoint != null) {
                jdbc.releaseSavepoint(savepoint);
            }
        });
    }

    @Override
    public Mono<Void> rollbackTransactionToSavepoint(String name) {
        return lane.run(() -> {
            Savepoint savepoint = savepoints.get(name);
            if (savepoint == null) {
                throw new java.sql.SQLException("no savepoint named '" + name + "'", "3B001");
            }
            jdbc.rollback(savepoint);
        });
    }

    @Override
    public Statement createStatement(String sql) {
        return new SeclumeStatement(jdbc, lane, sql, dialect, queryTimeoutSeconds);
    }

    @Override
    public Batch createBatch() {
        return new SeclumeBatch(jdbc, lane, queryTimeoutSeconds);
    }

    @Override
    public boolean isAutoCommit() {
        return autoCommit;
    }

    @Override
    public Mono<Void> setAutoCommit(boolean value) {
        return lane.run(() -> {
            // Switched back on, it commits the transaction open: that ends
            // it as a commit does - its savepoints go, and what its
            // definition changed is put back.
            boolean ending = value && !jdbc.getAutoCommit();
            boolean failed = ending && hasFailed();
            jdbc.setAutoCommit(value);
            autoCommit = value;
            if (ending) {
                afterwards(false);
                refuseIf(failed);
            }
        });
    }

    @Override
    public IsolationLevel getTransactionIsolationLevel() {
        return isolation;
    }

    @Override
    public Mono<Void> setTransactionIsolationLevel(IsolationLevel asked) {
        if (asked == null) {
            throw new IllegalArgumentException("isolationLevel must not be null");
        }
        return lane.run(() -> {
            IsolationLevel level = standard(asked);
            jdbc.setTransactionIsolation(jdbcIsolation(level));
            isolation = level;
            // Asked for in its own words: it stays, the transaction's end
            // does not take it back.
            isolationBefore = null;
        });
    }

    @Override
    public Mono<Void> setLockWaitTimeout(Duration timeout) {
        // An empty Mono used to answer success and set nothing.
        String set = lockWaitSql(timeout);
        if (set == null) {
            return Mono.error(Errors.translate(noLockWait()));
        }
        return lane.run(() -> {
            execute(set);
            lockWaitBefore = null;               // asked for in its own words: it stays
        });
    }

    private void execute(String sql) throws java.sql.SQLException {
        try (java.sql.Statement statement = jdbc.createStatement()) {
            statement.execute(sql);
        }
    }

    /** No portable JDBC call; each database has its own statement for it, Oracle none. */
    private String lockWaitSql(Duration timeout) {
        long millis = upTo(timeout, 1_000_000L, Integer.MAX_VALUE);
        return switch (dialect) {
            case POSTGRESQL -> "set lock_timeout = " + millis;
            case MYSQL -> "set innodb_lock_wait_timeout = " + Math.max(1, (millis + 999) / 1000);
            case SQLSERVER -> "set lock_timeout " + (millis == 0 ? -1 : millis);
            case ORACLE -> null;
        };
    }

    private static java.sql.SQLException noLockWait() {
        return new java.sql.SQLFeatureNotSupportedException("Oracle has no session setting for a "
                + "lock wait timeout - use select ... for update wait n in the statement", "0A000");
    }

    /**
     * What puts back the limit there was before a transaction with one of its own; null for
     * nothing to put back.
     */
    private String lockWaitBefore;

    private String lockWaitNow() throws java.sql.SQLException {
        boolean mysql = dialect == Placeholders.Dialect.MYSQL;
        try (java.sql.Statement statement = jdbc.createStatement();
             java.sql.ResultSet now = statement.executeQuery(mysql
                     ? "select @@innodb_lock_wait_timeout" : "select @@lock_timeout")) {
            now.next();
            return (mysql ? "set innodb_lock_wait_timeout = " : "set lock_timeout ")
                    + now.getLong(1);
        }
    }

    @Override
    public Mono<Void> setStatementTimeout(Duration timeout) {
        // Kept and set on every JDBC statement as its query timeout - whole
        // seconds, at least one. An empty Mono used to answer success and
        // leave every statement without a bound.
        int seconds = (int) upTo(timeout, 1_000_000_000L, Integer.MAX_VALUE);
        // In the order of the connection's operations, when subscribed - not
        // when the publisher is made: a publisher nobody subscribed to changed
        // the next statement.
        return lane.run(() -> queryTimeoutSeconds = seconds);
    }

    /**
     * A timeout in whole units of {@code unitNanos}, rounded up - a positive
     * timeout never becomes none - and at most {@code most}. Zero is none.
     *
     * @throws IllegalArgumentException for null or a negative timeout, as the
     *         R2DBC API asks
     */
    static long upTo(Duration timeout, long unitNanos, long most) {
        if (timeout == null) {
            throw new IllegalArgumentException("a timeout cannot be null - Duration.ZERO is none");
        }
        if (timeout.isNegative()) {
            throw new IllegalArgumentException("a timeout cannot be negative: " + timeout);
        }
        if (timeout.isZero()) {
            return 0;
        }
        long unitsPerSecond = 1_000_000_000L / unitNanos;
        if (timeout.getSeconds() >= most / unitsPerSecond) {
            return most;
        }
        long whole = timeout.getSeconds() * unitsPerSecond + timeout.getNano() / unitNanos;
        return Math.min(most, timeout.getNano() % unitNanos == 0 ? whole : whole + 1);
    }

    /** The query timeout statements created from now on run under, 0 for none. */
    private volatile int queryTimeoutSeconds;

    @Override
    public Mono<Boolean> validate(ValidationDepth depth) {
        if (lane.isClosed()) {
            return Mono.just(false);
        }
        if (depth == ValidationDepth.LOCAL) {
            return lane.call(() -> !jdbc.isClosed()).onErrorReturn(false);
        }
        return lane.call(() -> jdbc.isValid(5)).onErrorReturn(false);
    }

    @Override
    public ConnectionMetadata getMetadata() {
        return metadata;
    }

    @Override
    public Mono<Void> close() {
        // Closing twice is nothing, as R2DBC asks.
        // The lane is closed before close() completes, not after: whoever
        // asks next - validate() in R2DBC's own suite - has to see it closed,
        // or hands a task to a thread that is about to go.
        return Mono.defer(() -> lane.isClosed() ? Mono.empty()
                : lane.run(() -> {
                    lane.closeOpenStatements();
                    // A transaction still open is rolled back here, not left to
                    // whatever closing means underneath - a pool's return, a
                    // driver's close: its writes and locks end with this
                    // connection, before anyone else gets the session.
                    try {
                        if (!jdbc.isClosed() && !jdbc.getAutoCommit()) {
                            jdbc.rollback();
                        }
                    } finally {
                        jdbc.close();
                    }
                })
                        .onErrorResume(failure -> Mono.fromRunnable(lane::close)
                                .then(Mono.error(failure)))
                        .then(Mono.fromRunnable(lane::close)));
    }

    /**
     * Puts back what the transaction's definition changed - after the
     * transaction ended, since a database may refuse to change either in the
     * middle of one. On the lane.
     */
    private void restoreAfterTransaction() throws java.sql.SQLException {
        IsolationLevel level = isolationBefore;
        Boolean readOnly = readOnlyBefore;
        String lockWait = lockWaitBefore;
        isolationBefore = null;
        readOnlyBefore = null;
        lockWaitBefore = null;
        if (level != null) {
            jdbc.setTransactionIsolation(jdbcIsolation(level));
            isolation = level;
        }
        if (readOnly != null) {
            jdbc.setReadOnly(readOnly);
        }
        if (lockWait != null) {
            execute(lockWait);
        }
    }

    /**
     * One of the four standard levels, for {@code level} in any case and with
     * an underscore or a space between its words - {@code IsolationLevel}
     * compares its text exactly. Any other level - SNAPSHOT, a misspelling -
     * fails: JDBC has no number for it, and run as another level it would
     * weaken the isolation the application asked for without a word.
     */
    private static IsolationLevel standard(IsolationLevel level) throws java.sql.SQLException {
        String words = level.asSql().trim().replaceAll("[\\s_]+", " ").toUpperCase(java.util.Locale.ROOT);
        for (IsolationLevel known : new IsolationLevel[] {IsolationLevel.READ_UNCOMMITTED,
                IsolationLevel.READ_COMMITTED, IsolationLevel.REPEATABLE_READ, IsolationLevel.SERIALIZABLE}) {
            if (known.asSql().equals(words)) {
                return known;
            }
        }
        throw new java.sql.SQLFeatureNotSupportedException(
                "isolation level '" + level.asSql() + "' is not supported", "0A000");
    }

    /** JDBC's number for one of the four levels {@link #standard} answers. */
    private static int jdbcIsolation(IsolationLevel level) {
        if (IsolationLevel.READ_UNCOMMITTED.equals(level)) {
            return java.sql.Connection.TRANSACTION_READ_UNCOMMITTED;
        }
        if (IsolationLevel.READ_COMMITTED.equals(level)) {
            return java.sql.Connection.TRANSACTION_READ_COMMITTED;
        }
        if (IsolationLevel.REPEATABLE_READ.equals(level)) {
            return java.sql.Connection.TRANSACTION_REPEATABLE_READ;
        }
        if (IsolationLevel.SERIALIZABLE.equals(level)) {
            return java.sql.Connection.TRANSACTION_SERIALIZABLE;
        }
        throw new IllegalStateException("not a standard isolation level: " + level.asSql());
    }

    private static IsolationLevel isolation(int jdbcLevel) {
        return switch (jdbcLevel) {
            case java.sql.Connection.TRANSACTION_READ_UNCOMMITTED -> IsolationLevel.READ_UNCOMMITTED;
            case java.sql.Connection.TRANSACTION_REPEATABLE_READ -> IsolationLevel.REPEATABLE_READ;
            case java.sql.Connection.TRANSACTION_SERIALIZABLE -> IsolationLevel.SERIALIZABLE;
            default -> IsolationLevel.READ_COMMITTED;
        };
    }
}
