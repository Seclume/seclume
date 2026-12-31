package space.seclume.pool;

import java.io.PrintWriter;
import java.sql.Array;
import java.sql.Blob;
import java.sql.CallableStatement;
import java.sql.Clob;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.NClob;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLClientInfoException;
import java.sql.SQLWarning;
import java.sql.SQLXML;
import java.sql.Savepoint;
import java.sql.Struct;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Logger;

import javax.sql.DataSource;

/**
 * One data source for a primary and a read replica: a connection that is
 * read-only when it first needs a physical connection goes to the replica, every other one
 * to the primary.
 *
 * <p>What every Spring application builds by hand today out of an
 * {@code AbstractRoutingDataSource} and a {@code LazyConnectionDataSourceProxy},
 * in one piece. Spring's {@code @Transactional(readOnly = true)} calls
 * {@code setReadOnly(true)} before checking isolation. Asking for an unset
 * isolation level selects the server, as does running the first statement.
 *
 * <p>Run replicas with read-only permissions. Once routed to one, a connection
 * stays read-only. Resetting the flag during cleanup is allowed, but further
 * statements need a new connection or an explicit return to read-only mode.
 *
 * <p><b>Read your writes</b> ({@link #readYourWrites}): a replica is behind
 * the primary by however long replication takes, so a request that writes and
 * then reads from the replica may not see its own write. With this switched
 * on, the position of the primary is noted when a writing connection is given
 * back, and a replica connection waits until it has replayed that far before
 * its first statement - up to a limit, after which the read goes to the
 * primary instead. PostgreSQL through {@code pg_current_wal_insert_lsn} and
 * {@code pg_last_wal_replay_lsn}; MySQL through the executed GTID set and
 * {@code WAIT_FOR_EXECUTED_GTID_SET} (GTID mode on); elsewhere the setting is
 * refused rather than ignored - when a connection first goes to the primary,
 * before anything has run on it.
 *
 * <p><b>A commit that succeeded is never reported as failed.</b> The position
 * is read after the commit; when that fails - the connection dropped right
 * after the commit, or read-your-writes was switched on for a database it
 * does not know - the commit still returns normally, because the transaction
 * is committed and a caller that retried it would write twice. The write is
 * then counted in {@link #writesNotNoted()} and logged as a warning, and every
 * read goes to the primary until a later write's position has been noted:
 * nothing is read from a replica that may not have it yet.
 */
public final class ReadWriteSplit implements DataSource {

    private final DataSource primary;
    private final DataSource replica;
    private volatile Duration readYourWrites;

    /** The highest primary position a writing connection left behind; 0 for none yet. */
    private final AtomicLong written = new AtomicLong();

    private final LongAdder toPrimary = new LongAdder();
    private final LongAdder toReplica = new LongAdder();
    private final LongAdder fellBack = new LongAdder();

    /** Writes whose position could not be noted, counted up; see {@link #writesNotNoted()}. */
    private final AtomicLong unnoted = new AtomicLong();
    /** The count of unnoted writes a later, noted position is known to cover. */
    private final AtomicLong covered = new AtomicLong();

    public ReadWriteSplit(DataSource primary, DataSource replica) {
        this.primary = primary;
        this.replica = replica;
    }

    /**
     * Reads wait until the replica has caught up with the last write, up to
     * {@code maxWait}; beyond it they go to the primary. {@code null} or zero
     * switches it off (the default). MySQL's server is asked to wait in whole
     * milliseconds: with less than one, a read behind a write goes to the primary.
     *
     * @throws IllegalArgumentException for a negative wait
     */
    public ReadWriteSplit readYourWrites(Duration maxWait) {
        if (maxWait != null && maxWait.isNegative()) {
            throw new IllegalArgumentException("readYourWrites is how long a read may wait for "
                    + "the replica: null or zero for off, or more, not " + maxWait);
        }
        this.readYourWrites = maxWait == null || maxWait.isZero() ? null : maxWait;
        return this;
    }

    /**
     * Committed writes whose primary position could not be noted afterwards - the commit
     * itself succeeded and was reported so. While a write is unnoted, reads go to the
     * primary; see the class comment.
     */
    public long writesNotNoted() {
        return unnoted.get();
    }

    /** Connections that went to the primary, to the replica, and reads that fell back. */
    public long[] counts() {
        return new long[] {toPrimary.sum(), toReplica.sum(), fellBack.sum()};
    }

    @Override
    public Connection getConnection() {
        return new Routing();
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        throw new SQLFeatureNotSupportedException("a password as a String is refused - "
                + "configure the secret on the primary and replica data sources");
    }

    @Override
    public PrintWriter getLogWriter() throws SQLException {
        return primary.getLogWriter();
    }

    @Override
    public void setLogWriter(PrintWriter out) throws SQLException {
        primary.setLogWriter(out);
        replica.setLogWriter(out);
    }

    @Override
    public void setLoginTimeout(int seconds) throws SQLException {
        primary.setLoginTimeout(seconds);
        replica.setLoginTimeout(seconds);
    }

    @Override
    public int getLoginTimeout() throws SQLException {
        return primary.getLoginTimeout();
    }

    @Override
    public Logger getParentLogger() {
        return Logger.getLogger(ReadWriteSplit.class.getName());
    }

    @Override
    public <T> T unwrap(Class<T> type) throws SQLException {
        if (type.isInstance(this)) {
            return type.cast(this);
        }
        throw new SQLException("not a wrapper for " + type.getName());
    }

    @Override
    public boolean isWrapperFor(Class<?> type) {
        return type.isInstance(this);
    }

    // ---- the connection that decides at its first statement ---------------

    /**
     * Written out method by method rather than as a dynamic proxy: the library
     * uses no reflection, so a native image needs to be told nothing about it.
     */
    private final class Routing implements Connection {

        private Connection target;
        private boolean toThePrimary;
        private boolean closed;
        private boolean autoCommit = true;
        private boolean readOnly;
        private Integer isolation;
        /** Statements that committed themselves may have written, and close() would not see it. */
        private boolean mayHaveWritten;

        /** Before auto-commit ends, or the connection becomes read-only, with the primary's in use. */
        private void rememberWrites() throws SQLException {
            if (target != null && toThePrimary && !readOnly && readYourWrites != null) {
                mayHaveWritten |= target.getAutoCommit();
            }
        }

        @Override
        public void setAutoCommit(boolean value) throws SQLException {
            if (target == null) {
                autoCommit = value;
            } else {
                rememberWrites();
                target.setAutoCommit(value);
            }
        }

        @Override
        public boolean getAutoCommit() throws SQLException {
            return target == null ? autoCommit : target.getAutoCommit();
        }

        @Override
        public void setReadOnly(boolean value) throws SQLException {
            if (target != null && toThePrimary) {
                rememberWrites();
                target.setReadOnly(value);
            }
            readOnly = value;
        }

        @Override
        public boolean isReadOnly() throws SQLException {
            return target == null ? readOnly : target.isReadOnly();
        }

        @Override
        public void setTransactionIsolation(int level) throws SQLException {
            if (target == null) {
                isolation = level;
            } else {
                target.setTransactionIsolation(level);
            }
        }

        @Override
        public int getTransactionIsolation() throws SQLException {
            // Spring skips the setter if this already matches the requested level.
            // Only the chosen session knows its default.
            if (target == null && isolation != null && !closed) {
                return isolation;
            }
            return target().getTransactionIsolation();
        }

        @Override
        public void commit() throws SQLException {
            if (target == null) {
                return;                                   // nothing has run, nothing to end
            }
            target.commit();
            if (toThePrimary && readYourWrites != null) {
                noteCommitted(target, true);
            }
        }

        @Override
        public void rollback() throws SQLException {
            if (target != null) {
                target.rollback();
            }
        }

        @Override
        public SQLWarning getWarnings() throws SQLException {
            return target == null ? null : target.getWarnings();
        }

        @Override
        public void clearWarnings() throws SQLException {
            if (target != null) {
                target.clearWarnings();
            }
        }

        @Override
        public boolean isValid(int timeout) throws SQLException {
            return target == null ? !closed : target.isValid(timeout);
        }

        @Override
        public boolean isClosed() throws SQLException {
            return closed || target != null && target.isClosed();
        }

        @Override
        public void setClientInfo(String name, String value) throws SQLClientInfoException {
            try {
                target().setClientInfo(name, value);
            } catch (SQLClientInfoException e) {
                throw e;
            } catch (SQLException e) {
                throw new SQLClientInfoException(e.getMessage(), e.getSQLState(), null, e);
            }
        }

        @Override
        public void setClientInfo(java.util.Properties properties) throws SQLClientInfoException {
            try {
                target().setClientInfo(properties);
            } catch (SQLClientInfoException e) {
                throw e;
            } catch (SQLException e) {
                throw new SQLClientInfoException(e.getMessage(), e.getSQLState(), null, e);
            }
        }

        @Override
        public <T> T unwrap(Class<T> type) throws SQLException {
            if (type.isInstance(this)) {
                return type.cast(this);
            }
            return target().unwrap(type);
        }

        @Override
        public boolean isWrapperFor(Class<?> type) throws SQLException {
            return type.isInstance(this) || target().isWrapperFor(type);
        }

        @Override
        public String toString() {
            return "ReadWriteSplit connection -> " + (target == null ? "not chosen yet"
                    : toThePrimary ? "primary" : "replica");
        }

        @Override
        public Statement createStatement() throws SQLException {
            return target().createStatement();
        }

        @Override
        public PreparedStatement prepareStatement(String sql) throws SQLException {
            return target().prepareStatement(sql);
        }

        @Override
        public CallableStatement prepareCall(String sql) throws SQLException {
            return target().prepareCall(sql);
        }

        @Override
        public String nativeSQL(String sql) throws SQLException {
            return target().nativeSQL(sql);
        }

        @Override
        public DatabaseMetaData getMetaData() throws SQLException {
            return target().getMetaData();
        }

        @Override
        public void setCatalog(String catalog) throws SQLException {
            target().setCatalog(catalog);
        }

        @Override
        public String getCatalog() throws SQLException {
            return target().getCatalog();
        }

        @Override
        public Statement createStatement(int type, int concurrency) throws SQLException {
            return target().createStatement(type, concurrency);
        }

        @Override
        public PreparedStatement prepareStatement(String sql, int type, int concurrency) throws SQLException {
            return target().prepareStatement(sql, type, concurrency);
        }

        @Override
        public CallableStatement prepareCall(String sql, int type, int concurrency) throws SQLException {
            return target().prepareCall(sql, type, concurrency);
        }

        @Override
        public java.util.Map<String, Class<?>> getTypeMap() throws SQLException {
            return target().getTypeMap();
        }

        @Override
        public void setTypeMap(java.util.Map<String, Class<?>> map) throws SQLException {
            target().setTypeMap(map);
        }

        @Override
        public void setHoldability(int holdability) throws SQLException {
            target().setHoldability(holdability);
        }

        @Override
        public int getHoldability() throws SQLException {
            return target().getHoldability();
        }

        @Override
        public Savepoint setSavepoint() throws SQLException {
            return target().setSavepoint();
        }

        @Override
        public Savepoint setSavepoint(String name) throws SQLException {
            return target().setSavepoint(name);
        }

        @Override
        public void rollback(Savepoint savepoint) throws SQLException {
            target().rollback(savepoint);
        }

        @Override
        public void releaseSavepoint(Savepoint savepoint) throws SQLException {
            target().releaseSavepoint(savepoint);
        }

        @Override
        public Statement createStatement(int type, int concurrency, int holdability) throws SQLException {
            return target().createStatement(type, concurrency, holdability);
        }

        @Override
        public PreparedStatement prepareStatement(String sql, int type, int concurrency, int holdability) throws SQLException {
            return target().prepareStatement(sql, type, concurrency, holdability);
        }

        @Override
        public CallableStatement prepareCall(String sql, int type, int concurrency, int holdability) throws SQLException {
            return target().prepareCall(sql, type, concurrency, holdability);
        }

        @Override
        public PreparedStatement prepareStatement(String sql, int keys) throws SQLException {
            return target().prepareStatement(sql, keys);
        }

        @Override
        public PreparedStatement prepareStatement(String sql, int[] columns) throws SQLException {
            return target().prepareStatement(sql, columns);
        }

        @Override
        public PreparedStatement prepareStatement(String sql, String[] columns) throws SQLException {
            return target().prepareStatement(sql, columns);
        }

        @Override
        public Clob createClob() throws SQLException {
            return target().createClob();
        }

        @Override
        public Blob createBlob() throws SQLException {
            return target().createBlob();
        }

        @Override
        public NClob createNClob() throws SQLException {
            return target().createNClob();
        }

        @Override
        public SQLXML createSQLXML() throws SQLException {
            return target().createSQLXML();
        }

        @Override
        public String getClientInfo(String name) throws SQLException {
            return target().getClientInfo(name);
        }

        @Override
        public java.util.Properties getClientInfo() throws SQLException {
            return target().getClientInfo();
        }

        @Override
        public Array createArrayOf(String type, Object[] elements) throws SQLException {
            return target().createArrayOf(type, elements);
        }

        @Override
        public Struct createStruct(String type, Object[] attributes) throws SQLException {
            return target().createStruct(type, attributes);
        }

        @Override
        public void setSchema(String schema) throws SQLException {
            target().setSchema(schema);
        }

        @Override
        public String getSchema() throws SQLException {
            return target().getSchema();
        }

        @Override
        public void abort(java.util.concurrent.Executor executor) throws SQLException {
            target().abort(executor);
        }

        @Override
        public void setNetworkTimeout(java.util.concurrent.Executor executor, int millis) throws SQLException {
            target().setNetworkTimeout(executor, millis);
        }

        @Override
        public int getNetworkTimeout() throws SQLException {
            return target().getNetworkTimeout();
        }

        private Connection target() throws SQLException {
            if (closed) {
                throw new SQLException("this connection is closed", "08003");
            }
            if (target != null) {
                if (!toThePrimary && !readOnly) {
                    throw new SQLException("this connection went to the replica and must stay read-only", "25006");
                }
                return target;
            }
            Duration wait = readYourWrites;
            if (readOnly && wait != null && unnoted.get() > covered.get()) {
                // A committed write's position is unknown: no replica can be
                // shown to have it. The primary has.
                fellBack.increment();
            } else if (readOnly) {
                Connection candidate = replica.getConnection();
                boolean current;
                try {
                    current = wait == null || caughtUp(candidate, wait);
                } catch (SQLException | RuntimeException e) {
                    // The replica could not say how far it is: its connection
                    // goes back, or the replica pool loses one per failure.
                    candidate.close();
                    throw e;
                }
                if (current) {
                    target = candidate;
                    toThePrimary = false;
                    toReplica.increment();
                } else {
                    candidate.close();
                    fellBack.increment();
                }
            }
            if (target == null) {
                Connection chosen = primary.getConnection();
                if (wait != null) {
                    // Refused here, before any work: refused at the commit, the
                    // refusal was a failed commit of a committed transaction.
                    try {
                        dialect(chosen);
                    } catch (SQLException | RuntimeException e) {
                        chosen.close();
                        throw e;
                    }
                }
                target = chosen;
                toThePrimary = true;
                toPrimary.increment();
            }
            // Kept only once it has the caller's settings: one that failed half
            // way stayed, and the next call ran on it as it was - in
            // autoCommit, where a rollback undoes nothing.
            Connection chosen = target;
            try {
                chosen.setAutoCommit(autoCommit);
                if (isolation != null) {
                    chosen.setTransactionIsolation(isolation);
                }
                chosen.setReadOnly(readOnly);
            } catch (SQLException | RuntimeException e) {
                target = null;
                try {
                    chosen.close();
                } catch (SQLException | RuntimeException suppressed) {
                    e.addSuppressed(suppressed);
                }
                throw e;
            }
            return chosen;
        }

        // The interface's default methods: left out they compile, and do
        // nothing or refuse - whatever the connection behind would have done.

        @Override
        public void beginRequest() throws SQLException {
            if (target != null) {
                target.beginRequest();           // a hint; no reason to choose a server for it
            }
        }

        @Override
        public void endRequest() throws SQLException {
            if (target != null) {
                target.endRequest();
            }
        }

        @Override
        public boolean setShardingKeyIfValid(java.sql.ShardingKey key, java.sql.ShardingKey superKey,
                int timeout) throws SQLException {
            return target().setShardingKeyIfValid(key, superKey, timeout);
        }

        @Override
        public boolean setShardingKeyIfValid(java.sql.ShardingKey key, int timeout)
                throws SQLException {
            return target().setShardingKeyIfValid(key, timeout);
        }

        @Override
        public void setShardingKey(java.sql.ShardingKey key, java.sql.ShardingKey superKey)
                throws SQLException {
            target().setShardingKey(key, superKey);
        }

        @Override
        public void setShardingKey(java.sql.ShardingKey key) throws SQLException {
            target().setShardingKey(key);
        }

        @Override
        public void close() throws SQLException {
            if (closed) {
                return;
            }
            closed = true;
            if (target == null) {
                return;
            }
            try {
                // In auto-commit every statement committed itself; a
                // transaction noted its position at commit.
                if (toThePrimary && mayHaveWritten) {
                    noteCommitted(target, false);
                } else if (toThePrimary && !readOnly && readYourWrites != null) {
                    boolean autoCommitted;
                    try {
                        autoCommitted = target.getAutoCommit();
                    } catch (SQLException | RuntimeException cannotSay) {
                        autoCommitted = true;            // assume the worst: a write may be unnoted
                    }
                    if (autoCommitted) {
                        noteCommitted(target, false);
                    }
                }
            } finally {
                target.close();
            }
        }
    }

    /** The last executed GTID set a writing MySQL connection left behind; null for none. */
    private final java.util.concurrent.atomic.AtomicReference<String> writtenGtids =
            new java.util.concurrent.atomic.AtomicReference<>();

    /**
     * Notes how far the primary is after a committed write - and never throws: the
     * transaction is committed, and a failure here reported as a failed commit made a
     * retrying caller write twice. See the class comment for what happens instead.
     *
     * @param nothingOpen a commit has just ended what was open
     */
    private void noteCommitted(Connection primary, boolean nothingOpen) {
        try {
            noteWrite(primary, nothingOpen);
        } catch (SQLException | RuntimeException failed) {
            unnoted.incrementAndGet();
            Logger.getLogger(ReadWriteSplit.class.getName()).warning("read-your-writes: the "
                    + "primary's position after a committed write could not be read ("
                    + failed.getClass().getSimpleName()
                    + (failed instanceof SQLException sql ? ", SQLState " + sql.getSQLState() : "")
                    + ") - the commit stands; reads go to the primary until a later write is noted");
        }
    }

    /**
     * Where the primary's log ends, the part in memory included. Not {@code pg_current_wal_lsn}:
     * that is how far it is written out, and with {@code synchronous_commit=off} a commit is
     * confirmed before its record is. A replica that had caught up with the position before the
     * commit was then taken for one that has it. What others wrote meanwhile is in it as well,
     * so a read may wait for a little more than it has to.
     */
    static final String POSITION = "select pg_current_wal_insert_lsn()";

    /**
     * PostgreSQL's position, asked outside of a transaction: in one, it began the next, and
     * left it open - the isolation level and read-only, set between two transactions, were
     * refused from then on.
     */
    private static String position(Connection primary, boolean nothingOpen) throws SQLException {
        if (!nothingOpen || primary.getAutoCommit()) {
            return one(primary, POSITION);
        }
        primary.setAutoCommit(true);
        try {
            return one(primary, POSITION);
        } finally {
            primary.setAutoCommit(false);
        }
    }

    /** Notes how far the primary is, after a write. */
    private void noteWrite(Connection primary, boolean nothingOpen) throws SQLException {
        // Read first: a position read after this covers every write counted unnoted before.
        long unnotedBefore = unnoted.get();
        switch (dialect(primary)) {
            case POSTGRESQL -> written.accumulateAndGet(
                    parseLsn(position(primary, nothingOpen)), Math::max);
            case MYSQL -> {
                String executed = one(primary, "select @@global.gtid_executed");
                if (executed != null && !executed.isBlank()) {
                    // Cumulative on the primary: a later read holds the ones
                    // before. Two connections note theirs in any order, so
                    // the set with more transactions stays - not the one
                    // that happened to be stored last.
                    String noted = executed.replace("\n", "").trim();
                    writtenGtids.accumulateAndGet(noted, ReadWriteSplit::later);
                }
            }
        }
        covered.accumulateAndGet(unnotedBefore, Math::max);
    }

    /** Whether {@code replica} has applied the last noted write, waited for up to {@code wait}. */
    private boolean caughtUp(Connection replica, Duration wait) throws SQLException {
        return switch (dialect(replica)) {
            case POSTGRESQL -> caughtUpWal(replica, written.get(), wait);
            case MYSQL -> {
                String gtids = writtenGtids.get();
                if (gtids == null) {
                    yield true;
                }
                if (wait.toMillis() == 0) {
                    yield false;                 // 0 is "for ever" to the function below
                }
                // One call, and the server does the waiting: 0 applied, 1 timed out.
                try (java.sql.PreparedStatement statement = replica.prepareStatement(
                        "select WAIT_FOR_EXECUTED_GTID_SET(?, ?)")) {
                    statement.setString(1, gtids);
                    statement.setBigDecimal(2, java.math.BigDecimal.valueOf(wait.toMillis(), 3));
                    try (ResultSet rows = statement.executeQuery()) {
                        rows.next();
                        yield rows.getInt(1) == 0;
                    }
                }
            }
        };
    }

    /**
     * How far the server a read goes to is. A standby: what it has replayed.
     * A server that is not in recovery - the primary itself configured as the
     * replica, as on a developer's one server, or a standby promoted since -
     * answers NULL there, or the position its recovery ended at when it
     * started; it is at its own position. Asked the plain way, such a server
     * never caught up with a write, and every read waited the whole limit
     * before it went to the primary.
     */
    static final String REPLAYED = "select case when pg_is_in_recovery() "
            + "then pg_last_wal_replay_lsn() else pg_current_wal_insert_lsn() end";

    private static boolean caughtUpWal(Connection replica, long position, Duration wait)
            throws SQLException {
        if (position == 0) {
            return true;
        }
        long deadline = System.nanoTime() + wait.toNanos();
        while (true) {
            if (parseLsn(one(replica, REPLAYED)) >= position) {
                return true;
            }
            if (System.nanoTime() - deadline >= 0) {
                return false;
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /** Of two executed GTID sets of one primary, the later one: the one with more transactions. */
    static String later(String one, String other) {
        if (one == null) {
            return other;
        }
        return transactions(other) > transactions(one) ? other : one;
    }

    /**
     * How many transactions a GTID set names: {@code uuid:1-5:7,uuid2:3} is 7.
     * A part that is no number or range of numbers - the tag of a tagged GTID
     * - counts nothing.
     */
    static long transactions(String gtids) {
        long count = 0;
        for (String source : gtids.split(",")) {
            String[] parts = source.trim().split(":");
            for (int i = 1; i < parts.length; i++) {
                String part = parts[i];
                int dash = part.indexOf('-');
                try {
                    count += dash < 0 ? (Long.parseLong(part) >= 0 ? 1 : 0)
                            : Long.parseLong(part.substring(dash + 1))
                                    - Long.parseLong(part.substring(0, dash)) + 1;
                } catch (NumberFormatException tag) {
                    // a tag, or nothing this reads: no transactions counted
                }
            }
        }
        return count;
    }

    private enum Dialect { POSTGRESQL, MYSQL }

    private static Dialect dialect(Connection connection) throws SQLException {
        String product = String.valueOf(connection.getMetaData().getDatabaseProductName())
                .toLowerCase(java.util.Locale.ROOT);
        String version = String.valueOf(connection.getMetaData().getDatabaseProductVersion())
                .toLowerCase(java.util.Locale.ROOT);
        if (product.contains("postgres")) {
            return Dialect.POSTGRESQL;
        }
        if (product.contains("mysql") && !version.contains("mariadb")) {
            return Dialect.MYSQL;
        }
        throw new SQLFeatureNotSupportedException("read-your-writes knows PostgreSQL's log "
                + "positions and MySQL's GTIDs - this is " + product + " " + version);
    }

    private static String one(Connection connection, String query) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(query)) {
            rows.next();
            return rows.getString(1);
        }
    }

    static long parseLsn(String lsn) throws SQLException {
        if (lsn == null) {
            return 0;
        }
        int slash = lsn.indexOf('/');
        if (slash < 1 || slash > 8 || lsn.length() - slash - 1 < 1
                || lsn.length() - slash - 1 > 8) {
            throw new SQLException("the server returned an invalid WAL position", "22018");
        }
        for (int i = 0; i < lsn.length(); i++) {
            char digit = lsn.charAt(i);
            if (i != slash && !((digit >= '0' && digit <= '9')
                    || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F'))) {
                throw new SQLException("the server returned an invalid WAL position", "22018");
            }
        }
        try {
            return (Long.parseLong(lsn.substring(0, slash), 16) << 32)
                    | Long.parseLong(lsn.substring(slash + 1), 16);
        } catch (NumberFormatException invalidPosition) {
            throw new SQLException("the server returned an invalid WAL position", "22018",
                    invalidPosition);
        }
    }
}
