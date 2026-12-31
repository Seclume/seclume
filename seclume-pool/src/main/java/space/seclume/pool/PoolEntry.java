package space.seclume.pool;

import java.sql.Connection;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A connection in the pool, together with what the pool needs to know about it.
 *
 * <p>The state is an {@link AtomicReference}, not a {@code synchronized} block:
 * a housekeeping thread can withdraw an idle connection exactly when it manages
 * to move it from {@code IDLE} to {@code RESERVED} - and loses the race cleanly
 * when an application has just taken it. A monitor would not only be slower
 * here, it would pin a virtual thread to its carrier.
 */
final class PoolEntry {

    enum State {
        /** Sits in the pool and can be handed out. */
        IDLE,
        /** Is currently borrowed. */
        IN_USE,
        /** Belongs to housekeeping - being checked or closed. */
        RESERVED,
        /** Is closed; this entry does not come back. */
        CLOSED
    }

    /**
     * Not final: a connection that breaks while it is borrowed is replaced
     * underneath the entry - see {@code PooledConnection}. Everything the pool
     * counts about this entry stays; only the socket is a different one.
     */
    private volatile Connection connection;
    private final long createdAt;
    /**
     * When the credential this connection was opened with stops working, as a
     * {@code nanoTime} deadline, or {@link Long#MAX_VALUE} for a password that
     * does not expire.
     *
     * <p>A deadline rather than an {@code Instant} because it is read on the
     * borrow path: a long comparison costs nothing, and {@code Instant.now()}
     * on every handout would be a clock call in the hot loop for a question
     * whose answer changes once an hour.
     *
     * <p>Set when the entry is created and again when its connection is
     * rebuilt - both go through the secret source, so both get whatever
     * credential is current.
     */
    private volatile long credentialDeadline = Long.MAX_VALUE;

    /**
     * A fresh entry starts <b>reserved</b>, not free.
     *
     * <p>Since the pool has no separate list of free connections and reads the
     * state instead, an entry becomes visible to everyone the moment it enters
     * the inventory. Starting it as free would mean a second thread could
     * claim it in the gap before the opener marks it as its own - the same
     * connection handed to two callers. Whoever creates it says afterwards
     * what it is: {@code IN_USE} for a borrow, {@code IDLE} for stock.
     */
    private final AtomicReference<State> state = new AtomicReference<>(State.RESERVED);

    private volatile long lastUsedAt = System.nanoTime();
    private volatile long borrowedAt;
    /**
     * Where the connection was borrowed from - only set when leak detection is
     * on. A stack trace per borrow would otherwise cost more than the whole
     * handout does.
     */
    private volatile Throwable borrowTrace;
    /** Set by a rotation: this one is not handed out again. */
    private volatile boolean retiring;

    /** The lane the borrower is counted against, until it gives the connection back. */
    private volatile PoolLanes.Lane lane;

    void lane(PoolLanes.Lane lane) {
        this.lane = lane;
    }

    /** The lane, once: the second call answers null. A read, without lanes. */
    PoolLanes.Lane takeLane() {
        if (lane == null) {
            return null;
        }
        synchronized (this) {
            PoolLanes.Lane was = lane;
            lane = null;
            return was;
        }
    }

    /**
     * The state the connection was in when it was opened.
     *
     * <p>Read <b>once</b>, not on every handout. That is not thrift: pgjdbc
     * answers {@code getTransactionIsolation} with a query to the server, so
     * asking per borrow cost a full round trip - sixty microseconds where the
     * whole handout should be a fraction of one. The values cannot change
     * behind the pool's back either, because every change goes through the
     * wrapper and is undone on return.
     */
    private final boolean initialAutoCommit;
    private final boolean initialReadOnly;
    private final int initialIsolation;

    PoolEntry(Connection connection) throws java.sql.SQLException {
        this(connection, 0);
    }

    /**
     * An entry for a free connection that is {@code ageNanos} old already - see
     * {@link SeclumePool#adoptIdle}. Its lifetime counts from its login, not from here.
     */
    PoolEntry(Connection connection, long ageNanos) throws java.sql.SQLException {
        this.createdAt = System.nanoTime() - ageNanos;
        this.connection = connection;
        this.initialAutoCommit = connection.getAutoCommit();
        this.initialReadOnly = connection.isReadOnly();
        this.initialIsolation = connection.getTransactionIsolation();
    }

    /**
     * An entry for a connection this pool did not open - see
     * {@link SeclumePool#adopt}. Its state now is not what a borrower should
     * get back, so what it returns to is given, not read.
     */
    PoolEntry(Connection connection, boolean autoCommit, boolean readOnly, int isolation) {
        this.createdAt = System.nanoTime();
        this.connection = connection;
        this.initialAutoCommit = autoCommit;
        this.initialReadOnly = readOnly;
        this.initialIsolation = isolation;
    }

    boolean initialAutoCommit() {
        return initialAutoCommit;
    }

    boolean initialReadOnly() {
        return initialReadOnly;
    }

    int initialIsolation() {
        return initialIsolation;
    }

    /** The statements this connection keeps between borrows, or {@code null}. */
    private StatementCache statements;

    StatementCache statements(int capacity) {
        if (capacity <= 0) {
            return null;
        }
        if (statements == null) {
            statements = new StatementCache(capacity);
        }
        return statements;
    }

    /** Gives the cached statements up - the connection is going. */
    void closeStatements() {
        if (statements != null) {
            statements.closeAll();
            statements = null;
        }
    }

    Connection connection() {
        return connection;
    }

    /**
     * Puts a freshly opened connection in place of the broken one.
     *
     * <p>The cached statements go with the old one: a plan lives in the session
     * that was just lost, and a handle to it is nothing but a way to find that
     * out later and in a worse place.
     *
     * @return the old connection, for the caller to close
     */
    Connection replaceConnection(Connection fresh) {
        closeStatements();
        Connection old = connection;
        connection = fresh;
        frontedKnown = false;
        return old;
    }

    /**
     * The driver connection's {@link space.seclume.internal.jdbc.Fronted}
     * side, or {@code null} when it has none - asked once per connection,
     * not twice per borrow. {@code isWrapperFor} and {@code unwrap} are two
     * interface calls on every handout and every return otherwise.
     *
     * <p>Plain fields: only whoever holds the entry reads or writes them, and
     * the free slot's compare-and-set hands the entry on.
     */
    private space.seclume.internal.jdbc.Fronted fronted;
    private boolean frontedKnown;

    space.seclume.internal.jdbc.Fronted fronted() {
        if (!frontedKnown) {
            Connection current = connection;
            space.seclume.internal.jdbc.Fronted found = null;
            try {
                if (current instanceof space.seclume.internal.jdbc.Fronted direct) {
                    found = direct;
                } else if (current.isWrapperFor(space.seclume.internal.jdbc.Fronted.class)) {
                    found = current.unwrap(space.seclume.internal.jdbc.Fronted.class);
                }
            } catch (java.sql.SQLException | RuntimeException notOffered) {
                // a driver that does not offer it hands out its own connection
            }
            fronted = found;
            frontedKnown = true;
        }
        return fronted;
    }

    State state() {
        return state.get();
    }

    boolean compareAndSet(State expected, State next) {
        return state.compareAndSet(expected, next);
    }

    void set(State next) {
        state.set(next);
    }

    /**
     * {@link #set} without the fence, for the two moves on the hot path:
     * out of a free slot and back into one. The slot's compare-and-set already
     * orders everything that matters; the state is read only by housekeeping
     * and statistics, which can afford to see it a few nanoseconds late. The
     * full store cost as much as the whole slot exchange.
     */
    void setQuietly(State next) {
        state.lazySet(next);
    }

    long ageNanos(long now) {
        return now - createdAt;
    }

    /** This connection's place in the spread of the lifetimes, of {@link #PLACES}. */
    private final int place = java.util.concurrent.ThreadLocalRandom.current().nextInt(PLACES);
    static final int PLACES = 1024;

    /** Whether it is older than its share of {@code maxLifetime}; zero is no limit. */
    boolean isPastLifetime(java.time.Duration maxLifetime, long now) {
        return !maxLifetime.isZero()
                && ageNanos(now) > lifetimeNanos(maxLifetime.toNanos(), place);
    }

    /**
     * How long the connection at {@code place} lives: up to a fortieth less than the most.
     * What was opened in one burst - a start, the hour after a failover - ran out in one
     * round as well, and the pool logged in again with all its connections at once, each
     * with a call to the secret source. Only ever earlier; a lifetime of ten seconds and
     * less is a test's, and stands as it is.
     */
    static long lifetimeNanos(long most, int place) {
        return most <= 10_000_000_000L ? most : most - most / 40 / PLACES * place; // mutation-equivalent: (<= to <) at ten seconds exactly the spread is a quarter of a second
    }

    /**
     * When the credential behind this connection actually ends, on the
     * {@code System.nanoTime()} scale - the deadline is a margin before it.
     */
    private volatile long credentialExpires = Long.MAX_VALUE;

    /** @see #credentialDeadline */
    void credentialDeadline(long nanoTimeDeadline) {
        this.credentialDeadline = nanoTimeDeadline;
    }

    /** Both moments of the credential this connection was opened with. */
    void credential(CredentialClock.CredentialTimes times) {
        this.credentialDeadline = times.deadline();
        this.credentialExpires = times.expires();
    }

    /** Whether the credential has actually expired, not merely reached its deadline. */
    boolean credentialExpired(long now) {
        return credentialExpires != Long.MAX_VALUE && now - credentialExpires >= 0;
    }

    /** @see #credentialDeadline */
    long credentialDeadline() {
        return credentialDeadline;
    }


    /** Whether the credential behind this connection has lapsed, or is about to. */
    boolean credentialLapsed(long now) {
        return credentialDeadline != Long.MAX_VALUE && now - credentialDeadline >= 0;
    }

    /** When it was last handed back - the ordering the pool hands out by. */
    long lastUsedAt() {
        return lastUsedAt;
    }

    long idleNanos(long now) {
        return now - lastUsedAt;
    }

    /** How long the borrower has had it; only where {@link #borrowedSince} says it was timed. */
    long borrowedNanos(long now) {
        return now - borrowedAt;
    }

    /** Whether the borrow was timed - see markBorrowed; not every one is. */
    boolean borrowedSince() {
        return borrowedAt != 0;
    }

    /**
     * Notes when this went out - and only then, when somebody is watching.
     *
     * <p>The timestamp exists for the leak detection and for a listener, so
     * without either it is not taken: reading the clock is one of the few things
     * a borrow does at all, and on Windows it is a call into the kernel.
     *
     * @param now   the current time, or 0 when nobody needs it
     * @param trace where the borrow happened, or {@code null}
     */
    void markBorrowed(long now, Throwable trace) {
        // Each is a volatile store, and without leak detection both stay
        // zero for the entry's whole life: written only when they change.
        if (now != 0 || borrowedAt != 0) {
            this.borrowedAt = now;
        }
        if (trace != null || borrowTrace != null) {
            this.borrowTrace = trace;
        }
    }

    /** When the pool last kept this connection alive while it sat idle. */
    private volatile long keptAliveAt;

    /** Idle since the later of its return and its last keepalive. */
    long quietNanos(long now) {
        return now - Math.max(lastUsedAt, keptAliveAt);
    }

    void markKeptAlive() {
        this.keptAliveAt = System.nanoTime();
    }

    /** @param now the caller's reading of the clock - one per return, not one per check */
    void markReturned(long now) {
        this.lastUsedAt = now;
        if (borrowTrace != null) {
            this.borrowTrace = null;
        }
    }

    /**
     * Marks this connection as not to be reused - it goes when it comes back.
     *
     * <p>Used by a secret rotation: a connection that stands was opened with
     * the old password, and although it keeps working, it is not what the
     * application asked for any more.
     */
    void retireOnReturn() {
        this.retiring = true;
    }

    boolean isRetiringOnReturn() {
        return retiring;
    }

    /**
     * Marks this connection as not to be lent again at all: wherever it is found idle -
     * by a borrow or by housekeeping - it is closed.
     *
     * <p>Used by a rotation that closes the idle connections at once: a login that was
     * under way while it ran may have used the old password and is parked only after the
     * rotation's sweep of the idle ones.
     */
    void retireUnlent() {
        this.retiring = true;
        this.unlent = true;
    }

    boolean isRetiringUnlent() {
        return unlent;
    }

    private volatile boolean unlent;

    /**
     * A session reset sent at the return whose answer has not been read -
     * read by whoever takes this connection next, before it is lent. See
     * SeclumePool.settle.
     */
    private volatile space.seclume.SessionReset owedReset;

    void owe(space.seclume.SessionReset reset) {
        this.owedReset = reset;
    }

    /**
     * Whether a borrower is reading this connection's reset answer right now -
     * close() leaves it to that thread rather than closing the session under
     * the read ("Session is acquired by 1 clients").
     */
    private volatile boolean settling;

    void settling(boolean now) {
        this.settling = now;
    }

    boolean isSettling() {
        return settling;
    }

    space.seclume.SessionReset owedReset() {
        return owedReset;
    }

    Throwable borrowTrace() {
        return borrowTrace;
    }

    /** No content, only state - a pool dump may give nothing away. */
    @Override
    public String toString() {
        return "PoolEntry[state=" + state.get() + "]";
    }
}
