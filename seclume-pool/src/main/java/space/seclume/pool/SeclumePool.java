package space.seclume.pool;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;
import java.util.logging.Logger;

import javax.sql.DataSource;

import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretWatch;

/**
 * The connection pool.
 *
 * <p>It takes a {@link DataSource} and turns it into one that reuses
 * connections. What the underlying {@code DataSource} does to open a connection
 * - in particular where it gets its password from - is none of the pool's
 * business. It holds no secret and knows none; a reconnect is simply another
 * call to {@code getConnection()}, and if the secret source fails, the connect
 * fails. There is no cached way out - that would be a password on the heap,
 * which is exactly what this library is built against.
 *
 * <p><b>Fit for virtual threads.</b> That is not a passing remark but the
 * reason behind several design decisions:
 *
 * <ul>
 *   <li>No {@code synchronized} around blocking calls. A virtual thread that
 *       blocks inside a monitor sticks to its carrier thread and takes it
 *       along - with a thousand waiting requests the carrier pool is empty
 *       although nobody is computing.</li>
 *   <li>No {@code ThreadLocal} cache for recently used connections. With
 *       platform threads that is a trick that saves lookups; with millions of
 *       virtual threads it is a memory leak with a hit rate near zero.</li>
 *   <li>Handing out touches no lock and no shared counter: a thread hashes
 *       to a slot, takes the connection out of it with one
 *       {@code compareAndSet}, and is done. Waiting - only when nothing is
 *       free - parks with a deadline and is woken by whoever returns one.</li>
 * </ul>
 *
 * <p><b>Where the free connections live.</b> In an array of slots, not in a
 * queue, and with room to spare - four slots per connection. The reason is
 * measured, not assumed: a {@code ConcurrentLinkedDeque} put 72 percent of the
 * running time into itself because eight threads wrote the same head pointer;
 * an array in which every thread starts at a slot of its own brought a borrow
 * from 64 microseconds down to a quarter of one. The starting slot comes from
 * a hash of the thread id - no per-thread storage, so it behaves the same for
 * eight platform threads and for a million virtual ones.
 *
 * <p>A thread parks a connection at its own slot, so it tends to find the same
 * one again, and the slots nobody touches grow old and run into the idle
 * timeout - which is what lets the pool shrink under light load.
 */
public final class SeclumePool implements DataSource, AutoCloseable, space.seclume.ImmediateBorrow {

    /**
     * The first park of a waiting thread before it looks again by itself; each
     * park that ends unwoken doubles it, up to {@link #PARK_MAX_NANOS}.
     *
     * <p>A safety net, not the way out: a returned connection or a freed
     * permit wakes one waiter of its own (see {@link #signal}). Flat at 2 ms,
     * as it was, 496 waiters for 16 connections woke 248,000 times a second
     * to find nothing - 13 % of the client's CPU in openOrWait under
     * R2dbcContentionBenchmark, on a machine the server shares.
     */
    static volatile long PARK_NANOS = 2_000_000L;
    /** The longest safety-net park. Both package-private for the test that lengthens them. */
    static volatile long PARK_MAX_NANOS = 64_000_000L;


    /** How much room the free slots get per connection, to spread the hashes. */
    private static final int SLOTS_PER_CONNECTION = 4;

    /**
     * The number of slots - a power of two, and that is not cosmetic.
     *
     * <p>Picking a slot means taking a hash modulo the size, and a modulo by
     * anything else is an integer division: thirty cycles on the hottest path
     * the pool has, twice per borrow. With a power of two it is one AND.
     */
    private static int slotCount(int maximumPoolSize) {
        int wanted = maximumPoolSize * SLOTS_PER_CONNECTION;
        int size = 1;
        while (size < wanted) {
            size <<= 1;
        }
        return size;
    }

    private final DataSource source;
    private final PoolSettings settings;

    /**
     * The free connections - as slots in one array, not as a queue.
     *
     * <p>Three shapes were measured here, and the difference is not small.
     * A {@link java.util.concurrent.ConcurrentLinkedDeque} put <b>72 percent</b>
     * of the running time into itself: every thread writes the same head
     * pointer, and the cache line travels between the cores. Reading the state
     * out of the entries instead spread the writes, but made borrowing walk
     * over sixteen objects lying all over the heap - sixteen cache misses.
     *
     * <p>This array holds nothing but references, and taking one out is a
     * single {@code compareAndSet} on an element rather than on a shared head.
     *
     * <p><b>The slots are strided, and that is not decoration.</b> With
     * compressed references sixteen of them fit into one cache line, so
     * neighbouring slots are the same line as far as the hardware is
     * concerned: every {@code compareAndSet} by any thread invalidates it for
     * all the others. Giving each slot a line of its own is worth a factor of
     * two on a bare borrow-and-return - measured, see {@link #STRIDE}. The
     * comment that used to stand here claimed that more slots than connections
     * already bought each thread a line nobody else wants. It did not: more
     * slots on the same line are still the same line.
     *
     * <p>Scanning from the front keeps the low slots warm, so the ones at the
     * back run into the idle timeout and the pool can shrink.
     */
    private final java.util.concurrent.atomic.AtomicReferenceArray<PoolEntry> free;
    /** The number of usable slots minus one - the mask that replaces the modulo. */
    private final int slotMask;

    /**
     * How far apart two slots sit, in array elements.
     *
     * <p>A cache line is 64 bytes and a compressed reference is 4, so sixteen
     * of them share one. At a stride of sixteen each slot owns its line and
     * two threads working on different slots stop fighting over it.
     *
     * <p>The array pays for it in memory - sixteen times the references, which
     * for a pool of sixteen connections is a few kilobytes - and that is the
     * whole cost.
     */
    private static final int STRIDE = 16;

    /** Turns a slot number into its index in the strided array. */
    private int indexOf(int slot) {
        return (slot & slotMask) * STRIDE;
    }


    /** Every live entry - free or borrowed; for housekeeping and shutdown. */
    private final CopyOnWriteArrayList<PoolEntry> entries = new CopyOnWriteArrayList<>();
    /** This many connections may exist; every <b>connection</b> holds one. */
    private final Semaphore permits;
    /** So many logins at once - see {@link LoginGate}. */
    private final LoginGate logins;
    /** The lanes - see {@link PoolLane}; null without any, and then they cost nothing. */
    private final PoolLanes lanes;
    private final int capacity;
    // A replacement may outlive its entry, and retirement releases the slot
    // before closing the driver connection. Neither touches the borrow fast path.
    private final AtomicInteger changing = new AtomicInteger();
    /** Who is waiting for one to come back - only touched when none is free. */
    private final java.util.Queue<Waiter> waiters = new ConcurrentLinkedQueue<>();
    /** How many of them there are - read on every return, written almost never. */
    private final java.util.concurrent.atomic.AtomicInteger waiting =
            new java.util.concurrent.atomic.AtomicInteger();

    /**
     * Statistics - as {@link LongAdder}, not {@link AtomicLong}.
     *
     * <p>A counter that eight threads increment on every borrow is one cache
     * line that travels between eight cores. {@code LongAdder} keeps a cell
     * per core and adds them up only when somebody asks - which is once a
     * minute for metrics, not a million times a second on the hot path.
     */
    private final LongAdder borrowed = new LongAdder();
    private final LongAdder created = new LongAdder();
    private final LongAdder retired = new LongAdder();
    private final LongAdder renewed = new LongAdder();
    private final LongAdder timeouts = new LongAdder();
    /** Resets refused or broken when a connection was taken out - see settle. */
    private final LongAdder resetsRefused = new LongAdder();

    /** Every listener as one, or {@code null}, which costs nothing - see {@link #listen}. */
    private volatile PoolListener listener;
    private final List<PoolListener> listeners = new CopyOnWriteArrayList<>();

    /**
     * Reports waits, holds, openings and refused resets to {@code listener}
     * from now on - for timers that the statistics cannot give. Several may
     * listen, one per metrics registry; each is told in turn.
     */
    public void listen(PoolListener added) {
        listeners.add(java.util.Objects.requireNonNull(added, "listener"));
        listener = Listeners.of(listeners);
    }

    /** Stops telling {@code removed} - for a registry that closes. */
    public void unlisten(PoolListener removed) {
        listeners.remove(removed);
        listener = Listeners.of(listeners);
    }

    /** How many resets were refused or broke - each closed a connection. */
    public long resetsRefused() {
        return resetsRefused.sum();
    }
    private final LongAdder leaksReported = new LongAdder();
    /** Replacements opened before the connection they replace was retired. */
    private final LongAdder prewarmed = new LongAdder();
    /** How often the secret was rotated - see {@link #rotateSecret}. */
    private final java.util.concurrent.atomic.AtomicLong rotation = new java.util.concurrent.atomic.AtomicLong();
    /** Rotations that closed the idle connections at once - see newEntry. */
    private final java.util.concurrent.atomic.AtomicLong closingRotations =
            new java.util.concurrent.atomic.AtomicLong();

    private final Thread housekeeper;
    private volatile boolean closed;
    /** Taken only to decide which close() closes. */
    private final Object closing = new Object();

    public SeclumePool(DataSource source, PoolSettings settings) {
        this.source = source;
        this.settings = settings;
        this.keepaliveNanos = settings.getKeepaliveTime().toNanos();
        this.capacity = settings.getMaximumPoolSize();
        this.permits = new Semaphore(capacity);
        this.logins = new LoginGate(settings.getMaximumConcurrentLogins() > 0
                ? Math.min(capacity, settings.getMaximumConcurrentLogins()) : capacity);
        this.lanes = PoolLanes.of(settings);
        // More slots than connections, on purpose: threads pick their slot by
        // a hash, and eight threads in sixteen slots collide far more often
        // than the numbers suggest. With room to spare each thread mostly
        // finds its own slot and writes a cache line nobody else wants.
        int slots = slotCount(settings.getMaximumPoolSize());
        this.free = new java.util.concurrent.atomic.AtomicReferenceArray<>(slots * STRIDE);
        this.slotMask = slots - 1;
        this.housekeeper = newHousekeeper();
        this.housekeeper.start();
    }

    private Thread newHousekeeper() {
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, settings.getName() + "-housekeeper");
            thread.setDaemon(true);
            return thread;
        };
        return factory.newThread(this::housekeeping);
    }

    /** A checkpoint must see a permit for any background login already under way. */
    private boolean reserveIdleLogin() {
        if (!permits.tryAcquire()) {
            return false;
        }
        if (suspended || parting) {
            permits.release();
            return false;
        }
        return true;
    }

    /**
     * Opens {@code minimumIdle} connections up front unless the pool is suspended.
     *
     * <p>Separate from the constructor because it can fail: if the database is
     * unreachable at startup, the application should get to decide - abort, or
     * carry on and try again on the first access.
     */
    public void warmup() throws SQLException {
        int target = settings.getMinimumIdle();
        for (int i = 0; i < target; i++) {
            if (!reserveIdleLogin()) {
                return;
            }
            PoolEntry entry;
            try {
                entry = newEntry();
            } catch (SQLException | RuntimeException | Error e) {
                // RuntimeException too: a secret provider that cannot deliver
                // (SecretUnavailableException) or a malformed handshake reaches
                // here unchecked, and a permit not given back is a connection
                // the pool can never open again.
                permits.release();
                throw e;
            }
            park(entry);
        }
    }

    // ---- handing out and taking back -------------------------------------

    /**
     * Hands out a connection.
     *
     * <p>The fast path touches <b>no shared counter and no lock</b>: it takes
     * an entry out of the free slots and wraps it. The permit is not part of
     * that path - it counts <b>living connections</b>, not borrowings, and is
     * taken when one is opened and given back when one is retired. A semaphore
     * on every borrow is one more cache line that eight threads write, and it
     * bought nothing: the number of slots already bounds the pool.
     */
    @Override
    public Connection getConnection() throws SQLException {
        if (closed) {
            throw new SQLException("this pool is closed", "08003");
        }
        // One reading of the clock, used for both the checks and the
        // deadline. Three of them per borrow were a quarter of the whole
        // operation - on Windows every one is a call into the kernel.
        long now = System.nanoTime();
        long wait = settings.getConnectionTimeout().toNanos();
        // A request deadline - see RequestDeadline - bounds the wait to the
        // time it has left, and a request past it is given nothing.
        long left = space.seclume.RequestDeadline.nanosLeft(now, wait);
        if (left <= 0) { // mutation-equivalent: a deadline with exactly 0 ns left is an instant no test can hit
            timeouts.increment();
            throw new SQLTransientConnectionException(settings.getName()
                    + " - the request's deadline had passed; no connection was handed out",
                    "08003");
        }
        boolean byRequest = left < wait;
        if (lanes == null) {
            return borrow(now, left, byRequest, null);
        }
        // The lane comes from the application's supplier, which may take its
        // time: the budget is what is left after it, not before.
        PoolLanes.Lane lane = lanes.current();
        if (lane == null) {
            long after = System.nanoTime();
            long rest = left - (after - now);
            if (rest <= 0) { // mutation-equivalent: exactly 0 ns left is an instant no test can hit
                throw pastTheDeadline(byRequest);
            }
            return borrow(after, rest, byRequest, null);
        }
        long entering = System.nanoTime();
        long rest = left - (entering - now);
        if (rest <= 0) { // mutation-equivalent: exactly 0 ns left is an instant no test can hit
            throw pastTheDeadline(byRequest);
        }
        try {
            lanes.enter(lane, rest);
        } catch (PoolLanes.LaneTimedOut full) {
            timeouts.increment();
            throw byRequest ? new SQLTransientConnectionException(settings.getName()
                    + " - the request's deadline passed while waiting in lane " + lane.name
                    + "; no connection was handed out", "08003", full) : full;
        }
        if (closed) { // mutation-equivalent: borrow() finds the pool closed as well, says the same and gives the place back
            // Let through by close: the place is given back, the pool is gone.
            lane.free.release();
            throw new SQLException("this pool is closed", "08003");
        }
        long entered = System.nanoTime();
        rest = left - (entered - now);
        if (rest <= 0) { // mutation-equivalent: exactly 0 ns left is an instant no test can hit
            lane.free.release();
            throw pastTheDeadline(byRequest);
        }
        return borrow(entered, rest, byRequest, lane);
    }

    /** The borrow's time ran out before a connection was taken. */
    private SQLTransientConnectionException pastTheDeadline(boolean byRequest) {
        timeouts.increment();
        return new SQLTransientConnectionException(settings.getName() + (byRequest
                ? " - the request's deadline passed before a connection was taken"
                : " - the connection timeout passed before a connection was taken")
                + "; no connection was handed out", "08003");
    }

    private Connection borrow(long now, long left, boolean byRequest, PoolLanes.Lane lane)
            throws SQLException {
        PoolEntry entry;
        try {
            entry = take(now, left, byRequest);
        } catch (SQLException | RuntimeException | Error e) {
            if (lane != null) {
                lane.free.release();
            }
            throw e;
        }
        if (lane != null) { // mutation-equivalent: without a lane it would write null over null - the volatile write is what is saved
            // From here the place is the entry's, and goes back with it - from
            // lend() too, which gives back a connection it cannot lend. Given
            // back here as well, each such borrow made the lane one wider.
            entry.lane(lane);
        }
        return lend(entry, now);
    }

    /** A usable connection: a free one, or one opened or waited for. */
    private PoolEntry take(long now, long left, boolean byRequest) throws SQLException {
        PoolEntry entry = takeUsable(now, now + left);
        if (entry == null) {
            // Only here: a borrow that found a free connection waited for
            // nothing, and an event saying so on every call would drown the
            // ones that mean something.
            PoolEvents.Wait waiting = PoolEvents.beginWait();
            boolean timedOut = true;
            try {
                entry = openOrWait(now + left, byRequest);
                timedOut = false;
            } finally {
                PoolEvents.endWait(waiting, settings.getName(), borrowed.sum(), timedOut);
            }
        }
        return entry;
    }

    /** Gives the place of the entry's borrower back to its lane, if it has one. */
    private static void leaveLane(PoolEntry entry) {
        PoolLanes.Lane lane = entry.takeLane();
        if (lane != null) {
            lane.free.release();
        }
    }

    /** What each lane has borrowed now - see {@link PoolLane}; empty without lanes. */
    public java.util.Map<String, Integer> lanesInUse() {
        return lanes == null ? java.util.Map.of() : lanes.inUse();
    }

    /**
     * A connection, if one can be lent without waiting - see
     * {@link space.seclume.ImmediateBorrow}. The rules are getConnection's:
     * the reset is settled first, and only when its answer has arrived, so
     * that settling is a read out of a buffer; lifetime and credential are
     * checked; a connection idle past the validation window is not validated
     * here - that is a round trip - but put back for an ordinary borrow.
     * A nonempty context or a context supplier also requires an ordinary
     * borrow because the server may have to confirm the settings.
     */
    @Override
    public Connection getConnectionIfReady() throws SQLException {
        if (closed) {
            throw new SQLException("this pool is closed", "08003");
        }
        // A tenant may require a server round trip, even on a warm connection.
        // Leave the supplier and confirmation to an ordinary borrow off the event loop.
        var context = space.seclume.BorrowContext.named();
        if (context == null ? settings.getSessionContext() != null : !context.isEmpty()) {
            return null;
        }
        if (lanes != null && lanes.current() != null) {
            return null;                    // a lane may have to wait: an ordinary borrow
        }
        long now = System.nanoTime();
        // A request past its deadline is given nothing here either - the rule
        // is getConnection's, whichever way the connection is asked for.
        if (space.seclume.RequestDeadline.isSet()
                && space.seclume.RequestDeadline.nanosLeft(now, Long.MAX_VALUE) <= 0) { // mutation-equivalent: exactly 0 ns left is an instant no test can hit
            timeouts.increment();
            throw new SQLTransientConnectionException(settings.getName()
                    + " - the request's deadline had passed; no connection was handed out",
                    "08003");
        }
        // Every free connection is looked at, not only the first: the first
        // is usually the one this thread just gave back, whose reset answer
        // is still on its way. Those passed over go back afterwards.
        java.util.List<PoolEntry> passedOver = null;
        PoolEntry entry = null;
        try {
            for (int looked = 0; looked <= slotMask; looked++) {
                PoolEntry candidate = claimIdle();
                if (candidate == null) {
                    break;
                }
                boolean stale = settings.getValidationBypassWindow().isZero()
                        || candidate.idleNanos(now) > settings.getValidationBypassWindow().toNanos();
                boolean expired = isPastLifetime(candidate, now)
                        || candidate.credentialExpired(now) || candidate.isRetiringUnlent();
                if (!answered(candidate) || stale || expired) {
                    if (passedOver == null) {
                        passedOver = new java.util.ArrayList<>(4);
                    }
                    passedOver.add(candidate);
                    continue;
                }
                boolean settled;
                try {
                    settled = settle(candidate);
                } catch (Throwable failure) {
                    retire(candidate);               // see lendable
                    throw failure;
                }
                if (!settled) {
                    // The reset was refused: the session is not lent, whatever else.
                    retire(candidate);
                    continue;
                }
                entry = candidate;
                break;
            }
        } finally {
            if (passedOver != null) {
                for (PoolEntry back : passedOver) {
                    park(back);
                }
            }
        }
        if (entry == null) {
            return null;
        }
        return lend(entry, now);
    }

    /** Hands out a connection taken for this borrow - the tail of every borrow. */
    private Connection lend(PoolEntry entry, long now) throws SQLException {
        entry.setQuietly(PoolEntry.State.IN_USE);
        lent(entry, true);
        java.util.Map<String, String> named = space.seclume.BorrowContext.named();
        boolean withContext = (named != null || settings.getSessionContext() != null)
                && applySessionContext(entry, named);
        boolean watched = !settings.getLeakDetectionThreshold().isZero();
        PoolListener told = listener;
        if (told != null) {
            long waited = System.nanoTime() - now;
            tell(l -> l.acquired(waited));
        }
        entry.markBorrowed(watched || told != null ? now : 0,
                watched ? new Throwable("this connection was borrowed here") : null);
        borrowed.increment();
        PooledConnection handle = new PooledConnection(this, entry,
                entry.statements(settings.getStatementCacheSize()));
        if (withContext) {
            // The context needs resetting even if the borrower runs no statement.
            handle.markUsed();
        }
        return handle;
    }

    /**
     * Gives a borrowed connection the session context of the moment - see
     * {@link PoolSettings#getSessionContext()}. A connection that cannot take
     * it is not handed out: a request that expected its tenant to be set and
     * runs without it is exactly the failure this exists to prevent.
     *
     * <p>A context the borrower named - {@link space.seclume.BorrowContext},
     * as R2DBC does from the Reactor context - is taken as it is, and the
     * supplier, which reads the thread, is not asked.
     */
    private boolean applySessionContext(PoolEntry entry, java.util.Map<String, String> named)
            throws SQLException {
        java.util.Map<String, String> context;
        try {
            context = named != null ? named : settings.getSessionContext().get();
        } catch (RuntimeException | Error e) {
            // Nothing was set yet: the connection goes back as it came. Not
            // handed back, it was lost for good - a request without a tenant
            // took one connection each until the pool was empty.
            release(entry, false);
            throw e;
        }
        if (context == null || context.isEmpty()) {
            return false;
        }
        try {
            Connection connection = entry.connection();
            if (!connection.isWrapperFor(space.seclume.SessionContext.class)) {
                throw new java.sql.SQLFeatureNotSupportedException(settings.getName()
                        + ": a session context is configured, and this driver cannot set one");
            }
            space.seclume.SessionContext target =
                    connection.unwrap(space.seclume.SessionContext.class);
            for (java.util.Map.Entry<String, String> one : context.entrySet()) {
                target.setSessionContext(one.getKey(), one.getValue());
            }
            if (target instanceof space.seclume.internal.jdbc.DeferredSessionContext deferred) {
                deferred.confirmSessionContext();
            }
            return true;
        } catch (Throwable e) {
            // Retired, not parked: part of the context may be set, and a
            // connection that never reached a borrower is never reset. An
            // Error out of the driver too - it left the entry IN_USE for good.
            release(entry, true);
            throw e;
        }
    }

    /**
     * What to say when nobody got a connection in time.
     *
     * <p>"request timed out after 30000ms" is true and useless. The question
     * at that moment is always the same - <b>who is holding them</b> - and the
     * pool is the only one who knows. So the message names the state and the
     * three connections that have been out the longest, with the stack trace
     * of their borrow if leak detection is on; and if it is off, it says that
     * too, because that is the setting to change before the next incident.
     */
    private String timedOut() {
        long now = System.nanoTime();
        StringBuilder text = new StringBuilder(512); // seclume-allow: a message for a human, no payload in it
        text.append(settings.getName()).append(" - no connection available within ")
                .append(settings.getConnectionTimeout()).append(" (")
                .append(activeCount()).append(" of ").append(settings.getMaximumPoolSize())
                .append(" in use, ").append(idleCount()).append(" free, ")
                .append(waitingCount()).append(" waiting)");
        List<PoolEntry> holders = new ArrayList<>();
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.state() == PoolEntry.State.IN_USE) {
                holders.add(entry);
            }
        }
        holders.sort((a, b) -> Long.compare(b.borrowedNanos(now), a.borrowedNanos(now)));
        boolean watched = !settings.getLeakDetectionThreshold().isZero();
        for (int i = 0; i < Math.min(3, holders.size()); i++) {
            PoolEntry entry = holders.get(i);
            text.append(System.lineSeparator()).append("  out for ")
                    .append(entry.borrowedNanos(now) / 1_000_000L)
                    .append(" ms");
            Throwable where = entry.borrowTrace();
            if (where != null) {
                StackTraceElement[] stack = where.getStackTrace();
                for (int line = 0; line < Math.min(6, stack.length); line++) {
                    text.append(System.lineSeparator()).append("      at ")
                            .append(stack[line]);
                }
            }
        }
        if (!holders.isEmpty() && !watched) {
            text.append(System.lineSeparator())
                    .append("  (no stack traces: leak detection is off - set ")
                    .append("leak-detection-threshold to see where the connections ")
                    .append("were borrowed)");
        }
        return text.toString();
    }

    /**
     * Nothing was free: open one, or wait for somebody to give one back.
     *
     * <p>The waiting is a park with a deadline, woken by whoever returns a
     * connection. The short maximum park is a safety net against a wakeup that
     * arrives just before the parking - not the normal way out.
     */
    private PoolEntry openOrWait(long deadline, boolean byRequest) throws SQLException {
        Waiter self = new Waiter(Thread.currentThread());
        waiters.add(self);
        waiting.incrementAndGet();
        long net = PARK_NANOS;
        // A server that refuses for now - Oracle's listener with no free
        // server process (ORA-12516), a "too many connections" - is waited
        // out until the deadline: a returned connection is taken, or another
        // is opened after a pause that doubles - see LoginGate. Throwing at once turned a
        // moment of load into a failed request (8 threads on Oracle Free, where
        // every return retires its session). A refusal that is not transient
        // - a wrong password, an unknown database - still ends the borrow.
        try {
            while (true) {
                if (closed) {
                    throw new SQLException("this pool is closed", "08003");
                }
                // Taken before looking: a signal that arrives while this
                // thread looks is kept, and the park after it returns at once.
                self.signaled = false;
                PoolEntry opened = openIfAllowed(deadline);
                if (opened != null) {
                    return opened;
                }
                PoolEntry entry = takeUsable(System.nanoTime(), deadline);
                if (entry != null) {
                    return entry;
                }
                long at = System.nanoTime();
                long left = deadline - at;
                if (left <= 0) {
                    timeouts.increment();
                    SQLException refused = logins.refusal();
                    if (refused != null) {
                        throw new SQLTransientConnectionException(timedOut()
                                + " - the server refused a new one: " + refused.getMessage(),
                                "08003", refused);
                    }
                    throw new SQLTransientConnectionException(byRequest
                            ? settings.getName() + " - no connection available within the "
                                    + "request's deadline (" + activeCount() + " of "
                                    + settings.getMaximumPoolSize() + " in use)"
                            : timedOut(), "08003");
                }
                if (Thread.interrupted()) {
                    Thread.currentThread().interrupt();
                    throw new SQLTransientConnectionException(
                            "interrupted while waiting for a connection", "08006");
                }
                long pausing = logins.pauseLeft(at);
                LockSupport.parkNanos(this, Math.min(left, pausing > 0 ? Math.min(pausing, net) : net));
                if (!self.signaled) {
                    net = Math.min(net * 2, PARK_MAX_NANOS);
                }
            }
        } finally {
            waiting.decrementAndGet();
            waiters.remove(self);
            // A signal this thread had and did not use - it took another
            // connection, timed out, or failed - is passed on: it stands for
            // a connection or a permit that somebody else may be waiting for.
            if (self.signaled) {
                signal();
            }
        }
    }

    /**
     * Opens one, if the pool may still grow and a login may begin now; otherwise {@code null}, as
     * when the server refused it for now.
     */
    private PoolEntry openIfAllowed(long deadline) throws SQLException {
        if (!permits.tryAcquire()) {
            return null;
        }
        long began = System.nanoTime();
        if (!logins.tryEnter(began)) {
            permits.release();
            return null;
        }
        try {
            PoolEntry entry = space.seclume.internal.Transports.within(deadline, this::newEntry);
            logins.succeeded(began, System.nanoTime());
            return entry;
        } catch (java.sql.SQLTransientException e) {
            permits.release();
            logins.refused(began, System.nanoTime(), e);
            return null;
        } catch (SQLException | RuntimeException | Error e) {
            // Error too: a StackOverflowError out of a hostile answer
            // kept the permit, and after maximumPoolSize of them the
            // pool could never open a connection again.
            permits.release();
            logins.failed(System.nanoTime());
            throw e;
        } finally {
            wakeForLogins();
        }
    }

    /** A login has ended: whoever waited for its place, and for the one it may have added. */
    private void wakeForLogins() {
        for (int free = Math.min(2, Math.min(logins.free(System.nanoTime()),
                permits.availablePermits())); free > 0; free--) { // mutation-equivalent: (>= for >) one more waiter looks and parks again
            signal();
        }
    }

    /**
     * A permit and a turn for a login for stock: not while the server refuses logins, or others
     * that are waited for take every place.
     *
     * @return {@code false} when not now, with neither kept
     */
    private boolean reserveLoginForStock(long began) {
        if (!reserveIdleLogin()) {
            return false;
        }
        if (logins.tryEnter(began)) {
            return true;
        }
        permits.release();
        return false;
    }

    /** Opens one for stock, in the turn of {@link #reserveLoginForStock}; the caller has the permit. */
    private PoolEntry openForStock(long began) throws SQLException {
        try {
            PoolEntry entry = newEntry();
            logins.succeeded(began, System.nanoTime());
            return entry;
        } catch (java.sql.SQLTransientException e) {
            logins.refused(began, System.nanoTime(), e);
            throw e;
        } catch (SQLException | RuntimeException | Error e) {
            logins.failed(System.nanoTime());
            throw e;
        } finally {
            wakeForLogins();
        }
    }

    /** A thread waiting in {@link #openOrWait}, and whether it has been woken for something. */
    private static final class Waiter {
        final Thread thread;
        volatile boolean signaled;

        Waiter(Thread thread) {
            this.thread = thread;
        }
    }

    /**
     * Wakes one waiter that has not been woken yet, if any is waiting: a
     * connection has been parked or a permit freed. One per event, so that
     * two returns in a row wake two waiters, not the same one twice - the
     * second connection would otherwise wait for the safety net.
     */
    private void signal() {
        // The count is read first and is almost always zero: a volatile int
        // that nobody writes sits in every core's cache, while looking into
        // the queue itself means touching a line that the waiters keep
        // changing - on the path of every single return.
        if (waiting.get() == 0) {
            return;
        }
        for (Waiter waiter : waiters) {
            if (!waiter.signaled) {
                waiter.signaled = true;
                LockSupport.unpark(waiter.thread);
                return;
            }
        }
    }

    /**
     * Fetches a free connection that is still usable.
     *
     * <p>A connection may have been sitting in the pool while the server closed
     * it, and handing out a dead one pushes the failure onto a user who did
     * nothing wrong. So it is checked - but <b>only once it has been idle for
     * a while</b>. The check is a round trip, and doing it on every handout is
     * the difference between a pool that costs a fraction of a microsecond and
     * one that costs sixty. See
     * {@link PoolSettings#getValidationBypassWindow()}.
     */
    private PoolEntry takeUsable(long now, long deadline) {
        PoolEntry entry;
        // A connection whose reset answer has not arrived yet is put aside
        // while another is looked for: reading it would wait a round trip.
        // Usually it is the one this thread just gave back - the slots are
        // per thread - so without this the overlap would be lost.
        PoolEntry waiting = null;
        try {
            while ((entry = claimIdle()) != null) {
                if (waiting == null && !answered(entry)) {
                    waiting = entry;
                    continue;
                }
                if (lendable(entry, now)) {
                    return entry;
                }
                retire(entry);
                // >= would differ from > for one nanosecond; LendingSignalsTest kills the other mutants
                if (System.nanoTime() - deadline > 0) { // mutation-equivalent: the boundary, one nanosecond wide
                    return null;
                }
            }
            if (waiting != null) {
                entry = waiting;
                waiting = null;
                if (lendable(entry, now)) {
                    return entry;
                }
                retire(entry);
            }
            return null;
        } finally {
            if (waiting != null) {
                park(waiting);
            }
        }
    }

    /** Whether the reset owed by this connection, if any, can be read without waiting. */
    private static boolean answered(PoolEntry entry) {
        space.seclume.SessionReset owed = entry.owedReset();
        return owed == null || owed.resetAnswered();
    }

    /**
     * Reads the answer to the reset sent when this connection was returned -
     * on the borrower's thread, before the connection is lent: no statement
     * ever reaches a session whose reset was not confirmed. False when it was
     * refused or the connection broke; the caller retires it.
     *
     * <p>Read here rather than on a thread of its own, as it was: a virtual
     * thread per return, parked on the socket and woken by the poller, was a
     * fifth of the client's CPU under load (JFR, 8 threads on PostgreSQL).
     * By the time a connection is taken again its answer has usually
     * arrived, and reading it is a copy out of a buffer.
     */
    private boolean settle(PoolEntry entry) {
        space.seclume.SessionReset owed = entry.owedReset();
        if (owed == null) {
            return true;
        }
        entry.settling(true);
        try {
            // Said first, asked second, where close() does it the other way
            // round: either it sees this read and waits for it, or it is seen
            // here and nothing is read from a session it is closing.
            if (!closed) {
                entry.owe(null);
                owed.settleReset();
            }
            // Closed meanwhile: close() left this one to us - see close().
            return !closed;
        } catch (SQLException | RuntimeException refused) {
            resetsRefused.increment();
            tell(PoolListener::resetRefused);
            return false;
        } finally {
            entry.settling(false);
        }
    }

    /**
     * Calls the listener, if there is one, and keeps whatever it throws away
     * from the pool: a listener failing on the hot path must not cost a
     * permit, a handle or an open session. A metrics registry closing during
     * shutdown is enough to make one throw.
     */
    private void tell(java.util.function.Consumer<PoolListener> event) {
        PoolListener told = listener;
        if (told == null) {
            return;
        }
        try {
            event.accept(told);
        } catch (Throwable ignored) {
            // The pool's work is done either way; a lost data point is all it costs. An Error
            // as well: a class missing in a metrics library took a connection each time.
        }
    }

    /**
     * Whether a connection may go out - the same rule on every path.
     *
     * <p>Too old is too old, and a connection that has been lying around is
     * asked whether it is still there. One that came back microseconds ago is
     * not asked: that would be a round trip, the most expensive thing a pool
     * can do on the hot path. See
     * {@link PoolSettings#getValidationBypassWindow()}.
     */
    private boolean usable(PoolEntry entry, long now) {
        if (entry.isRetiringUnlent()) {
            return false;                        // see rotateSecret: never out again
        }
        if (isPastLifetime(entry, now)) {
            return false;
        }
        if (entry.credentialExpired(now)) {
            return false;                        // see release: never out on a dead credential
        }
        boolean stale = settings.getValidationBypassWindow().isZero()
                || entry.idleNanos(now) > settings.getValidationBypassWindow().toNanos();
        return !stale || isAlive(entry);
    }

    /**
     * Takes one connection out of the free slots.
     *
     * <p>Every thread starts at a slot of its own. That sounds like a detail
     * and is the whole difference: with all threads scanning from the front,
     * eight of them fight over the same array element and its cache line
     * travels between the cores on every borrow - measured at two microseconds
     * where the operation should cost a fraction of one. Spread out, each
     * thread mostly finds its own slot free and touches a line nobody else
     * wants.
     *
     * <p>It is a <b>hash of the thread id</b>, not a {@code ThreadLocal}: no
     * per-thread storage, nothing to clean up, and it works the same for a
     * million virtual threads - which is exactly where a thread-local cache
     * would degrade into a memory leak with a hit rate near zero.
     */
    private PoolEntry claimIdle() {
        int size = slotMask + 1;
        int start = startSlot();
        for (int i = 0; i < size; i++) {
            int slot = indexOf(start + i);
            PoolEntry candidate = free.get(slot);
            if (candidate != null && free.compareAndSet(slot, candidate, null)) {
                // No state to write here: out of the slot means out of reach.
                // Housekeeping only ever looks at the slots, so nobody else
                // can see this entry until it is parked again.
                return candidate;
            }
        }
        return null;
    }

    /**
     * Where this thread starts looking.
     *
     * <p>Fibonacci hashing of the thread id: consecutive ids - which is what a
     * thread pool hands out - end up far apart instead of next to each other.
     */
    private int startSlot() {
        long mixed = Thread.currentThread().threadId() * 0x9E3779B97F4A7C15L;
        return (int) (mixed >>> 33) & slotMask;
    }

    /**
     * Puts a connection back into the free slots.
     *
     * <p>Into the slot this thread starts from, so that the connection it
     * just used is the one it finds again - affinity without a thread-local.
     * There is always room: a permit exists for every slot, and whoever parks
     * holds one.
     */
    private void park(PoolEntry entry) {
        entry.setQuietly(PoolEntry.State.IDLE);
        int size = slotMask + 1;
        int start = startSlot();
        for (int i = 0; i < size; i++) {
            int slot = indexOf(start + i);
            if (free.get(slot) == null && free.compareAndSet(slot, null, entry)) {
                // A suspension can have passed this slot between release and publication.
                if (suspended && free.compareAndSet(slot, entry, null)) {
                    retire(entry);
                    return;
                }
                signal();
                return;
            }
        }
        // Cannot happen while the permits hold - and if it ever did, keeping
        // the connection outside the pool would leak it.
        retire(entry);
    }

    private boolean isAlive(PoolEntry entry) {
        // An owed reset answer is read first: a check sent ahead of it would
        // be answered out of turn by a driver that does not settle by itself.
        if (!settle(entry)) {
            return false;
        }
        try {
            return entry.connection().isValid(
                    (int) Math.max(1, settings.getValidationTimeout().toSeconds()));
        } catch (SQLException | RuntimeException e) {
            // A foreign driver's unchecked failure is a "no" as well: passed
            // up, it left the claimed connection with nobody, holding a permit.
            return false;
        }
    }

    /**
     * {@link #settle} and {@link #usable} for a connection taken out of the
     * free slots. Whatever escapes them - an Error out of a hostile reset
     * answer - retires it first: a claimed connection is nobody's until it is
     * lent, parked or retired, and one left in between held its permit for good.
     */
    private boolean lendable(PoolEntry entry, long now) {
        try {
            return settle(entry) && usable(entry, now);
        } catch (Throwable failure) {
            retire(entry);
            throw failure;
        }
    }

    /** How many times statements were found left open on a returned connection. */
    private final java.util.concurrent.atomic.LongAdder statementLeaks =
            new java.util.concurrent.atomic.LongAdder();

    /**
     * A borrower left statements open: logged the first ten times, then every
     * thousandth - a leak in a hot path would otherwise be all the log says.
     */
    void statementsLeaked(java.util.List<space.seclume.OpenStatements.Opened> leaked) {
        statementLeaks.increment();
        long seen = statementLeaks.sum();
        if (seen > 10 && seen % 1000 != 0) {
            return;
        }
        StringBuilder text = new StringBuilder(settings.getName()).append(": ")
                .append(leaked.size()).append(" statement(s) left open by the borrower, "
                        + "closed on return (").append(seen).append(" time(s) so far)");
        boolean traced = false;
        for (space.seclume.OpenStatements.Opened one : leaked) {
            text.append("\n  ").append(one.fingerprint() == null ? "(nothing run)"
                    : one.fingerprint());
            if (one.createdAt() != null) {
                traced = true;
                StackTraceElement[] trace = one.createdAt();
                // The frames of the library itself first - the driver making
                // the statement, the pool handing it through - then the caller.
                int first = 0;
                while (first < trace.length && library(trace[first].getClassName())) {
                    first++;
                }
                for (int i = first; i < Math.min(trace.length, first + 6); i++) {
                    text.append("\n      at ").append(trace[i]);
                }
            }
        }
        if (!traced) {
            text.append("\n  (no stack traces: set leak-detection-threshold to see where "
                    + "they were made)");
        }
        CAPACITY_LOG.log(System.Logger.Level.WARNING, text.toString());
    }

    /** Whether a frame belongs to the driver or the pool rather than to their caller. */
    private static boolean library(String className) {
        return className.equals("java.lang.Throwable")
                || className.startsWith("space.seclume.postgresql.")
                || className.startsWith("space.seclume.mysql.")
                || className.startsWith("space.seclume.sqlserver.")
                || className.startsWith("space.seclume.oracle.")
                || className.startsWith("space.seclume.internal.")
                || className.startsWith("space.seclume.pool.PooledConnection")
                || className.startsWith("space.seclume.pool.CachedPreparedStatement")
                || className.startsWith("jdk.proxy") || className.startsWith("java.lang.reflect.");
    }

    /** How many times statements were left open - for the tests and the metrics. */
    long statementLeaks() {
        return statementLeaks.sum();
    }

    /**
     * How long an idle connection may sit before it is kept alive - the
     * configured {@code keepaliveTime}, or less when the server closes idle
     * sessions sooner than that; 0 for never.
     */
    private volatile long keepaliveNanos;

    /**
     * Keeps idle connections alive below the server's idle limit.
     *
     * <p>MySQL closes a session after {@code wait_timeout}, PostgreSQL after
     * {@code idle_session_timeout}, Oracle after a profile's {@code IDLE_TIME}
     * - and a pool keeps connections idle by design. The next borrower gets a
     * connection the server has already closed, and "Communications link
     * failure" is the first anybody hears of it. The limit is read here, once,
     * and a keepalive of three quarters of it is used when the configured one
     * is off or longer.
     */
    private void adoptIdleLimit(Connection connection) {
        java.time.Duration limit;
        try {
            if (!connection.isWrapperFor(space.seclume.ServerIdleLimit.class)) {
                return;
            }
            limit = connection.unwrap(space.seclume.ServerIdleLimit.class).idleLimit();
        } catch (SQLException | RuntimeException notOffered) {
            return;
        }
        long derived = keepaliveBelow(limit);
        if (derived > 0 && (keepaliveNanos == 0 || keepaliveNanos > derived)) {
            keepaliveNanos = derived;
            CAPACITY_LOG.log(System.Logger.Level.INFO, settings.getName()
                    + ": the server closes sessions idle for " + limit.toSeconds()
                    + " s; idle connections are kept alive every "
                    + java.util.concurrent.TimeUnit.NANOSECONDS.toSeconds(derived) + " s");
        }
    }

    /** Three quarters of {@code limit}, at least one second; 0 for no limit. */
    static long keepaliveBelow(java.time.Duration limit) {
        if (limit == null || limit.isZero() || limit.isNegative()) {
            return 0;
        }
        return Math.max(java.time.Duration.ofSeconds(1).toNanos(), limit.toNanos() / 4 * 3);
    }

    /** Whether the server's connection limit was looked at - once, at the first connection. */
    private volatile boolean capacityChecked;

    private static final System.Logger CAPACITY_LOG =
            System.getLogger(SeclumePool.class.getName());

    /**
     * Says so in the log when this pool alone could fill what the server has
     * left - "too many clients already" is otherwise found in production, the
     * first time the deployment scales out.
     */
    private void warnAboutCapacity(Connection connection) {
        space.seclume.ServerCapacity.Capacity capacity;
        try {
            if (!connection.isWrapperFor(space.seclume.ServerCapacity.class)) {
                return;
            }
            capacity = connection.unwrap(space.seclume.ServerCapacity.class).capacity();
        } catch (SQLException | RuntimeException notOffered) {
            return;
        }
        String warning = capacityWarning(settings.getName(), settings.getMaximumPoolSize(),
                capacity);
        if (warning != null) {
            CAPACITY_LOG.log(System.Logger.Level.WARNING, warning);
        }
    }

    /** With leak detection on, statements record where they were made. */
    private static void traceStatements(Connection connection) {
        try {
            if (connection.isWrapperFor(space.seclume.OpenStatements.class)) {
                connection.unwrap(space.seclume.OpenStatements.class).traceStatements(true);
            }
        } catch (SQLException | RuntimeException notOffered) {
            // a driver that cannot is simply not asked
        }
    }

    /** The warning for a pool of {@code maximum} against {@code capacity}, or null. */
    static String capacityWarning(String name, int maximum,
                                  space.seclume.ServerCapacity.Capacity capacity) {
        if (!capacity.known()) {
            return null;
        }
        // This pool's own first connection is already counted in use.
        int free = capacity.free() + 1;
        int instances = Math.max(0, free / Math.max(1, maximum));
        if (maximum <= free && instances >= 2) {
            return null;
        }
        return name + ": up to " + maximum + " connections, and the server allows "
                + capacity.allowed() + " with " + capacity.inUse() + " in use - room for "
                + free + (maximum > free ? ": this pool alone can exhaust the server"
                : ", which is " + instances + " instance(s) of this pool")
                + ". Every further instance of the application needs " + maximum
                + " more; scaling out is where \"too many clients\" comes from. "
                + "A smaller maximumPoolSize, or a connection proxy in front, keeps it away.";
    }

    private PoolEntry newEntry() throws SQLException {
        // This is where the call to the secret source happens - every time anew.
        // The rotation it may have read the old secret before.
        // Read before the rotation count: rotateSecret counts the other way round.
        long closingGeneration = closingRotations.get();
        long generation = rotation.get();
        long opening = listener != null ? System.nanoTime() : 0;
        Connection connection = source.getConnection();
        if (opening != 0) {
            long took = System.nanoTime() - opening;
            tell(l -> l.opened(took));
        }
        PoolEntry entry;
        try {
            if (!capacityChecked) {
                capacityChecked = true;
                warnAboutCapacity(connection);
                adoptIdleLimit(connection);
                if (connection.isClosed()) {
                    // A probe ran out of time and its deadline closed the
                    // connection: not one to lend.
                    capacityChecked = false;
                    throw new SQLException("the connection did not survive the pool's capacity "
                            + "probe - the server did not answer in time", "08006");
                }
            }
            if (!settings.getLeakDetectionThreshold().isZero()) {
                traceStatements(connection);
            }
            if (closed) {
                // Opened while the pool was closing: nobody would ever close it.
                throw new SQLException("this pool is closed", "08003");
            }
            entry = new PoolEntry(connection);
            if (ownNetworkTimeout < 0) { // mutation-equivalent: (< to <=) asked again, a connection of the same pool says 0 again
                ownNetworkTimeout = networkTimeoutOf(connection);
            }
            entry.credential(credentialTimes());
        } catch (Throwable failure) {
            // Anything between the login and the entry - the capacity probe,
            // the deadline - failing left an open, authenticated session that
            // nothing referenced any more.
            try {
                connection.close();
            } catch (Throwable suppressed) {
                failure.addSuppressed(suppressed);
            }
            throw failure;
        }
        entries.add(entry);
        if (rotation.get() != generation) {
            // A rotation ran while this login was under way: its sweep of
            // entries may have missed this one, and the password it used may
            // be the old one. Added first and checked after, as for close().
            entry.retireOnReturn();
        }
        if (closingRotations.get() != closingGeneration) {
            // And one that closed the idle connections at once: this login
            // is parked after that sweep, and would be lent on the old
            // password until it came back. It is not lent at all.
            entry.retireUnlent();
        }
        if (closed) {
            // close() may have run between the check above and the add, and
            // then its sweep of entries missed this one: an open session,
            // with its keys, that nobody would ever close. Added first and
            // checked after, one of the two always sees the other.
            entries.remove(entry);
            entry.set(PoolEntry.State.CLOSED);
            entry.closeStatements();
            try {
                connection.close();
            } catch (SQLException ignored) {
                // It is being thrown away either way.
            }
            throw new SQLException("this pool is closed", "08003");
        }
        created.increment();
        return entry;
    }

    /**
     * When a connection opened right now would stop being able to authenticate.
     *
     * <p>Answered by whatever {@code PoolSettings.credentialExpiry} was given,
     * and by nothing at all when it was not set - which is the default, and
     * keeps this pool what its module comment says it is: something that knows
     * {@code DataSource} and nothing about seclume's secret sources. The
     * driver side of the wiring lives in the Spring starter, which knows both.
     *
     * <p>Static passwords answer {@link Long#MAX_VALUE} and nothing changes.
     * A dynamic credential - Vault's database engine, an RDS IAM token -
     * answers with a real moment, and the pool then replaces the connection
     * <b>before</b> that rather than finding out afterwards. Without this,
     * dynamic credentials mean an authentication failure at an unpredictable
     * time in a running application, which is why most deployments that could
     * use them do not.
     *
     * <p>The margin is subtracted here rather than at the point of use so that
     * the deadline stored in the entry is already the moment to act on.
     *
     * <p>Package-private rather than private so that the spread can be checked
     * for being a spread. The alternative was a test that waits for a cohort
     * to retire and infers the distribution from when it happened, which is
     * slow and answers a question about timing rather than about the rule.
     */
    long credentialDeadline() {
        return credentialTimes().deadline();
    }

    /**
     * When to act on a connection opened now, and when its credential
     * actually ends - both as {@code System.nanoTime()} values,
     * {@link Long#MAX_VALUE} for never.
     *
     * <p>Two moments, because they are used for two different things. The
     * deadline sits a margin (and a random spread) before the end and drives
     * the planned replacement: prewarm opens the successor, the sweep and the
     * return-mark retire the old one. The end is the hard line: a connection
     * whose credential has actually expired is never parked again or handed
     * out, whatever housekeeping has or has not got round to.
     */
    record CredentialTimes(long deadline, long expires) {
        static final CredentialTimes NEVER = new CredentialTimes(Long.MAX_VALUE, Long.MAX_VALUE);
    }

    CredentialTimes credentialTimes() {
        Supplier<Instant> expiry = settings.getCredentialExpiry();
        if (expiry == null) {
            return CredentialTimes.NEVER;
        }
        long now = System.nanoTime();
        Instant validUntil;
        try {
            validUntil = expiry.get();
        } catch (RuntimeException e) {
            // A source that cannot say when its credential ends is NOT one
            // whose credential never ends: that answer used to keep a
            // connection on a dynamic credential forever when maxLifetime was
            // switched off. With a maxLifetime the connection is bounded by
            // it already, and a secret manager's blip must not empty the pool
            // - so only without one is the connection given a short life, one
            // margin, after which its replacement's login asks again.
            warnExpiryUnknown(e);
            if (!settings.getMaxLifetime().isZero()) {
                return CredentialTimes.NEVER;
            }
            long shortLife = now + unknownExpiryNanos();
            return new CredentialTimes(shortLife, shortLife);
        }
        if (validUntil == null) {
            return CredentialTimes.NEVER;
        }
        Instant clock = Instant.now();
        long expires = nanoTimeOf(now, clock, validUntil, Duration.ZERO);
        long leftNanos;
        try {
            leftNanos = Duration.between(clock, validUntil)
                    .minus(settings.getCredentialMargin()).toNanos();
        } catch (ArithmeticException beyondLong) {
            // More than 292 years away, either way: in the past it has lapsed,
            // in the future it does not matter.
            return validUntil.isBefore(clock) ? new CredentialTimes(now, now)
                    : CredentialTimes.NEVER;
        }
        // And a random step further back, so a cohort opened in one burst does
        // not reach its deadline in one housekeeping round - see
        // PoolSettings.credentialSpread. Only ever earlier than the margin.
        long spread = settings.getCredentialSpread().toNanos();
        long jitter = spread <= 0 ? 0
                : java.util.concurrent.ThreadLocalRandom.current().nextLong(spread);
        long wait = Math.max(0, leftNanos - jitter);
        if (wait >= Long.MAX_VALUE / 4) {
            // decades; also keeps the sum below from overflowing
            return new CredentialTimes(Long.MAX_VALUE, expires);
        }
        return new CredentialTimes(now + wait, expires);
    }

    /** {@code until} on the {@code System.nanoTime()} scale, clamped; MAX_VALUE for decades away. */
    private static long nanoTimeOf(long now, Instant clock, Instant until, Duration before) {
        long left;
        try {
            left = Duration.between(clock, until).minus(before).toNanos();
        } catch (ArithmeticException beyondLong) {
            return until.isBefore(clock) ? now : Long.MAX_VALUE;
        }
        left = Math.max(0, left);
        return left >= Long.MAX_VALUE / 4 ? Long.MAX_VALUE : now + left;
    }

    /** How long a connection lives when its credential's expiry could not be read. */
    private long unknownExpiryNanos() {
        long margin = settings.getCredentialMargin().toNanos();
        return Math.max(Duration.ofSeconds(1).toNanos(), margin);
    }

    private final java.util.concurrent.atomic.AtomicBoolean expiryWarned =
            new java.util.concurrent.atomic.AtomicBoolean();

    private void warnExpiryUnknown(RuntimeException e) {
        if (expiryWarned.compareAndSet(false, true)) {
            CAPACITY_LOG.log(System.Logger.Level.WARNING, settings.getName()
                    + ": the credential's expiry could not be read (" + e.getClass().getName()
                    + "); connections are bounded by "
                    + (settings.getMaxLifetime().isZero()
                            ? settings.getCredentialMargin() + " until it can be read again"
                            : "maxLifetime (" + settings.getMaxLifetime() + ")"));
        }
    }

    /**
     * Opens a connection in place of one that broke while it was borrowed.
     *
     * <p>The route out of {@link PooledConnection}, and the place where this
     * project has it easier than anybody else: reconnecting needs the password,
     * and the password is not kept anywhere - the secret source is asked again,
     * exactly as it was at the start.
     *
     * <p>The entry stays the one it was, with its age and its numbers: for the
     * pool this is the same connection, and it has to be, or the size would
     * drift with every rebuild. The broken one is closed afterwards and quietly
     * - it is broken, and saying so a second time helps nobody.
     */
    void renew(PoolEntry entry) throws SQLException {
        changing.incrementAndGet();
        try {
            replace(entry);
        } finally {
            changing.decrementAndGet();
        }
    }

    /**
     * The login of a renewal takes its turn as well: a database that restarts breaks every
     * borrowed connection in one moment, and all of them come back here.
     */
    private Connection loginAgain() throws SQLException {
        long now = System.nanoTime();
        long left = space.seclume.RequestDeadline.nanosLeft(now,
                settings.getConnectionTimeout().toNanos());
        try {
            if (!logins.enter(now + left)) {
                timeouts.increment();
                throw new SQLTransientConnectionException(settings.getName()
                        + " - the connection broke, and no login could begin in time to replace it",
                        "08003", logins.refusal());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLTransientConnectionException(
                    "interrupted while waiting to replace a broken connection", "08006", e);
        }
        long began = System.nanoTime();
        try {
            Connection fresh = source.getConnection();
            logins.succeeded(began, System.nanoTime());
            return fresh;
        } catch (java.sql.SQLTransientException e) {
            logins.refused(began, System.nanoTime(), e);
            throw e;
        } catch (SQLException | RuntimeException | Error e) {
            logins.failed(System.nanoTime());
            throw e;
        } finally {
            wakeForLogins();
        }
    }

    private void replace(PoolEntry entry) throws SQLException {
        Connection fresh = loginAgain();
        CredentialTimes times;
        try {
            times = credentialTimes();
        } catch (RuntimeException | Error e) {
            // Nothing owns the fresh connection yet; it must not be dropped.
            try {
                fresh.close();
            } catch (SQLException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
        Connection old = entry.replaceConnection(fresh);
        entry.credential(times);
        renewed.increment();
        try {
            old.close();
        } catch (SQLException e) {
            // Expected: this is the connection that just failed.
        }
        if (closed || entry.state() == PoolEntry.State.CLOSED) {
            // The pool closed, or a rotation's grace retired this entry, while
            // the login ran: that sweep closed the old connection and missed
            // the fresh one - an open session, with its keys, that nobody
            // would ever close. Swapped first and checked after, as in
            // newEntry: one of the two always sees the other.
            try {
                fresh.close();
            } catch (SQLException ignored) {
                // It is being thrown away either way.
            }
            throw new SQLException("this pool is closed", "08003");
        }
    }

    /** How often a borrowed connection was rebuilt - for metrics and for tests. */
    long renewals() {
        return renewed.sum();
    }

    /** Returns a connection - the route out of {@link PooledConnection}. */
    void release(PoolEntry entry, boolean broken) {
        leaveLane(entry);
        if (entry.state() == PoolEntry.State.CLOSED) {
            // Closed under its borrower - a rotation's grace, a shutdown past
            // its drain - which left the statement cache to this thread: see
            // removeAndClose.
            entry.closeStatements();
            return;
        }
        // One reading of the clock for the return - it used to be three, and
        // with the borrow's one they were most of what a handout cost.
        long now = System.nanoTime();
        if (listener != null && entry.borrowedSince()) {
            long held = entry.borrowedNanos(now);
            tell(l -> l.released(held));
        }
        entry.markReturned(now);
        // The deadline (a margin before the end) is left to prewarm and the
        // return-mark, so that the replacement is opened first. The end itself
        // is not: a connection whose credential has actually expired does not
        // go back into the pool, whatever housekeeping has got round to.
        if (broken || closed || suspended || isPastLifetime(entry, now) || entry.isRetiringOnReturn()
                || entry.credentialExpired(now)) {
            retire(entry);
        } else {
            // What unwrap() returned during the borrow refuses from here on:
            // kept, it ran in the next borrower's session.
            lent(entry, false);
            park(entry);
        }
        // Somebody may be waiting for exactly this one: park and retire
        // wake one waiter each (signal).
    }

    /** Tells the driver connection whether it is lent - see {@link space.seclume.internal.jdbc.Fronted#lent}. */
    private static void lent(PoolEntry entry, boolean lent) {
        space.seclume.internal.jdbc.Fronted fronted = entry.fronted();
        if (fronted != null) {
            fronted.lent(lent);
        }
    }

    private boolean isPastLifetime(PoolEntry entry, long now) {
        return entry.isPastLifetime(settings.getMaxLifetime(), now);
    }

    // ---- handing a connection on ------------------------------------------

    /** The network timeout of the connections this pool opens, once it has opened one. */
    private volatile int ownNetworkTimeout = -1;

    /**
     * The isolation level a connection's sessions begin with. Not the one it has: that is what
     * the borrower chose before it was handed over, and every later one here had it for the
     * default. From a driver that does not say, there is no other.
     */
    private static int defaultIsolationOf(Connection connection) throws SQLException {
        try {
            return connection.getMetaData().getDefaultTransactionIsolation();
        } catch (SQLException | RuntimeException saysNothing) {
            return connection.getTransactionIsolation();
        }
    }

    /** What a connection taken in goes back to at its return. */
    int ownNetworkTimeout() {
        return Math.max(0, ownNetworkTimeout);
    }

    /** A connection's network timeout; 0, which is none, from a driver that has not got one. */
    static int networkTimeoutOf(Connection connection) {
        try {
            return connection.getNetworkTimeout();
        } catch (SQLException | RuntimeException | AbstractMethodError notOffered) {
            return 0;
        }
    }

    /** Connections taken in by {@link #adopt}. */
    private final LongAdder adopted = new LongAdder();
    /** Connections given up by {@link #detach}. */
    private final LongAdder detached = new LongAdder();

    /**
     * Gives up the connection behind a borrowed handle, <b>without closing
     * it</b>, and returns it.
     *
     * <p>The seam for handing a live session to somebody else: the caller gets
     * the driver's own connection - still logged in, in whatever transaction
     * it is in - and the pool forgets it. Its cached statements are closed
     * first, because a plan belongs to the session and the session is leaving,
     * and the handle is closed, because nothing may reach the connection
     * through it afterwards. The pool's slot is free again at once.
     *
     * <p>What happens to the connection afterwards is the caller's business;
     * that the pool lets go of it cleanly is this method's.
     *
     * @param borrowed a handle this pool handed out and that is still open
     */
    public Connection detach(Connection borrowed) throws SQLException {
        if (!(borrowed instanceof PooledConnection handle) || handle.pool() != this) {
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "detach", false);
            throw new SQLException("this connection was not borrowed from " + settings.getName(),
                    "08003");
        }
        if (handle.isGivenUp()) {
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "detach", false);
            throw new SQLException("this connection was already returned or given up",
                    "08003");
        }
        PoolEntry entry = handle.entry();
        Connection connection = handle.giveUp();
        leaveLane(entry);
        entry.set(PoolEntry.State.CLOSED);
        entry.closeStatements();
        if (entries.remove(entry)) {
            permits.release();
        }
        detached.increment();
        signal();
        space.seclume.jfr.Observed.poolHandover(settings.getName(), "detach", true);
        return connection;
    }

    /**
     * Takes a connection this pool did not open into it, as borrowed by the
     * caller, and returns the handle.
     *
     * <p>The other end of {@link #detach}: a session taken over from somewhere
     * else becomes one of this pool's connections. The handle knows what
     * differs from the pool's defaults - an open transaction, another
     * isolation - so that returning it puts things back as for any other
     * borrow: rolled back if still open, settings reset. The defaults are the
     * pool's own, read from a connection it opened, or JDBC's fresh-connection
     * values when it has none yet.
     *
     * @throws SQLException when the pool is closed or already at
     *                      {@code maximumPoolSize} - it does not grow past its
     *                      size for a connection it was handed
     */
    public Connection adopt(Connection connection) throws SQLException {
        if (closed) {
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "adopt", false);
            throw new SQLException("this pool is closed", "08003");
        }
        if (!permits.tryAcquire()) {
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "adopt", false);
            throw new SQLException(settings.getName() + " is full (" + totalCount() + " of "
                    + settings.getMaximumPoolSize() + ") and does not grow past its size for "
                    + "a connection it was handed", "08004");
        }
        PoolEntry entry = null;
        try {
            // The first entry by iteration, not isEmpty() then get(0): a
            // retire in between turned an adopt into an IndexOutOfBounds.
            java.util.Iterator<PoolEntry> standing = entries.iterator();
            PoolEntry template = standing.hasNext() ? standing.next() : null;
            PoolEntry made = template == null
                    ? new PoolEntry(connection, true, false, defaultIsolationOf(connection))
                    : new PoolEntry(connection, template.initialAutoCommit(),
                            template.initialReadOnly(), template.initialIsolation());
            made.credential(credentialTimes());
            entries.add(made);
            entry = made;
            entry.set(PoolEntry.State.IN_USE);
            boolean watched = !settings.getLeakDetectionThreshold().isZero();
            entry.markBorrowed(watched ? System.nanoTime() : 0,
                    watched ? new Throwable("this connection was adopted here") : null);
            PooledConnection handle = new PooledConnection(this, entry,
                    entry.statements(settings.getStatementCacheSize()));
            handle.adopted();
            adopted.increment();
            borrowed.increment();
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "adopt", true);
            return handle;
        } catch (SQLException | RuntimeException | Error e) {
            // A connection that cannot say its state - closed, broken - is
            // refused like one for a full pool: the caller's, not closed here.
            // What was taken for it goes back: the entry, and the permit, or
            // the pool is one connection smaller for good, as warmup() says of
            // its own permits.
            if (entry != null) {
                entry.set(PoolEntry.State.CLOSED);
                entry.closeStatements();
                entries.remove(entry);
            }
            permits.release();
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "adopt", false);
            throw e;
        }
    }

    /**
     * A free connection taken out of a pool, and how long ago it logged in.
     *
     * @param connection the driver's connection, reset and unlent
     * @param age        since its login, for the lifetime in the pool it goes to
     */
    public record Parted(Connection connection, Duration age) {
    }

    /**
     * Takes a free connection out of the pool for good and hands it to the
     * caller - {@link #detach} for a connection nobody has borrowed. For an
     * application that stops and whose logged-in connections another instance
     * of it can still use, through {@link #adoptIdle}.
     *
     * <p>Given is what this pool would lend: its reset answered, within
     * {@code maxLifetime}, not marked by a rotation. One that is not is closed
     * and the next looked at. A pool whose credential ends at some moment, or
     * whose source cannot say, gives nothing: such a user is often dropped
     * when the instance it was issued to stops, and its sessions with it.
     *
     * <p>From the first call on the pool opens no connection ahead of a
     * borrower: housekeeping would otherwise log in anew for each one that
     * leaves. A borrower still gets one. {@link #resume} ends that.
     *
     * @return the connection, the caller's from here on - or null when none is
     *         free that may go
     * @throws SQLException when the pool is closed
     */
    public Parted partIdle() throws SQLException {
        if (closed) {
            throw new SQLException("this pool is closed", "08003");
        }
        if (credentialEnds()) {
            return null;
        }
        parting = true;
        for (PoolEntry entry; (entry = claimIdle()) != null; ) {
            long now = System.nanoTime();
            Connection connection;
            try {
                boolean tooOld = !settings.getMaxLifetime().isZero()
                        && entry.ageNanos(now) > settings.getMaxLifetime().toNanos(); // mutation-equivalent: the boundary, one nanosecond wide
                if (tooOld || entry.isRetiringOnReturn()
                        || entry.credentialDeadline() != Long.MAX_VALUE || !settle(entry)) {
                    retire(entry);
                    continue;
                }
                entry.closeStatements();
                connection = entry.connection();
            } catch (Throwable failure) {
                retire(entry);
                throw failure;
            }
            entry.set(PoolEntry.State.CLOSED); // mutation-equivalent: only a housekeeping run already under way reads it from here on
            if (!entries.remove(entry)) {
                continue;                        // close() retired it meanwhile
            }
            permits.release();
            detached.increment();
            signal();
            space.seclume.jfr.Observed.poolHandover(settings.getName(), "detach", true);
            return new Parted(connection, Duration.ofNanos(entry.ageNanos(now)));
        }
        return null;
    }

    /**
     * Takes a connection {@link #partIdle} gave - by this pool or by the same
     * pool of another instance - in among the free ones.
     *
     * <p>It is lent like any other from then on, so it has to pass for one:
     * its lifetime counts from its login, and a login from before this pool's
     * last rotation is refused, as is any where the credential ends. It is
     * asked whether it answers before it is parked. That it leads to the same
     * database as the same user is for the caller to know.
     *
     * @param age since its login, as {@link Parted#age} said, plus whatever
     *            passed since then
     * @return whether it is the pool's now; if not, it is still the caller's
     *         to close
     */
    public boolean adoptIdle(Connection connection, Duration age) {
        java.util.Objects.requireNonNull(connection, "connection");
        boolean taken = takeIdle(connection, age);
        space.seclume.jfr.Observed.poolHandover(settings.getName(), "adopt", taken);
        return taken;
    }

    private boolean takeIdle(Connection connection, Duration age) {
        if (closed || suspended || age.isNegative() || credentialEnds()
                || !settings.getMaxLifetime().isZero()
                        && age.compareTo(settings.getMaxLifetime()) >= 0) {
            return false;
        }
        long generation = rotation.get();
        if (generation != 0 && age.compareTo(Duration.ofNanos(System.nanoTime() - rotatedAt)) >= 0) { // mutation-equivalent: the boundary, one nanosecond wide
            return false;                        // logged in with the password before
        }
        if (!permits.tryAcquire()) {
            return false;
        }
        PoolEntry entry = null;
        try {
            entry = new PoolEntry(connection, age.toNanos());
            if (!connection.isValid((int) Math.max(1,
                    settings.getValidationTimeout().toSeconds()))) {
                permits.release();
                return false;
            }
            if (!settings.getLeakDetectionThreshold().isZero()) {
                traceStatements(connection);
            }
        } catch (SQLException | RuntimeException cannotSay) {
            permits.release();
            return false;
        } catch (Error e) {
            permits.release();
            throw e;
        }
        entries.add(entry);
        // Added first and checked after, as for a login - see newEntry.
        if (rotation.get() != generation || closed) {
            if (entries.remove(entry)) {
                entry.set(PoolEntry.State.CLOSED); // mutation-equivalent: nobody else has seen this entry but a housekeeping run already under way
                permits.release();
                return false;
            }
            return true;                         // close() saw it, and closed it
        }
        adopted.increment();
        park(entry);
        if (closed) { // mutation-equivalent: only a close() between the check above and here is seen by it
            // close() may have swept the slots just before it was parked.
            for (int i = 0; i < free.length(); i++) {
                if (free.get(i) == entry && free.compareAndSet(i, entry, null)) {
                    retire(entry);
                }
            }
        }
        return true;
    }

    /**
     * Whether a login of this pool stops being good at some moment, or might.
     * Asked of the source each time: {@link #credentialTimes} answers never
     * for a source that cannot say while a maxLifetime bounds the connection,
     * which is right for a pool's own and not for one that goes elsewhere.
     */
    private boolean credentialEnds() {
        Supplier<Instant> expiry = settings.getCredentialExpiry();
        if (expiry == null) {
            return false;
        }
        try {
            return expiry.get() != null;
        } catch (RuntimeException cannotSay) {
            return true;
        }
    }

    /** Set by partIdle, cleared by resume: nothing is opened ahead meanwhile. */
    private volatile boolean parting;

    /** When the last rotation began, on the {@code nanoTime} scale; meaningless before one. */
    private volatile long rotatedAt;

    /** Closes a connection for good and removes it from the inventory. */
    private void retire(PoolEntry entry) {
        changing.incrementAndGet();
        try {
            removeAndClose(entry);
        } finally {
            changing.decrementAndGet();
        }
    }

    private void removeAndClose(PoolEntry entry) {
        // A connection closed under its borrower - from a rotation's grace or
        // a shutdown - has its statement cache in the borrower's hands: taken
        // from and given back to on that thread, without a lock, at this very
        // moment perhaps. Closed from here it broke there, and a
        // ConcurrentModificationException here ended the grace's loop over the
        // other old-login connections. The connection's close ends the
        // statements on the server; the cache goes when the borrower gives the
        // connection back (release).
        boolean lent = entry.state() == PoolEntry.State.IN_USE;
        entry.set(PoolEntry.State.CLOSED);
        if (entries.remove(entry)) {
            // The permit belongs to the connection, so it goes back with it -
            // and a waiter may open one with it.
            permits.release();
            signal();
        }
        retired.increment();
        // The plans belong to this session and die with it; closing them first
        // keeps the driver's own bookkeeping straight.
        if (!lent) {
            entry.closeStatements();
        }
        try {
            entry.connection().close();
        } catch (SQLException | RuntimeException | LinkageError | AssertionError ignored) {
            // Closing a broken connection must not hurt a second time - nor a
            // driver whose close throws, which ended the housekeeping thread.
        }
    }

    private final java.util.concurrent.atomic.AtomicBoolean toldNoReset =
            new java.util.concurrent.atomic.AtomicBoolean();

    /**
     * A used connection went back over a driver with no session reset of its
     * own, and no {@code resetSql} is set. Said once: what the borrower left
     * in the session goes to the next one - a transaction begun in SQL with
     * autoCommit on (rolled back only when the pool turned autoCommit off),
     * a role, a setting, a temporary table. seclume's own drivers reset; a
     * foreign driver needs the SQL.
     */
    void noSessionReset() {
        if (toldNoReset.compareAndSet(false, true)) {
            Logger.getLogger(SeclumePool.class.getName()).warning(settings.getName()
                    + " - the driver behind this pool has no session reset of its own and no "
                    + "resetSql is set: what a borrower leaves in the session - a transaction "
                    + "begun in SQL while autoCommit is on, a role, a setting, a temporary "
                    + "table - goes to the next borrower. Set resetSql to the database's reset, "
                    + "for example ROLLBACK; DISCARD ALL on PostgreSQL");
        }
    }

    // ---- housekeeping ----------------------------------------------------

    /**
     * The housekeeping thread: replace old connections, close surplus idle
     * ones, keep resting ones alive, report forgotten ones.
     *
     * <p>A single daemon thread that sleeps most of the time. It touches only
     * entries it can move from {@code IDLE} to {@code RESERVED} - it never
     * pulls a borrowed connection out from under its user.
     */
    private void housekeeping() {
        while (!closed) {
            try {
                Thread.sleep(housekeepingTick(settings.getValidationTimeout().toMillis(),
                        keepaliveNanos, settings.getIdleTimeout().toNanos()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (closed) {
                return;
            }
            try {
                prewarm();
                sweepIdle();
                markLapsedForReturn();
                replenish();
                reportLeaks();
            } catch (RuntimeException | Error e) {
                // Housekeeping must never die; the next round carries on. Every
                // Error too: an AssertionError or a LinkageError out of a driver
                // ended this thread, and the pool never swept or refilled again.
                Logger.getLogger(SeclumePool.class.getName())
                        .warning(settings.getName() + " - housekeeping failed: " + e);
            }
        }
    }

    /**
     * How long housekeeping sleeps between rounds: at most the validation
     * timeout, as always, and at most a quarter of the keepalive and of the
     * idle timeout - paced by the validation timeout alone, a keepalive of 30 s
     * under a validation timeout of 60 s went out a minute late, after the
     * server had dropped the session. Never below 250 ms.
     */
    static long housekeepingTick(long validationMillis, long keepaliveNanos, long idleTimeoutNanos) {
        long tick = validationMillis;
        if (keepaliveNanos > 0) {
            tick = Math.min(tick, keepaliveNanos / 4_000_000L);
        }
        if (idleTimeoutNanos > 0) {
            tick = Math.min(tick, idleTimeoutNanos / 4_000_000L);
        }
        return Math.max(250, tick);
    }

    /**
     * Opens the replacements <b>before</b> the sweep takes the old ones away.
     *
     * <p>The order is the feature. {@code sweepIdle} retires and
     * {@code replenish} refills, in that order and in the same round - so for
     * the moment in between, a pool whose whole cohort has just lapsed is a
     * pool with nothing in it, and every caller arriving in that moment pays a
     * full handshake. With a dynamic credential that also means an HTTP round
     * trip to Vault before the connection can even be opened.
     *
     * <p>So this runs first and opens one replacement per idle connection
     * whose credential has lapsed. The sweep then retires the old ones into a
     * pool that already holds their replacements.
     *
     * <p><b>Only into spare capacity.</b> A pool sitting at
     * {@code maximumPoolSize} has nowhere to put a replacement, and taking a
     * permit that is not free would be growing past the maximum an operator
     * set. There it degrades to what it did before - retire, then refill - and
     * that is said here rather than left to be discovered.
     *
     * <p>The entries are only looked at, not taken: a borrow in the meantime
     * removes one and this round simply opens one fewer.
     */
    private void prewarm() {
        if (suspended || settings.getCredentialExpiry() == null) {
            return;
        }
        long now = System.nanoTime();
        int lapsing = 0;
        // Every entry, not only the ones sitting in the pool. A borrowed
        // connection whose credential has lapsed is going to be retired the
        // moment it comes back - see markLapsedForReturn - and its
        // replacement is worth opening now for exactly the same reason as an
        // idle one's.
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.credentialLapsed(now) && !entry.isRetiringOnReturn()) {
                lapsing++;
            }
        }
        for (int i = 0; i < lapsing && !closed; i++) {
            long began = System.nanoTime();
            if (!reserveLoginForStock(began)) {
                return;        // at the maximum, or not its turn: the sweep does it the old way
            }
            try {
                park(openForStock(began));
                prewarmed.increment();
            } catch (SQLException | RuntimeException | Error cannot) {
                // Stock keeping, not an order. Whoever actually needs a
                // connection gets the failure in getConnection().
                permits.release();
                return;
            }
        }
    }

    private void sweepIdle() {
        long now = System.nanoTime();
        int spare = idleCount() - settings.getMinimumIdle();
        for (int logical = 0; logical <= slotMask; logical++) {
            int i = indexOf(logical);
            PoolEntry entry = free.get(i);
            if (entry == null || !free.compareAndSet(i, entry, null)) {
                continue;      // borrowed in the meantime
            }
            entry.set(PoolEntry.State.RESERVED);
            boolean tooOld = isPastLifetime(entry, now);
            boolean idleTooLong = spare > 0 && !settings.getIdleTimeout().isZero()
                    && entry.idleNanos(now) > settings.getIdleTimeout().toNanos();
            // The credential, not the connection, is what ran out here - and
            // an idle connection whose password has lapsed is worse than no
            // connection, because it looks usable right up to the moment it
            // is handed to somebody.
            if (tooOld || idleTooLong || entry.credentialLapsed(now) || entry.isRetiringUnlent()) {
                retire(entry);
                spare--;
                continue;
            }
            long keepalive = keepaliveNanos;
            if (keepalive > 0 && entry.quietNanos(now) > keepalive) {
                // Measured from the last keepalive, not the return: otherwise
                // every round after the first would ask again.
                boolean alive;
                try {
                    alive = isAlive(entry);
                } catch (Throwable failure) {
                    retire(entry);                   // see lendable
                    throw failure;
                }
                if (!alive) {
                    retire(entry);
                    continue;
                }
                entry.markKeptAlive();
            }
            park(entry);
        }
    }

    /**
     * Borrowed connections whose credential has lapsed: retired on the way
     * back, rather than never.
     *
     * <p>{@code sweepIdle} can only retire a connection it finds sitting in
     * the pool, and <b>a pool under load has none sitting</b>: a returned
     * connection is claimed again long before housekeeping comes round. So
     * the situation where an expired credential matters most - a busy
     * application - was the one where nothing retired it, and the connection
     * went out again until the server refused it.
     *
     * <p>Measured rather than reasoned. The rotation benchmark ran six
     * threads on six connections across an expiry and reported four
     * retirements and then nothing for thirty seconds; the two connections it
     * never caught idle would have run on a dead credential indefinitely.
     *
     * <p>Marked rather than closed, because a borrowed connection has
     * somebody's statement on it. {@code release} already honours the mark -
     * it is the same one a secret rotation uses - so this adds no check to
     * the return path and no round trip anywhere.
     */
    private void markLapsedForReturn() {
        if (settings.getCredentialExpiry() == null) {
            return;
        }
        long now = System.nanoTime();
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.credentialLapsed(now)) {
                entry.retireOnReturn();
            }
        }
    }

    /**
     * Refills up to {@code minimumIdle}.
     *
     * <p>Without this step {@code minimumIdle} would be a lie: connections
     * would appear when load arrives and be closed as planned on reaching
     * {@code maxLifetime} - and would be rebuilt only on the next access. After a quiet night the pool would be back at
     * zero, and the first request in the morning would pay the full handshake.
     *
     * <p>If opening fails, it is neither reported nor retried: this is stock
     * keeping, not an order. Whoever really needs a connection gets the error
     * where it belongs - in {@code getConnection()}.
     */
    private void replenish() {
        if (suspended) {
            return;             // see suspend: nothing is opened until resume
        }
        int missing = settings.getMinimumIdle() - idleCount();
        for (int i = 0; i < missing && !closed; i++) {
            long began = System.nanoTime();
            if (!reserveLoginForStock(began)) {
                return;        // every connection is out, or not its turn: the next round
            }
            try {
                PoolEntry entry = openForStock(began);
                park(entry);
                // The permit stays with the connection - it counts what is
                // alive, not what is borrowed. Giving it back here would let
                // the pool grow past its maximum.
            } catch (SQLException | RuntimeException | Error e) {
                // RuntimeException too: with the secret manager down, every
                // round of this used to keep one permit per missing connection,
                // and once it was back the pool had none left to open with.
                permits.release();
                return;
            }
        }
    }

    /**
     * Reports connections that have been borrowed for too long - with the
     * stack trace of the borrow. Without it nobody knows which piece of code is
     * keeping them, and the report would be an annoyance rather than a hint.
     */
    private void reportLeaks() {
        if (settings.getLeakDetectionThreshold().isZero()) {
            return;
        }
        long now = System.nanoTime();
        long threshold = settings.getLeakDetectionThreshold().toNanos();
        for (PoolEntry entry : entries) {
            if (entry.state() == PoolEntry.State.IN_USE
                    && entry.borrowedNanos(now) > threshold
                    && entry.borrowTrace() != null) {
                leaksReported.increment();
                Logger.getLogger(SeclumePool.class.getName()).log(java.util.logging.Level.WARNING,
                        settings.getName() + " - a connection has been in use for "
                        + (entry.borrowedNanos(now) / 1_000_000) + " ms and was probably "
                        + "not closed", entry.borrowTrace());
            }
        }
    }

    // ---- Zustand ---------------------------------------------------------

    /** How long close() waits for reset answers being read - a round trip, or an Oracle login. */
    private static final long SETTLE_WAIT_NANOS = 5_000_000_000L;

    private boolean anySettling() {
        for (PoolEntry entry : entries) {
            if (entry.isSettling()) {
                return true;
            }
        }
        return false;
    }

    /** How many connections are borrowed right now. */
    public int activeCount() {
        // Borrowed ones only: a connection being checked, or whose reset
        // answer is being read before it is lent, is not anybody's yet.
        int count = 0;
        for (PoolEntry entry : entries) {
            if (entry.state() == PoolEntry.State.IN_USE) {
                count++;
            }
        }
        return count;
    }

    /** How many sit free in the pool. */
    public int idleCount() {
        int count = 0;
        for (int logical = 0; logical <= slotMask; logical++) {
            if (free.get(indexOf(logical)) != null) {
                count++;
            }
        }
        return count;
    }

    /**
     * How many idle connections are still waiting for the answer to their
     * session reset - on Oracle, for the login on the same connection that the
     * reset is. A borrower is lent one of the others first; when this stays
     * near {@link #idleCount()} under load, the server cannot reset sessions
     * as fast as they come back, and a few more connections than are busy
     * ({@code minimumIdle}) keep a reset one ready.
     */
    public int resetsPending() {
        int count = 0;
        for (int logical = 0; logical <= slotMask; logical++) {
            PoolEntry entry = free.get(indexOf(logical));
            if (entry != null && !answered(entry)) {
                count++;
            }
        }
        return count;
    }

    /** The class of the data source connections are opened with: which database, not which server. */
    public Class<?> sourceType() {
        return source.getClass();
    }

    /** How many there are in total. */
    public int totalCount() {
        return entries.size();
    }

    /** How many threads are waiting for a connection right now. */
    public int waitingCount() {
        return waiters.size();
    }

    /**
     * Who holds what, right now, in one string.
     *
     * <p>For the moment when nothing works any more and the question is
     * "why is the pool empty". A leak detector reports after a deadline, into
     * a log nobody is reading at three in the morning; this answers on demand:
     * every connection, how long it has been out, and - if leak detection is
     * on - the stack trace of the borrow.
     *
     * <p>No statement text and no values: what a connection was used for is
     * the application's business, and a pool dump that carried payload would
     * be the same mistake as a password on the heap.
     */
    public String report() {
        long now = System.nanoTime();
        StringBuilder text = new StringBuilder(); // seclume-allow: a report for a human, no payload in it
        text.append(settings.getName()).append(": ").append(totalCount()).append(" connections, ")
                .append(activeCount()).append(" out, ").append(idleCount()).append(" free, ")
                .append(waitingCount()).append(" waiting; maximum ")
                .append(settings.getMaximumPoolSize());
        long handedOn = detached.sum();
        long takenIn = adopted.sum();
        if (handedOn + takenIn > 0) {
            // Only when it happened at all: a pool nobody hands anything on
            // through should not report the seam in every line it writes.
            text.append("; handed on ").append(handedOn).append(", taken in ").append(takenIn);
        }
        text.append('\n');
        int number = 0;
        for (PoolEntry entry : List.copyOf(entries)) {
            boolean out = entry.state() == PoolEntry.State.IN_USE;
            text.append("  #").append(++number).append(' ').append(entry.state())
                    .append(", opened ").append(millis(entry.ageNanos(now))).append(" ms ago");
            if (out) {
                text.append(", out for ").append(millis(entry.borrowedNanos(now))).append(" ms");
            } else {
                text.append(", idle for ").append(millis(entry.idleNanos(now))).append(" ms");
            }
            text.append('\n');
            Throwable where = entry.borrowTrace();
            if (out && where != null) {
                for (StackTraceElement line : where.getStackTrace()) {
                    text.append("      at ").append(line).append('\n');
                }
            } else if (out) {
                text.append("      (no stack: leak detection is off - set "
                        + "leak-detection-threshold to get one)\n");
            }
        }
        return text.toString();
    }

    private static long millis(long nanos) {
        return nanos / 1_000_000L;
    }

    /**
     * Uses the secret source again from now on - for a password that changed.
     *
     * <p>Every new connection asks the source anyway; this only decides what
     * happens to the ones that already stand. They are retired as they come
     * back, so a rotation costs no outage and no restart - which is what it
     * costs everywhere else, because every other pool has to keep the password
     * in order to reconnect. This one never had it.
     *
     * @param closeIdleNow whether the free connections go right away
     * @return how many connections were retired immediately
     */
    public int rotateSecret(boolean closeIdleNow) {
        if (closeIdleNow) {
            closingRotations.incrementAndGet();          // before the count: see newEntry
        }
        rotatedAt = System.nanoTime();                   // before the count: see adoptIdle
        rotation.incrementAndGet();
        int closed = 0;
        if (closeIdleNow) {
            for (int logical = 0; logical <= slotMask; logical++) {
                int i = indexOf(logical);
                PoolEntry entry = free.get(i);
                if (entry != null && free.compareAndSet(i, entry, null)) {
                    retire(entry);
                    closed++;
                }
            }
        }
        for (PoolEntry entry : List.copyOf(entries)) {
            if (closeIdleNow) {
                // One parked after the sweep above - by a login or a return
                // racing it - is closed where it is found, not lent again.
                entry.retireUnlent();
            } else {
                entry.retireOnReturn();
            }
        }
        return closed;
    }

    /**
     * Retires the connections {@code which} picks: an instance of a cluster is
     * going away - Oracle's FAN says a service stopped on it, a node is to be
     * maintained - and its sessions with it. The free ones are closed at once,
     * the lent ones when they come back, so no borrower sees a connection close
     * under it. New connections are not affected: they go where the address
     * sends them, which is no longer the instance that left.
     *
     * <p>{@code which} is asked about the driver's connection, lent or not,
     * from the calling thread: it may look only at what the connection already
     * knows (its instance, its host), never send anything on it.
     *
     * @return how many connections were closed at once
     */
    public int drain(java.util.function.Predicate<Connection> which) {
        java.util.Objects.requireNonNull(which, "which");
        int closed = 0;
        for (int logical = 0; logical <= slotMask; logical++) {
            int i = indexOf(logical);
            PoolEntry entry = free.get(i);
            if (entry != null && matches(which, entry) && free.compareAndSet(i, entry, null)) {
                retire(entry);
                closed++;
            }
        }
        for (PoolEntry entry : List.copyOf(entries)) {
            if (matches(which, entry)) {
                // Parked after the sweep above, or lent: closed where it is
                // next found unlent, never lent again.
                entry.retireUnlent();
            }
        }
        drained.add(closed);
        return closed;
    }

    private static boolean matches(java.util.function.Predicate<Connection> which,
            PoolEntry entry) {
        try {
            return which.test(entry.connection());
        } catch (RuntimeException failure) {
            // A predicate that cannot tell keeps the connection: a drain is
            // advice, and the connection is checked as ever when it is lent.
            return false;
        }
    }

    /** How many free connections drains have closed at once - for metrics and tests. */
    public long drained() {
        return drained.sum();
    }

    private final LongAdder drained = new LongAdder();

    /**
     * {@link #rotateSecret(boolean)}, and after {@code grace} the connections
     * still lent out under the old login are closed under their borrowers.
     * Without it a connection held for good - a batch, a leak - kept the old
     * login until maxLifetime, which is what a rotation after a leaked
     * password is meant to end. The borrower's next call fails.
     *
     * @return how many idle connections were closed at once
     */
    public int rotateSecret(boolean closeIdleNow, java.time.Duration grace) {
        if (grace == null || grace.isNegative()) {
            throw new IllegalArgumentException("a grace of zero or more, not " + grace);
        }
        List<PoolEntry> before = new ArrayList<>(entries);
        int closedNow = rotateSecret(closeIdleNow);
        Thread.ofVirtual().name(settings.getName() + "-rotation-grace").start(() -> {
            try {
                Thread.sleep(grace);
            } catch (InterruptedException e) {
                return;
            }
            for (PoolEntry entry : before) {
                if (entry.state() == PoolEntry.State.IN_USE && entry.isRetiringOnReturn()) {
                    retire(entry);
                }
            }
        });
        return closedNow;
    }

    /** How often the secret has been rotated - for metrics and for tests. */
    public long rotations() {
        return rotation.get();
    }

    /** The watches this pool stops when it closes. */
    private final List<SecretWatch> watches = new CopyOnWriteArrayList<>();

    /**
     * Rotates on its own: looks at {@code source} - the provider the driver
     * reads the password from - every {@code interval}, and calls
     * {@link #rotateSecret rotateSecret(true)} when it changed. For the
     * password in a mounted Kubernetes secret, a new Vault version, a file a
     * deployment replaced; the connections that stand are retired as they
     * come back, new ones use the new password.
     *
     * <p>The pool still knows nothing about the secret: the watch compares
     * keyed fingerprints in native memory, see {@link SecretWatch}. It stops
     * with the pool.
     */
    public SecretWatch watchSecret(SecretProvider source, Duration interval) {
        if (closed) {
            throw new IllegalStateException(settings.getName() + " is closed, so there is "
                    + "nothing left to rotate - watch the secret of the pool that replaced it");
        }
        SecretWatch watch = SecretWatch.start(settings.getName(), source, interval,
                () -> rotateSecret(true));
        watches.add(watch);
        return watch;
    }

    /** Counter values for metrics - all numbers, nothing confidential. */
    public PoolStatistics statistics() {
        return new PoolStatistics(settings.getName(), totalCount(), activeCount(), idleCount(),
                waitingCount(), borrowed.sum(), created.sum(), retired.sum(), timeouts.sum(),
                leaksReported.sum(), renewed.sum(), prewarmed.sum());
    }

    public PoolSettings settings() {
        return settings;
    }

    @Override
    public void close() {
        close(settings.getShutdownTimeout());
    }

    /**
     * Closes the pool, giving borrowed connections up to {@code drain} to come
     * back first.
     *
     * <p>Shutting down on SIGTERM is where a pool used to cut a transaction in
     * half: a scheduled job or a message listener still has its connection,
     * and closing it under them turns a clean stop into a rollback and an
     * error in the log, or - with a commit in flight - into an outcome
     * nobody knows. So closing happens in order. Nothing new is lent, and
     * waiting borrowers are told the pool is closed. Idle connections go at
     * once. Borrowed ones are closed as they come back, and only those still
     * out when {@code drain} is over are cut, and named in the log. The wait
     * is bounded: a pool that waits for stragglers without a limit hangs the
     * shutdown instead.
     *
     * @param drain how long to wait for borrowed connections; zero cuts them at once
     */
    public void close(java.time.Duration drain) {
        synchronized (closing) {
            // Two closes at once - SIGTERM's hook and a framework's - both
            // passed a plain check and drained and logged twice.
            if (closed) {
                return;
            }
            closed = true;
        }
        for (SecretWatch watch : watches) {
            watch.close();
        }
        housekeeper.interrupt();
        for (Waiter waiter : waiters) {
            LockSupport.unpark(waiter.thread);
        }
        if (lanes != null) {
            lanes.close();
        }
        for (int i = 0; i < free.length(); i++) {
            PoolEntry entry = free.getAndSet(i, null);
            if (entry != null) {
                retire(entry);
            }
        }
        long deadline = System.nanoTime() + drain.toNanos();
        while (borrowedCount() > 0 && System.nanoTime() - deadline < 0) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        // A borrower reading a connection's reset answer finishes the read;
        // the session is not closed under it. settle() sees the pool closed
        // and retires the connection itself.
        long settled = System.nanoTime() + SETTLE_WAIT_NANOS;
        while (anySettling() && System.nanoTime() - settled < 0) {
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        int cut = 0;
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.isSettling()) {
                continue;                        // its borrower retires it
            }
            if (entry.state() == PoolEntry.State.IN_USE) {
                cut++;
            }
            retire(entry);
        }
        if (cut > 0) {
            CAPACITY_LOG.log(System.Logger.Level.WARNING, settings.getName() + ": closed with "
                    + cut + " connection(s) still borrowed after waiting " + drain
                    + " - whatever they were doing was cut off");
        }
    }

    /** Set by suspend, cleared by resume: housekeeping opens nothing meanwhile. */
    private volatile boolean suspended;

    /**
     * Gives up every connection without closing the pool - for a checkpoint
     * (CRaC, Lambda SnapStart), which refuses to be taken while a socket is
     * open, and which would otherwise keep each session's encryption keys in
     * the image. Idle connections are closed at once, borrowed ones when they
     * come back, and housekeeping opens no new ones until {@link #resume()}.
     * A borrower in the meantime still gets a connection, opened afresh -
     * with its secret fetched afresh, too.
     */
    public void suspend() {
        suspended = true;
        for (int i = 0; i < free.length(); i++) {
            PoolEntry entry = free.getAndSet(i, null);
            if (entry != null) {
                retire(entry);
            }
        }
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.state() == PoolEntry.State.IN_USE) {
                entry.retireOnReturn();
            }
        }
    }

    /**
     * Whether all physical connections are gone, including logins and closes in
     * progress. Use after {@link #suspend()} with application traffic stopped.
     * A new borrow can start another login at any time.
     *
     * <p>A login holds a permit before it appears in {@link #totalCount()}.
     * Check permits first: a retiring connection records its close in progress
     * before it gives the permit back.
     */
    public boolean isDrained() {
        return permits.availablePermits() == capacity && changing.get() == 0;
    }

    /** After a restore: housekeeping fills the pool again, from new logins. */
    public void resume() {
        suspended = false;
        parting = false;
    }

    /** Connections lent out right now. */
    private int borrowedCount() {
        int count = 0;
        for (PoolEntry entry : List.copyOf(entries)) {
            if (entry.state() == PoolEntry.State.IN_USE) {
                count++;
            }
        }
        return count;
    }

    public boolean isClosed() {
        return closed;
    }

    // ---- DataSource ------------------------------------------------------

    /**
     * The route with a user and a password - refused, and with the reason.
     * A pool that took a password per call could not pool at all: every
     * call would be a login of its own.
     */
    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        throw new SQLFeatureNotSupportedException(
                "getConnection(user, password) takes the password as a String, which stays "
                + "in the heap until the garbage collector happens to overwrite it - the one "
                + "thing seclume exists to prevent. Configure a secret provider on the "
                + "underlying DataSource and call getConnection().");
    }

    @Override
    public PrintWriter getLogWriter() throws SQLException {
        return source.getLogWriter();
    }

    @Override
    public void setLogWriter(PrintWriter out) throws SQLException {
        source.setLogWriter(out);
    }

    @Override
    public void setLoginTimeout(int seconds) throws SQLException {
        source.setLoginTimeout(seconds);
    }

    @Override
    public int getLoginTimeout() throws SQLException {
        return source.getLoginTimeout();
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException("seclume does not use java.util.logging");
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        if (iface.isInstance(this)) {
            return iface.cast(this);
        }
        return source.unwrap(iface);
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) throws SQLException {
        return iface.isInstance(this) || source.isWrapperFor(iface);
    }

    /** Numbers and state only - a pool dump may give nothing away. */
    @Override
    public String toString() {
        return statistics().toString();
    }

    /** For tests: the entries, without exposing the connections. */
    List<String> entryStates() {
        List<String> states = new ArrayList<>(entries.size());
        for (PoolEntry entry : entries) {
            states.add(entry.state().name());
        }
        return states;
    }
}
