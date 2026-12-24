package space.seclume.pool;

import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/** The pool's lanes - see {@link PoolSettings#setLanes}. Null in a pool without any. */
final class PoolLanes {

    /** Lanes that are not configured, each of {@code otherLimit}, at most this many. */
    static final int MOST_OTHER_LANES = 4096;

    /** One lane: its name, its limit, and the connections it may still borrow. */
    static final class Lane {
        final String name;
        final int limit;
        final Semaphore free;
        /** When it was last asked for, by {@link PoolLanes#clock}; a configured one is kept anyway. */
        volatile long asked;

        Lane(String name, int limit, long asked) {
            this.name = name;
            this.limit = limit;
            this.asked = asked;
            this.free = new Semaphore(limit);
        }

        int inUse() {
            // After the pool closed the lane is opened wide - see close.
            return Math.max(0, limit - free.availablePermits());
        }
    }

    private final String pool;
    private final Map<String, Lane> configured;
    private final int otherLimit;
    private final Map<String, Lane> others = new ConcurrentHashMap<>();
    private final Supplier<String> supplier;

    private PoolLanes(String pool, Map<String, Lane> configured, int otherLimit,
            Supplier<String> supplier) {
        this.pool = pool;
        this.configured = configured;
        this.otherLimit = otherLimit;
        this.supplier = supplier;
    }

    /** The lanes of these settings, or null when there are none. */
    static PoolLanes of(PoolSettings settings) {
        Map<String, Integer> limits = settings.getLanes();
        int other = settings.getOtherLaneLimit();
        if (limits.isEmpty() && other == 0) {
            return null;
        }
        int most = settings.getMaximumPoolSize();
        Map<String, Lane> lanes = new java.util.HashMap<>();
        for (Map.Entry<String, Integer> limit : limits.entrySet()) {
            lanes.put(limit.getKey(), new Lane(limit.getKey(), check(limit.getKey(),
                    limit.getValue(), most), 0));
        }
        if (other != 0) {
            check("for the other lanes", other, most);
        }
        return new PoolLanes(settings.getName(), Map.copyOf(lanes), other, settings.getLane());
    }

    private static int check(String lane, Integer limit, int most) {
        if (limit == null || limit < 1 || limit > most) {
            throw new IllegalArgumentException("a lane's limit is 1 to maximumPoolSize ("
                    + most + "), not " + limit + " - lane " + lane);
        }
        return limit;
    }

    /** The lane of this borrow, or null when it is counted against none. */
    Lane current() throws SQLException {
        String name = PoolLane.current();
        if (name == null && supplier != null) {
            try {
                name = supplier.get();
            } catch (RuntimeException failed) {
                throw new SQLException(pool + " - the lane supplier failed; no connection was "
                        + "handed out", "08004", failed);
            }
        }
        if (name == null) {
            return null;
        }
        Lane lane = configured.get(name);
        if (lane != null || otherLimit == 0) {
            return lane;
        }
        lane = others.get(name);
        if (lane != null) {
            lane.asked = clock.getAsLong();
            return lane;
        }
        if (others.size() >= MOST_OTHER_LANES) {
            dropUnused();
        }
        if (others.size() >= MOST_OTHER_LANES) {
            // Refused rather than let through: a lane that is not counted is
            // the bulkhead gone for exactly the caller nobody planned for.
            throw new SQLTransientConnectionException(pool + " - more than "
                    + MOST_OTHER_LANES + " lanes; no connection was handed out", "08004");
        }
        Lane made = others.computeIfAbsent(name, n -> new Lane(n, otherLimit, clock.getAsLong()));
        if (closed) {
            open(made);
        }
        return made;
    }

    /** How long a lane is kept after it was last asked for: longer than any borrow is stalled
     *  between asking for its lane and entering it. */
    long keptNanos = TimeUnit.MINUTES.toNanos(1);
    /** The time, for a test to turn. */
    java.util.function.LongSupplier clock = System::nanoTime;
    private long lookedAt = System.nanoTime() - TimeUnit.SECONDS.toNanos(2);

    /**
     * Forgets the lanes nobody uses any more.
     *
     * <p>They were kept for the life of the pool: a service whose lane is its tenant, or
     * anything else a caller names, refused every new one after {@value #MOST_OTHER_LANES} -
     * until its next restart, with all connections free. A lane without a borrow has nothing
     * to remember, and is made anew the next time.
     */
    private synchronized void dropUnused() {
        long now = clock.getAsLong();
        if (now - lookedAt < Math.min(keptNanos, TimeUnit.SECONDS.toNanos(1))) {
            return;                                // looked a moment ago
        }
        lookedAt = now;
        others.values().removeIf(lane -> lane.inUse() == 0 && !lane.free.hasQueuedThreads()
                && now - lane.asked >= keptNanos);
    }

    private volatile boolean closed;

    /**
     * The pool is closing: everyone waiting in a lane is let through, to find
     * the pool closed instead of waiting out their whole timeout. Permits,
     * not a signal, so a wait that begins after this cannot miss it.
     */
    void close() {
        closed = true;
        for (Lane lane : configured.values()) {
            open(lane);
        }
        for (Lane lane : others.values()) {
            open(lane);
        }
    }

    private static void open(Lane lane) {
        // Far more than any borrower can take, far from the int limit that
        // the places given back afterwards still add to.
        lane.free.release(Integer.MAX_VALUE / 4);
    }

    /**
     * Takes a place in the lane, waiting at most {@code nanos}.
     *
     * @return the nanoseconds the wait took
     */
    long enter(Lane lane, long nanos) throws SQLException {
        if (lane.free.tryAcquire()) {
            return 0;
        }
        long began = System.nanoTime();
        PoolEvents.LaneWait waiting = PoolEvents.beginLaneWait();
        boolean entered = false;
        boolean interrupted = false;
        try {
            entered = lane.free.tryAcquire(Math.max(0, nanos), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            interrupted = true;
            Thread.currentThread().interrupt();
            throw new SQLTransientConnectionException(pool + " - interrupted while waiting "
                    + "in lane " + lane.name, "08003", e);
        } finally {
            // Timed out only when the time ran out - not when interrupted.
            PoolEvents.endLaneWait(waiting, pool, lane.name, lane.inUse(),
                    !entered && !interrupted);
        }
        if (!entered) {
            throw new LaneTimedOut(pool + " - lane " + lane.name
                    + " had all its " + lane.limit + " connections in use for the whole wait");
        }
        return System.nanoTime() - began; // mutation-equivalent: the borrow ends at the same instant whichever way the wait is counted; it makes the clock be read again
    }

    /** A lane that stayed full for the whole wait - a timeout, counted as one. */
    static final class LaneTimedOut extends SQLTransientConnectionException {
        private static final long serialVersionUID = 1L;

        LaneTimedOut(String message) {
            super(message, "08003");
        }
    }

    /** What each lane has borrowed now. */
    Map<String, Integer> inUse() {
        Map<String, Integer> now = new java.util.TreeMap<>();
        for (Lane lane : configured.values()) {
            now.put(lane.name, lane.inUse());
        }
        for (Lane lane : others.values()) {
            now.put(lane.name, lane.inUse());
        }
        return now;
    }
}
