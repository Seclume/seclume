package space.seclume.pool;

import java.util.Objects;

/**
 * The lane a borrow is counted against - see {@link PoolSettings#setLanes}.
 *
 * <p>A pool shared by tenants, or by the web requests and the nightly export
 * of one service, is only as available as its busiest user lets it be: one
 * tenant's slow report holds every connection, and everybody else waits. A
 * lane is a bulkhead. It takes at most its share of the connections, and a
 * borrow beyond that waits for one of its own lane to come back, not for one
 * of everybody's.
 *
 * {@snippet :
 * PoolLane.run("tenant-acme", () -> repository.report());
 * }
 *
 * <p>Bound with a {@link ScopedValue} for the call, as
 * {@link space.seclume.BorrowContext} is; a lane named here wins over the
 * pool's {@link PoolSettings#setLane lane supplier}. A wait in a lane is
 * recorded as the {@code space.seclume.PoolLaneWait} event, with the lane's
 * name.
 */
public final class PoolLane {

    private static final ScopedValue<String> NAME = ScopedValue.newInstance();

    private PoolLane() {
    }

    /** Runs {@code borrows} with its borrows counted against {@code lane}. */
    public static <T, X extends Throwable> T call(String lane,
            ScopedValue.CallableOp<? extends T, X> borrows) throws X {
        return ScopedValue.where(NAME, Objects.requireNonNull(lane, "lane")).call(borrows);
    }

    /** The same, without a result. */
    public static void run(String lane, Runnable borrows) {
        ScopedValue.where(NAME, Objects.requireNonNull(lane, "lane")).run(borrows);
    }

    /** The lane named for this call, or null. */
    public static String current() {
        return NAME.isBound() ? NAME.get() : null;
    }
}
