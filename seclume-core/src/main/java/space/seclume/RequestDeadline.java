package space.seclume;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/**
 * A deadline for the whole request, not for one statement.
 *
 * <p>A service that must answer within 300 ms has no use for a query timeout
 * of 30 s, nor for a pool that waits its full connection timeout while the
 * caller has long given up. Inside {@link #call} or {@link #run}, every borrow
 * from seclume's pool waits at most the time left, and every statement of the
 * four drivers runs with a query timeout of at most the time left - cancelled
 * through the protocol's own cancellation when it runs out, and reported as a
 * {@link java.sql.SQLTimeoutException}. A statement started after the
 * deadline is not sent at all.
 *
 * <p>Nested deadlines keep the earlier one: a call given 5 s inside a request
 * with 200 ms left still has 200 ms.
 *
 * <p>Bound with a {@link ScopedValue} for the duration of the call, on the
 * calling thread and in what it forks with structured concurrency; work handed
 * to an ordinary executor does not see it. The connect and login of a new
 * connection keep their own timeouts: a login cut short is a connection lost
 * for the next request too.
 */
public final class RequestDeadline {

    /** The deadline, as a {@link System#nanoTime} reading. */
    private static final ScopedValue<Long> AT = ScopedValue.newInstance();

    private RequestDeadline() {
    }

    /** Runs {@code request} with at most {@code budget} left for everything it does. */
    public static <T, X extends Throwable> T call(Duration budget,
            ScopedValue.CallableOp<? extends T, X> request) throws X {
        return ScopedValue.where(AT, at(budget)).call(request);
    }

    /** The same, for a request without a result. */
    public static void run(Duration budget, Runnable request) {
        ScopedValue.where(AT, at(budget)).run(request);
    }

    private static long at(Duration budget) {
        Objects.requireNonNull(budget, "budget");
        long now = System.nanoTime();
        long nanos = budget.isNegative() ? 0 : saturated(budget);
        long mine = now + nanos;
        if (AT.isBound()) {
            long outer = AT.get();
            return outer - mine < 0 ? outer : mine;
        }
        return mine;
    }

    private static long saturated(Duration budget) {
        try {
            return Math.min(budget.toNanos(), Long.MAX_VALUE / 4);
        } catch (ArithmeticException tooLong) {
            return Long.MAX_VALUE / 4;
        }
    }

    /** The time left, or empty outside a request deadline; never negative. */
    public static Optional<Duration> remaining() {
        if (!AT.isBound()) {
            return Optional.empty();
        }
        return Optional.of(Duration.ofNanos(Math.max(0, AT.get() - System.nanoTime())));
    }

    /**
     * The nanoseconds left at {@code now}, at most {@code limit}: {@code limit}
     * outside a request deadline, 0 or less once it has passed. For the pool
     * and the drivers.
     */
    public static long nanosLeft(long now, long limit) {
        if (!AT.isBound()) {
            return limit;
        }
        return Math.min(limit, AT.get() - now);
    }

    /** Whether a request deadline is set on this thread. */
    public static boolean isSet() {
        return AT.isBound();
    }
}
