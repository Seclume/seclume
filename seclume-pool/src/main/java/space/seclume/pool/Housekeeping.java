package space.seclume.pool;

import java.sql.SQLException;
import java.util.List;
import java.util.logging.Logger;

/**
 * The rounds of a {@link SeclumePool}'s housekeeping thread. What it does to a
 * connection it does through the pool, under the same rules as a borrower.
 */
final class Housekeeping implements Runnable {

    private final SeclumePool pool;
    private final PoolSettings settings;

    Housekeeping(SeclumePool pool) {
        this.pool = pool;
        this.settings = pool.settings();
    }

    /**
     * The housekeeping thread: replace old connections, close surplus idle
     * ones, keep resting ones alive, report forgotten ones.
     *
     * <p>A single daemon thread that sleeps most of the time. It touches only
     * entries it can move from {@code IDLE} to {@code RESERVED} - it never
     * pulls a borrowed connection out from under its user.
     */
    @Override
    public void run() {
        while (!pool.closed) {
            try {
                Thread.sleep(housekeepingTick(settings.getValidationTimeout().toMillis(),
                        pool.keepaliveNanos, settings.getIdleTimeout().toNanos()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (pool.closed) {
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
        if (pool.suspended || settings.getCredentialExpiry() == null) {
            return;
        }
        long now = System.nanoTime();
        int lapsing = 0;
        // Every entry, not only the ones sitting in the pool. A borrowed
        // connection whose credential has lapsed is going to be retired the
        // moment it comes back - see markLapsedForReturn - and its
        // replacement is worth opening now for exactly the same reason as an
        // idle one's.
        for (PoolEntry entry : List.copyOf(pool.entries)) {
            if (entry.credentialLapsed(now) && !entry.isRetiringOnReturn()) {
                lapsing++;
            }
        }
        for (int i = 0; i < lapsing && !pool.closed; i++) {
            long began = System.nanoTime();
            if (!pool.reserveLoginForStock(began)) {
                return;        // at the maximum, or not its turn: the sweep does it the old way
            }
            try {
                pool.park(pool.openForStock(began));
                pool.prewarmed.increment();
            } catch (SQLException | RuntimeException | Error cannot) {
                // Stock keeping, not an order. Whoever actually needs a
                // connection gets the failure in getConnection().
                pool.permits.release();
                return;
            }
        }
    }

    private void sweepIdle() {
        long now = System.nanoTime();
        int spare = pool.idleCount() - settings.getMinimumIdle();
        for (int logical = 0; logical <= pool.slotMask; logical++) {
            int i = pool.indexOf(logical);
            PoolEntry entry = pool.free.get(i);
            if (entry == null || !pool.free.compareAndSet(i, entry, null)) {
                continue;      // borrowed in the meantime
            }
            entry.set(PoolEntry.State.RESERVED);
            boolean tooOld = pool.isPastLifetime(entry, now);
            boolean idleTooLong = spare > 0 && !settings.getIdleTimeout().isZero()
                    && entry.idleNanos(now) > settings.getIdleTimeout().toNanos();
            // The credential, not the connection, is what ran out here - and
            // an idle connection whose password has lapsed is worse than no
            // connection, because it looks usable right up to the moment it
            // is handed to somebody.
            if (tooOld || idleTooLong || entry.credentialLapsed(now) || entry.isRetiringUnlent()) {
                pool.retire(entry);
                spare--;
                continue;
            }
            long keepalive = pool.keepaliveNanos;
            if (keepalive > 0 && entry.quietNanos(now) > keepalive) {
                // Measured from the last keepalive, not the return: otherwise
                // every round after the first would ask again.
                boolean alive;
                try {
                    alive = pool.isAlive(entry);
                } catch (Throwable failure) {
                    pool.retire(entry);                   // see lendable
                    throw failure;
                }
                if (!alive) {
                    pool.retire(entry);
                    continue;
                }
                entry.markKeptAlive();
            }
            pool.park(entry);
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
        for (PoolEntry entry : List.copyOf(pool.entries)) {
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
        if (pool.suspended) {
            return;             // see suspend: nothing is opened until resume
        }
        int missing = settings.getMinimumIdle() - pool.idleCount();
        for (int i = 0; i < missing && !pool.closed; i++) {
            long began = System.nanoTime();
            if (!pool.reserveLoginForStock(began)) {
                return;        // every connection is out, or not its turn: the next round
            }
            try {
                PoolEntry entry = pool.openForStock(began);
                pool.park(entry);
                // The permit stays with the connection - it counts what is
                // alive, not what is borrowed. Giving it back here would let
                // the pool grow past its maximum.
            } catch (SQLException | RuntimeException | Error e) {
                // RuntimeException too: with the secret manager down, every
                // round of this used to keep one permit per missing connection,
                // and once it was back the pool had none left to open with.
                pool.permits.release();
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
        for (PoolEntry entry : pool.entries) {
            if (entry.state() == PoolEntry.State.IN_USE
                    && entry.borrowedNanos(now) > threshold
                    && entry.borrowTrace() != null) {
                pool.leaksReported.increment();
                Logger.getLogger(SeclumePool.class.getName()).log(java.util.logging.Level.WARNING,
                        settings.getName() + " - a connection has been in use for "
                        + (entry.borrowedNanos(now) / 1_000_000) + " ms and was probably "
                        + "not closed", entry.borrowTrace());
            }
        }
    }
}
