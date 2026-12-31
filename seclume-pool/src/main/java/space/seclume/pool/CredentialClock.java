package space.seclume.pool;

import java.time.Duration;
import java.time.Instant;
import java.util.function.Supplier;

/**
 * When the credential of a pool's connections ends, and when to act on it: what
 * {@code PoolSettings.credentialExpiry} says, less the margin and the spread.
 * It reads moments, never the credential.
 */
final class CredentialClock {

    /** Under the pool's name, where it has always been logged. */
    private static final System.Logger LOG = System.getLogger(SeclumePool.class.getName());

    private final PoolSettings settings;

    private final java.util.concurrent.atomic.AtomicBoolean expiryWarned =
            new java.util.concurrent.atomic.AtomicBoolean();

    CredentialClock(PoolSettings settings) {
        this.settings = settings;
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

    /** For a connection opened at this moment - see {@link SeclumePool#credentialDeadline}. */
    CredentialTimes times() {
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

    /**
     * Whether a login of this pool stops being good at some moment, or might.
     * Asked of the source each time: {@link #times} answers never
     * for a source that cannot say while a maxLifetime bounds the connection,
     * which is right for a pool's own and not for one that goes elsewhere.
     */
    boolean ends() {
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

    private void warnExpiryUnknown(RuntimeException e) {
        if (expiryWarned.compareAndSet(false, true)) {
            LOG.log(System.Logger.Level.WARNING, settings.getName()
                    + ": the credential's expiry could not be read (" + e.getClass().getName()
                    + "); connections are bounded by "
                    + (settings.getMaxLifetime().isZero()
                            ? settings.getCredentialMargin() + " until it can be read again"
                            : "maxLifetime (" + settings.getMaxLifetime() + ")"));
        }
    }
}
