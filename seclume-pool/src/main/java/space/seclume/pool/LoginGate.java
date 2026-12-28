package space.seclume.pool;

import java.sql.SQLException;
import java.util.concurrent.ThreadLocalRandom;

/**
 * How many logins this pool has under way at once.
 *
 * <p>A login is the dearest thing a pool asks of a database: a process or a thread, a TLS
 * handshake, a password hash made slow on purpose. A pool that starts cold or whose database
 * has just come back wants all of its connections in the same moment, and so does every other
 * instance - the server is busy with logins and answers nobody, and each that times out is
 * tried again.
 *
 * <p>So it begins with a few and learns. A login that goes through while the limit is reached
 * raises it by one, which doubles it per round: a healthy database fills a pool of fifty in a
 * handful of round trips. One that takes far longer than they do here, or that the server
 * refuses for now, halves it; a refusal also keeps everybody off for a moment that doubles and
 * is drawn at random, so that instances refused together do not come back together. After a
 * quiet time it begins again with a few, because what was learnt then says nothing now.
 *
 * <p>Whoever is kept waiting takes a connection that comes back meanwhile, which is mostly
 * sooner than a login.
 */
final class LoginGate {

    static final int FIRST = 4;
    static final long QUIET_NANOS = 10_000_000_000L;
    private static final long SLOW_NANOS = 50_000_000L;
    private static final long PAUSE_MIN_NANOS = 1_000_000L;
    private static final long PAUSE_MAX_NANOS = 100_000_000L;

    private final int most;
    private int allowed;
    private int running;
    private long usual = Long.MAX_VALUE;
    private long lastEnded;
    /** When the last place was taken: a login under way then was held up by the limit. */
    private long lastFull;
    private boolean everFull;
    private long lowered;
    private boolean everLowered;
    private long pause;
    private long pausedUntil;
    private boolean paused;
    private SQLException refusal;

    LoginGate(int most) {
        this.most = Math.max(1, most);
        this.allowed = Math.min(FIRST, this.most);
    }

    /** Takes a place for a login, if there is one now. Every {@code true} is ended by one of the three. */
    synchronized boolean tryEnter(long now) {
        if (running == 0 && allowed > FIRST && now - lastEnded > QUIET_NANOS) {
            allowed = Math.min(FIRST, most);
        }
        if (pauseLeft(now) > 0 || running >= allowed) {
            return false;
        }
        running++;
        if (running >= allowed) {
            lastFull = now;
            everFull = true;
        }
        return true;
    }

    /** The same for somebody who has to have one: waits for a place until {@code deadline}. */
    synchronized boolean enter(long deadline) throws InterruptedException {
        while (true) {
            long now = System.nanoTime();
            if (tryEnter(now)) {
                return true;
            }
            long left = deadline - now;
            if (left <= 0) {
                return false;
            }
            long pausing = pauseLeft(now);
            long wait = pausing > 0 ? Math.min(left, pausing) : left;
            wait(wait / 1_000_000L, (int) (wait % 1_000_000L));
        }
    }

    /** A login went through. */
    synchronized void succeeded(long began, long now) {
        long took = Math.max(0, now - began);
        boolean slow = usual != Long.MAX_VALUE && took > usual * 4 + SLOW_NANOS;
        // Drifts up by an eighth, so that a database that is further away from now on is not
        // taken for a slow one for good.
        usual = usual == Long.MAX_VALUE ? took : Math.min(took, usual + usual / 8 + 1);
        if (slow) {
            lower(began, now);
        } else if (everFull && lastFull - began >= 0 && allowed < most) {
            allowed++;
        }
        pause = 0;
        paused = false;
        refusal = null;
        end(now);
    }

    /** The server refused it for now. */
    synchronized void refused(long began, long now, SQLException why) {
        if (lower(began, now)) {
            pause = pause == 0 ? PAUSE_MIN_NANOS : Math.min(pause * 2, PAUSE_MAX_NANOS);
            pausedUntil = now + pause / 2 + ThreadLocalRandom.current().nextLong(pause);
            paused = true;
        }
        refusal = why;
        end(now);
    }

    /** It failed for a reason that says nothing about load: a wrong password, a closed pool. */
    synchronized void failed(long now) {
        end(now);
    }

    /** Once per round: logins that began before the last lowering ran under the old limit. */
    private boolean lower(long began, long now) {
        if (everLowered && began - lowered < 0) {
            return false;
        }
        allowed = Math.max(1, allowed / 2);
        lowered = now;
        everLowered = true;
        return true;
    }

    private void end(long now) {
        running--;
        lastEnded = now;
        notifyAll();
    }

    /** How long nobody may log in after a refusal; 0 when somebody may. */
    synchronized long pauseLeft(long now) {
        return paused ? Math.max(0, pausedUntil - now) : 0;
    }

    /** How many places are free now - so many waiters are worth waking. */
    synchronized int free(long now) {
        return pauseLeft(now) > 0 ? 0 : Math.max(0, allowed - running);
    }

    /** The server's last refusal, until a login goes through. */
    synchronized SQLException refusal() {
        return refusal;
    }

    synchronized int allowed() {
        return allowed;
    }
}
