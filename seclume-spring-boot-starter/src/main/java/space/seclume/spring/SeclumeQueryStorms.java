package space.seclume.spring;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

import space.seclume.QueryStorms;
import space.seclume.jfr.Observed;
import space.seclume.jfr.StatementListener;

/**
 * {@link QueryStorms} switched on by a property: the N+1 named in the log,
 * with what to do about it, and as the {@code space.seclume.QueryStorm}
 * Flight Recorder event that {@link SeclumeQueryMetrics} counts.
 *
 * <p><b>Off unless asked for.</b> A statement listener makes every statement
 * compute its fingerprint, which nothing else on the statement path does when
 * no recording is running - a small cost, but one per statement, and the
 * application's to choose. {@code seclume.query-storms=true} is meant for
 * development and staging first.
 *
 * <p><b>Beside tracing, not instead of it.</b> There is one statement
 * listener per process. When {@link SeclumeTracing} is installed as well,
 * this one hands every statement on to it - see {@link QueryStorms#alongside}.
 *
 * <p>A storm is logged at most once a minute per statement shape: under load
 * the same loop runs on many threads at once, and a warning per thread and
 * second would bury everything else in the log.
 */
public final class SeclumeQueryStorms implements AutoCloseable {

    private static final System.Logger LOG =
            System.getLogger(SeclumeQueryStorms.class.getName());

    /** How long a shape stays quiet in the log after it was reported. */
    private static final long QUIET_NANOS = Duration.ofMinutes(1).toNanos();

    private final ConcurrentHashMap<String, Long> lastLogged = new ConcurrentHashMap<>();
    private final StatementListener installed;

    /**
     * @param threshold how many executions of one shape make a storm
     * @param window    how long the counting runs on a thread before it starts again
     * @param next      the listener that was there, tracing say, or null
     */
    public SeclumeQueryStorms(int threshold, Duration window, StatementListener next) {
        QueryStorms storms = QueryStorms.watching(threshold, window, this::report);
        this.installed = next == null ? storms : storms.alongside(next);
    }

    /** Makes it the process's statement listener. */
    public void install() {
        Observed.listen(installed);
    }

    /** What it installed - for a test that wants to see the composition. */
    StatementListener listener() {
        return installed;
    }

    private void report(QueryStorms.Storm storm) {
        long now = System.nanoTime();
        Long before = lastLogged.get(storm.fingerprint());
        if (before != null && now - before < QUIET_NANOS) {
            return;
        }
        if (lastLogged.size() > 1000) {
            lastLogged.clear();                  // a bound, not a cache worth keeping exact
        }
        lastLogged.put(storm.fingerprint(), now);
        LOG.log(System.Logger.Level.WARNING, () -> "the same statement ran "
                + storm.executions() + " times within " + storm.within().toMillis()
                + " ms on one thread - an N+1. Read the rows in one statement instead: a join, "
                + "or 'in (?)' with the whole collection bound to the one parameter (seclume "
                + "expands it); writes go in one round trip as a batch or through "
                + "space.seclume.Pipeline. Statement: " + storm.fingerprint()
                + " (" + storm.kind() + ")");
    }

    @Override
    public void close() {
        Observed.listen(null);
    }
}
