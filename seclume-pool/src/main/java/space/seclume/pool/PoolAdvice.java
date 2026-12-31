package space.seclume.pool;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.logging.Logger;

/**
 * What a pool tells its operator in the log, without being asked: a borrower
 * that leaves statements open, a pool larger than the server has room for, a
 * driver without a session reset. Nothing here decides anything.
 */
final class PoolAdvice {

    /** Under the pool's name, where it has always been logged. */
    private static final System.Logger LOG = System.getLogger(SeclumePool.class.getName());

    private final PoolSettings settings;

    /** How many times statements were found left open on a returned connection. */
    private final java.util.concurrent.atomic.LongAdder statementLeaks =
            new java.util.concurrent.atomic.LongAdder();

    private final java.util.concurrent.atomic.AtomicBoolean toldNoReset =
            new java.util.concurrent.atomic.AtomicBoolean();

    PoolAdvice(PoolSettings settings) {
        this.settings = settings;
    }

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
        LOG.log(System.Logger.Level.WARNING, text.toString());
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
     * Says so in the log when this pool alone could fill what the server has
     * left - "too many clients already" is otherwise found in production, the
     * first time the deployment scales out.
     */
    void warnAboutCapacity(Connection connection) {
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
            LOG.log(System.Logger.Level.WARNING, warning);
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
}
