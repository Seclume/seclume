package space.seclume;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.sql.SQLTransientException;
import java.time.Duration;

import javax.sql.DataSource;

/**
 * Running a transaction again when the database says it has to be run again.
 *
 * <p>A serialization failure and a deadlock are not faults. They are the
 * database saying <i>this transaction cannot stand beside the other one; do it
 * again</i> - a normal outcome of concurrency under any isolation level above
 * read-committed, and the price of not taking locks that would have been
 * slower. The transaction was rolled back completely, so running it again is
 * safe in a way that retrying almost nothing else is.
 *
 * <p><b>Nearly every application gets this wrong in the same way.</b> Either
 * the retry is not there at all, and the failure reaches a user who did
 * nothing wrong; or it is there and catches too much, so a unique-constraint
 * violation is retried five times before failing identically, and a
 * connection that is already gone is retried on itself. Both are a question of
 * classification rather than of loops, which is why the classification is the
 * part of this class worth reading.
 *
 * <pre>
 * long id = Retry.transaction(connection, tx -&gt; {
 *     try (PreparedStatement s = tx.prepareStatement(
 *             "update account set balance = balance - ? where id = ?")) {
 *         ...
 *     }
 *     return orderId;
 * });
 * </pre>
 *
 * <p>The block may run more than once, and that is the whole contract: it has
 * to be safe to run more than once. Everything inside the transaction is
 * rolled back for you; anything <b>outside</b> it - a file written, a message
 * sent, a counter incremented in memory - is not, and belongs after the call
 * rather than inside the block.
 *
 * <h2>What is retried</h2>
 *
 * <p>Only what the database itself says is transient, by SQLState:
 *
 * <ul>
 *   <li><b>class 40</b> - transaction rollback. {@code 40001} serialization
 *       failure or deadlock on PostgreSQL and MySQL, {@code 40P01}
 *       PostgreSQL's deadlock. SQL Server's deadlock
 *       victim (error 1205) arrives here because the driver maps it to
 *       40001 - the server sends no SQLState of its own.</li>
 *   <li>{@link SQLTransientException}, which is the JDBC type for exactly
 *       this and which a driver may throw for reasons of its own. Oracle's
 *       {@code ORA-00060} and {@code ORA-08177} arrive this way: they keep
 *       the states ojdbc gives them (61000, 72000), which say nothing, and
 *       come as {@code SQLTransactionRollbackException}, which does.</li>
 * </ul>
 *
 * <h2>What is not, and why each one is a trap</h2>
 *
 * <ul>
 *   <li><b>class 08</b>, a connection failure. The connection is gone, so
 *       running the block on it again cannot work - it will fail identically,
 *       three times, and hide the real cause behind the last attempt. Given
 *       the data source instead, {@link #run(javax.sql.DataSource, Work)} takes
 *       a new one: a transaction whose COMMIT was never sent went with its
 *       connection.</li>
 *   <li><b>{@code 08007}</b>, above all - the connection was lost while a
 *       COMMIT was in flight; see {@link TransactionResolutionUnknownException}.
 *       It looks like the most retryable failure of all and is the least: if
 *       the first commit was applied, running the block again does the work
 *       twice. Only the application can find out which happened.</li>
 *   <li><b>{@code 40003}</b>, statement completion unknown: in class 40, and the one state of
 *       it that does not say the work was undone. CockroachDB answers a commit with it whose
 *       result it could not find out.</li>
 *   <li><b>A timeout.</b> {@link SQLTimeoutException} means a deadline the
 *       caller set has already passed. Retrying spends the time again on
 *       somebody's behalf who said they did not have it.</li>
 *   <li><b>{@code 57014}</b>, cancelled. Somebody asked for this to stop.
 *       Starting it again is the opposite of what they asked.</li>
 *   <li><b>Constraint violations, syntax errors, authorisation.</b> They will
 *       happen again. A retry turns a clear failure into a slow one.</li>
 * </ul>
 *
 * <p>The list is deliberately short. A classification that guesses is worse
 * than none, because it retries the thing nobody looked at.
 */
public final class Retry {

    /** What runs inside the transaction. It may run more than once. */
    @FunctionalInterface
    public interface Work<T> {
        T run(Connection transaction) throws SQLException;
    }

    /** The same without a result. */
    @FunctionalInterface
    public interface Block {
        void run(Connection transaction) throws SQLException;
    }

    private static final int DEFAULT_ATTEMPTS = 3;
    private static final Duration DEFAULT_FIRST_WAIT = Duration.ofMillis(20);
    private static final double DEFAULT_FACTOR = 3.0;
    private static final Duration DEFAULT_CAP = Duration.ofSeconds(1);

    private final int attempts;
    private final Duration firstWait;
    private final double factor;
    private final Duration cap;

    private Retry(int attempts, Duration firstWait, double factor, Duration cap) {
        this.attempts = attempts;
        this.firstWait = firstWait;
        this.factor = factor;
        this.cap = cap;
    }

    /** Three attempts, backing off from 20ms by a factor of three, capped at a second. */
    public static Retry standard() {
        return new Retry(DEFAULT_ATTEMPTS, DEFAULT_FIRST_WAIT, DEFAULT_FACTOR, DEFAULT_CAP);
    }

    /**
     * At most this many runs of the block, including the first.
     *
     * @throws IllegalArgumentException for anything below one
     */
    public Retry upTo(int totalAttempts) {
        if (totalAttempts < 1) {
            throw new IllegalArgumentException(
                    "a transaction has to run at least once, not " + totalAttempts);
        }
        return new Retry(totalAttempts, firstWait, factor, cap);
    }

    /**
     * How long to wait between attempts.
     *
     * <p>Backing off at all is not politeness. Two transactions that deadlock
     * and both retry immediately deadlock again, in the same order, for as
     * many attempts as they have - so the wait is what breaks the symmetry,
     * and it is jittered for the same reason.
     *
     * @param first  the wait after the first failure
     * @param growth what each following wait is multiplied by
     * @param most   the longest any single wait may be
     */
    public Retry backingOff(Duration first, double growth, Duration most) {
        if (first.isNegative() || most.isNegative() || growth < 1.0) {
            throw new IllegalArgumentException(
                    "the backoff has to grow and cannot be negative");
        }
        return new Retry(attempts, first, growth, most);
    }

    /** Runs the block in a transaction, again if the database says to. */
    public static <T> T transaction(Connection connection, Work<T> work) throws SQLException {
        return standard().run(connection, work);
    }

    /**
     * The same for a block with nothing to return.
     *
     * <p>A different name and not an overload: two overloads distinguished
     * only by whether the lambda returns something are ambiguous at the call
     * site, and the compiler says so. Better a second name than a cast in
     * every caller.
     */
    public static void inTransaction(Connection connection, Block block) throws SQLException {
        standard().run(connection, transaction -> {
            block.run(transaction);
            return null;
        });
    }

    /**
     * Runs the block in a transaction, again if the database says to.
     *
     * <p>Auto-commit is turned off for the duration and put back afterwards.
     * That is a change to somebody else's connection and it is done because
     * the alternative is worse: a transaction helper that silently commits
     * each statement on its own would roll nothing back and retry nothing
     * correctly.
     *
     * <p>Whatever ends the block other than a normal return - a
     * {@code SQLException}, a {@code RuntimeException} the application threw,
     * an {@code Error} - rolls the transaction back before the failure goes on
     * to the caller unchanged. Putting auto-commit back while a transaction is
     * open would commit it ({@link Connection#setAutoCommit}), so it is put
     * back only once the transaction is known to have ended: committed, or
     * rolled back. Where the rollback itself failed it is left off, the
     * rollback's failure is attached to the original one, and the block does
     * not run again - whatever state the connection is in, starting more work
     * on it is not the way to find out.
     *
     * @throws SQLException the last failure, if every attempt failed
     */
    public <T> T run(Connection connection, Work<T> work) throws SQLException {
        refusePastDeadline(null);
        boolean previousAutoCommit = connection.getAutoCommit();
        if (previousAutoCommit) {
            connection.setAutoCommit(false);
        }
        Attempts state = new Attempts();
        try {
            return attempt(connection, work, state);
        } finally {
            if (previousAutoCommit) {
                restoreAutoCommit(connection, state);
            }
        }
    }

    /** The same with a connection of its own per attempt - see {@link #run(DataSource, Work)}. */
    public static <T> T transaction(DataSource source, Work<T> work) throws SQLException {
        return standard().run(source, work);
    }

    /** The same for a block with nothing to return. */
    public static void inTransaction(DataSource source, Block block) throws SQLException {
        standard().run(source, transaction -> {
            block.run(transaction);
            return null;
        });
    }

    /**
     * Runs the block in a transaction on a connection from {@code source}, again on another one
     * if that is safe: when the database rolled the transaction back, and also when the
     * connection was lost before the COMMIT was sent - a restart, a failover, a cut line.
     *
     * <p>Never when nobody knows whether it was committed ({@code 08007}). How seldom that is, is
     * the driver's affair: seclume's find out what became of a COMMIT whose answer was lost, see
     * the option {@code commitOutcome}, and "it was not applied" arrives here as a rollback.
     *
     * <p>No connection to be had is not retried: the pool has waited for one already. And with
     * a {@link RequestDeadline} no attempt begins after it, the first neither.
     *
     * <p>Where the rollback fails on a connection that lives, the connection is aborted: closed
     * as it is, with auto-commit off. Turned on again it would commit what the block had done,
     * under an exception that says it failed.
     *
     * @throws SQLException the last failure, if every attempt failed; a
     *         {@link java.sql.SQLTimeoutException} if the deadline had passed before the first
     */
    public <T> T run(DataSource source, Work<T> work) throws SQLException {
        Duration wait = firstWait.compareTo(cap) > 0 ? cap : firstWait;
        SQLException last = null;
        for (int attempt = 1;; attempt++) {
            refusePastDeadline(last);
            Connection connection = source.getConnection();
            try {
                refusePastDeadline(last);           // the pool may have waited until then
            } catch (SQLException past) {
                try (connection) {
                    throw past;
                }
            }
            boolean committing = false;
            SQLException failed;
            try {
                connection.setAutoCommit(false);
                T answer = work.run(connection);
                committing = true;
                connection.commit();
                end(connection, null, true);
                return answer;
            } catch (SQLException failure) {
                failed = failure;
            } catch (RuntimeException | Error failure) {
                end(connection, failure, rollback(connection, failure));
                throw failure;
            }
            boolean undone = rollback(connection, failed);
            end(connection, failed, undone);
            // A rollback that fails is no obstacle on a connection that is gone with everything
            // in it. On one that lives it is: what it left open is not known.
            boolean again = brokeOff(failed) ? !committing : undone && worthRetrying(failed)
                    || failed instanceof java.sql.SQLTransactionRollbackException
                            && "40000".equals(failed.getSQLState());
            long pause = again && attempt < attempts ? pause(wait) : 0;
            if (!again || attempt >= attempts || RequestDeadline.nanosLeft(System.nanoTime(),
                    Long.MAX_VALUE) <= pause) {
                throw failed;
            }
            last = failed;
            sleep(pause);
            wait = grow(wait);
        }
    }

    /** No attempt begins after the request's deadline; what failed before it is the better reason. */
    private static void refusePastDeadline(SQLException last) throws SQLException {
        if (RequestDeadline.nanosLeft(System.nanoTime(), Long.MAX_VALUE) > 0) {
            return;
        }
        throw last != null ? last : new SQLTimeoutException(
                "the request's deadline had passed before the transaction began; nothing was done",
                "57014");
    }

    /**
     * Whether the connection was lost under a statement, and the open transaction with it: safe
     * to run again on another one - <b>unless this is what a COMMIT failed with</b>. A server
     * that says it is shutting down ({@code 57P01}, {@code 57P02}) has ended it as well.
     *
     * <p>Not among them: no connection to be had ({@code 08001}, {@code 08003}, {@code 08004}),
     * and the unknown outcome, {@code 08007}.
     */
    public static boolean brokeOff(SQLException failure) {
        String state = failure.getSQLState();
        return state != null && switch (state) {
            case "08006", "08S01", "08P01", "57P01", "57P02" -> true;
            default -> false;
        };
    }

    /**
     * Back to its pool with auto-commit on, as it came; closed for good if that fails. Where the
     * transaction may still be open - {@code ended} is false - auto-commit stays off and the
     * connection is aborted: a pool gives it to nobody else, and no driver commits on a close.
     */
    private static void end(Connection connection, Throwable failure, boolean ended) {
        try (connection) {
            if (connection.isClosed()) {
                return;
            }
            if (ended) {
                connection.setAutoCommit(true);
            } else {
                connection.abort(Runnable::run);
            }
        } catch (SQLException | RuntimeException broken) {
            if (failure != null) {
                failure.addSuppressed(broken);
            }
        }
    }

    /** What the loop knows about the transaction it leaves behind. */
    private static final class Attempts {
        /** True until work starts, then only after a successful commit or rollback. */
        boolean ended = true;
        /** The failure on its way to the caller, or null. */
        Throwable failure;
    }

    private <T> T attempt(Connection connection, Work<T> work, Attempts state)
            throws SQLException {
        Duration wait = firstWait.compareTo(cap) > 0 ? cap : firstWait;
        SQLException last = null;
        for (int attempt = 1; attempt <= attempts; attempt++) {
            refusePastDeadline(last);               // the last transaction, if any, has ended
            state.ended = false;
            T answer;
            try {
                answer = work.run(connection);
            } catch (SQLException failed) {
                last = failed;
                state.failure = failed;
                state.ended = rollback(connection, failed);
                if (!state.ended || attempt == attempts || !worthRetrying(failed)) {
                    throw failed;
                }
                sleep(pause(wait));
                wait = grow(wait);
                continue;
            } catch (RuntimeException | Error failed) {
                // The application's own failure: never a reason to run the
                // block again, and never a reason to keep its writes.
                state.failure = failed;
                state.ended = rollback(connection, failed);
                throw failed;
            }
            try {
                connection.commit();
                state.ended = true;
                state.failure = null;
                return answer;
            } catch (SQLException failed) {
                // A commit the server refused for a serialization failure was
                // rolled back by the server, and running it again is right; a
                // commit whose answer was lost (08007) is classified as not
                // worth it. Either way the transaction is ended here first.
                last = failed;
                state.failure = failed;
                state.ended = rollback(connection, failed);
                if (!state.ended || attempt == attempts || !worthRetrying(failed)) {
                    throw failed;
                }
            }
            sleep(pause(wait));
            wait = grow(wait);
        }
        // Unreachable: the loop either returns or throws.
        throw last;
    }

    /**
     * Auto-commit back on, once the transaction has ended - and only then.
     *
     * <p>After a commit that went through, a failure here does not replace
     * the result: the work is done, and an exception would invite running it
     * a second time. The connection is in trouble, and the next use of it
     * says so.
     */
    private static void restoreAutoCommit(Connection connection, Attempts state) {
        if (!state.ended) {
            if (state.failure != null) {
                state.failure.addSuppressed(new SQLException("auto-commit was left off: "
                        + "the transaction could not be rolled back, and turning auto-commit on "
                        + "would have committed it", "25000"));
            }
            return;
        }
        try {
            connection.setAutoCommit(true);
        } catch (SQLException broken) {
            if (state.failure != null) {
                state.failure.addSuppressed(broken);
            }
        }
    }

    /**
     * Whether the database said this transaction can be run again.
     *
     * <p>Public because the decision is worth reusing - a caller with its own
     * loop, a pool deciding whether to keep a connection - and because a
     * classification nobody can see is a classification nobody can check.
     */
    public static boolean worthRetrying(SQLException failure) {
        if (failure instanceof SQLTimeoutException) {
            return false;
        }
        String state = failure.getSQLState();
        if (state == null || state.length() < 2) {
            // No state at all: the driver does not know what happened, and
            // neither does this. Not retrying is the answer that cannot make
            // things worse.
            return failure instanceof SQLTransientException
                    && !(failure instanceof java.sql.SQLTransientConnectionException);
        }
        if ("57014".equals(state)) {
            return false;
        }
        // Class 08 before the JDBC type: a SQLTransientConnectionException is
        // a SQLTransientException, and "transient" there means a new
        // connection might work - not this one.
        if (state.startsWith("08")) {
            return false;
        }
        // In class 40, and not a rollback: the server does not know whether it was applied.
        if (TransactionResolutionUnknownException.UNKNOWN_TO_THE_SERVER.equals(state)) {
            return false;
        }
        // Class 40 is "transaction rollback" and it is the whole of the list.
        // The server has already undone the work; nothing is half done.
        return state.startsWith("40") || (failure instanceof SQLTransientException
                && !(failure instanceof java.sql.SQLTransientConnectionException));
    }

    /**
     * Undoing the attempt that failed; whether that worked.
     *
     * <p>A rollback that itself fails is not reported instead of the original
     * - it is attached to it. The first failure is the one that explains what
     * happened; the second only says the connection is now also unusable, and
     * a caller shown only that has lost the diagnosis.
     */
    private static boolean rollback(Connection connection, Throwable cause) {
        try {
            connection.rollback();
            return true;
        } catch (SQLException | RuntimeException alsoBroken) {
            cause.addSuppressed(alsoBroken);
            return false;
        }
    }

    /**
     * Half to one and a half times the wait, and never past the longest
     * wait: two transactions that deadlocked and retry on the same schedule
     * deadlock again on the same schedule.
     *
     * @param between a number from the first to below the second
     */
    static long jittered(long nanos, long mostNanos,
                         java.util.function.LongBinaryOperator between) {
        long low = Math.min(nanos / 2, mostNanos);
        long high = nanos / 2 >= mostNanos - nanos ? mostNanos : nanos + nanos / 2;
        return high > low ? between.applyAsLong(low, high) : high;
    }

    private Duration grow(Duration wait) {
        Duration next = Duration.ofNanos((long) (wait.toNanos() * factor));
        return next.compareTo(cap) > 0 ? cap : next;
    }

    /** How long to wait this time, in nanoseconds. */
    private long pause(Duration wait) {
        return wait.isZero() || wait.isNegative() ? 0 : jittered(wait.toNanos(), cap.toNanos(),
                java.util.concurrent.ThreadLocalRandom.current()::nextLong);
    }

    private static void sleep(long jittered) throws SQLException {
        if (jittered <= 0) {
            return;
        }
        try {
            Thread.sleep(jittered / 1_000_000L, (int) (jittered % 1_000_000L));
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new SQLException("the retry was interrupted while waiting to try again",
                    "57014", stopped);
        }
    }
}
