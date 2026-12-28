package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.sql.SQLTransactionRollbackException;
import java.util.concurrent.TimeUnit;

import space.seclume.RequestDeadline;
import space.seclume.TransactionResolutionUnknownException;

/**
 * Finds out what became of a COMMIT whose answer was lost: over a second session, for as long
 * as it is worth waiting, and with an answer only where it is final.
 *
 * <p>What is asked is the database's own affair - see the {@link Question} of each driver. Here
 * is what they share: a server that is restarting is asked again, a transaction still under way
 * is waited for, and at the end stands one of three things. It committed, and {@code commit()}
 * returns. It did not and never will, a {@link SQLTransactionRollbackException} (40000), and
 * running it again is safe. Or nobody can say, and it stays
 * {@link TransactionResolutionUnknownException} with the reason.
 */
public final class LostCommit {

    /** How long is asked at most. A failover takes seconds; a caller is waiting. */
    static final long MOST_NANOS = TimeUnit.SECONDS.toNanos(15);
    private static final long FIRST_PAUSE_MILLIS = 20;
    private static final long MOST_PAUSE_MILLIS = 500;

    /** What a second session heard. */
    public sealed interface Answer {
    }

    private enum Final implements Answer {
        COMMITTED, NEVER
    }

    private record Later(String why) implements Answer {
    }

    private record Nobody(String why) implements Answer {
    }

    /** It was applied. */
    public static final Answer COMMITTED = Final.COMMITTED;

    /** It was not, and the server will not apply it any more either. */
    public static final Answer NEVER = Final.NEVER;

    /** Not decided yet, or not to be asked at the moment. */
    public static Answer later(String why) {
        return new Later(why);
    }

    /** It cannot be found out this way. */
    public static Answer nobodyKnows(String why) {
        return new Nobody(why);
    }

    /** Asks once, over a session of its own that it closes. */
    @FunctionalInterface
    public interface Question {
        /**
         * @param deadline in the time of {@link System#nanoTime}
         * @throws SQLException when no session could be had or it broke: asked again
         */
        Answer ask(long deadline) throws SQLException;
    }

    private LostCommit() {
    }

    /**
     * Returns when the commit is known to have been applied, throws otherwise.
     *
     * @param unknown what is thrown when nobody can say
     * @param failure what the commit failed with
     */
    public static void settle(SQLException unknown, SQLException failure, Question question)
            throws SQLException {
        long now = System.nanoTime();
        settle(unknown, failure, question, now + RequestDeadline.nanosLeft(now, MOST_NANOS));
    }

    /**
     * What a failure ahead of the COMMIT means, when a driver had something to ask or to write
     * there: a connection lost then takes the transaction with it, and the COMMIT was not sent.
     */
    public static SQLException aheadOfCommit(SQLException failure) {
        String state = failure.getSQLState();
        return state == null || !state.startsWith("08") ? failure
                : new SQLTransactionRollbackException("the connection was lost ahead of the COMMIT, "
                        + "which was not sent: nothing of the transaction was applied, so it can "
                        + "be run again", "40000", failure);
    }

    static void settle(SQLException unknown, SQLException failure, Question question,
                       long deadline) throws SQLException {
        long pause = FIRST_PAUSE_MILLIS;
        String why = "there was no time left to ask";
        while (deadline - System.nanoTime() > 0) { // mutation-equivalent: (>= for >) one nanosecond of the clock
            Answer answer;
            try {
                answer = question.ask(deadline);
            } catch (SQLException | RuntimeException e) {
                answer = later("no second session could ask the server");
            }
            switch (answer) {
                case Final.COMMITTED -> {
                    return;
                }
                case Final.NEVER -> throw new SQLTransactionRollbackException(
                        "the connection was lost during COMMIT, and the server says the "
                                + "transaction did not commit - and now never will: nothing of "
                                + "it was applied, so it can be run again", "40000", failure);
                case Nobody(String reason) -> throw annotated(unknown, failure, reason);
                case Later(String reason) -> why = reason;
            }
            long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (left <= 0) { // mutation-equivalent: (< for <=) the last part of a millisecond, asked in or not
                break;
            }
            try {
                Thread.sleep(Math.min(left, pause));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                why = "interrupted while asking";
                break;
            }
            pause = Math.min(pause * 2, MOST_PAUSE_MILLIS);
        }
        throw annotated(unknown, failure, why);
    }

    private static SQLException annotated(SQLException unknown, SQLException failure, String why) {
        return new TransactionResolutionUnknownException(unknown.getMessage()
                + " (asked afterwards: " + why + ")", failure);
    }
}
