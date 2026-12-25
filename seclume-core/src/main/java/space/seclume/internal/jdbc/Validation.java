package space.seclume.internal.jdbc;

import java.io.IOException;
import java.sql.SQLException;

import space.seclume.internal.Transport;

/**
 * {@code Connection.isValid(timeout)}: the question, asked for no longer than was asked for.
 * The timeout was checked and then left aside, so a server that had stopped answering without
 * closing the connection held whoever asked - a pool's borrowers, one after the other.
 */
public final class Validation {

    private Validation() {
    }

    /** What is asked of the server. */
    @FunctionalInterface
    public interface Question {
        void ask() throws SQLException;
    }

    /**
     * Whether the server answers {@code question} within {@code seconds}; 0 waits as long as
     * the connection's network timeout does. A connection that did not is closed: its answer
     * may still come, and would be the next statement's.
     */
    public static boolean answers(Transport transport, int seconds, Question question) {
        int before = transport.networkTimeoutMillis();
        int limit = (int) Math.min(Integer.MAX_VALUE, seconds * 1000L);
        boolean shorter = limit > 0 && (before == 0 || limit < before);
        boolean answered = false;
        try {
            if (shorter) {
                transport.networkTimeout(limit);
            }
            question.ask();
            answered = true;
        } catch (SQLException | IOException e) {
            // no answer
        } finally {
            if (shorter && transport.isOpen()) {
                restore(transport, before);
            }
        }
        return answered;
    }

    private static void restore(Transport transport, int before) {
        try {
            transport.networkTimeout(before);
        } catch (IOException closed) {
            transport.close();                      // and is found out by the next statement
        }
    }
}
