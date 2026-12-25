package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Keeps a cancellation with the execution it is for.
 *
 * <p>A cancellation names a session and not a statement: PostgreSQL's key and MySQL's
 * {@code KILL QUERY} stop whatever runs when they arrive. They arrive late - a connection of
 * their own is opened first, a TLS handshake on it - and by then the statement may have ended
 * by itself, and the next one be running. So it is sent only while its execution runs, and
 * the end of an execution waits for one that is on its way.
 */
public final class CancelGate {

    private final ReentrantLock lock = new ReentrantLock();
    private volatile Run current;

    /** Nothing runs yet. */
    public CancelGate() {
    }

    /** One execution of a statement; closed at its end, by the thread that runs it. */
    public final class Run implements AutoCloseable {

        private final Run outer;
        private boolean over;

        private Run(Run outer) {
            this.outer = outer;
        }

        /**
         * Sends the cancellation if this execution still runs.
         *
         * @param send returns when the server has taken it: the next statement goes out then
         * @return whether it was sent
         */
        public boolean whileRunning(Send send) throws SQLException {
            lock.lock();
            try {
                boolean running = !over;
                if (running) {
                    send.now();
                }
                return running;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void close() {
            lock.lock();
            try {
                over = true;
                current = outer;
            } finally {
                lock.unlock();
            }
        }
    }

    /** The sending of a cancellation, up to its arrival. */
    @FunctionalInterface
    public interface Send {
        void now() throws SQLException;
    }

    /** An execution begins, on the thread that runs it. */
    public Run begin() {
        Run run = new Run(current);
        current = run;
        return run;
    }

    /** What runs now, for a thread that wants it stopped; null for nothing. */
    public Run running() {
        return current;
    }

    /** Sends for {@code run}, or in any case where there is none to ask. */
    public static void send(Run run, Send send) throws SQLException {
        if (run == null) {
            send.now();
        } else {
            run.whileRunning(send);
        }
    }
}
