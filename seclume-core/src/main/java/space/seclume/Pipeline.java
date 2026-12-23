package space.seclume;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * One round trip for a whole unit of work.
 *
 * <p>JDBC is synchronous by design: every {@code executeUpdate} sends and
 * waits. A service that writes an order and four items pays four round trips
 * it did not need - the server does the work in microseconds and the rest is
 * the network. {@code executeBatch} only helps for the <b>same</b> statement
 * with different values; four different statements cannot be bundled, because
 * each has to return its count immediately.
 *
 * <p>This block turns that one rule around, and only inside its own braces:
 *
 * {@snippet :
 * connection.setAutoCommit(false);
 * try (Pipeline unit = Pipeline.open(connection)) {
 *     insertOrder.executeUpdate();      // buffered
 *     insertItem.executeUpdate();       // buffered
 *     insertItem.executeUpdate();       // buffered
 * }                                     // one round trip for all of them
 * connection.commit();
 * }
 *
 * <p><b>No number is ever invented.</b> A buffered write answers with
 * {@link java.sql.Statement#SUCCESS_NO_INFO}, the value JDBC already uses for
 * "done, count unknown". And the moment anything really needs an answer - a
 * query, a commit, a requested count - everything buffered goes out first. The
 * block saves round trips that nobody was waiting for; it never guesses one.
 *
 * <p><b>Only inside a transaction.</b> In auto-commit each statement would
 * commit on its own, and a failure in the third would leave the first two
 * behind - a half-written unit of work is worse than a slow one. Opening the
 * block without a transaction is refused.
 *
 * <p><b>When one of them fails</b>, the exception says which one it was and
 * what became of the statements behind it. "Something in there went wrong" is
 * not something anybody can act on.
 *
 * <p>Outside the block, JDBC behaves exactly as before. There is no setting
 * that changes it globally - that would be a semantic change nobody asked for.
 *
 * <p><b>Where it saves anything.</b> PostgreSQL and MySQL bundle the writes
 * into one round trip, and SQL Server carries several calls in one message.
 * Oracle accepts the block and, for now, saves nothing: each call is answered
 * before the next goes out. Calls in flight that the server had not been told
 * of were refused at random there - Oracle's pipelining is a mode the client
 * has to announce, and this driver does not speak it yet.
 *
 * <p>The two that bundle differ in one thing worth knowing: after a failure
 * PostgreSQL <b>skips</b> the rest of the group, MySQL <b>runs</b> it. Both
 * say which in the message of the exception.
 *
 * <p><b>Reads, too, with {@link #query}.</b> A query handed to the block
 * answers with a {@link Deferred}: on PostgreSQL it is written into the group
 * like a write, and its rows are read with the group's other answers - three
 * lookups, one round trip. {@link Deferred#get} sends the group if it has not
 * gone yet. The result holds all its rows and stays readable until its
 * statement is closed. On the other drivers the query runs at once, after
 * what is buffered, and the deferred result is there already.
 */
public final class Pipeline implements AutoCloseable {

    private final Pipelined connection;
    private long[] counts = new long[0]; // seclume-allow: update counts, not a secret
    private boolean closed;

    private Pipeline(Pipelined connection) {
        this.connection = connection;
    }

    /**
     * Opens the block on this connection.
     *
     * @throws SQLException if the driver does not pipeline, or the connection
     *         is in auto-commit
     */
    public static Pipeline open(Connection connection) throws SQLException {
        Pipelined pipelined = Pipelined.of(connection);
        if (pipelined == null) {
            throw new SQLException("this connection cannot pipeline - a Pipeline needs a "
                    + "seclume driver, because it is the driver that decides when a "
                    + "statement goes on the wire");
        }
        if (pipelined.isPipelining()) {
            // A second block would reset the first one's bookkeeping: its
            // statements went out with nobody's counts, and an empty count
            // list read as "not run" invites running them twice.
            throw new SQLException("a pipeline block is already open on this connection - "
                    + "a block does not nest; close the open one first", "HY010");
        }
        pipelined.beginPipeline();
        return new Pipeline(pipelined);
    }

    /**
     * Sends what is buffered without ending the block.
     *
     * <p>Rarely needed - the driver does it by itself whenever an answer is
     * required. Useful when a very long block should not hold more than a few
     * statements at a time.
     */
    public void flush() throws SQLException {
        if (closed) {
            // The connection may have a block of somebody else's by now.
            throw new SQLException("this pipeline block is closed", "HY010");
        }
        connection.flushPipeline();
    }

    /**
     * A query's result, once the block has sent it - see {@link #query}.
     */
    @FunctionalInterface
    public interface Deferred {
        /**
         * The result, sending the block's group first if it has not gone.
         *
         * @throws SQLException the query's failure, or the one before it in
         *         the group that made the server skip it - the message says
         *         which statement it was
         */
        ResultSet get() throws SQLException;
    }

    /**
     * Buffers a prepared query: its parameters are taken now, its rows come
     * back with the group - see {@link Deferred}.
     */
    public Deferred query(PreparedStatement statement) throws SQLException {
        if (closed) {
            throw new SQLException("this pipeline block is closed", "HY010");
        }
        return connection.deferQuery(statement);
    }

    /**
     * The update counts of the buffered statements, in the order they were
     * written - available once the block is closed. A query counts -1.
     */
    public long[] counts() {
        return counts.clone();
    }

    /** Sends the rest and ends the block. */
    @Override
    public void close() throws SQLException {
        if (closed) {
            return;
        }
        closed = true;
        counts = connection.endPipeline();
    }
}
