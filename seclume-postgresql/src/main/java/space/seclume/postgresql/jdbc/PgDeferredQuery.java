package space.seclume.postgresql.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;

import space.seclume.Pipeline;
import space.seclume.postgresql.PgSession;
import space.seclume.postgresql.Row;

/**
 * A query buffered in a pipeline block - see {@link Pipeline#query}: its
 * rows are copied into a block of their own as the group's answers are read,
 * and the result set is there once they have been.
 */
final class PgDeferredQuery implements PgSession.RowHandler, Pipeline.Deferred {

    private final PgPreparedStatement statement;
    private final PgConnection connection;
    private final PgSession session;
    private final String sql;
    private ResultBlock block;
    private long rows;
    private SQLException failure;
    private boolean done;
    private ResultSet result;

    PgDeferredQuery(PgPreparedStatement statement, PgConnection connection, PgSession session,
            String sql) throws SQLException {
        this.statement = statement;
        this.connection = connection;
        this.session = session;
        this.sql = sql;
        // The statement's limit as it is now: changed later, it is another
        // query's; 0 is none, as JDBC has it.
        this.maxRows = statement.getMaxRows();
    }

    /** {@code setMaxRows} when the query was queued: rows past it are read, not kept. */
    private final int maxRows;

    /** Closed with its statement: the result and the block go together. */
    private boolean discarded;

    /**
     * Once for the statement's description and once for the portal's - the
     * second, with the formats the rows come in, is the one that counts.
     */
    @Override
    public void described() {
        if (discarded) {
            return;                      // closed before the group went: nobody frees a block now
        }
        if (block == null) {
            block = new ResultBlock(session.fields());
        } else {
            block.reset(session.fields());
        }
    }

    /** Called by the statement as it closes. */
    void discard() {
        discarded = true;
        if (result != null) {
            ((PgResultSet) result).discard();
        }
        if (block != null) {
            block.close();
        }
    }

    @Override
    public void row(Row row) throws SQLException {
        if (failure != null || discarded) {
            return;
        }
        if (block == null) {
            throw new SQLException("the server sent a row for a result it never described",
                    "08P01");
        }
        if (maxRows > 0 && rows >= maxRows) {
            return;                      // read off the wire, as a direct query does, and dropped
        }
        block.appendCopy(row);
        rows++;
        space.seclume.internal.jdbc.ResultLimit limit = session.resultLimit();
        if (limit.isSet()) {
            limit.check(block.bytes(), rows, sql);
        }
    }

    @Override
    public void completed(String commandTag) {
        done = true;
    }

    @Override
    public void failed(SQLException why) {
        if (failure == null) {
            failure = why;
        }
        done = true;
    }

    @Override
    public ResultSet get() throws SQLException {
        // A query whose result was closed is no longer the statement's to
        // discard: its statement's own state says whether it is closed.
        if (discarded || statement.isClosed()) {
            throw new SQLException("the statement of this query is closed, and its result "
                    + "with it", "HY010");
        }
        if (result != null) {
            return result;
        }
        if (!done) {
            try {
                connection.flushPipeline();
            } catch (SQLException sent) {
                // A deadline that cancelled the group says so, rather than the
                // cancellation the query saw as its own failure.
                if (!done || failure == null || sent instanceof java.sql.SQLTimeoutException) {
                    throw sent;
                }
            }
        }
        if (failure != null) {
            throw failure;
        }
        if (!done) {
            throw new SQLException("the pipeline block ended before this query was sent",
                    "HY010");
        }
        if (block == null) {
            throw new SQLException("the statement returned no result set - query() is for "
                    + "statements that do", "07000");
        }
        result = new PgResultSet(block, statement, true, this::released);
        return result;
    }

    /**
     * The caller closed the result: its rows go now, not when the statement
     * closes - a statement that runs many blocks held every result's buffer.
     */
    private void released() {
        if (block != null) {
            block.close();
        }
        statement.forgetDeferred(this);
    }
}
