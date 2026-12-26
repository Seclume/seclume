package space.seclume.r2dbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import org.reactivestreams.Publisher;

import io.r2dbc.spi.Result;
import io.r2dbc.spi.Row;
import io.r2dbc.spi.RowMetadata;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * What one execution answered as rows, read as they are asked for. An update
 * count is {@link #counted}: read already, it needs no statement held open.
 *
 * <p>Rows are read on the connection's lane, one per request - the
 * backpressure R2DBC promises, and nothing read that nobody asked for. A
 * result can be consumed once; the JDBC statement behind it is closed when
 * the rows are done, when the subscriber cancels, or when it fails.
 */
final class SeclumeResult implements Result {

    private final Lane lane;
    private final Statement statement;
    private final ResultSet rows;
    private final Predicate<Segment> filter;
    private final AtomicBoolean consumed;

    private SeclumeResult(Lane lane, Statement statement, ResultSet rows,
                          Predicate<Segment> filter, AtomicBoolean consumed) {
        this.lane = lane;
        this.statement = statement;
        lane.opened(statement);
        this.rows = rows;
        this.filter = filter;
        this.consumed = consumed;
    }

    static SeclumeResult ofRows(Lane lane, Statement statement, ResultSet rows) {
        return new SeclumeResult(lane, statement, rows, segment -> true, new AtomicBoolean());
    }

    /**
     * The update count {@code statement} answered, on the lane: the statement
     * is closed here, at once. Held open until the result was read to its
     * end, it stayed open whenever the subscriber stopped before - took the
     * first segment, failed in its mapping - until the connection closed: on
     * a long-lived connection, one more open cursor each time. One that fails
     * to close is left to the connection's close. No count (-1) is a result
     * without segments.
     */
    static Result counted(Lane lane, Statement statement, long count) {
        try {
            statement.close();
        } catch (SQLException e) {
            lane.opened(statement);
        }
        return MaterializedResult.ofCount(count);
    }

    @Override
    public Publisher<Long> getRowsUpdated() {
        return close().then(Mono.empty());
    }

    @Override
    public <T> Publisher<T> map(BiFunction<Row, RowMetadata, ? extends T> mapping) {
        return segments().handle((segment, sink) -> {
            if (segment instanceof RowSegment row) {
                T mapped = mapping.apply(row.row(), row.row().getMetadata());
                if (mapped == null) {
                    sink.error(new IllegalStateException("the mapping function returned null"));
                } else {
                    sink.next(mapped);
                }
            }
        });
    }

    @Override
    public Result filter(Predicate<Segment> wanted) {
        return new SeclumeResult(lane, statement, rows, filter.and(wanted), consumed);
    }

    @Override
    public <T> Publisher<T> flatMap(Function<Segment, ? extends Publisher<? extends T>> mapping) {
        // Nothing ahead of what is asked for: a row is valid until the next one is read, and
        // concatMap reads 32 ahead - a mapping that answers later than at once read the last
        // of them, or none, for every row before it.
        return segments().concatMap(mapping::apply, 0);
    }

    /** The segments, filtered: a row segment per row, the row valid only until the next is read. */
    private Flux<Segment> segments() {
        if (!consumed.compareAndSet(false, true)) {
            return Flux.error(new IllegalStateException("a result can be consumed only once"));
        }
        Flux<Segment> read = Flux.<Segment, SeclumeRowMetadata>generate(
                () -> {
                    // Translated and closed here: generate() passed the raw
                    // SQLException on and left the statement open.
                    try {
                        return SeclumeRowMetadata.of(rows.getMetaData());
                    } catch (SQLException e) {
                        closeQuietly();
                        throw (RuntimeException) Errors.translate(e);
                    }
                },
                (metadata, sink) -> {
                    try {
                        if (rows.next()) {
                            SeclumeRow row = new SeclumeRow(rows, metadata);
                            sink.next((RowSegment) () -> row);
                        } else {
                            // Closed here, on the lane, before the completion
                            // goes downstream: what it sets off - a
                            // usingWhen's Connection.close() - is queued on
                            // the lane too, and ran first. The pool then
                            // found the statement still open on every
                            // return, closed it as one the borrower forgot,
                            // and counted it as a leak.
                            closeQuietly();
                            sink.complete();
                        }
                    } catch (SQLException e) {
                        sink.error(Errors.translate(e));
                    }
                    return metadata;
                },
                // Closed on the lane, like every other use of the connection:
                // a cancel arrives on the subscriber's thread.
                metadata -> lane.scheduler.schedule(this::closeQuietly))
                .subscribeOn(lane.scheduler);
        return read.filter(filter);
    }

    private Mono<Void> close() {
        return lane.run(this::closeQuietly);
    }

    private void closeQuietly() {
        try {
            if (rows != null) {
                rows.close();
            }
            statement.close();
        } catch (SQLException ignored) {
            // The result is done with either way.
        } finally {
            lane.closed(statement);
        }
    }
}
