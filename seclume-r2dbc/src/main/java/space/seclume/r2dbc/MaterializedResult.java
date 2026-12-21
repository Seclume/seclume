package space.seclume.r2dbc;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import org.reactivestreams.Publisher;

import io.r2dbc.spi.Result;
import io.r2dbc.spi.Row;
import io.r2dbc.spi.RowMetadata;
import reactor.core.publisher.Flux;

/**
 * A result read in full - for a text of several statements, where JDBC hands
 * the results out one after the other and the next one closes the last. Such
 * texts are scripts and short; a query that returns many rows is a statement
 * of its own and goes through {@link SeclumeResult}, row by row.
 */
final class MaterializedResult implements Result {

    private final List<Segment> segments;
    private final Predicate<Segment> filter;
    private final AtomicBoolean consumed;

    private MaterializedResult(List<Segment> segments, Predicate<Segment> filter,
                               AtomicBoolean consumed) {
        this.segments = segments;
        this.filter = filter;
        this.consumed = consumed;
    }

    /** One update count; none (-1, as SQL Server under NOCOUNT answers) is no segment at all. */
    static MaterializedResult ofCount(long count) {
        return new MaterializedResult(count < 0 ? List.of() : List.of((UpdateCount) () -> count),
                s -> true, new AtomicBoolean());
    }

    /** Every row of {@code rows}, copied out as R2DBC's objects. */
    static MaterializedResult ofRows(ResultSet rows) throws SQLException {
        SeclumeRowMetadata metadata = SeclumeRowMetadata.of(rows.getMetaData());
        List<Segment> segments = new ArrayList<>();
        while (rows.next()) {
            Object[] values = new Object[metadata.size()];
            for (int i = 0; i < values.length; i++) {
                values[i] = SeclumeRow.natural(rows.getObject(i + 1));
            }
            CachedRow row = new CachedRow(values, metadata);
            segments.add((RowSegment) () -> row);
        }
        return new MaterializedResult(segments, s -> true, new AtomicBoolean());
    }

    @Override
    public Publisher<Long> getRowsUpdated() {
        return all().ofType(UpdateCount.class).map(UpdateCount::value);
    }

    @Override
    public <T> Publisher<T> map(BiFunction<Row, RowMetadata, ? extends T> mapping) {
        return all().ofType(RowSegment.class)
                .map(segment -> mapping.apply(segment.row(), segment.row().getMetadata()));
    }

    @Override
    public Result filter(Predicate<Segment> wanted) {
        return new MaterializedResult(segments, filter.and(wanted), consumed);
    }

    @Override
    public <T> Publisher<T> flatMap(Function<Segment, ? extends Publisher<? extends T>> mapping) {
        return all().concatMap(mapping::apply);
    }

    private Flux<Segment> all() {
        if (!consumed.compareAndSet(false, true)) {
            return Flux.error(new IllegalStateException("a result can be consumed only once"));
        }
        return Flux.fromIterable(segments).filter(filter);
    }

    /** A copied row: the values as R2DBC hands them out, converted when asked for another type. */
    private record CachedRow(Object[] values, SeclumeRowMetadata metadata) implements Row {

        @Override
        public RowMetadata getMetadata() {
            return metadata;
        }

        @Override
        public <T> T get(int index, Class<T> type) {
            if (index < 0 || index >= values.length) {
                throw new IndexOutOfBoundsException("column " + index + " of " + values.length);
            }
            return convert(values[index], type, index);
        }

        @Override
        public <T> T get(String name, Class<T> type) {
            return get(metadata.indexOf(name), type);
        }

        @SuppressWarnings("unchecked")
        private static <T> T convert(Object value, Class<T> type, int index) {
            // A primitive as its box: boolean.class was refused for a Boolean.
            Class<?> boxed = type.isPrimitive()
                    ? java.lang.invoke.MethodType.methodType(type).wrap().returnType() : type;
            if (value == null || type == Object.class || boxed.isInstance(value)) {
                return (T) value;
            }
            if (value instanceof Number number) {
                if (boxed == Integer.class) {
                    return (T) Integer.valueOf((int) fitting(number, Integer.MIN_VALUE, Integer.MAX_VALUE,
                            index, "an int"));
                }
                if (boxed == Long.class) {
                    return (T) Long.valueOf(fitting(number, Long.MIN_VALUE, Long.MAX_VALUE, index, "a long"));
                }
                if (boxed == Short.class) {
                    return (T) Short.valueOf((short) fitting(number, Short.MIN_VALUE, Short.MAX_VALUE,
                            index, "a short"));
                }
                if (boxed == Byte.class) {
                    // Up to 255, an unsigned TINYINT, as the JDBC drivers read a byte.
                    return (T) Byte.valueOf((byte) fitting(number, Byte.MIN_VALUE, 255, index, "a byte"));
                }
                if (boxed == Double.class) {
                    return (T) Double.valueOf(number.doubleValue());
                }
                if (boxed == Float.class) {
                    return (T) Float.valueOf(number.floatValue());
                }
                if (type == BigDecimal.class) {
                    return (T) decimal(number, index);
                }
            }
            if (type == String.class) {
                return (T) String.valueOf(value);
            }
            if (type == byte[].class && value instanceof ByteBuffer buffer) {
                byte[] bytes = new byte[buffer.remaining()];
                buffer.duplicate().get(bytes);
                return (T) bytes;
            }
            throw new IllegalArgumentException("a " + value.getClass().getName()
                    + " cannot be read as " + type.getName());
        }

        /**
         * {@code number} as an integer of the range given, a fraction cut
         * toward zero as JDBC's getLong cuts it. A number cut to the type's
         * bits is another number, with nothing to say so - 2,147,483,648
         * read as an int was -2,147,483,648 here, while the live row's driver
         * refused it: refused here too, the value left out of the message.
         */
        private static long fitting(Number number, long least, long most, int index, String what) {
            long value;
            if (number instanceof Long || number instanceof Integer || number instanceof Short
                    || number instanceof Byte) {
                value = number.longValue();
            } else {
                try {
                    value = decimal(number, index).setScale(0, java.math.RoundingMode.DOWN).longValueExact();
                } catch (ArithmeticException tooLarge) {
                    throw outOfRange(index, what);
                }
            }
            if (value < least || value > most) {
                throw outOfRange(index, what);
            }
            return value;
        }

        private static BigDecimal decimal(Number number, int index) {
            if (number instanceof BigDecimal decimal) {
                return decimal;
            }
            if (number instanceof Double || number instanceof Float) {
                double value = number.doubleValue();
                if (Double.isNaN(value) || Double.isInfinite(value)) {
                    throw outOfRange(index, "a decimal");
                }
                return BigDecimal.valueOf(value);
            }
            return new BigDecimal(number.toString());
        }

        private static io.r2dbc.spi.R2dbcNonTransientResourceException outOfRange(int index, String what) {
            return new io.r2dbc.spi.R2dbcNonTransientResourceException("column " + index
                    + " holds a number that does not fit " + what
                    + " - read it as a Long or a BigDecimal", "22003");
        }
    }
}
