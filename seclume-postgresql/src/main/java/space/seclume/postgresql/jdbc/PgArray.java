package space.seclume.postgresql.jdbc;

import java.lang.reflect.Array;
import java.math.BigDecimal;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import space.seclume.internal.jdbc.ListResultSet;

/**
 * A PostgreSQL array column as a JDBC {@link java.sql.Array}.
 *
 * <p>The value arrives as the server's text form and is taken apart by
 * {@link PgArrayText}; this class turns the resulting strings into the Java
 * type the element oid calls for, and answers the four questions JDBC asks of
 * an array: what its elements are, what type they have, what that type is
 * called, and the same thing again as a result set.
 *
 * <p>Nothing is decoded until somebody asks. A row with an array column that
 * the application never reads costs one substring and no conversion at all,
 * which matters because arrays are usually the wide column in a row rather
 * than the one being filtered on.
 *
 * <p>Multi-dimensional arrays are returned as nested Java arrays, as JDBC
 * says. A jagged one cannot occur - PostgreSQL rejects it on the way in - so
 * the element type of the inner arrays is the same all the way down.
 *
 * <p>The {@code index}/{@code count} overloads count from <b>1</b>, which is
 * JDBC's rule and, as it happens, PostgreSQL's default lower bound as well. An
 * array declared with another lower bound loses it here; JDBC has nowhere to
 * put it.
 */
final class PgArray implements java.sql.Array {

    private final int elementOid;
    private final String text;
    private List<Object> parsed;
    private boolean freed;

    PgArray(int arrayOid, String text) {
        this.elementOid = PgOids.elementOf(arrayOid);
        this.text = text;
    }

    @Override
    public String getBaseTypeName() {
        return PgOids.typeName(elementOid);
    }

    @Override
    public int getBaseType() {
        return PgOids.sqlType(elementOid);
    }

    @Override
    public Object getArray() throws SQLException {
        List<Object> all = elements();
        return build(all, 0, all.size());
    }

    @Override
    public Object getArray(long index, int count) throws SQLException {
        List<Object> all = elements();
        int from = checkedStart(index, all.size());
        return build(all, from, endOfSlice(from, count, all.size()));
    }

    @Override
    public Object getArray(Map<String, Class<?>> map) throws SQLException {
        return withoutMap(map) ? getArray() : null;
    }

    @Override
    public Object getArray(long index, int count, Map<String, Class<?>> map) throws SQLException {
        return withoutMap(map) ? getArray(index, count) : null;
    }

    @Override
    public ResultSet getResultSet() throws SQLException {
        List<Object> all = elements();
        return resultSet(all, 0, all.size());
    }

    @Override
    public ResultSet getResultSet(long index, int count) throws SQLException {
        List<Object> all = elements();
        int from = checkedStart(index, all.size());
        return resultSet(all, from, endOfSlice(from, count, all.size()));
    }

    @Override
    public ResultSet getResultSet(Map<String, Class<?>> map) throws SQLException {
        return withoutMap(map) ? getResultSet() : null;
    }

    @Override
    public ResultSet getResultSet(long index, int count, Map<String, Class<?>> map)
            throws SQLException {
        return withoutMap(map) ? getResultSet(index, count) : null;
    }

    @Override
    public void free() {
        freed = true;
        parsed = null;
    }

    /** The literal the server sent - which is also what it would accept back. */
    @Override
    public String toString() {
        return text;
    }

    // ---- taking it apart --------------------------------------------------

    private List<Object> elements() throws SQLException {
        if (freed) {
            throw new SQLException("this Array has been freed");
        }
        if (parsed == null) {
            parsed = text.startsWith("{") || text.startsWith("[")
                    ? PgArrayText.parse(text, PgOids.arrayDelimiter(elementOid))
                    : text.isBlank() ? List.of()           // an oidvector: 1 2 3
                    : List.of((Object[]) text.strip().split(" +"));
        }
        return parsed;
    }

    /**
     * Builds the Java array for a slice of one level.
     *
     * <p>The component type comes from the element oid rather than from the
     * values, so an array whose elements are all null still comes back as
     * {@code Integer[]} and not as {@code Object[]}. An ORM reads the
     * component type; getting it from the data would make the answer depend on
     * the row.
     */
    private Object build(List<Object> level, int from, int to) throws SQLException {
        boolean nested = false;
        for (int i = from; i < to; i++) {
            if (level.get(i) instanceof List) {
                nested = true;
                break;
            }
        }
        if (nested) {
            // Integer[][] and not Object[]: whoever casts gets what the element type says.
            Object out = null;
            for (int i = from; i < to; i++) {
                @SuppressWarnings("unchecked")
                List<Object> inner = (List<Object>) level.get(i);
                Object built = build(inner, 0, inner.size());
                if (out == null) {
                    out = Array.newInstance(built.getClass(), to - from);
                }
                Array.set(out, i - from, built);
            }
            return out;
        }
        Object out = Array.newInstance(componentType(), to - from);
        for (int i = from; i < to; i++) {
            Array.set(out, i - from, convert((String) level.get(i)));
        }
        return out;
    }

    private ResultSet resultSet(List<Object> level, int from, int to) throws SQLException {
        List<Object[]> rows = new ArrayList<>(to - from);
        Class<?> valueClass = componentType();
        for (int i = from; i < to; i++) {
            Object value;
            if (level.get(i) instanceof List<?> inner) {
                @SuppressWarnings("unchecked")
                List<Object> nested = (List<Object>) inner;
                value = build(nested, 0, nested.size());
                valueClass = value.getClass();
            } else {
                String text = (String) level.get(i);
                value = convert(text);
                if (value instanceof java.util.Date decoded) {
                    value = new ListResultSet.TemporalValue(decoded, text);
                }
            }
            rows.add(new Object[] {(long) (i + 1), value});
        }
        return new ListResultSet(
                new String[] {"INDEX", "VALUE"},
                new int[] {Types.BIGINT, getBaseType()},
                new String[] {"int8", getBaseTypeName()},
                rows, new Class<?>[] {Long.class, valueClass});
    }

    private Class<?> componentType() {
        return switch (elementOid) {
            case PgOids.BOOL -> Boolean.class;
            case PgOids.INT2 -> Short.class;
            case PgOids.INT4 -> Integer.class;
            case PgOids.INT8, PgOids.OID -> Long.class;           // an oid has 32 bits, unsigned
            case PgOids.FLOAT4 -> Float.class;
            case PgOids.FLOAT8 -> Double.class;
            case PgOids.NUMERIC -> BigDecimal.class;
            case PgOids.BYTEA -> byte[].class;
            case PgOids.DATE -> Date.class;
            case PgOids.TIME, PgOids.TIMETZ -> Time.class;
            case PgOids.TIMESTAMP, PgOids.TIMESTAMPTZ -> Timestamp.class;
            case PgOids.UUID -> UUID.class;
            default -> String.class;
        };
    }

    /**
     * A date or a time as a column of its type holds it: {@code infinity}, a year before 1 or
     * after 9999 and 24:00 are read there, and were refused here.
     */
    private ResultSet asColumn(String value) throws SQLException {
        ResultSet column = new ListResultSet(new String[] {"VALUE"}, new int[] {getBaseType()},
                new String[] {getBaseTypeName()}, List.<Object[]>of(new Object[] {value}));
        column.next();
        return column;
    }

    /** One element, from its text form to the Java type. */
    private Object convert(String value) throws SQLException {
        if (value == null) {
            return null;
        }
        try {
            return switch (elementOid) {
                case PgOids.BOOL -> value.equals("t") || value.equals("true") || value.equals("1");
                case PgOids.INT2 -> Short.valueOf(value);
                case PgOids.INT4 -> Integer.valueOf(value);
                case PgOids.INT8, PgOids.OID -> Long.valueOf(value);
                case PgOids.FLOAT4 -> Float.valueOf(value);
                case PgOids.FLOAT8 -> Double.valueOf(value);
                case PgOids.NUMERIC -> new BigDecimal(value);
                case PgOids.BYTEA -> bytes(value);
                case PgOids.DATE -> asColumn(value).getDate(1);
                case PgOids.TIME, PgOids.TIMETZ -> asColumn(value).getTime(1);
                case PgOids.TIMESTAMP, PgOids.TIMESTAMPTZ -> asColumn(value).getTimestamp(1);
                case PgOids.UUID -> UUID.fromString(value);
                default -> value;
            };
        } catch (RuntimeException | SQLException notThatType) {
            // Without the value: it may be anything, and messages are logged.
            throw new SQLException("an array element is not a " + getBaseTypeName(),
                    "22018", notThatType);
        }
    }

    /** {@code bytea} inside an array, in the same two texts as outside one. */
    private static byte[] bytes(String value) {
        java.lang.foreign.MemorySegment text = java.lang.foreign.MemorySegment.ofArray(
                value.getBytes(java.nio.charset.StandardCharsets.UTF_8)); // seclume-allow: user payload, not a secret
        int length = (int) text.byteSize();
        return value.startsWith("\\x") ? ByteaText.hex(text, 2, length - 2)
                : ByteaText.escaped(text, 0, length);
    }

    private static int endOfSlice(int from, int count, int size) {
        return from + Math.clamp(count, 0, size - from);
    }

    private static int checkedStart(long index, int size) throws SQLException {
        if (index < 1 || index > size + 1L) {
            throw new SQLException("array index " + index + " is outside 1.." + size, "2202E");
        }
        return (int) index - 1;
    }

    /**
     * A type map would let a caller say which Java class a SQL type becomes.
     * Nothing here honours one, so being handed a non-empty map is refused
     * rather than silently ignored - ignoring it would return the wrong
     * classes and look like it had worked.
     */
    private boolean withoutMap(Map<String, Class<?>> map) throws SQLException {
        if (map != null && !map.isEmpty()) {
            throw new SQLFeatureNotSupportedException(
                    "seclume does not apply a type map to array elements");
        }
        return true;
    }

}
