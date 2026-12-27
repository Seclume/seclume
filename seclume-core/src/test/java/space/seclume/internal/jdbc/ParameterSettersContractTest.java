package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.JDBCType;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLType;
import java.sql.Time;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;

/**
 * The setters every seclume {@code PreparedStatement} shares, held to what
 * each one hands the driver: the value as given, the value shifted into a
 * calendar's zone, a stream's contents, or an honest refusal - and for every
 * setter of a value, a {@code null} bound as SQL NULL.
 */
class ParameterSettersContractTest {

    /** The setters, with setParameter noting what it was given. */
    private static final class Bound implements InvocationHandler {
        final Map<Integer, Object> values = new HashMap<>();
        final List<Integer> order = new ArrayList<>();

        @Override
        public Object invoke(Object proxy, Method method, Object[] arguments) throws Throwable {
            if (method.getName().equals("setParameter")) {
                values.put((Integer) arguments[0], arguments[1]);
                order.add((Integer) arguments[0]);
                return null;
            }
            if (method.isDefault()) {
                return InvocationHandler.invokeDefault(proxy, method, arguments);
            }
            return switch (method.getName()) {
                case "hashCode" -> 1;
                case "equals" -> proxy == arguments[0];
                case "toString" -> "setters";
                default -> throw new AssertionError("not a setter's business: " + method);
            };
        }
    }

    private static final Bound BOUND = new Bound();

    private static ParameterSetters setters(Bound bound) {
        return (ParameterSetters) Proxy.newProxyInstance(ParameterSetters.class.getClassLoader(),
                new Class<?>[] {ParameterSetters.class}, bound);
    }

    /** Bound with a type or a scale, a text of ten characters was a hundred million digits. */
    @Test
    void aDecimalWithAHugeExponentIsRefusedAsItIsBound() {
        ParameterSetters set = setters(new Bound());
        for (Object huge : new Object[] {"1e999999999", "1e-999999999",
                new BigDecimal("-1e999999999")}) {
            for (org.junit.jupiter.api.function.Executable bind
                    : new org.junit.jupiter.api.function.Executable[] {
                        () -> set.setObject(1, huge, java.sql.Types.NUMERIC),
                        () -> set.setObject(1, huge, java.sql.Types.DECIMAL, 2)}) {
                assertEquals("22003", org.junit.jupiter.api.Assertions.assertThrows(
                        SQLException.class, bind).getSQLState(), String.valueOf(huge));
            }
        }
        assertEquals("22003", org.junit.jupiter.api.Assertions.assertThrows(SQLException.class,
                () -> ParameterSetters.scaled(new BigDecimal("1e-999999999"),
                        java.sql.Types.NUMERIC, 2)).getSQLState());
    }

    /** JDBC's scale of a decimal: its digits after the point, half of one rounded up. */
    @Test
    void theScaleOfADecimalIsKept() throws SQLException {
        BigDecimal number = new BigDecimal("1.2350");
        assertEquals(new BigDecimal("1.24"),
                ParameterSetters.scaled(number, java.sql.Types.NUMERIC, 2));
        assertEquals(new BigDecimal("1"),
                ParameterSetters.scaled(number, java.sql.Types.DECIMAL, 0));
        // Nothing else has one: a string's is a length, and a double stays what it is.
        assertEquals(number, ParameterSetters.scaled(number, java.sql.Types.VARCHAR, 2));
        assertEquals("abc", ParameterSetters.scaled("abc", java.sql.Types.NUMERIC, 1));
        assertEquals(number, ParameterSetters.scaled(number, java.sql.Types.NUMERIC, -1));
    }

    @Test
    void convertToDecimalBeforeRounding() throws SQLException {
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        set.setObject(1, " 1.235 ", JDBCType.DECIMAL, 2);
        set.setObject(2, "-1.235", java.sql.Types.NUMERIC, 2);
        set.setObject(3, 1.235d, JDBCType.NUMERIC, 2);
        set.setObject(4, "1.235", JDBCType.VARCHAR, 2);
        set.setObject(5, "1.235", JDBCType.DECIMAL);
        assertEquals(new BigDecimal("1.24"), bound.values.get(1));
        assertEquals(new BigDecimal("-1.24"), bound.values.get(2));
        assertEquals(new BigDecimal("1.24"), bound.values.get(3));
        assertEquals("1.235", bound.values.get(4));
        assertEquals(new BigDecimal("1.235"), bound.values.get(5));
        SQLException error = assertThrows(SQLException.class,
                () -> set.setObject(6, "invalid", JDBCType.NUMERIC, 2));
        assertEquals("22018", error.getSQLState());
        assertEquals(5, bound.order.size());
    }

    @Test
    void valuesAreBoundAsGiven() throws SQLException {
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        BigDecimal decimal = new BigDecimal("12.50");
        Timestamp when = Timestamp.valueOf("2026-11-28 12:34:56.789");
        Object any = new Object();
        set.setBoolean(1, true);
        set.setByte(2, (byte) 7);
        set.setShort(3, (short) 300);
        set.setInt(4, 70_000);
        set.setLong(5, 1L << 40);
        set.setFloat(6, 1.5f);
        set.setDouble(7, 2.25);
        set.setBigDecimal(8, decimal);
        set.setString(9, "text");
        set.setNString(10, "n-text");
        set.setBytes(11, new byte[] {1, 2});
        set.setDate(12, Date.valueOf("2026-11-28"));
        set.setTime(13, Time.valueOf("12:34:56"));
        set.setTimestamp(14, when);
        set.setObject(15, any);
        set.setObject(16, any, java.sql.Types.OTHER);
        set.setObject(17, any, java.sql.Types.NUMERIC, 2);
        assertEquals(true, bound.values.get(1));
        // A byte goes as a short: SQL Server's tinyint has no sign, and -1 as
        // a byte would not fit it, where as a smallint it does.
        assertEquals((short) 7, bound.values.get(2));
        assertEquals((short) 300, bound.values.get(3));
        assertEquals(70_000, bound.values.get(4));
        assertEquals(1L << 40, bound.values.get(5));
        assertEquals(1.5f, bound.values.get(6));
        assertEquals(2.25, bound.values.get(7));
        assertSame(decimal, bound.values.get(8));
        assertEquals("text", bound.values.get(9));
        assertEquals("n-text", bound.values.get(10));
        assertArrayEquals(new byte[] {1, 2}, (byte[]) bound.values.get(11));
        assertEquals(Date.valueOf("2026-11-28"), bound.values.get(12));
        assertEquals(Time.valueOf("12:34:56"), bound.values.get(13));
        assertSame(when, bound.values.get(14));
        assertSame(any, bound.values.get(15));
        assertSame(any, bound.values.get(16));
        assertSame(any, bound.values.get(17));
        assertEquals(17, bound.values.size());
    }

    /**
     * Every setter of a value binds SQL NULL for a null one - found by
     * reflection, so that one added later is held to the same. Only the
     * deprecated setUnicodeStream refuses whatever it is given.
     */
    @Test
    void everySetterBindsNullForNull() throws Exception {
        int asked = 0;
        for (Method method : ParameterSetters.class.getMethods()) {
            Class<?>[] types = method.getParameterTypes();
            if (!method.getName().startsWith("set") || method.getName().equals("setParameter")
                    || types.length < 2 || types[0] != int.class || types[1].isPrimitive()) {
                continue;
            }
            Bound bound = new Bound();
            Object[] arguments = new Object[types.length];
            arguments[0] = 3;
            for (int i = 2; i < types.length; i++) {
                arguments[i] = types[i] == int.class ? (Object) 4 : types[i] == long.class ? (Object) 4L
                        : types[i] == String.class ? "type" : types[i] == SQLType.class
                        ? JDBCType.VARCHAR : null;
            }
            try {
                method.invoke(setters(bound), arguments);
            } catch (InvocationTargetException e) {
                if (method.getName().equals("setUnicodeStream")) {
                    assertInstanceOf(SQLFeatureNotSupportedException.class, e.getCause());
                    continue;
                }
                throw new AssertionError(method + " refused a null", e.getCause());
            }
            assertTrue(bound.values.containsKey(3), method + " bound nothing");
            assertNull(bound.values.get(3), method + " bound something for null");
            asked++;
        }
        assertTrue(asked > 30, "only " + asked + " setters of a value");
    }

    @Test
    void setNullBindsNull() throws SQLException {
        Bound bound = new Bound();
        setters(bound).setNull(1, java.sql.Types.INTEGER);
        setters(bound).setNull(2, java.sql.Types.STRUCT, "point");
        assertTrue(bound.values.containsKey(1) && bound.values.get(1) == null);
        assertTrue(bound.values.containsKey(2) && bound.values.get(2) == null);
    }

    /**
     * A calendar in another zone shifts the value into that zone's wall clock
     * - how Hibernate writes an Instant; the JVM's own zone, or none, leaves
     * it as it is.
     */
    @Test
    void aCalendarInAnotherZoneShiftsTheValue() throws SQLException {
        TimeZone other = TimeZone.getTimeZone(
                TimeZone.getDefault().getID().equals("Pacific/Kiritimati") ? "UTC" : "Pacific/Kiritimati");
        Calendar calendar = Calendar.getInstance(other);
        Timestamp when = Timestamp.valueOf("2026-11-28 23:30:00");
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        set.setTimestamp(1, when, calendar);
        set.setDate(2, new Date(when.getTime()), calendar);
        set.setTime(3, new Time(when.getTime()), calendar);
        java.time.ZonedDateTime there = when.toInstant().atZone(other.toZoneId());
        assertEquals(there.toOffsetDateTime(), bound.values.get(1));
        assertEquals(there.toLocalDate(), bound.values.get(2));
        assertEquals(there.toLocalTime(), bound.values.get(3));

        Calendar here = Calendar.getInstance();
        set.setTimestamp(4, when, here);
        set.setTimestamp(5, when, null);
        set.setDate(6, null, calendar);
        set.setTime(7, new Time(when.getTime()), here);
        set.setDate(8, new Date(when.getTime()), null);
        assertSame(when, bound.values.get(4));
        assertSame(when, bound.values.get(5));
        assertNull(bound.values.get(6));
        assertInstanceOf(Time.class, bound.values.get(7));
        assertInstanceOf(Date.class, bound.values.get(8));
    }

    /** setObject with a JDBCType is setObject with its number; another vendor's type is refused. */
    @Test
    void aJdbcTypeIsItsNumberAndAVendorsTypeIsRefused() throws SQLException {
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        set.setObject(1, 5, JDBCType.INTEGER);
        set.setObject(2, new BigDecimal("1.5"), JDBCType.DECIMAL, 1);
        assertEquals(5, bound.values.get(1));
        assertEquals(new BigDecimal("1.5"), bound.values.get(2));
        assertEquals(java.sql.Types.INTEGER, ParameterSetters.typeNumber(JDBCType.INTEGER));
        SQLType vendor = new SQLType() {
            @Override
            public String getName() {
                return "VECTOR";
            }

            @Override
            public String getVendor() {
                return "com.example";
            }

            @Override
            public Integer getVendorTypeNumber() {
                return 1234;
            }
        };
        assertThrows(SQLFeatureNotSupportedException.class, () -> set.setObject(3, 1, vendor));
        assertThrows(SQLFeatureNotSupportedException.class, () -> set.setObject(3, 1, vendor, 0));
        assertThrows(SQLFeatureNotSupportedException.class, () -> ParameterSetters.typeNumber(null));
        assertTrue(!bound.values.containsKey(3), "a refused type bound a value");
    }

    /** A stream is read to its end and bound as its contents; a given length is held to. */
    @Test
    void aStreamIsBoundAsItsContents() throws SQLException {
        byte[] bytes = "binary".getBytes(StandardCharsets.US_ASCII);
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        set.setBinaryStream(1, new ByteArrayInputStream(bytes));
        set.setBinaryStream(2, new ByteArrayInputStream(bytes), bytes.length);
        set.setBinaryStream(3, new ByteArrayInputStream(bytes), (long) bytes.length);
        set.setBlob(4, new ByteArrayInputStream(bytes));
        set.setBlob(5, new ByteArrayInputStream(bytes), bytes.length);
        set.setAsciiStream(6, new ByteArrayInputStream(bytes));
        set.setAsciiStream(7, new ByteArrayInputStream(bytes), bytes.length);
        set.setCharacterStream(8, new StringReader("text"));
        set.setCharacterStream(9, new StringReader("text"), 4);
        set.setNCharacterStream(10, new StringReader("text"));
        set.setNCharacterStream(11, new StringReader("text"), 4L);
        set.setClob(12, new StringReader("text"));
        set.setClob(13, new StringReader("text"), 4L);
        set.setNClob(14, new StringReader("text"));
        set.setNClob(15, new StringReader("text"), 4L);
        for (int i = 1; i <= 5; i++) {
            assertArrayEquals(bytes, (byte[]) bound.values.get(i), "parameter " + i);
        }
        assertEquals("binary", bound.values.get(6));
        assertEquals("binary", bound.values.get(7));
        for (int i = 8; i <= 15; i++) {
            assertEquals("text", bound.values.get(i), "parameter " + i);
        }
        InputStream shorter = new ByteArrayInputStream(bytes);
        assertThrows(SQLException.class, () -> set.setBinaryStream(16, shorter, bytes.length + 1L),
                "a stream that ended before its length was bound");
        Reader shorterText = new StringReader("te");
        assertThrows(SQLException.class, () -> set.setCharacterStream(17, shorterText, 4L));
    }

    /** A Blob or Clob is bound as what it holds. */
    @Test
    void aBlobOrClobIsBoundAsWhatItHolds() throws SQLException {
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        set.setBlob(1, lob(java.sql.Blob.class, new byte[] {9, 8, 7}, null));
        set.setClob(2, lob(java.sql.Clob.class, null, "clob"));
        set.setNClob(3, lob(java.sql.NClob.class, null, "nclob"));
        assertArrayEquals(new byte[] {9, 8, 7}, (byte[]) bound.values.get(1));
        assertEquals("clob", bound.values.get(2));
        assertEquals("nclob", bound.values.get(3));
    }

    /** A Blob, Clob or NClob holding {@code bytes} or {@code text}. */
    private static <T> T lob(Class<T> type, byte[] bytes, String text) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, arguments) -> switch (method.getName()) {
                    case "length" -> (long) (bytes != null ? bytes.length : text.length());
                    case "getBinaryStream" -> new ByteArrayInputStream(bytes);
                    case "getCharacterStream" -> new StringReader(text);
                    default -> null;
                }));
    }

    /** XML and a URL go as their text; REF, ARRAY and ROWID values are refused. */
    @Test
    void xmlAndUrlsAreTextAndTheRestIsRefused() throws Exception {
        Bound bound = new Bound();
        ParameterSetters set = setters(bound);
        java.sql.SQLXML xml = (java.sql.SQLXML) Proxy.newProxyInstance(
                java.sql.SQLXML.class.getClassLoader(), new Class<?>[] {java.sql.SQLXML.class},
                (proxy, method, arguments) -> method.getName().equals("getString") ? "<a/>" : null);
        set.setSQLXML(1, xml);
        set.setURL(2, new java.net.URI("https://example.org/x").toURL());
        assertEquals("<a/>", bound.values.get(1));
        assertEquals("https://example.org/x", bound.values.get(2));

        Object something = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {java.sql.Ref.class, java.sql.Array.class, java.sql.RowId.class},
                (proxy, method, arguments) -> null);
        SQLFeatureNotSupportedException ref = assertThrows(SQLFeatureNotSupportedException.class,
                () -> set.setRef(3, (java.sql.Ref) something));
        assertTrue(ref.getMessage().contains("REF"), ref.getMessage());
        SQLFeatureNotSupportedException array = assertThrows(SQLFeatureNotSupportedException.class,
                () -> set.setArray(3, (java.sql.Array) something));
        assertTrue(array.getMessage().contains("ARRAY"), array.getMessage());
        SQLFeatureNotSupportedException rowId = assertThrows(SQLFeatureNotSupportedException.class,
                () -> set.setRowId(3, (java.sql.RowId) something));
        assertTrue(rowId.getMessage().contains("ROWID"), rowId.getMessage());
        assertTrue(!bound.values.containsKey(3), "a refused value was bound");
    }
}
