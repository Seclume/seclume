package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URL;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.Date;
import java.sql.JDBCType;
import java.sql.NClob;
import java.sql.RowId;
import java.sql.SQLDataException;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLType;
import java.sql.SQLXML;
import java.sql.Time;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;

/**
 * The reading half of every seclume {@code CallableStatement}, held to its
 * contract method by method: a name is its position and nothing else - every
 * by-name method, found by reflection, ends in the by-index method of the
 * same name with the same arguments - a driver that does not resolve names
 * refuses all of them before anything is read or bound, and the getters the
 * older {@link OutParametersTest} does not reach give back what JDBC says
 * they give back.
 */
class OutParametersContractTest {

    /** One method the shared code called on the driver, with what it returned. */
    private record Call(Method method, Object[] arguments, Object result) {
    }

    /**
     * A driver: the values by position, the names it knows, and every call
     * that went through the proxy - the defaults included, since a default
     * calling another method of the interface goes through the proxy too.
     */
    private static final class Driver implements InvocationHandler {
        final Map<Integer, Object> values = new HashMap<>();
        final Map<String, Integer> names = new HashMap<>();
        final List<Call> calls = new ArrayList<>();
        boolean lastWasNull;

        OutParameters statement() {
            return (OutParameters) Proxy.newProxyInstance(OutParameters.class.getClassLoader(),
                    new Class<?>[] {OutParameters.class}, this);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] arguments) throws Throwable {
            Object[] given = arguments == null ? new Object[0] : arguments.clone();
            Object result;
            if (method.getName().equals("indexOf") && !names.isEmpty()) {
                Integer index = names.get((String) given[0]);
                if (index == null) {
                    throw new SQLException("no parameter " + given[0]);
                }
                result = index;
            } else if (method.isDefault()) {
                result = InvocationHandler.invokeDefault(proxy, method, arguments);
            } else {
                result = switch (method.getName()) {
                    case "outValue" -> {
                        Object value = values.get((Integer) given[0]);
                        lastWasNull = value == null;
                        yield value;
                    }
                    case "lastWasNull" -> lastWasNull;
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == given[0];
                    case "toString" -> "call";
                    // registerOut and the by-index setters: noted, nothing else.
                    default -> null;
                };
            }
            calls.add(new Call(method, given, result));
            return result;
        }
    }

    private static OutParameters holding(Object value) {
        Driver driver = new Driver();
        driver.values.put(1, value);
        return driver.statement();
    }

    /** An instance of a JDBC interface that is only ever passed along, never used. */
    private static <T> T opaque(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, arguments) -> switch (method.getName()) {
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == arguments[0];
                    case "toString" -> "a " + type.getSimpleName();
                    default -> throw new AssertionError("passed along, not used: " + method);
                }));
    }

    /** A Clob (or NClob) holding {@code text}, with the reader it hands out. */
    private static <T extends Clob> T clob(Class<T> type, String text, Reader reader) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, arguments) -> switch (method.getName()) {
                    case "length" -> (long) text.length();
                    case "getSubString" -> text.substring((int) (long) (Long) arguments[0] - 1,
                            (int) (long) (Long) arguments[0] - 1 + (Integer) arguments[1]);
                    case "getCharacterStream" -> reader;
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == arguments[0];
                    default -> throw new AssertionError("not a getter's business: " + method);
                }));
    }

    /** A value of each type a by-name method takes, other than the name. */
    private static Object sample(Class<?> type) throws Exception {
        if (type == int.class) {
            return 7;
        } else if (type == long.class) {
            return 7L;
        } else if (type == boolean.class) {
            return true;
        } else if (type == byte.class) {
            return (byte) 7;
        } else if (type == short.class) {
            return (short) 7;
        } else if (type == float.class) {
            return 7.5f;
        } else if (type == double.class) {
            return 7.25;
        } else if (type == String.class) {
            return "value";
        } else if (type == Object.class) {
            return new Object();
        } else if (type == BigDecimal.class) {
            return new BigDecimal("7.50");
        } else if (type == byte[].class) {
            return new byte[] {7};
        } else if (type == Date.class) {
            return Date.valueOf("2026-11-28");
        } else if (type == Time.class) {
            return Time.valueOf("12:34:56");
        } else if (type == Timestamp.class) {
            return Timestamp.valueOf("2026-11-28 12:34:56");
        } else if (type == Calendar.class) {
            return Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        } else if (type == URL.class) {
            return new java.net.URI("https://example.org/x").toURL();
        } else if (type == InputStream.class) {
            return new ByteArrayInputStream(new byte[] {7});
        } else if (type == Reader.class) {
            return new StringReader("value");
        } else if (type == SQLType.class) {
            return JDBCType.VARCHAR;
        } else if (type == Map.class) {
            return Map.of();
        } else if (type == Class.class) {
            return Long.class;
        } else if (type.isInterface()) {
            return opaque(type);
        }
        throw new AssertionError("no sample of a " + type);
    }

    /** What the driver holds at the parameter, so that a getter of this type can read it. */
    private static Object heldFor(Class<?> type) {
        if (type == byte[].class || type == Blob.class) {
            return new byte[] {1, 2};
        }
        if (type == Date.class || type == Time.class || type == Timestamp.class) {
            return Timestamp.valueOf("2026-11-28 12:34:56");
        }
        if (type == URL.class) {
            return "https://example.org/x";
        }
        if (type == String.class || type == Clob.class || type == NClob.class
                || type == Reader.class || type == SQLXML.class || type == RowId.class) {
            return "text";
        }
        return 42L;
    }

    /**
     * The by-name methods this interface writes out, but not the ones that
     * mean something else: registering ends in registerOut (see
     * {@link OutParametersTest}), and REF and ARRAY are refused whatever the
     * name.
     */
    private static List<Method> byName() {
        List<Method> methods = new ArrayList<>();
        for (Method method : OutParameters.class.getDeclaredMethods()) {
            Class<?>[] types = method.getParameterTypes();
            if (method.isDefault() && Modifier.isPublic(method.getModifiers())
                    && types.length > 0 && types[0] == String.class
                    && !method.getName().equals("indexOf")) {
                methods.add(method);
            }
        }
        return methods;
    }

    private static boolean refusedByName(Method method) {
        return method.getName().equals("getRef") || method.getName().equals("getArray");
    }

    /**
     * Every by-name method calls the by-index method of the same name with
     * the position the name stands for and every other argument as given -
     * and a getter hands back exactly what that one returned. Found by
     * reflection, so a by-name method added later is held to the same; the
     * one translation allowed is a {@code SQLType}, which goes on as its
     * number.
     */
    @Test
    void everyNameEndsInTheSameMethodAtItsPosition() throws Exception {
        int asked = 0;
        for (Method method : byName()) {
            if (refusedByName(method) || method.getName().equals("registerOutParameter")) {
                continue;
            }
            Class<?>[] types = method.getParameterTypes();
            Object[] arguments = new Object[types.length];
            arguments[0] = "p";
            for (int i = 1; i < types.length; i++) {
                arguments[i] = sample(types[i]);
            }
            Class<?>[] byIndexTypes = types.clone();
            byIndexTypes[0] = int.class;
            Object[] byIndexArguments = arguments.clone();
            byIndexArguments[0] = 3;
            if (types.length > 2 && types[2] == SQLType.class) {
                byIndexTypes[2] = int.class;
                byIndexArguments[2] = ParameterSetters.typeNumber((SQLType) arguments[2]);
            }
            Method expected = OutParameters.class.getMethod(method.getName(), byIndexTypes);

            Driver driver = new Driver();
            driver.names.put("p", 3);
            driver.values.put(3, heldFor(expected.getReturnType()));
            Object result;
            try {
                result = method.invoke(driver.statement(), arguments);
            } catch (InvocationTargetException e) {
                throw new AssertionError(method + " failed", e.getCause());
            }

            Call reached = driver.calls.stream()
                    .filter(call -> call.method().getName().equals(expected.getName())
                            && Arrays.equals(call.method().getParameterTypes(), byIndexTypes))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError(method + " did not reach " + expected
                            + " but " + driver.calls.stream().map(c -> c.method().getName()).toList()));
            assertArrayEquals(byIndexArguments, reached.arguments(), method.toString());
            if (method.getReturnType() != void.class) {
                assertEquals(reached.result(), result, method + " returned something else");
            }
            asked++;
        }
        assertTrue(asked > 70, "only " + asked + " methods by name");
    }

    /**
     * A driver that does not resolve names refuses every by-name method, with
     * the name in the message, before anything is read or bound: nothing
     * reaches a position. REF and ARRAY are refused for what they are.
     */
    @Test
    void withoutNamesEveryNameIsRefusedBeforeAnythingHappens() throws Exception {
        int asked = 0;
        for (Method method : byName()) {
            Class<?>[] types = method.getParameterTypes();
            Object[] arguments = new Object[types.length];
            arguments[0] = "total";
            for (int i = 1; i < types.length; i++) {
                arguments[i] = sample(types[i]);
            }
            Driver driver = new Driver();
            InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                    () -> method.invoke(driver.statement(), arguments), method.toString());
            SQLFeatureNotSupportedException refused = assertInstanceOf(
                    SQLFeatureNotSupportedException.class, thrown.getCause(), method.toString());
            String message = refused.getMessage();
            if (refusedByName(method)) {
                assertTrue(message.contains(method.getName().equals("getRef") ? "REF" : "ARRAY"),
                        message);
            } else {
                assertTrue(message.contains("\"total\""), method + ": " + message);
            }
            assertTrue(driver.calls.stream().noneMatch(call ->
                            call.method().getParameterCount() > 0
                                    && call.method().getParameterTypes()[0] == int.class),
                    method + " reached a position");
            asked++;
        }
        assertTrue(asked > 80, "only " + asked + " methods by name");
    }

    /**
     * A number past a long's range is refused with SQLSTATE 22003, never
     * handed back as its low 64 bits - which for 2^64 + 5 read as an int was
     * a quiet 5. The fraction of one that fits is cut off toward zero.
     */
    @Test
    void aNumberPastALongIsRefusedNotWrapped() throws Exception {
        BigInteger wraps = BigInteger.TWO.pow(64).add(BigInteger.valueOf(5));
        for (Object tooLarge : new Object[] {wraps, new BigDecimal(wraps), new BigDecimal("1e20"),
                "18446744073709551621", "-9223372036854775809", "9223372036854775808.5",
                "1e999999999"}) {
            SQLDataException refused = assertThrows(SQLDataException.class,
                    () -> holding(tooLarge).getLong(1), tooLarge.toString());
            assertEquals("22003", refused.getSQLState());
            assertTrue(refused.getMessage().contains("parameter 1"), refused.getMessage());
            assertFalse(refused.getMessage().contains("18446744073709551621"),
                    "the value is not in the message");
            assertThrows(SQLDataException.class, () -> holding(tooLarge).getInt(1));
        }
        assertEquals(Long.MAX_VALUE, holding(BigInteger.valueOf(Long.MAX_VALUE)).getLong(1));
        assertEquals(Long.MIN_VALUE, holding(new BigDecimal(Long.MIN_VALUE)).getLong(1));
        assertEquals(Long.MIN_VALUE, holding("-9223372036854775808.9").getLong(1));
        assertEquals(-7L, holding(new BigDecimal("-7.9")).getLong(1));
        assertEquals(-7, holding("-7.9").getInt(1));
        assertEquals(0L, holding("1e-999999999").getLong(1));
        assertEquals(5, holding(BigInteger.valueOf(5)).getInt(1));
    }

    /** Every kind of number a driver may hand back reads as the same whole number. */
    @Test
    void everyKindOfNumberReadsAsItsWholePart() throws Exception {
        for (Object seven : new Object[] {(byte) 7, (short) 7, 7, 7L, 7.9f, 7.9,
                new BigDecimal("7.9"), BigInteger.valueOf(7),
                new java.util.concurrent.atomic.AtomicLong(7)}) {
            assertEquals(7L, holding(seven).getLong(1), seven.getClass().getSimpleName());
            assertEquals(7, holding(seven).getInt(1), seven.getClass().getSimpleName());
        }
    }

    @Test
    void aUrlIsReadFromTextAndTextThatIsNoUrlIsRefused() throws Exception {
        assertEquals(new java.net.URI("https://example.org/x").toURL(),
                holding("https://example.org/x").getURL(1));
        assertNull(holding(null).getURL(1));
        for (String notAUrl : new String[] {"not a url", "relative/path", "nosuchscheme:x"}) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> holding(notAUrl).getURL(1), notAUrl);
            assertEquals("22018", refused.getSQLState());
            assertEquals("OUT parameter 1 is not a URL", refused.getMessage());
            assertTrue(refused.getCause() != null, "the cause is kept");
        }
    }

    /** A row address the driver made is handed back; text becomes one, in the form given. */
    @Test
    void aRowIdIsTheDriversOrOneMadeFromText() throws Exception {
        RowId given = opaque(RowId.class);
        assertSame(given, holding(given).getRowId(1));
        RowId fromText = holding("AAAR3sAAEAAAACXAAA").getRowId(1);
        assertEquals("AAAR3sAAEAAAACXAAA", fromText.toString());
        assertArrayEquals("AAAR3sAAEAAAACXAAA".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                fromText.getBytes());
        assertEquals(new OpaqueRowId("AAAR3sAAEAAAACXAAA"), fromText);
        assertNull(holding(null).getRowId(1));
    }

    @Test
    void xmlIsTheTextAsAnSqlXml() throws Exception {
        assertEquals("<a>1</a>", holding("<a>1</a>").getSQLXML(1).getString());
        assertNull(holding(null).getSQLXML(1));
    }

    /** A Clob's own reader is handed back; anything else is read as its text. */
    @Test
    void aCharacterStreamIsTheClobsOwnOrTheText() throws Exception {
        Reader own = new StringReader("from the clob");
        Clob clob = clob(Clob.class, "from the clob", own);
        assertSame(own, holding(clob).getCharacterStream(1));
        assertSame(own, holding(clob).getNCharacterStream(1));
        assertEquals("42", read(holding(42).getCharacterStream(1)));
        assertEquals("text", read(holding("text").getNCharacterStream(1)));
        assertNull(holding(null).getCharacterStream(1));
        assertNull(holding(null).getNCharacterStream(1));
    }

    /**
     * A LOB the driver made is handed back as it is; a Clob that is not an
     * NClob, asked for as either, is its text in an NClob - which is a Clob
     * too.
     */
    @Test
    void aLobTheDriverMadeIsHandedBackAndAClobBecomesAnNClob() throws Exception {
        Blob blob = opaque(Blob.class);
        assertSame(blob, holding(blob).getBlob(1));
        NClob nclob = clob(NClob.class, "n", null);
        assertSame(nclob, holding(nclob).getNClob(1));
        assertSame(nclob, holding(nclob).getClob(1));
        Clob clob = clob(Clob.class, "plain text", null);
        NClob copied = holding(clob).getNClob(1);
        assertEquals("plain text", copied.getSubString(1, 10));
        assertEquals(10, copied.length());
        assertEquals("plain text", holding(clob).getClob(1).getSubString(1, 10));
        assertNull(holding(null).getNClob(1));
        SQLException notBinary = assertThrows(SQLException.class, () -> holding("text").getBlob(1));
        assertTrue(notBinary.getMessage().contains("not binary"), notBinary.getMessage());
    }

    /** REF and ARRAY are refused - null would read as "the procedure returned nothing". */
    @Test
    void refAndArrayAreRefusedWithWhatToDoInstead() {
        OutParameters call = holding("x");
        SQLFeatureNotSupportedException ref = assertThrows(SQLFeatureNotSupportedException.class,
                () -> call.getRef(1));
        assertEquals("seclume does not hand REF out of a call - read it as a value of its own, "
                + "or select it back", ref.getMessage());
        SQLFeatureNotSupportedException array = assertThrows(
                SQLFeatureNotSupportedException.class, () -> call.getArray("p"));
        assertTrue(array.getMessage().contains("ARRAY"), array.getMessage());
    }

    /** The type map is not consulted: a value comes back as the driver made it. */
    @Test
    void aTypeMapLeavesTheValueAsItIs() throws Exception {
        Object value = new Object();
        assertSame(value, holding(value).getObject(1, Map.of("POINT", String.class)));
    }

    /** wasNull answers for the last value read, whichever getter read it. */
    @Test
    void wasNullFollowsTheLastRead() throws Exception {
        Driver driver = new Driver();
        driver.values.put(2, "https://example.org/x");
        OutParameters call = driver.statement();
        assertNull(call.getURL(1));
        assertTrue(call.wasNull());
        call.getURL(2);
        assertFalse(call.wasNull());
        assertNull(call.getSQLXML(1));
        assertTrue(call.wasNull());
    }

    private static String read(Reader reader) throws IOException {
        StringBuilder text = new StringBuilder();
        char[] buffer = new char[64];
        for (int n; (n = reader.read(buffer)) > 0; ) {
            text.append(buffer, 0, n);
        }
        return text.toString();
    }
}
