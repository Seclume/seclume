package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.Reader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * The part of {@code ResultSet} every driver of seclume shares, held to its
 * contract method by method: a result set that is read-only says so for every
 * way of writing JDBC has, a forward-only one refuses every move but
 * {@code next()}, a scrollable one moves where JDBC says, a column read by
 * its label answers what it answers by its index, and a closed one answers
 * nothing.
 *
 * <p>Found by reflection rather than listed, so that a method added to the
 * class - or to {@code ResultSet} in a later JDK - is held to the same.
 */
class ReadOnlyResultSetContractTest {

    /** Rows of one column {@code n}: 1, 2, 3 ..., each as every type the class asks for. */
    private static final class Rows extends ReadOnlyResultSet {

        private final int count;
        private int current = -1;

        Rows(Statement statement, int count) {
            super(statement);
            this.count = count;
        }

        @Override
        protected int rowCount() {
            return count;
        }

        @Override
        protected int columnCount() {
            return 1;
        }

        @Override
        protected void moveTo(int row) {
            current = row;
        }

        @Override
        protected boolean isNullAt(int column) {
            return false;
        }

        @Override
        protected String stringAt(int column) {
            return String.valueOf(current + 1);
        }

        @Override
        protected long longAt(int column) {
            return current + 1;
        }

        @Override
        protected double doubleAt(int column) {
            return current + 1;
        }

        @Override
        protected byte[] bytesAt(int column) {
            return new byte[] {(byte) (current + 1)};
        }

        @Override
        protected boolean booleanAt(int column) {
            return true;
        }

        @Override
        protected Object objectAt(int column) {
            return (long) (current + 1);
        }

        @Override
        protected int columnIndexOf(String label) {
            return "n".equalsIgnoreCase(label) ? 0 : -1;
        }

        @Override
        protected java.sql.ResultSetMetaData metaData() {
            return null;
        }

        @Override
        protected void release() {
        }
    }

    /** A statement that asked for {@code type}. */
    private static Statement asking(int type) {
        return (Statement) Proxy.newProxyInstance(Statement.class.getClassLoader(),
                new Class<?>[] {Statement.class}, (proxy, method, arguments) -> switch (method.getName()) {
                    case "getResultSetType" -> type;
                    case "getMaxFieldSize" -> 0;
                    case "isClosed", "isCloseOnCompletion" -> false;
                    case "hashCode" -> 1;
                    case "equals" -> proxy == arguments[0];
                    case "toString" -> "statement";
                    default -> null;
                });
    }

    private static final Set<String> WRITING = Set.of("insertRow", "updateRow", "deleteRow",
            "refreshRow", "cancelRowUpdates", "moveToInsertRow", "moveToCurrentRow",
            "rowUpdated", "rowInserted", "rowDeleted");

    /** Arguments of the right types: zero, false, null - and the label for a String. */
    private static Object[] arguments(Method method) {
        Class<?>[] types = method.getParameterTypes();
        Object[] values = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            Class<?> type = types[i];
            values[i] = type == int.class ? (Object) 1
                    : type == long.class ? (Object) 1L
                    : type == short.class ? (Object) (short) 1
                    : type == byte.class ? (Object) (byte) 1
                    : type == float.class ? (Object) 1f
                    : type == double.class ? (Object) 1d
                    : type == boolean.class ? (Object) false
                    : type == String.class ? "n"
                    : type == Class.class ? String.class
                    : type == Map.class ? Map.of()
                    : null;
        }
        return values;
    }

    private static Throwable thrownBy(Method method, Object target, Object... values) {
        try {
            method.invoke(target, values);
            return null;
        } catch (InvocationTargetException e) {
            return e.getCause();
        } catch (IllegalAccessException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void everyWayOfWritingIsRefusedAsReadOnly() throws SQLException {
        try (Rows rows = new Rows(null, 2)) {
            assertTrue(rows.next());
            List<String> asked = new ArrayList<>();
            for (Method method : ResultSet.class.getMethods()) {
                if (!method.getName().startsWith("update") && !WRITING.contains(method.getName())) {
                    continue;
                }
                Throwable thrown = thrownBy(method, rows, arguments(method));
                assertInstanceOf(SQLFeatureNotSupportedException.class, thrown,
                        method + " did not refuse");
                assertTrue(thrown.getMessage().contains("read-only"), method + ": " + thrown.getMessage());
                asked.add(method.getName());
            }
            assertTrue(asked.size() > 80, "ResultSet has more ways of writing than " + asked.size());
            assertTrue(rows.next(), "a refused update moved the cursor");
            assertEquals("2", rows.getString(1));
        }
    }

    @Test
    void aForwardOnlyResultRefusesEveryMoveButNext() throws SQLException {
        for (Statement statement : Arrays.asList(null, asking(ResultSet.TYPE_FORWARD_ONLY))) {
            Rows rows = new Rows(statement, 3);
            assertTrue(rows.next());
            List<ThrowingMove> moves = List.of(rows::previous, rows::first, rows::last,
                    () -> rows.absolute(1), () -> rows.relative(1),
                    () -> { rows.beforeFirst(); return true; },
                    () -> { rows.afterLast(); return true; });
            for (ThrowingMove move : moves) {
                SQLFeatureNotSupportedException refused =
                        assertThrows(SQLFeatureNotSupportedException.class, move::move);
                assertTrue(refused.getMessage().contains("forward-only"), refused.getMessage());
            }
            assertEquals("1", rows.getString(1), "a refused move moved the cursor");
            assertTrue(rows.next());
            assertEquals("2", rows.getString(1));
        }
    }

    private interface ThrowingMove {
        boolean move() throws SQLException;
    }

    @Test
    void aScrollableResultMovesWhereJdbcSays() throws SQLException {
        try (Rows rows = new Rows(asking(ResultSet.TYPE_SCROLL_INSENSITIVE), 3)) {
            assertTrue(rows.last());
            assertEquals("3", rows.getString(1));
            assertTrue(rows.first());
            assertEquals("1", rows.getString(1));
            assertFalse(rows.previous(), "before the first row there is no row");
            assertTrue(rows.isBeforeFirst());
            assertTrue(rows.absolute(-1), "minus one is the last row");
            assertEquals("3", rows.getString(1));
            assertTrue(rows.absolute(2));
            assertEquals("2", rows.getString(1));
            assertTrue(rows.relative(-1));
            assertEquals("1", rows.getString(1));
            assertFalse(rows.relative(10), "past the end");
            assertTrue(rows.isAfterLast());
            assertTrue(rows.previous(), "back from after the last row is the last row");
            assertEquals("3", rows.getString(1));
            assertFalse(rows.relative(-10), "past the start");
            assertTrue(rows.isBeforeFirst());
            assertFalse(rows.absolute(0), "zero is before the first row");
            assertTrue(rows.isBeforeFirst());
            rows.afterLast();
            assertTrue(rows.isAfterLast());
            rows.beforeFirst();
            assertTrue(rows.next());
            assertEquals("1", rows.getString(1));
            assertFalse(rows.absolute(4), "past the last row");
            assertTrue(rows.isAfterLast());
        }
    }

    /**
     * Every getter by label answers what it answers by index - the same value,
     * or the same kind of refusal - and an unknown label is an SQLException.
     */
    @Test
    void aColumnByItsLabelIsTheColumnByItsIndex() throws Exception {
        try (Rows rows = new Rows(null, 1)) {
            assertTrue(rows.next());
            int compared = 0;
            for (Method byLabel : ResultSet.class.getMethods()) {
                Class<?>[] types = byLabel.getParameterTypes();
                if (!byLabel.getName().startsWith("get") || types.length == 0 || types[0] != String.class
                        || Modifier.isStatic(byLabel.getModifiers())) {
                    continue;
                }
                Class<?>[] indexed = types.clone();
                indexed[0] = int.class;
                Method byIndex;
                try {
                    byIndex = ResultSet.class.getMethod(byLabel.getName(), indexed);
                } catch (NoSuchMethodException none) {
                    continue;
                }
                Object[] labelArguments = arguments(byLabel);
                Object[] indexArguments = arguments(byIndex);
                Object fromLabel = valueOrThrown(byLabel, rows, labelArguments);
                Object fromIndex = valueOrThrown(byIndex, rows, indexArguments);
                assertSameAnswer(byLabel.getName(), fromIndex, fromLabel);

                labelArguments[0] = "no such column";
                Object unknown = valueOrThrown(byLabel, rows, labelArguments);
                assertInstanceOf(SQLException.class, unknown, byLabel + " with an unknown label");
                compared++;
            }
            assertTrue(compared > 30, "only " + compared + " getters by label");
        }
    }

    private static Object valueOrThrown(Method method, Object target, Object[] values)
            throws IllegalAccessException {
        try {
            return method.invoke(target, values);
        } catch (InvocationTargetException e) {
            return e.getCause();
        }
    }

    private static void assertSameAnswer(String name, Object expected, Object actual) {
        if (expected instanceof Throwable thrown) {
            assertInstanceOf(thrown.getClass(), actual, name + " by label");
        } else if (expected instanceof byte[] bytes) {
            assertArrayEquals(bytes, (byte[]) actual, name);
        } else if (expected instanceof InputStream || expected instanceof Reader
                || expected instanceof java.sql.Clob || expected instanceof java.sql.Blob) {
            assertEquals(expected.getClass(), actual == null ? null : actual.getClass(), name);
        } else {
            assertTrue(Objects.equals(expected, actual), name + ": " + expected + " by index, "
                    + actual + " by label");
        }
    }

    @Test
    void aClosedResultAnswersNothing() throws SQLException {
        Rows rows = new Rows(null, 2);
        assertTrue(rows.next());
        rows.close();
        assertTrue(rows.isClosed());
        rows.close();                                       // twice is no error
        assertThrows(SQLException.class, rows::next);
        assertThrows(SQLException.class, () -> rows.getString(1));
        assertThrows(SQLException.class, () -> rows.getLong("n"));
        assertThrows(SQLException.class, rows::wasNull);
    }
}
