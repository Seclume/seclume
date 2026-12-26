package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLDataException;
import java.sql.Types;
import java.util.List;

import org.junit.jupiter.api.Test;

class NumericResultSetTest {
    @Test
    void checksTheWholePartBeforeNarrowingEvenAtExtremeScales() throws SQLException {
        List<Object[]> values = List.of(new Object[] {new BigInteger("18446744073709551621")},
                new Object[] {new BigDecimal("1E+2147483647")},
                new Object[] {new BigDecimal("1E-2147483647")},
                new Object[] {new BigDecimal("0E+2147483647")},
                new Object[] {new BigDecimal("9223372036854775807.9")},
                new Object[] {new BigDecimal("-9223372036854775808.9")});
        try (var rows = new ListResultSet(new String[] {"n"}, new int[] {Types.NUMERIC},
                new String[] {"numeric"}, values)) {
            for (int i = 0; i < 2; i++) {
                assertTrue(rows.next());
                assertEquals("22003", assertThrows(SQLDataException.class,
                        () -> rows.getLong(1)).getSQLState());
            }
            for (long expected : new long[] {0, 0, Long.MAX_VALUE, Long.MIN_VALUE}) {
                assertTrue(rows.next());
                assertEquals(expected, rows.getLong(1));
                assertFalse(rows.wasNull());
            }
        }
    }

    /** 2^63 is the first double past the range, and -2^63 the last one in it. */
    @Test
    void aRealIsReadAsALongOnlyWhereItFits() throws SQLException {
        List<Object[]> values = List.of(new Object[] {-0x1p63}, new Object[] {-0x1p63f},
                new Object[] {Math.nextDown(0x1p63)}, new Object[] {-1.9}, new Object[] {1.9f},
                new Object[] {0x1p63}, new Object[] {0x1p63f}, new Object[] {Math.nextDown(-0x1p63)},
                new Object[] {Double.NaN}, new Object[] {Float.NEGATIVE_INFINITY});
        try (var rows = new ListResultSet(new String[] {"n"}, new int[] {Types.DOUBLE},
                new String[] {"double"}, values)) {
            for (long expected : new long[] {Long.MIN_VALUE, Long.MIN_VALUE,
                    9223372036854774784L, -1, 1}) {
                assertTrue(rows.next());
                assertEquals(expected, rows.getLong(1));
            }
            while (rows.next()) {
                assertEquals("22003", assertThrows(SQLDataException.class,
                        () -> rows.getLong(1)).getSQLState());
            }
        }
    }

    @Test
    void truthAndNumbersConvertBothWays() throws SQLException {
        List<Object[]> values = List.of(new Object[] {true}, new Object[] {new BigDecimal("0.1")},
                new Object[] {0.5}, new Object[] {false}, new Object[] {new BigDecimal("0.0")},
                new Object[] {0.0});
        try (var rows = new ListResultSet(new String[] {"n"}, new int[] {Types.NUMERIC},
                new String[] {"numeric"}, values)) {
            for (int i = 0; i < 6; i++) {
                assertTrue(rows.next());
                assertEquals(i < 3, rows.getBoolean(1));
                assertEquals(i == 0 ? 1 : 0, rows.getLong(1));
            }
        }
    }

    @Test
    void failedStringAndObjectConversionsLeaveTheCursorUsable() throws Exception {
        try (NumericRows rows = new NumericRows()) {
            assertTrue(rows.next());
            assertEquals("22018", assertThrows(SQLDataException.class,
                    () -> rows.getString("number")).getSQLState());
            assertEquals("22018", assertThrows(SQLDataException.class,
                    () -> rows.getObject(1)).getSQLState());
            assertFalse(rows.wasNull());
            assertEquals("bad-number", rows.getString("source"));
            assertTrue(rows.next());
            assertEquals("1.5", rows.getString(1));
            assertEquals(1.5, rows.getObject(1));
            assertTrue(rows.next());
            assertNull(rows.getString(1));
            assertNull(rows.getObject(1));
            assertTrue(rows.wasNull());
        }
    }

    /** A number cut to the type's bits is another number: refused, with SQLSTATE 22003. */
    @Test
    void anIntegerThatDoesNotFitIsRefusedNotCut() throws Exception {
        List<Object[]> values = List.of(new Object[] {5_000_000_000L},
                new Object[] {(long) Integer.MAX_VALUE}, new Object[] {(long) Integer.MIN_VALUE},
                new Object[] {32768L}, new Object[] {255L}, new Object[] {256L},
                new Object[] {-129L}, new Object[] {null});
        try (ListResultSet rows = new ListResultSet(new String[] {"n"}, new int[] {Types.BIGINT},
                new String[] {"bigint"}, values)) {
            assertTrue(rows.next());
            SQLDataException tooLarge = assertThrows(SQLDataException.class, () -> rows.getInt(1));
            assertEquals("22003", tooLarge.getSQLState());
            assertFalse(tooLarge.getMessage().contains("5000000000"),
                    "the value is not in the message");
            assertThrows(SQLDataException.class, () -> rows.getInt("n"));
            assertThrows(SQLDataException.class, () -> rows.getShort(1));
            assertThrows(SQLDataException.class, () -> rows.getByte(1));
            assertThrows(SQLDataException.class, () -> rows.getObject(1, Integer.class));
            assertEquals(5_000_000_000L, rows.getLong(1), "and the row is still read");
            assertTrue(rows.next());
            assertEquals(Integer.MAX_VALUE, rows.getInt(1));
            assertTrue(rows.next());
            assertEquals(Integer.MIN_VALUE, rows.getInt(1));
            assertTrue(rows.next());
            assertEquals(32768, rows.getInt(1));
            assertThrows(SQLDataException.class, () -> rows.getShort(1));
            assertTrue(rows.next());
            assertEquals((short) 255, rows.getShort(1));
            // An unsigned TINYINT read as a byte keeps its bits, as it always did.
            assertEquals((byte) 0xff, rows.getByte(1));
            assertTrue(rows.next());
            assertThrows(SQLDataException.class, () -> rows.getByte(1));
            assertTrue(rows.next());
            assertThrows(SQLDataException.class, () -> rows.getByte(1));
            assertEquals((short) -129, rows.getShort(1));
            assertTrue(rows.next());
            assertEquals(0, rows.getInt(1));
            assertTrue(rows.wasNull());
        }
    }

    private static final class NumericRows extends ReadOnlyResultSet {
        private final String[] values = {"bad-number", "1.5", null};
        private String current;

        NumericRows() {
            super(null);
        }

        @Override protected int rowCount() { return values.length; }
        @Override protected int columnCount() { return 2; }
        @Override protected void moveTo(int row) { current = values[row]; }
        @Override protected boolean isNullAt(int column) { return current == null; }
        @Override protected String stringAt(int column) throws NumberFormatException {
            return column == 1 ? current : Double.toString(Double.parseDouble(current));
        }
        @Override protected long longAt(int column) throws NumberFormatException { return Long.parseLong(current); }
        @Override protected double doubleAt(int column) throws NumberFormatException { return Double.parseDouble(current); }
        @Override protected byte[] bytesAt(int column) { throw new UnsupportedOperationException(); }
        @Override protected boolean booleanAt(int column) { return Boolean.parseBoolean(current); }
        @Override protected Object objectAt(int column) throws NumberFormatException {
            return column == 1 ? current : Double.valueOf(current);
        }
        @Override protected int columnIndexOf(String label) {
            return switch (label) { case "number" -> 0; case "source" -> 1; default -> -1; };
        }
        @Override protected ResultSetMetaData metaData() throws SQLException {
            return new ListResultSet(new String[] {"number", "source"},
                    new int[] {Types.DOUBLE, Types.VARCHAR}, new String[] {"double", "text"},
                    List.of()).getMetaData();
        }
        @Override protected void release() { }
    }
}
