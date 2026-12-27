package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.SQLDataException;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The array literal, taken apart without a server.
 *
 * <p>These are the cases where a {@code split(",")} gives a wrong answer
 * rather than an error, which is the dangerous kind: the value comes back, it
 * looks plausible, and it is not what is in the database.
 */
class PgArrayTextTest {

    private static List<Object> parse(String text) throws SQLException {
        return PgArrayText.parse(text, ',');
    }

    @Test
    void readsAFlatArray() throws Exception {
        assertEquals(List.of("1", "2", "3"), parse("{1,2,3}"));
    }

    @Test
    void anEmptyArrayHasNoElements() throws Exception {
        assertEquals(List.of(), parse("{}"));
    }

    /**
     * The distinction the whole parser exists for: an unquoted NULL is the
     * null element, a quoted one is the four-letter word.
     */
    @Test
    void tellsTheNullElementFromTheWordNull() throws Exception {
        List<Object> values = parse("{NULL,\"NULL\",null,\"null\"}");
        assertNull(values.get(0));
        assertEquals("NULL", values.get(1));
        assertNull(values.get(2));
        assertEquals("null", values.get(3));
    }

    /** A quoted element may contain the delimiter, and then it is not one. */
    @Test
    void aQuotedElementMayContainACommaOrABrace() throws Exception {
        assertEquals(List.of("a,b", "c}d", "e{f"), parse("{\"a,b\",\"c}d\",\"e{f\"}"));
    }

    /** Inside quotes a backslash escapes the next character, quote included. */
    @Test
    void readsTheEscapes() throws Exception {
        assertEquals(List.of("say \"hi\"", "back\\slash"),
                parse("{\"say \\\"hi\\\"\",\"back\\\\slash\"}"));
    }

    @Test
    void keepsWhitespaceInsideQuotesAndDropsItOutside() throws Exception {
        assertEquals(List.of("  padded  ", "trimmed"), parse("{\"  padded  \",  trimmed  }"));
    }

    @Test
    void readsTwoDimensions() throws Exception {
        List<Object> outer = parse("{{1,2},{3,4}}");
        assertEquals(2, outer.size());
        assertEquals(List.of("1", "2"), outer.get(0));
        assertEquals(List.of("3", "4"), outer.get(1));
    }

    @Test
    void readsThreeDimensions() throws Exception {
        List<Object> outer = parse("{{{1},{2}},{{3},{4}}}");
        assertEquals(2, outer.size());
        assertEquals(List.of(List.of("1"), List.of("2")), outer.get(0));
    }

    /**
     * An array with an explicit lower bound arrives with its dimensions in
     * front. JDBC cannot carry a lower bound, so the prefix is dropped - but
     * it must not be read as an element, which is the failure this catches.
     */
    @Test
    void dropsAnExplicitLowerBound() throws Exception {
        assertEquals(List.of("7", "8"), parse("[0:1]={7,8}"));
    }

    @Test
    void refusesSomethingThatIsNotAnArray() {
        assertThrows(SQLException.class, () -> parse("1,2,3"));
        assertThrows(SQLException.class, () -> parse("{1,2"));
        assertThrows(SQLException.class, () -> parse("{1,2} trailing"));
    }

    /** The decoded array, with the component type the oid calls for. */
    @Test
    void buildsTypedJavaArrays() throws Exception {
        PgArray integers = new PgArray(PgOids.INT4_ARRAY, "{1,2,NULL}");
        assertArrayEquals(new Integer[] {1, 2, null}, (Integer[]) integers.getArray());
        assertEquals("int4", integers.getBaseTypeName());
        assertEquals(java.sql.Types.INTEGER, integers.getBaseType());

        PgArray texts = new PgArray(PgOids.TEXT_ARRAY, "{\"a,b\",NULL}");
        assertArrayEquals(new String[] {"a,b", null}, (String[]) texts.getArray());

        PgArray empty = new PgArray(PgOids.INT8_ARRAY, "{}");
        assertArrayEquals(new Long[] {}, (Long[]) empty.getArray());
    }

    /**
     * An array of nothing but nulls still has the component type of its
     * column. An ORM reads that type, and deriving it from the values would
     * make the answer depend on the row.
     */
    @Test
    void keepsTheComponentTypeWhenEveryElementIsNull() throws Exception {
        Object value = new PgArray(PgOids.UUID_ARRAY, "{NULL,NULL}").getArray();
        assertEquals(java.util.UUID[].class, value.getClass());
    }

    @Test
    void malformedHexElementsAreRefusedInsteadOfTruncated() throws Exception {
        // As PostgreSQL writes it in an array: the backslash of \\x twice, in quotes.
        for (String value : List.of("abc", "0g", "+1", "-1")) {
            SQLException error = assertThrows(SQLException.class,
                    () -> new PgArray(PgOids.BYTEA_ARRAY, "{\"\\\\x" + value + "\"}").getArray());
            assertEquals("22018", error.getSQLState());
        }
        byte[][] decoded = (byte[][]) new PgArray(PgOids.BYTEA_ARRAY, "{\"\\\\xaBcD\",\"\\\\x00\",\"a\\\\000\"}").getArray();
        assertArrayEquals(new byte[] {(byte) 0xab, (byte) 0xcd}, decoded[0]);
        assertArrayEquals(new byte[] {0}, decoded[1]);
        assertArrayEquals(new byte[] {'a', 0}, decoded[2]);      // bytea_output=escape
    }

    @Test
    void largeSliceCountsStopAtTheLastElementWithoutWrapping() throws SQLException {
        PgArray array = new PgArray(PgOids.INT4_ARRAY, "{42,NULL,-7}");
        assertArrayEquals(new Integer[] {null, -7}, (Integer[]) array.getArray(2, Integer.MAX_VALUE));
        assertArrayEquals(new Integer[0], (Integer[]) array.getArray(4, Integer.MAX_VALUE));
        try (var rows = array.getResultSet(2, Integer.MAX_VALUE)) {
            assertTrue(rows.next());
            assertEquals(2, rows.getInt("INDEX"));
            assertNull(rows.getObject("VALUE"));
            assertTrue(rows.next());
            assertEquals(-7, rows.getInt("VALUE"));
            assertFalse(rows.next());
        }
    }

    @Test
    void arrayMetadataMatchesTheValueEvenForNullsAndNestedArrays() throws SQLException {
        for (PgArray array : List.of(new PgArray(PgOids.INT2_ARRAY, "{1}"),
                new PgArray(PgOids.INT4_ARRAY, "{1}"), new PgArray(PgOids.FLOAT4_ARRAY, "{1.5}"),
                new PgArray(PgOids.INT4_ARRAY, "{{1,2},{3,4}}"),
                new PgArray(PgOids.BOOL_ARRAY, "{t}"), new PgArray(PgOids.TEXT_ARRAY, "{abc}"))) {
            try (var rows = array.getResultSet()) {
                var meta = rows.getMetaData();
                assertTrue(rows.next());
                assertEquals(Long.class.getName(), meta.getColumnClassName(1));
                assertEquals(rows.getObject(2).getClass().getName(), meta.getColumnClassName(2));
            }
        }
        try (var rows = new PgArray(PgOids.UUID_ARRAY, "{NULL}").getResultSet()) {
            assertEquals(java.util.UUID.class.getName(), rows.getMetaData().getColumnClassName(2));
        }
    }

    @Test
    void typedArrayReadsKeepTemporalFieldsThatJdbcObjectsCannotRepresent() throws SQLException {
        var times = new PgArray(PgOids.TIME_ARRAY, "{12:34:56.123456}");
        try (var rows = times.getResultSet()) {
            assertTrue(rows.next());
            assertEquals(java.sql.Time.class, rows.getObject(2).getClass());
            assertEquals(java.time.LocalTime.parse("12:34:56.123456"),
                    rows.getObject(2, java.time.LocalTime.class));
        }
        var zoned = new PgArray(PgOids.TIMETZ_ARRAY, "{12:34:56.123456+05:45}");
        try (var rows = zoned.getResultSet()) {
            assertTrue(rows.next());
            assertEquals(java.time.OffsetTime.parse("12:34:56.123456+05:45"),
                    rows.getObject(2, java.time.OffsetTime.class));
        }
        try (var rows = new PgArray(PgOids.DATE_ARRAY, "{infinity,-infinity}").getResultSet()) {
            assertTrue(rows.next());
            assertEquals(java.time.LocalDate.MAX, rows.getObject(2, java.time.LocalDate.class));
            assertTrue(rows.next());
            assertEquals(java.time.LocalDate.MIN, rows.getObject(2, java.time.LocalDate.class));
        }
    }

    @Test
    void numericTruthDoesNotDependOnTheLowBitsOfTheWholePart() throws SQLException {
        var decimals = new PgArray(PgOids.NUMERIC_ARRAY, "{0.1,18446744073709551616,1e-500,0}");
        try (var rows = decimals.getResultSet()) {
            for (boolean expected : new boolean[] {true, true, true, false}) {
                assertTrue(rows.next());
                assertEquals(expected, rows.getBoolean(2));
            }
        }
        try (var rows = new PgArray(PgOids.BOOL_ARRAY, "{t,f}").getResultSet()) {
            assertTrue(rows.next());
            assertEquals(1, rows.getInt(2));
            assertTrue(rows.next());
            assertEquals(0, rows.getInt(2));
        }
    }

    @Test
    void floatingPointValuesDoNotSaturateWhenReadAsLongs() throws SQLException {
        var array = new PgArray(PgOids.FLOAT8_ARRAY, "{-0.5,-9223372036854775808,9223372036854775808,"
                + "-1e30,NaN,Infinity,-Infinity}");
        try (var rows = array.getResultSet()) {
            assertTrue(rows.next());
            assertTrue(rows.getBoolean(2));
            assertEquals(0, rows.getLong(2));
            assertTrue(rows.next());
            assertEquals(Long.MIN_VALUE, rows.getLong(2));
            for (int i = 0; i < 5; i++) {
                assertTrue(rows.next());
                assertEquals("22003", assertThrows(SQLDataException.class,
                        () -> rows.getLong(2)).getSQLState());
            }
        }
    }

    @Test
    void numericElementsOutsideLongRangeRemainReadableAsDecimals() throws SQLException {
        var values = List.of("18446744073709551621", "9223372036854775808", "-9223372036854775809");
        PgArray array = new PgArray(PgOids.NUMERIC_ARRAY, "{" + String.join(",", values) + ",NULL}");
        try (var rows = array.getResultSet()) {
            for (String value : values) {
                assertTrue(rows.next());
                assertEquals("22003", assertThrows(SQLDataException.class,
                        () -> rows.getLong(2)).getSQLState());
                assertEquals("22003", assertThrows(SQLDataException.class,
                        () -> rows.getObject("VALUE", Integer.class)).getSQLState());
                assertEquals(new BigDecimal(value), rows.getBigDecimal(2));
            }
            assertTrue(rows.next());
            assertEquals(0, rows.getLong(2));
            assertTrue(rows.wasNull());
        }
    }

    @Test
    void slicesCountFromOne() throws Exception {
        PgArray array = new PgArray(PgOids.INT4_ARRAY, "{10,20,30,40}");
        assertArrayEquals(new Integer[] {10, 20}, (Integer[]) array.getArray(1, 2));
        assertArrayEquals(new Integer[] {30, 40}, (Integer[]) array.getArray(3, 9));
        assertThrows(SQLException.class, () -> array.getArray(0, 1));
    }

    @Test
    void servesTheElementsAsAResultSet() throws Exception {
        PgArray array = new PgArray(PgOids.TEXT_ARRAY, "{alpha,beta}");
        try (java.sql.ResultSet rows = array.getResultSet()) {
            java.util.List<String> read = new java.util.ArrayList<>();
            while (rows.next()) {
                read.add(rows.getLong("INDEX") + "=" + rows.getString("VALUE"));
            }
            assertEquals(List.of("1=alpha", "2=beta"), read);
        }
    }

    /**
     * {{{{... was a StackOverflowError out of getArray(); PostgreSQL writes
     * no array of more than six dimensions.
     */
    @org.junit.jupiter.api.Test
    void moreThanSixDimensionsAreRefused() throws java.sql.SQLException {
        java.sql.SQLException refused = org.junit.jupiter.api.Assertions.assertThrows(
                java.sql.SQLException.class,
                () -> PgArrayText.parse("{".repeat(7) + "1" + "}".repeat(7), ','));
        org.junit.jupiter.api.Assertions.assertEquals("22P02", refused.getSQLState());
        org.junit.jupiter.api.Assertions.assertThrows(java.sql.SQLException.class,
                () -> PgArrayText.parse("{".repeat(200_000), ','));
        PgArrayText.parse("{".repeat(6) + "1" + "}".repeat(6), ',');       // six: read
    }
}
