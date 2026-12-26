package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * {@link ReadOnlyResultSet}'s getters and cursor over a few rows of text,
 * without a driver: each column holds something the others do not, so a
 * getter that reads its neighbour, ignores a NULL, or answers once closed is
 * seen. Where a driver hands a decoded value ({@code temporalAt}) or the
 * fields themselves ({@code localDateTimeAt}), that is what a getter must
 * use, not the text.
 */
class ReadOnlyResultSetSurfaceTest {

    /** One column: its label, its JDBC type, and what the hooks hand out for it. */
    record Column(String label, int type, Object temporal, LocalDateTime fields,
            boolean keepsTime) {

        static Column text(String label) {
            return new Column(label, Types.VARCHAR, null, null, false);
        }

        static Column typed(String label, int type) {
            return new Column(label, type, null, null, false);
        }
    }

    /** Rows of text, a NULL where the text is null. */
    private static class Grid extends ReadOnlyResultSet {

        private final List<Column> columns;
        private final String[][] rows;
        private int at = -1;
        int released;
        int lookups;

        Grid(Statement statement, List<Column> columns, String[]... rows) {
            super(statement);
            this.columns = columns;
            this.rows = rows;
        }

        private String cell(int column) {
            return rows[at][column];
        }

        @Override
        protected int rowCount() {
            return rows.length;
        }

        @Override
        protected int columnCount() {
            return columns.size();
        }

        @Override
        protected void moveTo(int row) {
            at = row;
        }

        @Override
        protected boolean isNullAt(int column) {
            return cell(column) == null;
        }

        @Override
        protected String stringAt(int column) {
            return cell(column);
        }

        @Override
        protected long longAt(int column) {
            return Long.parseLong(cell(column).trim());
        }

        @Override
        protected double doubleAt(int column) {
            return Double.parseDouble(cell(column).trim());
        }

        @Override
        protected byte[] bytesAt(int column) {
            return cell(column).getBytes(StandardCharsets.UTF_8);
        }

        @Override
        protected boolean booleanAt(int column) {
            return cell(column).equals("t");
        }

        @Override
        protected Object objectAt(int column) {
            return cell(column);
        }

        @Override
        protected Object temporalAt(int column) {
            return columns.get(column).temporal();
        }

        @Override
        protected LocalDateTime localDateTimeAt(int column) {
            return columns.get(column).fields();
        }

        @Override
        protected boolean dateKeepsTimeOfDay(int column) {
            return columns.get(column).keepsTime();
        }

        @Override
        protected int columnIndexOf(String label) {
            lookups++;
            for (int i = 0; i < columns.size(); i++) {
                if (columns.get(i).label().equals(label)) {
                    return i;
                }
            }
            return -1;
        }

        @Override
        protected ResultSetMetaData metaData() {
            return (ResultSetMetaData) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {ResultSetMetaData.class},
                    (proxy, method, args) -> switch (method.getName()) {
                        case "getColumnType" -> columns.get((Integer) args[0] - 1).type();
                        case "getColumnCount" -> columns.size();
                        default -> throw new UnsupportedOperationException(method.getName());
                    });
        }

        @Override
        protected void release() {
            released++;
        }
    }

    /** A statement that only says how it was asked to run. */
    private static Statement statement(int type, int maxFieldSize) {
        return (Statement) java.lang.reflect.Proxy.newProxyInstance(
                Statement.class.getClassLoader(), new Class<?>[] {Statement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getResultSetType" -> type;
                    case "getMaxFieldSize" -> maxFieldSize;
                    case "isClosed", "isCloseOnCompletion" -> false;
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    /** A grid, on its first row. */
    private static Grid on(Statement statement, List<Column> columns, String[]... rows)
            throws SQLException {
        Grid grid = new Grid(statement, columns, rows);
        assertTrue(grid.next());
        return grid;
    }

    // ---- values ----------------------------------------------------------

    @Test
    void primitiveClassTokensReadTheirBoxedValuesAndNulls() throws SQLException {
        try (Grid grid = on(null, List.of(Column.text("n"), Column.text("flag"),
                Column.text("missing")), new String[] {"7", "t", null})) {
            for (Class<?> primitive : List.of(byte.class, short.class, int.class, long.class,
                    float.class, double.class, boolean.class)) {
                Class<?> wrapper = java.lang.invoke.MethodType.methodType(primitive)
                        .wrap().returnType();
                int column = primitive == boolean.class ? 2 : 1;
                assertEquals(grid.getObject(column, wrapper), grid.getObject(column, primitive));
                assertFalse(grid.wasNull());
                assertNull(grid.getObject("missing", primitive));
                assertTrue(grid.wasNull());
            }
        }
    }

    @Test
    @SuppressWarnings("deprecation") // getBigDecimal(int, int), which is still to answer
    void eachNumberGetterReadsItsOwnColumn() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b"),
                Column.text("c")), new String[] {"7", "2.5", "-40"})) {
            assertEquals(7, grid.getInt(1));
            assertEquals(-40, grid.getInt(3));
            assertEquals(7L, grid.getLong(1));
            assertEquals((short) -40, grid.getShort(3));
            assertEquals((byte) 7, grid.getByte(1));
            assertEquals(2.5, grid.getDouble(2));
            assertEquals(2.5f, grid.getFloat(2));
            assertEquals(-40.0, grid.getDouble(3));
            assertEquals(new BigDecimal("2.5"), grid.getBigDecimal(2));
            assertEquals(new BigDecimal("-40"), grid.getBigDecimal(3));
            assertEquals(new BigDecimal("2.50"), grid.getBigDecimal(2, 2));
            assertEquals(new BigDecimal("3"), grid.getBigDecimal(2, 0));
            assertEquals(-40, grid.getInt("c"));
            assertEquals(new BigDecimal("2.5"), grid.getBigDecimal("b"));
            assertFalse(grid.wasNull());
        }
    }

    @Test
    @SuppressWarnings("deprecation") // getBigDecimal(int, int) answers NULL as well
    void aNullIsTheGettersOwnNothing() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b")),
                new String[] {null, "t"})) {
            assertFalse(grid.getBoolean(1));
            assertTrue(grid.wasNull());
            assertTrue(grid.getBoolean(2));
            assertFalse(grid.wasNull());
            assertEquals(0, grid.getInt(1));
            assertEquals(0.0, grid.getDouble(1));
            assertEquals(0.0f, grid.getFloat(1));
            assertTrue(grid.wasNull());
            for (Getter getter : new Getter[] {() -> grid.getString(1), () -> grid.getBytes(1),
                    () -> grid.getBigDecimal(1), () -> grid.getBigDecimal(1, 2),
                    () -> grid.getObject(1), () -> grid.getDate(1), () -> grid.getTime(1),
                    () -> grid.getTimestamp(1), () -> grid.getBlob(1), () -> grid.getClob(1),
                    () -> grid.getNClob(1), () -> grid.getArray(1), () -> grid.getRowId(1),
                    () -> grid.getSQLXML(1), () -> grid.getURL(1), () -> grid.getAsciiStream(1),
                    () -> grid.getBinaryStream(1), () -> grid.getCharacterStream(1),
                    () -> grid.getNCharacterStream(1), () -> grid.getObject(1, Map.of()),
                    () -> grid.getObject(1, String.class), () -> grid.getObject(1, Integer.class),
                    () -> grid.getObject(1, LocalDate.class),
                    () -> grid.getObject(1, LocalTime.class),
                    () -> grid.getObject(1, LocalDateTime.class),
                    () -> grid.getObject(1, OffsetDateTime.class),
                    () -> grid.getObject(1, Instant.class),
                    () -> grid.getObject(1, java.util.UUID.class)}) {
                assertNull(getter.get());
                assertTrue(grid.wasNull());
            }
        }
    }

    @Test
    void textBytesAndStreamsAreTheCellsOwn() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b")),
                new String[] {"Grüße", "https://example.org/x"})) {
            assertEquals("Grüße", grid.getString(1));
            assertEquals("Grüße", grid.getNString(1));
            assertEquals("Grüße", grid.getObject(1));
            assertEquals("Grüße", grid.getObject(1, (Map<String, Class<?>>) null));
            assertEquals("Grüße", grid.getObject("a", Map.of()));
            assertArrayEquals("Grüße".getBytes(StandardCharsets.UTF_8), grid.getBytes(1));
            assertEquals("Grüße", read(grid.getCharacterStream(1)));
            assertEquals("Grüße", read(grid.getNCharacterStream(1)));
            assertEquals("Grüße", read(grid.getCharacterStream("a")));
            assertArrayEquals("Grüße".getBytes(StandardCharsets.UTF_8),
                    grid.getBinaryStream(1).readAllBytes());
            assertArrayEquals("Grüße".getBytes(StandardCharsets.UTF_8),
                    grid.getBinaryStream("a").readAllBytes());
            // One byte per character, as getAsciiStream is defined: its low byte.
            assertArrayEquals("Grüße".getBytes(StandardCharsets.ISO_8859_1),
                    grid.getAsciiStream(1).readAllBytes());
            assertArrayEquals("Grüße".getBytes(StandardCharsets.ISO_8859_1),
                    grid.getAsciiStream("a").readAllBytes());
            assertEquals("Grüße", grid.getClob(1).getSubString(1, 5));
            assertEquals("Grüße", grid.getClob("a").getSubString(1, 5));
            assertArrayEquals("Grüße".getBytes(StandardCharsets.UTF_8),
                    grid.getBlob(1).getBytes(1, 7));
            assertArrayEquals("Grüße".getBytes(StandardCharsets.UTF_8),
                    grid.getBlob("a").getBytes(1, 7));
            assertEquals(java.net.URI.create("https://example.org/x").toURL(), grid.getURL(2));
            assertEquals(java.net.URI.create("https://example.org/x").toURL(), grid.getURL("b"));
            SQLException notAUrl = assertThrows(SQLException.class, () -> grid.getURL(1));
            assertEquals("22P02", notAUrl.getSQLState());
            assertTrue(notAUrl.getMessage().contains("column 1"), notAUrl.getMessage());
            assertEquals("Grüße", grid.getNClob(1).getSubString(1, 5));
            assertEquals("Grüße", grid.getNClob("a").getSubString(1, 5));
            assertThrows(SQLException.class, () -> grid.getObject(1, Map.of("x", String.class)));
        }
    }

    @Test
    void aClobThatIsNoNClobIsNotHandedOutAsOne() throws Exception {
        java.sql.Clob plain = (java.sql.Clob) java.lang.reflect.Proxy.newProxyInstance(
                java.sql.Clob.class.getClassLoader(), new Class<?>[] {java.sql.Clob.class},
                (proxy, method, args) -> {
                    throw new UnsupportedOperationException(method.getName());
                });
        try (Grid grid = new Grid(null, List.of(Column.text("a")), new String[] {"x"}) {
            @Override
            protected java.sql.Clob clobAt(int column) {
                return plain;
            }
        }) {
            assertTrue(grid.next());
            assertTrue(grid.getClob(1) == plain);
            SQLException refused = assertThrows(SQLException.class, () -> grid.getNClob(1));
            assertTrue(refused.getMessage().contains("getClob"), refused.getMessage());
        }
    }

    @Test
    void theNamedTypesADriverDoesNotHaveAreRefusedNotFaked() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a")), new String[] {"x"})) {
            assertThrows(SQLException.class, () -> grid.getArray(1));
            assertThrows(SQLException.class, () -> grid.getRowId(1));
            assertThrows(SQLException.class, () -> grid.getSQLXML(1));
            assertThrows(SQLException.class, () -> grid.getArray("a"));
            assertThrows(SQLException.class, () -> grid.getRowId("a"));
            assertThrows(SQLException.class, () -> grid.getSQLXML("a"));
            assertThrows(SQLException.class, () -> grid.getRef(1));
        }
    }

    @Test
    void aUuidIsReadFromItsTextOrItsSixteenBytes() throws Exception {
        java.util.UUID id = java.util.UUID.fromString("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        String sixteen = new String(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            16}, StandardCharsets.ISO_8859_1);
        try (Grid grid = new Grid(null, List.of(Column.text("t"),
                Column.typed("b", Types.BINARY), Column.typed("v", Types.VARBINARY),
                Column.typed("l", Types.LONGVARBINARY)),
                new String[] {" " + id + " ", sixteen, sixteen, "short"}) {
            @Override
            protected byte[] bytesAt(int column) {
                return stringAt(column).getBytes(StandardCharsets.ISO_8859_1);
            }
        }) {
            assertTrue(grid.next());
            assertEquals(id, grid.getObject(1, java.util.UUID.class));
            java.util.UUID bytes = java.util.UUID.fromString("01020304-0506-0708-090a-0b0c0d0e0f10");
            assertEquals(bytes, grid.getObject(2, java.util.UUID.class));
            assertEquals(bytes, grid.getObject(3, java.util.UUID.class));
            assertThrows(SQLException.class, () -> grid.getObject(4, java.util.UUID.class));
        }
    }

    /** From the second row on a name is looked for once, however many rows follow. */
    @Test
    void aNameIsNotLookedForInEveryRowAnew() throws Exception {
        String[][] rows = new String[50][];
        for (int i = 0; i < rows.length; i++) {
            rows[i] = new String[] {"a" + i, "b" + i};
        }
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b")), rows)) {
            for (int i = 0; i < rows.length; i++) {
                assertEquals("b" + i, grid.getString("b"));
                assertEquals("a" + i, grid.getString("a"));
                assertThrows(SQLException.class, () -> grid.getString("c"));
                grid.next();
            }
            // Twice each in the first two rows, and the one there is not every time.
            assertEquals(4 + rows.length, grid.lookups);
        }
    }

    // ---- dates and times -------------------------------------------------

    @Test
    void theFieldsADriverHandsOutWinOverTheText() throws Exception {
        LocalDateTime fields = LocalDateTime.of(2026, 7, 1, 10, 11, 12, 13_000_000);
        // The text says something else: the fields are what is read.
        try (Grid grid = on(null, List.of(new Column("f", Types.TIMESTAMP, null, fields,
                false), new Column("k", Types.TIMESTAMP, null, fields, true)),
                new String[] {"1999-01-01 00:00:00", "1999-01-01 00:00:00"})) {
            assertEquals(Timestamp.valueOf(fields), grid.getTimestamp(1));
            assertEquals(Date.valueOf(LocalDate.of(2026, 7, 1)), grid.getDate(1));
            assertEquals(Time.valueOf(LocalTime.of(10, 11, 12)), grid.getTime(1));
            // A driver whose date keeps the time of day: the whole value's milliseconds.
            assertEquals(Timestamp.valueOf(fields).getTime(), grid.getDate(2).getTime());
            assertEquals(Date.valueOf(LocalDate.of(2026, 7, 1)).getTime(),
                    grid.getDate(1).getTime());
        }
    }

    @Test
    void aDecodedValueWinsOverTheTextAndKeepsItsColumn() throws Exception {
        LocalDateTime local = LocalDateTime.of(2026, 7, 1, 10, 0);
        OffsetDateTime zoned = OffsetDateTime.of(2026, 7, 1, 10, 0, 0, 0, ZoneOffset.ofHours(9));
        try (Grid grid = on(null, List.of(Column.text("none"),
                new Column("local", Types.TIMESTAMP, local, null, false),
                new Column("zoned", Types.TIMESTAMP_WITH_TIMEZONE, zoned, null, false)),
                new String[] {"2020-02-02 02:02:02", "1999-01-01 00:00:00",
                    "1999-01-01 00:00:00"})) {
            assertEquals(Timestamp.valueOf(LocalDateTime.of(2020, 2, 2, 2, 2, 2)),
                    grid.getTimestamp(1));
            assertEquals(Timestamp.valueOf(local), grid.getTimestamp(2));
            assertEquals(Timestamp.from(zoned.toInstant()), grid.getTimestamp(3));
            assertEquals(Date.valueOf(LocalDate.of(2020, 2, 2)), grid.getDate(1));
            assertEquals(Date.valueOf(local.toLocalDate()), grid.getDate(2));
            LocalDateTime here = zoned.atZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();
            assertEquals(Date.valueOf(here.toLocalDate()), grid.getDate(3));
            assertEquals(Time.valueOf(LocalTime.of(2, 2, 2)), grid.getTime(1));
            assertEquals(Time.valueOf(local.toLocalTime()), grid.getTime(2));
            assertEquals(Time.valueOf(here.toLocalTime()), grid.getTime(3));
            assertEquals(local, grid.getObject(2, LocalDateTime.class));
            assertEquals(zoned.toLocalDateTime(), grid.getObject(3, LocalDateTime.class));
            assertEquals(LocalDateTime.of(2020, 2, 2, 2, 2, 2),
                    grid.getObject(1, LocalDateTime.class));
            assertEquals(local.atZone(ZoneId.systemDefault()).toOffsetDateTime(),
                    grid.getObject(2, OffsetDateTime.class));
            assertEquals(zoned, grid.getObject(3, OffsetDateTime.class));
            assertEquals(zoned.toZonedDateTime(),
                    grid.getObject(3, java.time.ZonedDateTime.class));
            assertEquals(zoned.toInstant(), grid.getObject(3, Instant.class));
            assertEquals(LocalDate.of(2020, 2, 2), grid.getObject(1, LocalDate.class));
            assertEquals(LocalTime.of(2, 2, 2), grid.getObject(1, LocalTime.class));
        }
    }

    @Test
    void aDateOrTimeIsReadOutOfTheTextItIsIn() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("d"), Column.text("dt"),
                Column.text("t"), Column.text("tz"), Column.text("tzm"), Column.text("frac"),
                Column.text("iso"), Column.text("minus")),
                new String[] {"2026-07-01", "2026-07-01 10:11:12", "10:11:12", "10:11:12+02",
                    "10:11:12+05:30", "10:11:12.987", "2026-07-01T10:11:12", "10:11:12-03"})) {
            assertEquals(Date.valueOf("2026-07-01"), grid.getDate(1));
            assertEquals(Date.valueOf("2026-07-01"), grid.getDate(2));
            assertEquals(Date.valueOf("2026-07-01"), grid.getDate(7));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime(2));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime(3));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime(6));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime(7));
            assertEquals(epochTime("10:11:12", "+02:00"), grid.getTime(4).getTime());
            assertEquals(epochTime("10:11:12", "+05:30"), grid.getTime(5).getTime());
            assertEquals(epochTime("10:11:12", "-03:00"), grid.getTime(8).getTime());
            assertEquals(LocalTime.of(10, 11, 12).atOffset(OffsetDateTime.now().getOffset()),
                    grid.getObject(3, java.time.OffsetTime.class));
        }
        // An offset of four digits without a colon is a whole offset, not hours.
        try (Grid grid = on(null, List.of(Column.text("t")),
                new String[] {"10:11:12+0530"})) {
            assertEquals(epochTime("10:11:12", "+05:30"), grid.getTime(1).getTime());
        }
    }

    /** The instant a time with an offset names on the epoch day. */
    private static long epochTime(String time, String offset) {
        return LocalTime.parse(time).atDate(LocalDate.EPOCH).atOffset(ZoneOffset.of(offset))
                .toInstant().toEpochMilli();
    }

    @Test
    void aTimestampWithAnOffsetInAnyOfItsSpellingsIsTheInstantItNames() throws Exception {
        String[] texts = {"2026-07-01 10:11:12Z", "2026-07-01 10:11:12z",
            "2026-07-01 10:11:12 +02:00", "2026-07-01T10:11:12+0200", "2026-07-01 10:11:12-03",
            " 2026-07-01 10:11:12.5+01 ", "2026-07-01 10:11:12.123456789 Z"};
        Instant[] instants = {Instant.parse("2026-07-01T10:11:12Z"),
            Instant.parse("2026-07-01T10:11:12Z"), Instant.parse("2026-07-01T08:11:12Z"),
            Instant.parse("2026-07-01T08:11:12Z"), Instant.parse("2026-07-01T13:11:12Z"),
            Instant.parse("2026-07-01T09:11:12.5Z"), Instant.parse("2026-07-01T10:11:12.123456789Z")};
        Column[] columns = new Column[texts.length];
        for (int i = 0; i < texts.length; i++) {
            columns[i] = Column.text("c" + i);
        }
        try (Grid grid = on(null, List.of(columns), texts)) {
            for (int i = 0; i < texts.length; i++) {
                assertEquals(Timestamp.from(instants[i]), grid.getTimestamp(i + 1), texts[i]);
                assertEquals(instants[i], grid.getObject(i + 1, OffsetDateTime.class).toInstant(),
                        texts[i]);
            }
            // The fields as they stand, without the shift into the JVM's zone.
            assertEquals(LocalDateTime.of(2026, 7, 1, 10, 11, 12),
                    grid.getObject(3, LocalDateTime.class));
        }
    }

    @Test
    void aTimestampWithoutAnOffsetIsInTheJvmsZone() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b")),
                new String[] {"2026-07-01 10:11:12", " 2026-07-01T10:11:12.5 "})) {
            assertEquals(LocalDateTime.of(2026, 7, 1, 10, 11, 12)
                    .atZone(ZoneId.systemDefault()).toOffsetDateTime(),
                    grid.getObject(1, OffsetDateTime.class));
            assertEquals(Timestamp.valueOf("2026-07-01 10:11:12.5"), grid.getTimestamp(2));
        }
    }

    @Test
    void textThatIsNoTimeIsRefusedWithAReason() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a")),
                new String[] {"tomorrow"})) {
            for (Getter getter : new Getter[] {() -> grid.getTimestamp(1), () -> grid.getDate(1),
                    () -> grid.getTime(1), () -> grid.getObject(1, OffsetDateTime.class)}) {
                SQLException refused = assertThrows(SQLException.class, getter::get);
                assertEquals("22007", refused.getSQLState());
            }
            assertThrows(SQLFeatureNotSupportedException.class,
                    () -> grid.getObject(1, StringBuilder.class));
        }
    }

    // ---- maxFieldSize ----------------------------------------------------

    @Test
    void maxFieldSizeCutsTextAndBytesOnlyInColumnsOfText() throws Exception {
        try (Grid grid = on(statement(ResultSet.TYPE_FORWARD_ONLY, 3),
                List.of(Column.text("v"), Column.typed("n", Types.NUMERIC),
                        Column.typed("b", Types.VARBINARY), Column.text("short")),
                new String[] {"abcdef", "123456", "uvwxyz", "abc"})) {
            assertEquals("abc", grid.getString(1));
            assertEquals("abc", grid.getObject(1));
            assertEquals("123456", grid.getString(2));
            assertEquals("123456", grid.getObject(2));
            assertArrayEquals("uvw".getBytes(StandardCharsets.UTF_8), grid.getBytes(3));
            assertEquals("abc", grid.getString(4));
            assertArrayEquals("abc".getBytes(StandardCharsets.UTF_8), grid.getBytes(4));
            assertArrayEquals("123456".getBytes(StandardCharsets.UTF_8), grid.getBytes(2));
        }
    }

    // ---- the cursor ------------------------------------------------------

    @Test
    void theCursorSaysWhereItIsOnTheWayThrough() throws Exception {
        try (Grid grid = new Grid(null, List.of(Column.text("a")),
                new String[] {"1"}, new String[] {"2"})) {
            assertTrue(grid.isBeforeFirst());
            assertFalse(grid.isFirst());
            assertFalse(grid.isLast());
            assertFalse(grid.isAfterLast());
            assertEquals(0, grid.getRow());
            assertTrue(grid.next());
            assertFalse(grid.isBeforeFirst());
            assertTrue(grid.isFirst());
            assertFalse(grid.isLast());
            assertEquals(1, grid.getRow());
            assertTrue(grid.next());
            assertFalse(grid.isFirst());
            assertTrue(grid.isLast());
            assertEquals(2, grid.getRow());
            assertEquals("2", grid.getString(1));
            assertFalse(grid.next());
            assertTrue(grid.isAfterLast());
            assertFalse(grid.isLast());
            assertEquals(0, grid.getRow());
            assertEquals(ResultSet.TYPE_FORWARD_ONLY, grid.getType());
            assertThrows(SQLFeatureNotSupportedException.class, grid::first);
            assertThrows(SQLFeatureNotSupportedException.class, grid::beforeFirst);
            assertThrows(SQLFeatureNotSupportedException.class, grid::afterLast);
        }
        try (Grid empty = new Grid(null, List.of(Column.text("a")))) {
            assertFalse(empty.isBeforeFirst());
            assertFalse(empty.next());
            assertFalse(empty.isAfterLast());
            assertFalse(empty.isFirst());
            assertFalse(empty.isLast());
        }
    }

    @Test
    void aScrollableResultMovesAnywhereAndSaysSo() throws Exception {
        try (Grid grid = new Grid(statement(ResultSet.TYPE_SCROLL_INSENSITIVE, 0),
                List.of(Column.text("a")), new String[] {"1"}, new String[] {"2"},
                new String[] {"3"})) {
            assertEquals(ResultSet.TYPE_SCROLL_INSENSITIVE, grid.getType());
            assertTrue(grid.last());
            assertEquals("3", grid.getString(1));
            assertEquals(3, grid.getRow());
            assertTrue(grid.first());
            assertEquals("1", grid.getString(1));
            assertTrue(grid.absolute(2));
            assertEquals("2", grid.getString(1));
            assertTrue(grid.absolute(-1));
            assertEquals("3", grid.getString(1));
            assertTrue(grid.absolute(-3));
            assertEquals("1", grid.getString(1));
            assertFalse(grid.absolute(-4));
            assertTrue(grid.isBeforeFirst());
            assertFalse(grid.absolute(4));
            assertTrue(grid.isAfterLast());
            assertFalse(grid.absolute(0));
            assertTrue(grid.isBeforeFirst());
            assertTrue(grid.absolute(1));
            assertTrue(grid.relative(2));
            assertEquals("3", grid.getString(1));
            assertFalse(grid.relative(1));
            assertTrue(grid.previous());
            assertEquals("3", grid.getString(1));
            assertTrue(grid.relative(-2));
            assertEquals("1", grid.getString(1));
            assertFalse(grid.previous());
            assertTrue(grid.isBeforeFirst());
            grid.afterLast();
            assertTrue(grid.isAfterLast());
            assertTrue(grid.previous());
            assertEquals("3", grid.getString(1));
            grid.beforeFirst();
            assertTrue(grid.isBeforeFirst());
            assertTrue(grid.next());
            assertEquals("1", grid.getString(1));
        }
        try (Grid empty = new Grid(statement(ResultSet.TYPE_SCROLL_INSENSITIVE, 0),
                List.of(Column.text("a")))) {
            assertFalse(empty.first());
            assertFalse(empty.last());
        }
    }

    @Test
    void aClosedResultAnswersNothing() throws Exception {
        Grid grid = new Grid(statement(ResultSet.TYPE_SCROLL_INSENSITIVE, 0),
                List.of(Column.text("a")), new String[] {"1"});
        assertTrue(grid.next());
        grid.close();
        assertTrue(grid.isClosed());
        assertEquals(1, grid.released);
        grid.close();
        grid.discard();
        assertEquals(1, grid.released, "released once");
        for (Getter getter : new Getter[] {grid::isBeforeFirst, grid::isAfterLast, grid::isFirst,
                grid::isLast, grid::getRow, grid::wasNull, grid::next, grid::first, grid::last,
                grid::previous, () -> grid.absolute(1), () -> grid.relative(0),
                () -> grid.findColumn("a"), () -> grid.getString(1), () -> grid.getString("a"),
                () -> {
                    grid.beforeFirst();
                    return null;
                }, () -> {
                    grid.afterLast();
                    return null;
                }}) {
            SQLException refused = assertThrows(SQLException.class, getter::get);
            assertTrue(refused.getMessage().contains("closed"), refused.getMessage());
        }
    }

    @Test
    @SuppressWarnings("deprecation") // getBigDecimal(String, int), which is still to answer
    void everyGetterByLabelReadsThatColumn() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("n"), Column.text("t"),
                Column.text("ts"), Column.text("x")),
                new String[] {"12", "t", "2026-07-01 10:11:12", "text"})) {
            assertTrue(grid.getBoolean("t"));
            assertFalse(grid.getBoolean("x"));
            assertEquals((byte) 12, grid.getByte("n"));
            assertEquals((short) 12, grid.getShort("n"));
            assertEquals(12, grid.getInt("n"));
            assertEquals(12L, grid.getLong("n"));
            assertEquals(12f, grid.getFloat("n"));
            assertEquals(12.0, grid.getDouble("n"));
            assertEquals(new BigDecimal("12.0"), grid.getBigDecimal("n", 1));
            assertArrayEquals("text".getBytes(StandardCharsets.UTF_8), grid.getBytes("x"));
            assertEquals(Date.valueOf("2026-07-01"), grid.getDate("ts"));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime("ts"));
            assertEquals(Timestamp.valueOf("2026-07-01 10:11:12"), grid.getTimestamp("ts"));
            assertEquals(LocalDateTime.of(2026, 7, 1, 10, 11, 12),
                    grid.getObject("ts", LocalDateTime.class));
            assertEquals("text", grid.getObject("x"));
            assertEquals("text", grid.getNString("x"));
            assertEquals("text", read(grid.getNCharacterStream("x")));
            assertThrows(SQLException.class, () -> grid.getObject("x", Map.of("y", String.class)));
        }
    }

    /** What a driver's own array, row id and XML hooks hand out, by index and by label. */
    @Test
    void theTypesADriverDoesHaveAreItsOwn() throws Exception {
        java.sql.Array array = proxy(java.sql.Array.class);
        java.sql.RowId rowId = proxy(java.sql.RowId.class);
        java.sql.SQLXML xml = proxy(java.sql.SQLXML.class);
        try (Grid grid = new Grid(null, List.of(Column.text("a"), Column.text("b")),
                new String[] {"x", "y"}) {
            @Override
            protected java.sql.Array arrayAt(int column) {
                return column == 1 ? array : null;
            }

            @Override
            protected java.sql.RowId rowIdAt(int column) {
                return column == 1 ? rowId : null;
            }

            @Override
            protected java.sql.SQLXML sqlXmlAt(int column) {
                return column == 1 ? xml : null;
            }
        }) {
            assertTrue(grid.next());
            assertTrue(grid.getArray(2) == array);
            assertTrue(grid.getArray("b") == array);
            assertTrue(grid.getRowId(2) == rowId);
            assertTrue(grid.getRowId("b") == rowId);
            assertTrue(grid.getSQLXML(2) == xml);
            assertTrue(grid.getSQLXML("b") == xml);
        }
    }

    private static <T> T proxy(Class<T> type) {
        return type.cast(java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),
                new Class<?>[] {type}, (proxy, method, args) -> {
                    throw new UnsupportedOperationException(method.getName());
                }));
    }

    // ---- a calendar ------------------------------------------------------

    /** A zone whose offset in July 2026 is not the JVM's. */
    private static java.util.TimeZone notTheJvms() {
        LocalDateTime july = LocalDateTime.of(2026, 7, 1, 0, 0);
        ZoneOffset jvm = ZoneId.systemDefault().getRules().getOffset(july);
        for (String id : new String[] {"Pacific/Kiritimati", "Asia/Tokyo", "America/Denver"}) {
            if (!ZoneId.of(id).getRules().getOffset(july).equals(jvm)) {
                return java.util.TimeZone.getTimeZone(id);
            }
        }
        throw new AssertionError("no zone apart from " + jvm);
    }

    @Test
    void aCalendarNamesTheZoneTheFieldsAreIn() throws Exception {
        java.util.TimeZone zone = notTheJvms();
        ZoneId id = zone.toZoneId();
        java.util.Calendar calendar = java.util.Calendar.getInstance(zone);
        java.util.Calendar jvm = java.util.Calendar.getInstance();
        try (Grid grid = on(null, List.of(Column.text("ts"), Column.text("z"),
                Column.text("none")), new String[] {"2026-07-01 10:11:12.5",
                    "2026-07-01 10:11:12+02:00", null})) {
            LocalDateTime fields = LocalDateTime.of(2026, 7, 1, 10, 11, 12, 500_000_000);
            Timestamp shifted = grid.getTimestamp(1, calendar);
            assertEquals(fields.atZone(id).toInstant().toEpochMilli(), shifted.getTime());
            assertEquals(500_000_000, shifted.getNanos());
            assertEquals(shifted, grid.getTimestamp("ts", calendar));
            assertEquals(Timestamp.valueOf(fields), grid.getTimestamp(1, jvm));
            assertEquals(Timestamp.valueOf(fields), grid.getTimestamp(1, null));
            // A value with its own offset is that instant, whatever the calendar says.
            assertEquals(grid.getTimestamp(2), grid.getTimestamp(2, calendar));

            assertEquals(LocalDate.of(2026, 7, 1).atStartOfDay(id).toInstant().toEpochMilli(),
                    grid.getDate(1, calendar).getTime());
            assertEquals(grid.getDate(1, calendar), grid.getDate("ts", calendar));
            assertEquals(Date.valueOf("2026-07-01"), grid.getDate(1, jvm));
            assertEquals(LocalTime.of(10, 11, 12).atDate(LocalDate.EPOCH).atZone(id).toInstant()
                    .toEpochMilli(), grid.getTime(1, calendar).getTime());
            assertEquals(grid.getTime(1, calendar), grid.getTime("ts", calendar));
            assertEquals(Time.valueOf("10:11:12"), grid.getTime(1, jvm));

            assertNull(grid.getTimestamp(3, calendar));
            assertNull(grid.getDate(3, calendar));
            assertNull(grid.getTime(3, calendar));
            assertTrue(grid.wasNull());
        }
    }

    @Test
    void aColumnIsFoundByItsLabelAndOnlyThat() throws Exception {
        try (Grid grid = on(null, List.of(Column.text("a"), Column.text("b")),
                new String[] {"x", "y"})) {
            assertEquals(1, grid.findColumn("a"));
            assertEquals(2, grid.findColumn("b"));
            assertEquals("y", grid.getString("b"));
            SQLException none = assertThrows(SQLException.class, () -> grid.findColumn("c"));
            assertTrue(none.getMessage().contains("'c'"), none.getMessage());
        }
    }

    private static String read(Reader reader) throws java.io.IOException {
        StringBuilder text = new StringBuilder();
        char[] buffer = new char[4];
        for (int n; (n = reader.read(buffer)) > 0; ) {
            text.append(buffer, 0, n);
        }
        return text.toString();
    }

    @FunctionalInterface
    private interface Getter {
        Object get() throws Exception;
    }

    /** The time of day comes from what the driver holds; its text need not even be there. */
    @Test
    void theTimeOfDayOfWhatTheDriverHolds() throws SQLException {
        LocalDateTime at = LocalDateTime.of(2024, 5, 6, 7, 8, 9, 123_456_789);
        try (Grid grid = new Grid(null, List.of(
                new Column("fields", Types.TIMESTAMP, null, at, false),
                new Column("decoded", Types.TIMESTAMP, at, null, false)),
                new String[] {"no time", "no time"})) {
            assertTrue(grid.next());
            assertEquals(at.toLocalTime(), grid.getObject(1, java.time.LocalTime.class));
            assertEquals(at.toLocalTime(), grid.getObject(2, java.time.LocalTime.class));
        }
    }
}
