package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Date;
import java.sql.ResultSetMetaData;
import java.sql.SQLDataException;
import java.sql.SQLException;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.Calendar;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;

/**
 * The two hooks a driver's result set has for Connector/J's options, without
 * a server: {@link ReadOnlyResultSet#zeroDateAt} ({@code zeroDateTimeBehavior})
 * and {@link ReadOnlyResultSet#wallClockZone} ({@code connectionTimeZone}).
 * {@code VendorDefaultsTest} compares the same against Connector/J on MySQL;
 * this pins down what every getter does with them, on any machine.
 */
@org.junit.jupiter.api.parallel.Isolated("sets the JVM's default time zone")
class ZeroDateAndZoneTest {

    /** One column of text, a zero date or not as the text says, read as asked. */
    private static final class OneCell extends ReadOnlyResultSet {

        private final String text;
        private final ZeroDate zero;
        private final ZoneId zone;
        private boolean on;
        /** The value as a driver has it that decodes the bytes itself, or null. */
        private LocalDateTime fields;

        OneCell(String text, ZeroDate zero, ZoneId zone) {
            super(null);
            this.text = text;
            this.zero = zero;
            this.zone = zone;
        }

        @Override
        protected ZeroDate zeroDateAt(int column) {
            return text.startsWith("0000-00-00") ? zero : null;
        }

        @Override
        protected ZoneId wallClockZone(int column) {
            return zone;
        }

        @Override
        protected LocalDateTime localDateTimeAt(int column) {
            return fields;
        }

        @Override
        protected int rowCount() {
            return 1;
        }

        @Override
        protected int columnCount() {
            return 1;
        }

        @Override
        protected void moveTo(int row) {
            on = true;
        }

        @Override
        protected boolean isNullAt(int column) {
            return !on;
        }

        @Override
        protected String stringAt(int column) {
            return text;
        }

        @Override
        protected long longAt(int column) throws SQLException {
            throw new SQLException("not a number");
        }

        @Override
        protected double doubleAt(int column) throws SQLException {
            throw new SQLException("not a number");
        }

        @Override
        protected byte[] bytesAt(int column) {
            return text.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        }

        @Override
        protected boolean booleanAt(int column) {
            return false;
        }

        @Override
        protected Object objectAt(int column) {
            return Timestamp.valueOf(text);
        }

        @Override
        protected int columnIndexOf(String label) {
            return 0;
        }

        @Override
        protected ResultSetMetaData metaData() {
            return null;
        }

        @Override
        protected void release() {
        }
    }

    private static OneCell row(String text, ReadOnlyResultSet.ZeroDate zero, ZoneId zone)
            throws SQLException {
        OneCell cell = new OneCell(text, zero, zone);
        assertTrue(cell.next());
        return cell;
    }

    private static final String ZERO = "0000-00-00 00:00:00";

    @Test
    void refusedAZeroDateSaysWhichSwitchReadsIt() throws Exception {
        try (OneCell cell = row(ZERO, ReadOnlyResultSet.ZeroDate.REFUSE, null)) {
            for (Getter getter : new Getter[] {() -> cell.getDate(1), () -> cell.getTimestamp(1),
                    () -> cell.getObject(1), () -> cell.getObject(1, LocalDate.class),
                    () -> cell.getObject(1, LocalDateTime.class),
                    () -> cell.getObject(1, OffsetDateTime.class),
                    () -> cell.getTimestamp(1, Calendar.getInstance(TimeZone.getTimeZone("UTC")))}) {
                SQLDataException refused = assertThrows(SQLDataException.class, getter::get);
                assertEquals("22007", refused.getSQLState());
                assertTrue(refused.getMessage().contains("zeroDateTimeBehavior"),
                        refused.getMessage());
            }
            // Its time of day is midnight, as Connector/J reads it; the text is the text.
            assertEquals(Time.valueOf(LocalTime.MIDNIGHT), cell.getTime(1));
            assertEquals(LocalTime.MIDNIGHT, cell.getObject(1, LocalTime.class));
            assertEquals(ZERO, cell.getString(1));
            assertFalse(cell.wasNull());
        }
    }

    @Test
    void convertedToNullAZeroDateIsNullToEveryTemporalGetter() throws Exception {
        try (OneCell cell = row(ZERO, ReadOnlyResultSet.ZeroDate.NULL, null)) {
            for (Getter getter : new Getter[] {() -> cell.getDate(1), () -> cell.getTime(1),
                    () -> cell.getTimestamp(1), () -> cell.getObject(1),
                    () -> cell.getObject(1, LocalDate.class),
                    () -> cell.getObject(1, LocalDateTime.class),
                    () -> cell.getObject(1, LocalTime.class),
                    () -> cell.getObject(1, Instant.class),
                    () -> cell.getDate(1, Calendar.getInstance(TimeZone.getTimeZone("UTC"))),
                    () -> cell.getTimestamp(1, Calendar.getInstance(TimeZone.getTimeZone("UTC")))}) {
                assertNull(getter.get());
                assertTrue(cell.wasNull());
            }
            // Text stays text, as with Connector/J: not NULL.
            assertEquals(ZERO, cell.getString(1));
            assertFalse(cell.wasNull());
            assertEquals(ZERO, cell.getObject(1, String.class));
        }
    }

    @Test
    void roundedAZeroDateIsTheFirstOfJanuaryOfYearOne() throws Exception {
        try (OneCell cell = row(ZERO, ReadOnlyResultSet.ZeroDate.ROUND, null)) {
            assertEquals(Date.valueOf(LocalDate.of(1, 1, 1)), cell.getDate(1));
            assertEquals(Timestamp.valueOf(LocalDateTime.of(1, 1, 1, 0, 0)), cell.getTimestamp(1));
            assertEquals(LocalDate.of(1, 1, 1), cell.getObject(1, LocalDate.class));
            assertEquals(LocalDateTime.of(1, 1, 1, 0, 0),
                    cell.getObject(1, LocalDateTime.class));
            assertEquals(Time.valueOf(LocalTime.MIDNIGHT), cell.getTime(1));
            assertFalse(cell.wasNull());
            assertEquals(ZERO, cell.getString(1));
            // Read with a calendar in the calendar Timestamp counts in, Julian
            // before 1582: java.time's Gregorian one is two days off there.
            Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
            java.util.GregorianCalendar expected =
                    new java.util.GregorianCalendar(TimeZone.getTimeZone("UTC"));
            expected.clear();
            expected.set(1, Calendar.JANUARY, 1);
            assertEquals(expected.getTimeInMillis(), cell.getTimestamp(1, utc).getTime());
        }
    }

    @Test
    void aValueThatIsNoZeroDateIsReadAsBefore() throws Exception {
        try (OneCell cell = row("2026-07-01 10:00:00", ReadOnlyResultSet.ZeroDate.NULL, null)) {
            assertEquals(Timestamp.valueOf("2026-07-01 10:00:00"), cell.getTimestamp(1));
            assertFalse(cell.wasNull());
        }
    }

    @Test
    void aConnectionZoneMakesTheFieldsAPointInTimeThere() throws Exception {
        ZoneId utc = ZoneId.of("UTC");
        Instant tenUtc = Instant.parse("2026-07-01T10:00:00Z");
        try (OneCell cell = row("2026-07-01 10:00:00", null, utc)) {
            // A point in time: 10:00 in UTC.
            assertEquals(tenUtc, cell.getTimestamp(1).toInstant());
            assertEquals(tenUtc, cell.getObject(1, Instant.class));
            assertEquals(OffsetDateTime.parse("2026-07-01T10:00:00Z"),
                    cell.getObject(1, OffsetDateTime.class));
            // The fields: as stored.
            assertEquals(LocalDateTime.parse("2026-07-01T10:00:00"),
                    cell.getObject(1, LocalDateTime.class));
            assertEquals(Date.valueOf("2026-07-01"), cell.getDate(1));
            assertEquals(Time.valueOf("10:00:00"), cell.getTime(1));
            // A calendar names its own zone and wins - the JVM's too.
            assertEquals(Timestamp.valueOf("2026-07-01 10:00:00"),
                    cell.getTimestamp(1, Calendar.getInstance()));
            Calendar tokyo = Calendar.getInstance(TimeZone.getTimeZone("Asia/Tokyo"));
            assertEquals(Instant.parse("2026-07-01T01:00:00Z"),
                    cell.getTimestamp(1, tokyo).toInstant());
            // A null calendar is no calendar: the connection's zone.
            assertEquals(tenUtc, cell.getTimestamp(1, null).toInstant());
        }
    }

    @FunctionalInterface
    private interface Getter {
        Object get() throws SQLException;
    }

    /** 02:30 of a connection in UTC, on the day Vienna's clocks skip that hour. */
    @Test
    void anHourTheJvmsZoneSkipsIsThereInTheConnections() throws SQLException {
        java.util.TimeZone before = java.util.TimeZone.getDefault();
        java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Europe/Vienna"));
        try (OneCell cell = new OneCell("2024-03-31 02:30:00", null, java.time.ZoneOffset.UTC)) {
            assertTrue(cell.next());
            java.time.Instant at = java.time.Instant.parse("2024-03-31T02:30:00Z");
            assertEquals(at, cell.getTimestamp(1).toInstant());
            assertEquals(at, cell.getObject(1, java.time.OffsetDateTime.class).toInstant());
        } finally {
            java.util.TimeZone.setDefault(before);
        }
    }

    /** Fields a driver decoded itself, too: with the JVM's zone changed since the first value. */
    @Test
    void aCalendarsTimeIsMadeInTheZoneOfNow() throws SQLException {
        TimeZone before = TimeZone.getDefault();
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        try (OneCell cell = row("2026-07-01 10:00:00", null, null)) {
            cell.fields = LocalDateTime.of(2026, 7, 1, 10, 0);
            TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
            assertEquals(Time.valueOf("10:00:00"), cell.getTime(1));
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Tokyo"));
            assertEquals(LocalTime.of(10, 0).toSecondOfDay() * 1_000L,
                    cell.getTime(1, utc).getTime());
            TimeZone.setDefault(TimeZone.getTimeZone("America/New_York"));
            assertEquals(Instant.parse("2026-07-01T10:00:00Z"),
                    cell.getTimestamp(1, utc).toInstant());
        } finally {
            TimeZone.setDefault(before);
        }
    }

    /**
     * A calendar says how to read fields without a zone and leaves a moment alone, also one
     * in a spelling only one of the two readers takes.
     */
    @Test
    void aCalendarLeavesAMomentAlone() throws SQLException {
        java.util.Calendar tokyo = java.util.Calendar.getInstance(
                java.util.TimeZone.getTimeZone("Asia/Tokyo"));
        for (String[] one : new String[][] {
            {"2024-05-06 07:08:09+02", "2024-05-06T05:08:09Z"},
            {"2024-05-06 07:08:09+2", "2024-05-06T05:08:09Z"},
            {"12024-05-06 07:08:09+02", "+12024-05-06T05:08:09Z"},
            {"2024-05-06 07:08:09", "2024-05-05T22:08:09Z"}}) {
            try (OneCell cell = new OneCell(one[0], null, null)) {
                assertTrue(cell.next());
                assertEquals(java.time.Instant.parse(one[1]),
                        cell.getTimestamp(1, tokyo).toInstant(), one[0]);
            }
        }
    }
}
