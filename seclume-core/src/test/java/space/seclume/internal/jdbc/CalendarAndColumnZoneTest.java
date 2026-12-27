package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;

/**
 * Two things {@link ReadOnlyResultSet} decides per cell, without a server:
 * which column's {@link ReadOnlyResultSet#wallClockZone} a getter asks
 * (only the column read, never its neighbour), and how a calendar other
 * than the JVM's reads fields without an offset - Julian before 1583,
 * as {@code Timestamp} itself counts, and keeping the nanoseconds.
 *
 * <p>Every zone here is picked to differ from the JVM's at the instants
 * read, so the tests mean the same on a machine in UTC and in Tokyo.
 */
class CalendarAndColumnZoneTest {

    /** Columns of text; each column's wall-clock zone as given, none past the last. */
    private static final class Cells extends ReadOnlyResultSet {

        private final String[] texts;
        private final ZoneId[] zones;
        private boolean on;
        /** What the driver has decoded, and of which column. */
        private OffsetDateTime decoded;
        private int decodedColumn;

        Cells(String[] texts, ZoneId[] zones) {
            super(null);
            this.texts = texts;
            this.zones = zones;
        }

        @Override
        protected ZoneId wallClockZone(int column) {
            return column >= 0 && column < zones.length ? zones[column] : null;
        }

        @Override
        protected Object temporalAt(int column) {
            return column == decodedColumn ? decoded : null;
        }

        @Override
        protected int rowCount() {
            return 1;
        }

        @Override
        protected int columnCount() {
            return texts.length;
        }

        @Override
        protected void moveTo(int row) {
            on = true;
        }

        @Override
        protected boolean isNullAt(int column) {
            return !on || texts[column] == null;
        }

        @Override
        protected String stringAt(int column) {
            return texts[column];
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
            return texts[column].getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        }

        @Override
        protected boolean booleanAt(int column) {
            return false;
        }

        @Override
        protected Object objectAt(int column) {
            return Timestamp.valueOf(texts[column]);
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

    private static Cells row(String[] texts, ZoneId... zones) throws SQLException {
        Cells cells = new Cells(texts, zones);
        assertTrue(cells.next());
        return cells;
    }

    /** A zone whose offset at {@code when} is not the JVM's. */
    private static ZoneId notTheJvms(LocalDateTime when) {
        ZoneOffset jvm = ZoneId.systemDefault().getRules().getOffset(when);
        for (String id : new String[] {"Pacific/Kiritimati", "Asia/Tokyo", "America/Denver"}) {
            ZoneId zone = ZoneId.of(id);
            if (!zone.getRules().getOffset(when).equals(jvm)) {
                return zone;
            }
        }
        throw new AssertionError("no zone apart from " + jvm);
    }

    /** The fields read in the calendar Timestamp counts in, Julian before 1582-10-15. */
    private static long julianOrGregorian(LocalDateTime fields, TimeZone zone) {
        GregorianCalendar wall = new GregorianCalendar(zone);
        wall.clear();
        int year = fields.getYear();
        if (year <= 0) {
            wall.set(Calendar.ERA, GregorianCalendar.BC);
            year = 1 - year;
        }
        wall.set(year, fields.getMonthValue() - 1, fields.getDayOfMonth(), fields.getHour(),
                fields.getMinute(), fields.getSecond());
        return wall.getTimeInMillis();
    }

    private static final LocalDateTime JULY = LocalDateTime.of(2026, 7, 1, 10, 0);

    @Test
    void aGetterAsksTheZoneOfItsOwnColumn() throws Exception {
        ZoneId zone = notTheJvms(JULY);
        String text = "2026-07-01 10:00:00";
        // The first column has a zone, the second none - read the other way
        // round, the answers would swap.
        try (Cells cells = row(new String[] {text, text}, zone, null)) {
            assertEquals(Timestamp.from(JULY.atZone(zone).toInstant()), cells.getTimestamp(1));
            assertEquals(Timestamp.valueOf(JULY), cells.getTimestamp(2));
            assertEquals(JULY.atZone(zone).toOffsetDateTime(),
                    cells.getObject(1, OffsetDateTime.class));
            assertEquals(JULY.atZone(ZoneId.systemDefault()).toOffsetDateTime(),
                    cells.getObject(2, OffsetDateTime.class));
        }
        try (Cells cells = row(new String[] {text, text}, null, zone)) {
            assertEquals(Timestamp.valueOf(JULY), cells.getTimestamp(1));
            assertEquals(Timestamp.from(JULY.atZone(zone).toInstant()), cells.getTimestamp(2));
            assertEquals(JULY.atZone(ZoneId.systemDefault()).toOffsetDateTime(),
                    cells.getObject(1, OffsetDateTime.class));
            assertEquals(JULY.atZone(zone).toOffsetDateTime(),
                    cells.getObject(2, OffsetDateTime.class));
        }
    }

    @Test
    void aCalendarReadsFieldsWithoutAnOffsetAndKeepsTheNanoseconds() throws Exception {
        TimeZone zone = TimeZone.getTimeZone(notTheJvms(JULY));
        Calendar calendar = Calendar.getInstance(zone);
        try (Cells cells = row(new String[] {"2026-07-01 10:00:00.123456789"})) {
            Timestamp read = cells.getTimestamp(1, calendar);
            assertEquals(JULY.atZone(zone.toZoneId()).toInstant().toEpochMilli() + 123,
                    read.getTime());
            assertEquals(123_456_789, read.getNanos());
        }
    }

    @Test
    void aCalendarLeavesAValueWithAnOffsetAsItSaysItself() throws Exception {
        TimeZone zone = TimeZone.getTimeZone(notTheJvms(JULY));
        String text = "2026-07-01 10:00:00+02:00";
        try (Cells cells = row(new String[] {text})) {
            assertEquals(cells.getTimestamp(1), cells.getTimestamp(1, Calendar.getInstance(zone)));
        }
    }

    /** The day and the time of a moment are those of the calendar's zone, not of the JVM's. */
    @Test
    void theDayAndTheTimeOfAMomentAreTheCalendars() throws Exception {
        for (String id : new String[] {"Pacific/Kiritimati", "America/Los_Angeles"}) {
            ZoneId zone = ZoneId.of(id);
            Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone(zone));
            java.time.ZonedDateTime there = OffsetDateTime.parse("2026-07-01T10:00:00Z")
                    .atZoneSameInstant(zone);
            long day = there.toLocalDate().atStartOfDay(zone).toInstant().toEpochMilli();
            long time = there.toLocalTime().atDate(java.time.LocalDate.EPOCH).atZone(zone)
                    .toInstant().toEpochMilli();
            try (Cells cells = row(new String[] {"2026-07-01 10:00:00+00"})) {
                assertEquals(day, cells.getDate(1, calendar).getTime(), id);
                assertEquals(time, cells.getTime(1, calendar).getTime(), id);
            }
            // And one the driver has decoded already: its own column's, not a neighbour's.
            try (Cells cells = row(new String[] {"2026-07-01 10:00:00", "2026-07-01 10:00:00",
                    "2026-07-01 10:00:00"})) {
                cells.decoded = OffsetDateTime.parse("2026-07-01T10:00:00Z");
                cells.decodedColumn = 0;
                assertEquals(day, cells.getDate(1, calendar).getTime(), id);
                assertEquals(time, cells.getTime(1, calendar).getTime(), id);
            }
            // A timetz is a moment on the epoch day already.
            try (Cells cells = row(new String[] {"10:00:00+05:30"})) {
                assertEquals(java.time.LocalTime.of(4, 30).toSecondOfDay() * 1000L,
                        cells.getTime(1, calendar).getTime(), id);
            }
        }
    }

    /** With a calendar, infinity overflowed and -infinity was a day in the far future. */
    @Test
    void anOpenEndIsOneWithACalendarToo() throws Exception {
        Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone(notTheJvms(JULY)));
        try (Cells cells = row(new String[] {"infinity", "-infinity"})) {
            for (int column = 1; column <= 2; column++) {
                assertEquals(cells.getTimestamp(column), cells.getTimestamp(column, calendar));
                assertEquals(cells.getDate(column), cells.getDate(column, calendar));
            }
            assertTrue(cells.getTimestamp(2, calendar).getTime() < 0);
        }
    }

    /** At ten in the morning of London it was still the day before on Kiritimati, by the sun. */
    @Test
    void aMomentBeforeChristIsOnTheCalendarsDayToo() throws Exception {
        TimeZone zone = TimeZone.getTimeZone("Pacific/Kiritimati");
        java.time.LocalDate there = OffsetDateTime.parse("-0043-03-15T10:00:00Z")
                .atZoneSameInstant(zone.toZoneId()).toLocalDate();
        assertEquals(14, there.getDayOfMonth());
        try (Cells cells = row(new String[] {"0044-03-15 10:00:00+00 BC"})) {
            assertEquals(julianOrGregorian(there.atStartOfDay(), zone),
                    cells.getDate(1, Calendar.getInstance(zone)).getTime());
        }
    }

    @Test
    void aDayBeforeChristIsOneWithACalendarToo() throws Exception {
        TimeZone zone = TimeZone.getTimeZone("Asia/Tokyo");
        try (Cells cells = row(new String[] {"0044-03-15 BC"})) {
            assertEquals(julianOrGregorian(LocalDateTime.of(-43, 3, 15, 0, 0), zone),
                    cells.getDate(1, Calendar.getInstance(zone)).getTime());
        }
    }

    /** What a Timestamp of before 1583 was written with is what it is read as. */
    @Test
    void anOldMomentIsReadInTheCalendarOfTimestamp() throws Exception {
        String written = PostgresTime.of(Timestamp.valueOf("1331-06-08 15:40:16.93"));
        try (Cells cells = row(new String[] {written})) {
            assertEquals(Timestamp.valueOf("1331-06-08 15:40:16.93"), cells.getTimestamp(1));
            assertEquals(OffsetDateTime.parse(written.replace(' ', 'T')).toInstant(),
                    cells.getObject(1, java.time.Instant.class));
        }
    }

    @Test
    void beforeTheGregorianReformAndInItsYearTheCalendarIsJulian() throws Exception {
        // 1582 is still Julian until 15 October: 1 January read through
        // java.time would land ten days off. 1000 and 1582 take the
        // Gregorian calendar's own path, not the one for years before 1.
        for (String text : new String[] {"1582-01-01 12:34:56", "1582-10-04 23:59:59",
                "1000-03-01 08:00:00", "0001-01-01 00:00:00"}) {
            LocalDateTime fields = Timestamp.valueOf(text).toLocalDateTime();
            TimeZone zone = TimeZone.getTimeZone(notTheJvms(fields));
            try (Cells cells = row(new String[] {text})) {
                assertEquals(julianOrGregorian(fields, zone),
                        cells.getTimestamp(1, Calendar.getInstance(zone)).getTime(), text);
                // A date has no fraction of a second to cover what the
                // calendar was left holding: the milliseconds are zero.
                assertEquals(julianOrGregorian(fields.toLocalDate().atStartOfDay(), zone),
                        cells.getDate(1, Calendar.getInstance(zone)).getTime(), text);
            }
        }
    }

    @Test
    void fromTheYearAfterTheReformJavaTimeReadsTheFields() throws Exception {
        for (String text : new String[] {"1583-01-01 00:00:00", "1970-01-01 00:00:00"}) {
            LocalDateTime fields = Timestamp.valueOf(text).toLocalDateTime();
            TimeZone zone = TimeZone.getTimeZone(notTheJvms(fields));
            try (Cells cells = row(new String[] {text})) {
                assertEquals(fields.atZone(zone.toZoneId()).toInstant().toEpochMilli(),
                        cells.getTimestamp(1, Calendar.getInstance(zone)).getTime(), text);
            }
        }
    }
}
