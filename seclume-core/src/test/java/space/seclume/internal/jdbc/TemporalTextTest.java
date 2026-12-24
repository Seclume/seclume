package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Date;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.util.List;
import java.util.SplittableRandom;
import java.util.TimeZone;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * Dates and times read as they stand, not by way of {@code java.sql} and the JVM's zone.
 */
@Isolated("sets the JVM's default time zone")
class TemporalTextTest {

    private final TimeZone before = TimeZone.getDefault();

    @AfterEach
    void putTheZoneBack() {
        TimeZone.setDefault(before);
    }

    private static ResultSet of(String text) throws Exception {
        ListResultSet rows = new ListResultSet(new String[] {"value"},
                new int[] {Types.VARCHAR}, new String[] {"varchar"},
                List.<Object[]>of(new Object[] {text}));
        assertTrue(rows.next());
        return rows;
    }

    /** The hour a zone skips is there in a column without a zone - a UTC time, say. */
    @Test
    void anHourTheJvmsZoneSkipsIsReadAsItStands() throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
        LocalDateTime skipped = LocalDateTime.of(2024, 3, 31, 2, 30);
        try (ResultSet rows = of("2024-03-31 02:30:00")) {
            assertEquals(skipped, rows.getObject(1, LocalDateTime.class));
            assertEquals(skipped.toLocalTime(), rows.getObject(1, LocalTime.class));
            assertEquals(skipped.toLocalDate(), rows.getObject(1, LocalDate.class));
        }
    }

    /** A moment is the time of day of its own day here, in summer too. */
    @Test
    void theTimeOfAMomentIsTheOneOfItsDay() throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
        try (ResultSet rows = of("2024-07-02 01:04:05.25+00")) {
            assertEquals("03:04:05", rows.getTime(1).toString());
            assertEquals(LocalTime.of(3, 4, 5, 250_000_000), rows.getObject(1, LocalTime.class));
            assertEquals(OffsetDateTime.parse("2024-07-02T01:04:05.25Z"),
                    rows.getObject(1, OffsetDateTime.class));
        }
    }

    @Test
    void aFractionOfASecondAndAnOffsetAreKept() throws Exception {
        try (ResultSet rows = of("13:14:15.678901")) {
            assertEquals(LocalTime.of(13, 14, 15, 678_901_000),
                    rows.getObject(1, LocalTime.class));
        }
        try (ResultSet rows = of("13:14:15.5+02:30")) {
            assertEquals(OffsetTime.parse("13:14:15.5+02:30"),
                    rows.getObject(1, OffsetTime.class));
        }
    }

    /** JDBC's conversion table: getTimestamp of a DATE is its midnight. */
    @Test
    void aDateIsItsMidnight() throws Exception {
        try (ResultSet rows = of("2024-02-29")) {
            assertEquals(Timestamp.valueOf("2024-02-29 00:00:00"), rows.getTimestamp(1));
        }
    }

    @Test
    void theEraAndAYearOfFiveDigitsAreRead() throws Exception {
        try (ResultSet rows = of("0044-03-15 BC")) {
            assertEquals(LocalDate.of(-43, 3, 15), rows.getObject(1, LocalDate.class));
            assertEquals(Date.valueOf(LocalDate.of(-43, 3, 15)), rows.getDate(1));
        }
        try (ResultSet rows = of("12024-01-02 03:04:05")) {
            assertEquals(LocalDateTime.of(12024, 1, 2, 3, 4, 5),
                    rows.getObject(1, LocalDateTime.class));
            assertEquals(Timestamp.valueOf(LocalDateTime.of(12024, 1, 2, 3, 4, 5)),
                    rows.getTimestamp(1));
        }
        // Ten days java.sql's calendar does not have.
        try (ResultSet rows = of("1582-10-10")) {
            assertEquals(LocalDate.of(1582, 10, 10), rows.getObject(1, LocalDate.class));
        }
    }

    @Test
    void whatPostgresWritesIsWhatIsRead() {
        SplittableRandom random = new SplittableRandom(20261224);
        TemporalText text = new TemporalText();
        for (int i = 0; i < 100_000; i++) {
            LocalDateTime at = LocalDateTime.ofEpochSecond(
                    random.nextLong(-200_000_000_000L, 9_000_000_000_000L),
                    random.nextInt(1_000_000) * 1000, java.time.ZoneOffset.UTC);
            OffsetDateTime zoned = at.atOffset(java.time.ZoneOffset.ofTotalSeconds(
                    random.nextInt(-64_800, 64_801)));
            assertTrue(text.read(PostgresTime.of(at)), at::toString);
            assertTrue(text.hasDate() && text.hasTime() && !text.hasOffset());
            assertEquals(at, text.fields());
            assertTrue(text.read(PostgresTime.of(zoned)), zoned::toString);
            assertEquals(zoned, text.zoned());
            assertTrue(text.read(PostgresTime.of(at.toLocalDate())));
            assertEquals(at.toLocalDate(), text.date());
            assertFalse(text.hasTime());
        }
    }

    @Test
    void anythingElseIsLeftToTheGeneralWay() {
        TemporalText text = new TemporalText();
        for (String other : new String[] {"", " ", "2024", "2024-02-30", "2024-13-01", "2023-02-29",
            "2024-02-29 24:00:00", "24:00:00", "10:60:00", "10:11:60", "10:11:12.", "-01:02:03",
            "838:59:59", "2024-02-29 10:11:12.1234567891", "2024-02-29 10:11:12+19",
            "2024-02-29 10:11:12 Europe/Vienna", "2024-02-29 10:11:12+2", "infinity",
            "2024-02-29x10:11:12", "10:11:12 BC", "0000-00-00", "2024-2-9", "x"}) {
            assertFalse(text.read(other), other);
        }
    }

    /** What it says no to is read the general way, and what it says yes to is not looked at again. */
    @Test
    void itTakesTheseShapesAndNoOthers() {
        for (String text : new String[] {"2024-01-31", "  2024-02-29  ", "2024-02-28",
            "2024-01-02 03:04", "2024-01-02T03:04:05Z", "13:14", "0044-03-15 BC",
            "123456-01-02", "12:00:00.123456789", "12:00:00+12:59"}) {
            assertTrue(new TemporalText().read(text), text);
        }
        for (String text : new String[] {"", "12", "BC", " BC", "2024-13", "2024-00", "2024-01-32",
            "2024-02-30", "2023-02-29", "2024-01-00", " 202-01-02", "2024-01-02 25",
            "2024-01-02 12:60", "2024-01-02 :30", "2024-01-02 3", "12:00:60",
            "12:00:00.1234567890", "12:00:00+12:60", "12:00:00+19", "12:00:00 x",
            "2024-01-02x03:04", "12:00 BC"}) {
            assertFalse(new TemporalText().read(text), text);
        }
    }
}
