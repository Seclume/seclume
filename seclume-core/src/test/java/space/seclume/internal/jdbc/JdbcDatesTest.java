package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Date;
import java.sql.SQLDataException;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.util.Calendar;
import java.util.SplittableRandom;
import java.util.TimeZone;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/** The fields of the java.sql classes, before Christ and in the calendar of before 1582 too. */
@Isolated("sets the JVM's default time zone")
class JdbcDatesTest {

    private final TimeZone before = TimeZone.getDefault();
    private final Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));

    @BeforeEach
    void inBerlin() {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Berlin"));
    }

    @AfterEach
    void putTheZoneBack() {
        TimeZone.setDefault(before);
    }

    /** The JDK's own answer leaves out the era: the year 44. */
    @Test
    void aDayBeforeChristIsOne() {
        for (LocalDate day : new LocalDate[] {LocalDate.of(-43, 3, 15), LocalDate.of(0, 12, 31),
                LocalDate.of(1, 1, 1), LocalDate.of(1500, 3, 1), LocalDate.of(1582, 10, 4),
                LocalDate.of(1582, 10, 15), LocalDate.of(1583, 1, 1), LocalDate.of(1583, 1, 2),
                LocalDate.of(2026, 12, 27)}) {
            assertEquals(day, JdbcDates.day(Date.valueOf(day)), day.toString());
            LocalDateTime at = day.atTime(1, 2, 3, 450_000_000);
            assertEquals(at, JdbcDates.fields(Timestamp.valueOf(at)), at.toString());
        }
    }

    @Test
    void fromTheReformOnItIsTheJdksAnswer() {
        SplittableRandom random = new SplittableRandom(25);
        for (int i = 0; i < 20_000; i++) {
            Timestamp at = new Timestamp(random.nextLong(-12_212_467_200_000L, 253_402_300_799_000L));
            at.setNanos(random.nextInt(1_000_000_000));
            assertEquals(at.toLocalDateTime(), JdbcDates.fields(at));
            assertEquals(new Date(at.getTime()).toLocalDate(), JdbcDates.day(new Date(at.getTime())));
        }
    }

    /** What a clock in the calendar's zone shows, and back: also where the calendars differ. */
    @Test
    void theFieldsInACalendarsZoneNameTheSameMoment() throws Exception {
        for (String text : new String[] {"2024-06-01 00:30:00.123456789", "1583-01-01 00:00:00",
                "1582-10-10 12:00:00", "1500-03-01 10:00:00.5", "0001-01-01 00:00:00"}) {
            Timestamp at = Timestamp.valueOf(text);
            LocalDateTime there = JdbcDates.fieldsIn(at, utc);
            assertEquals(at, JdbcDates.standing(there, utc), text);
            assertEquals(there, JdbcDates.momentIn(at, utc).toLocalDateTime(), text);
        }
        assertEquals("1500-03-01T09:00:00.500Z",
                JdbcDates.momentIn(Timestamp.valueOf("1500-03-01 10:00:00.5"), utc).toString());
        assertEquals("2024-05-31T22:30Z",
                JdbcDates.momentIn(Timestamp.valueOf("2024-06-01 00:30:00"), utc).toString());
        assertEquals(LocalDate.of(2024, 5, 31), JdbcDates.dayIn(Date.valueOf("2024-06-01"), utc));
    }

    /** An old moment as a Timestamp says the fields it was written with. */
    @Test
    void anOldMomentKeepsItsFields() {
        TimeZone.setDefault(TimeZone.getTimeZone("GMT+01:00"));
        for (String text : new String[] {"1331-06-08T15:40:16.930298842+01:00",
                "-0043-03-15T01:02:03+01:00", "1582-12-31T23:00:00+01:00",
                "1583-01-01T00:00:00+01:00", "2024-06-01T00:30:00.5+01:00"}) {
            OffsetDateTime moment = OffsetDateTime.parse(text);
            assertEquals(moment.toLocalDateTime(), JdbcDates.fields(JdbcDates.stamp(moment)), text);
        }
        OffsetDateTime modern = OffsetDateTime.parse("2024-06-01T00:30:00.5+05:45");
        assertEquals(modern.toInstant(), JdbcDates.stamp(modern).toInstant());
    }

    /** No zone moves an open end: it came back as a day in the year 169108098. */
    @Test
    void anOpenEndStaysOne() {
        for (long end : new long[] {PostgresTime.INFINITY, PostgresTime.MINUS_INFINITY}) {
            Timestamp stamp = new Timestamp(end);
            Date day = new Date(end);
            assertSame(stamp, JdbcDates.standing(stamp, utc));
            assertSame(day, JdbcDates.standing(day, utc));
            assertDoesNotThrow(() -> JdbcDates.sendable(stamp));
        }
    }

    @Test
    void aValueWithoutACalendarOfItsOwnStays() {
        Timestamp stamp = Timestamp.valueOf("2024-06-01 00:30:00");
        Date day = Date.valueOf("2024-06-01");
        Time time = Time.valueOf("10:11:12");
        for (Calendar none : new Calendar[] {null, Calendar.getInstance()}) {
            assertSame(stamp, JdbcDates.standing(stamp, none));
            assertSame(day, JdbcDates.standing(day, none));
            assertSame(time, JdbcDates.standing(time, none));
        }
        assertEquals(Instant.parse("2024-06-01T00:30:00Z"),
                JdbcDates.standing(stamp, utc).toInstant());
        assertEquals(Instant.parse("2024-06-01T00:00:00Z").toEpochMilli(),
                JdbcDates.standing(day, utc).getTime());
        assertEquals(Instant.parse("1970-01-01T10:11:12Z").toEpochMilli(),
                JdbcDates.standing(time, utc).getTime());
    }

    /** The 29th of February 1500 is a day of the old calendar's, and of no server's. */
    @Test
    void aDayNobodyHasIsRefusedWhenItIsBound() throws Exception {
        Date day = new Date(new java.util.GregorianCalendar(1500, Calendar.FEBRUARY, 29).getTimeInMillis());
        SQLDataException refused = assertThrows(SQLDataException.class, () -> JdbcDates.sendable(day));
        assertEquals("22008", refused.getSQLState());
        assertThrows(SQLDataException.class, () -> JdbcDates.sendable(new Timestamp(day.getTime())));
        assertThrows(SQLDataException.class,
                () -> JdbcDates.momentIn(Timestamp.valueOf("1500-03-01 00:30:00"), utc));
        JdbcDates.sendable(Date.valueOf("1500-03-01"));
        JdbcDates.sendable(Date.valueOf("2024-02-29"));
        JdbcDates.sendable("1500-02-29");
        JdbcDates.sendable(null);
        assertTrue(JdbcDates.modern(System.currentTimeMillis()));
    }
}
