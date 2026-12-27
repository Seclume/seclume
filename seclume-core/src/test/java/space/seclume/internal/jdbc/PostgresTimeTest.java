package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.TimeZone;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

@Isolated("sets the JVM's default time zone")
class PostgresTimeTest {

    private final TimeZone before = TimeZone.getDefault();

    @AfterEach
    void putTheZoneBack() {
        TimeZone.setDefault(before);
    }

    /** 02:30 is there twice on the night the clocks go back; only the offset says which. */
    @Test
    void aTimestampSaysWhichOfTheTwoHoursItIs() {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
        assertEquals("2024-10-27 02:30:00+02:00",
                PostgresTime.of(Timestamp.from(Instant.parse("2024-10-27T00:30:00Z"))));
        assertEquals("2024-10-27 02:30:00+01:00",
                PostgresTime.of(Timestamp.from(Instant.parse("2024-10-27T01:30:00Z"))));
    }

    /** java.time writes a plus and a minus, which PostgreSQL reads as something else. */
    @Test
    void yearsOutsideFourDigitsAreWrittenAsPostgresReadsThem() {
        assertEquals("12024-01-02", PostgresTime.of(LocalDate.of(12024, 1, 2)));
        assertEquals("0001-01-02", PostgresTime.of(LocalDate.of(1, 1, 2)));
        assertEquals("0001-12-31 BC", PostgresTime.of(LocalDate.of(0, 12, 31)));
        assertEquals("0044-03-15 01:02:03.5 BC",
                PostgresTime.of(LocalDateTime.of(-43, 3, 15, 1, 2, 3, 500_000_000)));
        assertEquals("10:11:00", PostgresTime.of(LocalTime.of(10, 11)));
    }

    /** What an open end is in Java goes back as the open end, and the day beside it does not. */
    @Test
    void infinityIsWrittenAsInfinity() {
        assertEquals("infinity", PostgresTime.of(new Timestamp(PostgresTime.INFINITY)));
        assertEquals("-infinity", PostgresTime.of(new Timestamp(PostgresTime.MINUS_INFINITY)));
        assertEquals("infinity", PostgresTime.of(new java.sql.Date(PostgresTime.INFINITY)));
        assertEquals("-infinity", PostgresTime.of(new java.sql.Date(PostgresTime.MINUS_INFINITY)));
        assertEquals("infinity", PostgresTime.of(LocalDate.MAX));
        assertEquals("-infinity", PostgresTime.of(LocalDate.MIN));
        assertEquals("infinity", PostgresTime.of(LocalDateTime.MAX));
        assertEquals("-infinity", PostgresTime.of(LocalDateTime.MIN));
        assertEquals("infinity", PostgresTime.of(java.time.OffsetDateTime.MAX));
        assertEquals("-infinity", PostgresTime.of(java.time.OffsetDateTime.MIN));
        assertEquals("999999999-12-30", PostgresTime.of(LocalDate.MAX.minusDays(1)));
        assertEquals("2024-05-06", PostgresTime.of(java.sql.Date.valueOf("2024-05-06")));
    }

    /**
     * Before a zone had a standard time its offset had seconds, which java.sql and java.time
     * count differently: the text has to be the moment and its fields.
     */
    @Test
    void anOldTimestampKeepsItsFieldsAndItsMoment() {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
        Timestamp old = Timestamp.valueOf("1850-06-01 12:00:00");
        String text = PostgresTime.of(old);
        assertEquals("1850-06-01 12:00:00", text.substring(0, 19));
        java.time.ZoneOffset offset = java.time.ZoneOffset.of(text.substring(19));
        assertEquals(old.getTime(), LocalDateTime.of(1850, 6, 1, 12, 0)
                .toInstant(offset).toEpochMilli());
        Timestamp early = Timestamp.valueOf("1969-12-31 23:59:59.25");
        assertEquals("1969-12-31 23:59:59.25+01:00", PostgresTime.of(early));
    }

    /**
     * Before 1583 the fields of a Timestamp are days beside java.time's, and before Christ
     * the JDK leaves out the era. The offset between the two was no offset, and binding
     * 0001-01-01 - a usual "no date" - ended the connection; 44 BC was stored as the year 44.
     */
    @Test
    void aTimestampOfTheOldCalendarKeepsItsFields() {
        TimeZone.setDefault(TimeZone.getTimeZone("GMT+01:00"));
        for (String text : new String[] {"0001-01-01 00:00:00", "1500-03-01 10:00:00",
                "1582-10-04 23:59:59", "1582-10-15 00:00:00", "1582-12-31 23:59:59",
                "1583-01-01 00:00:00", "1583-01-02 01:00:00"}) {
            assertEquals(text + "+01:00", PostgresTime.of(Timestamp.valueOf(text)));
            assertEquals(text.substring(0, 10),
                    PostgresTime.of(java.sql.Date.valueOf(text.substring(0, 10))));
        }
        assertEquals("0044-03-15 01:02:03.5+01:00 BC", PostgresTime.of(
                Timestamp.valueOf(LocalDateTime.of(-43, 3, 15, 1, 2, 3, 500_000_000))));
        assertEquals("0044-03-15 BC",
                PostgresTime.of(java.sql.Date.valueOf(LocalDate.of(-43, 3, 15))));
        assertEquals("22:30:00Z", PostgresTime.of(java.time.OffsetTime.parse("22:30Z")));
    }
}
