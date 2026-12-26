package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.SimpleTimeZone;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/** The arithmetic is {@code Timestamp.valueOf}, whatever the zone and the time of year. */
@Isolated("sets the JVM's default time zone")
class StampsByArithmeticTest {

    private static void in(TimeZone zone, Runnable test) {
        TimeZone before = TimeZone.getDefault();
        TimeZone.setDefault(zone);
        try {
            test.run();
        } finally {
            TimeZone.setDefault(before);
        }
    }

    private static void same(LocalStamps stamps, LocalDateTime fields) {
        Timestamp expected = Timestamp.valueOf(fields);
        Timestamp stamp = stamps.of(fields);
        assertEquals(expected, stamp, () -> TimeZone.getDefault().getID() + " " + fields);
        assertEquals(expected.getTime(), stamp.getTime());
    }

    @Test
    void everyTimeOfYearInZonesOfEveryKind() {
        TimeZone odd = new SimpleTimeZone(5_025_000, "odd", 3, 8, -1, 7_200_000, 9, -1, 1, 7_200_000,
                1_800_000);
        for (TimeZone zone : new TimeZone[] {TimeZone.getTimeZone("UTC"), odd,
            TimeZone.getTimeZone("Europe/Vienna"), TimeZone.getTimeZone("America/New_York"),
            TimeZone.getTimeZone("Australia/Lord_Howe"), TimeZone.getTimeZone("Pacific/Apia"),
            TimeZone.getTimeZone("Africa/Casablanca"), TimeZone.getTimeZone("Asia/Kathmandu"),
            TimeZone.getTimeZone("America/Caracas"), TimeZone.getTimeZone("GMT-03:30"),
            // Two changes within a fortnight, the second taking the first back.
            TimeZone.getTimeZone("America/Recife"), TimeZone.getTimeZone("Asia/Gaza"),
            TimeZone.getTimeZone("America/Argentina/Tucuman"),
            // By hand, with a name java.time knows another zone by.
            new SimpleTimeZone(3_600_000, "Europe/Vienna", 3, 1, 0, 7_200_000, 8, 1, 0, 7_200_000)}) {
            in(zone, () -> {
                LocalStamps stamps = LocalStamps.here();
                LocalDateTime at = LocalDateTime.of(1969, 12, 30, 0, 0);
                for (; at.getYear() < 2101; at = at.plusHours(11).plusNanos(1_000_001)) {
                    same(stamps, at);
                }
            });
        }
    }

    /** Every quarter of an hour of the days around the changes, asked twice. */
    @Test
    void theHoursAroundAChange() {
        in(TimeZone.getTimeZone("Europe/Vienna"), () -> {
            LocalStamps stamps = LocalStamps.here();
            for (int year : new int[] {1970, 1980, 1996, 2026, 2037, 2038, 2099}) {
                for (int month : new int[] {3, 4, 9, 10}) {
                    LocalDateTime at = LocalDateTime.of(year, month, 1, 0, 0);
                    for (int i = 0; i < 31 * 96; i++) {
                        same(stamps, at);
                        at = at.plusMinutes(15);
                    }
                }
            }
        });
    }

    @Test
    void theEdgesOfWhatIsKept() {
        for (String zone : new String[] {"UTC", "Asia/Tokyo", "America/New_York"}) {
            in(TimeZone.getTimeZone(zone), () -> {
                LocalStamps stamps = LocalStamps.here();
                for (LocalDateTime at : new LocalDateTime[] {LocalDateTime.of(1969, 12, 31, 23, 59, 59),
                    LocalDateTime.of(1970, 1, 1, 0, 0), LocalDateTime.of(2099, 12, 31, 23, 59, 59),
                    LocalDateTime.of(2100, 1, 1, 0, 0), LocalDateTime.of(1582, 10, 10, 0, 0),
                    LocalDateTime.of(9999, 12, 31, 23, 59, 59, 999_999_999)}) {
                    same(stamps, at);
                }
            });
        }
    }

    /** Where a zone does not change it is arithmetic: the JDK's own way is six times as slow. */
    @Test
    void mostOfAYearIsReckoned() throws Exception {
        java.lang.reflect.Method offset = LocalStamps.class.getDeclaredMethod("offsetIn", long.class);
        offset.setAccessible(true);
        TimeZone before = TimeZone.getDefault();
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Europe/Vienna"));
            LocalStamps vienna = LocalStamps.here();
            assertEquals(3_600, offset.invoke(vienna, 1_768_435_200L), "January 2026");
            assertEquals(7_200, offset.invoke(vienna, 1_784_073_600L), "July 2026");
            assertEquals(Integer.MAX_VALUE, offset.invoke(vienna, 1_774_700_000L), "March 2026");
        } finally {
            TimeZone.setDefault(before);
        }
    }

    /** The zone of the JVM can be set: what is kept is kept for the one it was found in. */
    @Test
    void anotherZoneIsAnotherTable() {
        LocalDateTime noon = LocalDateTime.of(2026, 1, 15, 12, 0);
        LocalStamps[] vienna = new LocalStamps[1];
        in(TimeZone.getTimeZone("Europe/Vienna"), () -> {
            vienna[0] = LocalStamps.here();
            same(vienna[0], noon);
            assertSame(vienna[0], LocalStamps.here());
        });
        in(TimeZone.getTimeZone("Asia/Tokyo"), () -> {
            assertNotSame(vienna[0], LocalStamps.here());
            same(LocalStamps.here(), noon);
        });
    }
}
