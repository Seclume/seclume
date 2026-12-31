package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.sql.Date;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.util.SimpleTimeZone;
import java.util.SplittableRandom;
import java.util.TimeZone;
import java.util.function.Supplier;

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
        there(stamps, expected.getTime(), expected.getNanos());
        LocalDate day = fields.toLocalDate();
        assertEquals(Date.valueOf(day).getTime(), stamps.of(day).getTime(), day::toString);
        LocalTime time = fields.toLocalTime();
        assertEquals(Time.valueOf(time).getTime(), stamps.of(time).getTime(), time::toString);
    }

    /** From the moment to the fields: what the JDK's own classes say. */
    private static void there(LocalStamps stamps, long millis, int nanos) {
        Timestamp asked = new Timestamp(millis);
        asked.setNanos(nanos);
        Timestamp expected = (Timestamp) asked.clone();
        String where = TimeZone.getDefault().getID() + " " + millis;
        assertEquals(orRefused(expected::toLocalDateTime), orRefused(() -> stamps.fields(asked)),
                where);
        assertEquals(orRefused(new Date(millis)::toLocalDate),
                orRefused(() -> stamps.day(new Date(millis))), where);
    }

    /** The 29th of February 1500 was a day, and is none to java.time. */
    private static Object orRefused(Supplier<Object> value) {
        try {
            return value.get();
        } catch (DateTimeException noSuchDay) {
            return noSuchDay.getMessage();
        }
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

    /** Moments at random in every zone the JDK knows, and the seconds beside each of its changes. */
    @Test
    void anyMomentInEveryZone() {
        SplittableRandom random = new SplittableRandom(1230);
        for (String id : TimeZone.getAvailableIDs()) {
            TimeZone zone = TimeZone.getTimeZone(id);
            in(zone, () -> {
                LocalStamps stamps = LocalStamps.here();
                for (int i = 0; i < 300; i++) {
                    // From the year 1000 to 2200, so before 1582 and beyond what is kept as well.
                    long millis = random.nextLong(-30_610_224_000_000L, 7_258_118_400_000L);
                    there(stamps, millis, random.nextInt(1_000_000_000));
                    same(stamps, LocalDateTime.ofEpochSecond(random.nextLong(-86_400, 4_102_531_200L),
                            random.nextInt(1_000_000_000), ZoneOffset.UTC));
                }
                java.time.Instant at = java.time.Instant.parse("1969-12-01T00:00:00Z");
                for (int i = 0; i < 120; i++) {
                    var change = zone.toZoneId().getRules().nextTransition(at);
                    if (change == null) {
                        break;
                    }
                    at = change.getInstant();
                    for (int beside : new int[] {-86_400, -3_601, -1, 0, 1, 3_600, 86_400}) {
                        there(stamps, (at.getEpochSecond() + beside) * 1000L + 999, 999_999_999);
                    }
                }
            });
        }
    }

    /** Nothing overflows at the ends of what a long, a day and a Timestamp can hold. */
    @Test
    void theEndsOfTime() {
        for (String zone : new String[] {"UTC", "Asia/Tokyo", "America/New_York"}) {
            in(TimeZone.getTimeZone(zone), () -> {
                LocalStamps stamps = LocalStamps.here();
                for (long millis : new long[] {Long.MIN_VALUE, Long.MIN_VALUE + 1, Long.MIN_VALUE + 999,
                    PostgresTime.MINUS_INFINITY, -1, 0, 1, 4_102_444_799_999L, 4_102_444_800_000L,
                    PostgresTime.INFINITY, Long.MAX_VALUE - 999, Long.MAX_VALUE}) {
                    there(stamps, millis, 0);
                    there(stamps, millis, 999_999_999);
                }
                for (LocalDate day : new LocalDate[] {LocalDate.MIN, LocalDate.of(0, 1, 1),
                    LocalDate.of(1969, 12, 31), LocalDate.EPOCH, LocalDate.of(2099, 12, 31),
                    LocalDate.of(2100, 1, 1), LocalDate.MAX}) {
                    assertEquals(Date.valueOf(day).getTime(), stamps.of(day).getTime(), day::toString);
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

    /** The zone changes in an open result: a value for a calendar stays on its day. */
    @Test
    void aCalendarsValueStandsWhateverTheZoneWasBefore() {
        String[] zones = {"UTC", "America/New_York", "Asia/Tokyo", "Europe/Vienna"};
        String[] days = {"2026-01-15", "2026-06-15", "2026-03-29", "2026-10-25", "1970-01-01"};
        for (String before : zones) {
            for (String after : zones) {
                for (String asked : zones) {
                    java.util.List<Object[]> rows = new java.util.ArrayList<>();
                    for (String day : days) {
                        rows.add(new Object[] {day, "08:15:30", day + " 08:15:30"});
                    }
                    java.util.Calendar calendar =
                            java.util.Calendar.getInstance(TimeZone.getTimeZone(asked));
                    TimeZone own = TimeZone.getDefault();
                    try (ListResultSet result = new ListResultSet(new String[] {"d", "t", "s"},
                            new int[] {java.sql.Types.DATE, java.sql.Types.TIME,
                                java.sql.Types.TIMESTAMP},
                            new String[] {"date", "time", "timestamp"}, rows)) {
                        for (String day : days) {
                            TimeZone.setDefault(TimeZone.getTimeZone(before));
                            org.junit.jupiter.api.Assertions.assertTrue(result.next());
                            result.getDate(1);
                            result.getTime(2);
                            result.getTimestamp(3);
                            // Each of the three finds the zone of now by itself, and not by
                            // the one asked before it: the zone is changed ahead of each.
                            Runnable change = () -> {
                                TimeZone.setDefault(TimeZone.getTimeZone(before));
                                try {
                                    result.getDate(1, calendar);
                                } catch (java.sql.SQLException e) {
                                    throw new AssertionError(e);
                                }
                                TimeZone.setDefault(TimeZone.getTimeZone(after));
                            };
                            TimeZone.setDefault(TimeZone.getTimeZone(after));
                            String what = day + " " + before + " > " + after + " for " + asked;
                            java.time.ZoneId zone = java.time.ZoneId.of(asked);
                            LocalDateTime at = LocalDateTime.parse(day + "T08:15:30");
                            assertEquals(at.toLocalDate().atStartOfDay(zone).toInstant()
                                    .toEpochMilli(), result.getDate(1, calendar).getTime(), what);
                            change.run();
                            assertEquals(at.toLocalTime().atDate(java.time.LocalDate.EPOCH)
                                    .atZone(zone).toInstant().toEpochMilli(),
                                    result.getTime(2, calendar).getTime(), what);
                            change.run();
                            assertEquals(at.atZone(zone).toInstant().toEpochMilli(),
                                    result.getTimestamp(3, calendar).getTime(), what);
                        }
                    } catch (java.sql.SQLException e) {
                        throw new AssertionError(e);
                    } finally {
                        TimeZone.setDefault(own);
                    }
                }
            }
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
