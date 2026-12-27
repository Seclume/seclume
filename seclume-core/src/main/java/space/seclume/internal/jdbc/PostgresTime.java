package space.seclume.internal.jdbc;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Dates and times as PostgreSQL reads them - for a parameter and for {@code COPY}.
 *
 * <p>{@code java.time}'s own text is the same but for two things. A year beyond 9999 has a
 * plus in front of it, which PostgreSQL takes for a time zone, and one before Christ a
 * minus, where PostgreSQL wants {@code BC} at the end.
 */
public final class PostgresTime {

    /** What {@code infinity} is as a {@code Timestamp} or a {@code Date}, as with pgjdbc. */
    public static final long INFINITY = 9_223_372_036_825_200_000L;
    /** And {@code -infinity}. */
    public static final long MINUS_INFINITY = -9_223_372_036_832_400_000L;

    private PostgresTime() {
    }

    /** 1 for {@code infinity}, -1 for {@code -infinity}, 0 for everything else. */
    static int infinity(String text) {
        return "infinity".equals(text) ? 1 : "-infinity".equals(text) ? -1 : 0;
    }

    private static String infinite(boolean later) {
        return later ? "infinity" : "-infinity";
    }

    public static String of(java.sql.Date date) {
        long at = date.getTime();
        return at == INFINITY || at == MINUS_INFINITY ? infinite(at > 0) : of(JdbcDates.day(date)); // mutation-equivalent: (> to >=) neither infinity is 0
    }

    public static String of(LocalDate date) {
        if (date.equals(LocalDate.MAX) || date.equals(LocalDate.MIN)) {
            return infinite(date.getYear() > 0); // mutation-equivalent: (> to >=) MIN and MAX are far from the year 0
        }
        return day(date) + era(date);
    }

    public static String of(LocalDateTime at) {
        if (at.equals(LocalDateTime.MAX) || at.equals(LocalDateTime.MIN)) {
            return infinite(at.getYear() > 0); // mutation-equivalent: (> to >=) MIN and MAX are far from the year 0
        }
        return day(at.toLocalDate()) + ' ' + of(at.toLocalTime()) + era(at.toLocalDate());
    }

    public static String of(OffsetDateTime at) {
        if (at.equals(OffsetDateTime.MAX) || at.equals(OffsetDateTime.MIN)) {
            return infinite(at.getYear() > 0); // mutation-equivalent: (> to >=) MIN and MAX are far from the year 0
        }
        return zoned(at.toLocalDateTime(), at.getOffset());
    }

    /**
     * With the offset this JVM's zone has at that moment.
     *
     * <p>A {@code Timestamp} is a point in time, and its fields alone do not say which: 02:30
     * on the night the clocks go back is there twice. PostgreSQL took the later one for a
     * {@code timestamptz}, so what was written in the first of the two hours was stored an
     * hour late - and after a {@code SET TIME ZONE} of the application's every value was
     * read in that zone instead of this JVM's. A column without a zone takes the fields and
     * leaves the offset, as before.
     */
    public static String of(Timestamp at) {
        long millis = at.getTime();
        if (millis == INFINITY || millis == MINUS_INFINITY) {
            return infinite(millis > 0); // mutation-equivalent: (> to >=) neither infinity is 0
        }
        // The offset its fields have, and not the one java.time gives the zone at that moment:
        // for the years before a zone kept a standard time the two differ by minutes, and the
        // value was stored that much beside itself.
        LocalDateTime fields = JdbcDates.fields(at);
        if (!JdbcDates.modern(millis)) {
            // Counted in the old calendar, the fields are days beside the moment.
            return zoned(fields, JdbcDates.offset(millis, java.util.TimeZone.getDefault()));
        }
        long offset = fields.toEpochSecond(ZoneOffset.UTC) - Math.floorDiv(millis, 1000L);
        return zoned(fields, ZoneOffset.ofTotalSeconds((int) offset));
    }

    /** Seconds always written: {@code LocalTime.toString} leaves them out at :00. */
    public static String of(LocalTime time) {
        return time.format(DateTimeFormatter.ISO_LOCAL_TIME);
    }

    /** A time of day with its offset, as a {@code timetz} has it. */
    public static String of(java.time.OffsetTime time) {
        return of(time.toLocalTime()) + time.getOffset().getId();
    }

    private static String zoned(LocalDateTime at, ZoneOffset offset) {
        return day(at.toLocalDate()) + ' ' + of(at.toLocalTime()) + offset.getId()
                + era(at.toLocalDate());
    }

    private static String day(LocalDate date) {
        int year = date.getYear();
        if (year >= 1 && year <= 9999) { // mutation-equivalent: what follows writes the years 1 and 9999 the same way
            return date.toString();
        }
        // The year 0 is 1 BC.
        String ofYear = Integer.toString(year < 1 ? 1 - year : year); // mutation-equivalent: the year 1 has been answered above
        StringBuilder text = new StringBuilder(16);
        text.repeat('0', Math.max(0, 4 - ofYear.length())).append(ofYear).append('-');
        int month = date.getMonthValue();
        int day = date.getDayOfMonth();
        return text.append(month < 10 ? "0" : "").append(month).append('-')
                .append(day < 10 ? "0" : "").append(day).toString();
    }

    private static String era(LocalDate date) {
        return date.getYear() < 1 ? " BC" : "";
    }
}
