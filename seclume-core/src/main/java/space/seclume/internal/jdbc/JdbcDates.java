package space.seclume.internal.jdbc;

import java.sql.Date;
import java.sql.SQLDataException;
import java.sql.Timestamp;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.TimeZone;

/**
 * The fields of a {@code java.sql.Date} and a {@code Timestamp}, also of an old one.
 *
 * <p>The JDK's own {@code toLocalDate} and {@code toLocalDateTime} leave out the era: the
 * 15th of March 44 BC is one in the year 44, and was stored as that. And they count as the
 * old calendar classes do, Julian before the reform of 1582, where an {@code Instant} does
 * not: whoever takes the fields from the one and the offset from the other is days off.
 * From 1583 on the two agree, and the JDK's answer is the one given - see {@link LocalStamps}.
 */
public final class JdbcDates {

    /** The second day of 1583 in UTC: from here on the calendars agree in every zone. */
    private static final long GREGORIAN = LocalDate.of(1583, 1, 2).toEpochDay() * 86_400_000L;

    private JdbcDates() {
    }

    /** Whether {@code millis} lies where the two calendars agree. */
    static boolean modern(long millis) {
        return millis >= GREGORIAN; // mutation-equivalent: (>= to >) the two agree on the day itself, too
    }

    /** The day a date says, before Christ as well: 44 BC is the year -43. */
    public static LocalDate day(Date date) {
        return modern(date.getTime()) ? LocalStamps.here().day(date)
                : old(date.getTime(), 0, TimeZone.getDefault()).toLocalDate();
    }

    /** The fields a timestamp says, before Christ as well. */
    public static LocalDateTime fields(Timestamp at) {
        return modern(at.getTime()) ? LocalStamps.here().fields(at)
                : old(at.getTime(), at.getNanos(), TimeZone.getDefault());
    }

    /** The fields a clock in the calendar's zone shows at that moment. */
    public static LocalDateTime fieldsIn(Timestamp at, Calendar calendar) throws SQLDataException {
        return momentIn(at, calendar).toLocalDateTime();
    }

    /** The day on a calendar in its zone. */
    public static LocalDate dayIn(Date date, Calendar calendar) throws SQLDataException {
        return momentIn(date.getTime(), 0, calendar.getTimeZone()).toLocalDate();
    }

    /** The fields a clock in the calendar's zone shows at that moment, and its offset then. */
    public static OffsetDateTime momentIn(Timestamp at, Calendar calendar) throws SQLDataException {
        return momentIn(at.getTime(), at.getNanos(), calendar.getTimeZone());
    }

    private static OffsetDateTime momentIn(long millis, int nanos, TimeZone zone)
            throws SQLDataException {
        if (modern(millis)) {
            return java.time.Instant.ofEpochSecond(Math.floorDiv(millis, 1000L), nanos)
                    .atZone(zone.toZoneId()).toOffsetDateTime();
        }
        try {
            return old(millis, nanos, zone).atOffset(offset(millis, zone));
        } catch (DateTimeException noSuchDay) {
            throw noSuchDay(noSuchDay);
        }
    }

    /** The offset the old calendar classes know for that moment. */
    static ZoneOffset offset(long millis, TimeZone zone) {
        return ZoneOffset.ofTotalSeconds(zone.getOffset(millis) / 1000);
    }

    private static SQLDataException noSuchDay(DateTimeException cause) {
        return new SQLDataException("a day the calendar of today does not have, the 29th of "
                + "February of a year that has none, cannot be sent", "22008", cause);
    }

    private static LocalDateTime old(long millis, int nanos, TimeZone zone) {
        GregorianCalendar wall = new GregorianCalendar(zone);
        wall.setTimeInMillis(millis);
        int year = wall.get(Calendar.YEAR);
        return LocalDateTime.of(wall.get(Calendar.ERA) == GregorianCalendar.BC ? 1 - year : year,
                wall.get(Calendar.MONTH) + 1, wall.get(Calendar.DAY_OF_MONTH),
                wall.get(Calendar.HOUR_OF_DAY), wall.get(Calendar.MINUTE),
                wall.get(Calendar.SECOND), nanos);
    }

    /** The epoch milliseconds of a clock in {@code zone} that shows {@code fields}. */
    static long millis(LocalDateTime fields, TimeZone zone) {
        // In the calendar Timestamp itself counts in - Julian before 1582 -
        // not java.time's proleptic Gregorian one: the fields came out of a
        // Timestamp, and 0001-01-01 read through java.time landed two days
        // off from what Connector/J answers (found with a zero date ROUNDed).
        // From 1583 on the two agree, and java.time is the cheaper way.
        if (fields.getYear() > 1582) {
            return fields.atZone(zone.toZoneId()).toInstant().toEpochMilli();
        }
        GregorianCalendar wall = new GregorianCalendar(zone);
        wall.clear();
        int year = fields.getYear();
        if (year <= 0) { // mutation-equivalent: a lenient GregorianCalendar reads AD year 0 as 1 BC and BC year -n as AD n+1, so the era set here or not names the same instant
            wall.set(Calendar.ERA, GregorianCalendar.BC);
            year = 1 - year;
        }
        wall.set(year, fields.getMonthValue() - 1, fields.getDayOfMonth(), fields.getHour(),
                fields.getMinute(), fields.getSecond());
        return wall.getTimeInMillis();
    }

    /** A moment as a {@code Timestamp} that says its fields: an old one counts as those do. */
    static Timestamp stamp(OffsetDateTime at) {
        if (at.getYear() >= 1583) { // mutation-equivalent: (>= to >) in 1583 the two calendars agree already
            return Timestamp.from(at.toInstant());
        }
        Timestamp stamp = new Timestamp(millis(at.toLocalDateTime(), new java.util.SimpleTimeZone(
                at.getOffset().getTotalSeconds() * 1000, at.getOffset().getId())));
        stamp.setNanos(at.getNano());
        return stamp;
    }

    /** Whether the calendar asks for anything the value does not already say. */
    public static boolean isDefault(Calendar calendar) {
        return calendar == null || calendar.getTimeZone().equals(TimeZone.getDefault());
    }

    /** One of PostgreSQL's two infinities: no moment, and no zone moves it. */
    public static boolean infinite(long millis) {
        return millis == PostgresTime.INFINITY || millis == PostgresTime.MINUS_INFINITY;
    }

    /** {@code value}'s day, as a midnight in the calendar's zone. */
    static Date standing(Date value, Calendar calendar) {
        return value == null || isDefault(calendar) || infinite(value.getTime()) ? value
                : new Date(millis(day(value).atStartOfDay(), calendar.getTimeZone()));
    }

    /** {@code value}'s time of day, in the calendar's zone. */
    static java.sql.Time standing(java.sql.Time value, Calendar calendar) {
        return value == null || isDefault(calendar) ? value
                : new java.sql.Time(millis(value.toLocalTime().atDate(LocalDate.EPOCH),
                        calendar.getTimeZone()));
    }

    /** {@code value}'s fields, in the calendar's zone. */
    static Timestamp standing(Timestamp value, Calendar calendar) {
        return value == null || isDefault(calendar) || infinite(value.getTime()) ? value
                : standing(fields(value), calendar);
    }

    /** {@code fields} in the calendar's zone. */
    static Timestamp standing(LocalDateTime fields, Calendar calendar) {
        Timestamp at = new Timestamp(millis(fields, calendar.getTimeZone()));
        at.setNanos(fields.getNano());
        return at;
    }

    /**
     * Refuses, when it is bound, a date that has no fields to send: the 29th of February
     * 1500 is a day of the old calendar's and of no server's. Found only as the message
     * was written, it ended the connection.
     */
    public static void sendable(Object value) throws SQLDataException {
        if (value instanceof java.util.Date date && !modern(date.getTime())
                && !infinite(date.getTime())) {
            try {
                old(date.getTime(), 0, TimeZone.getDefault());
            } catch (DateTimeException noSuchDay) {
                throw noSuchDay(noSuchDay);
            }
        }
    }
}
