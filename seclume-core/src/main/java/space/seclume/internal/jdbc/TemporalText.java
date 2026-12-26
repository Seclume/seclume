package space.seclume.internal.jdbc;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.YearMonth;
import java.time.ZoneOffset;

/**
 * A date, a time or both, read once out of a server's text, digit by digit.
 *
 * <p>The shapes the servers write: {@code 2026-07-01}, {@code 10:11:12.5},
 * {@code 2026-07-01 10:11:12.123456}, with {@code T} for the space, with an offset
 * behind it ({@code Z}, {@code +02}, {@code +0530}, {@code +05:30}, {@code +01:05:21}),
 * and PostgreSQL's years beyond 9999 and before Christ ({@code 0044-03-15 BC}).
 *
 * <p>Why not by way of {@code java.sql}: a {@code Timestamp} counts in the JVM's zone, and
 * fields that do not exist there are moved. 02:30 on the last Sunday of March came back
 * from a column without a zone as 03:30 on a JVM in Europe, asked for as a
 * {@code LocalDateTime} - a value nobody had stored. A {@code java.sql.Time} dropped the
 * fraction of a second, and a {@code java.sql.Date} the era.
 *
 * <p>One object is used again for every value of a result set: it holds the fields of the
 * last text read, and nothing is allocated for them.
 */
final class TemporalText {

    private String text;
    private int at;
    private int end;

    private int year;
    private int month;
    private int day;
    private int hour;
    private int minute;
    private int second;
    private int nanos;
    private int offsetSeconds;
    private boolean hasDate;
    private boolean hasTime;
    private boolean hasOffset;

    /**
     * Reads {@code value}.
     *
     * @return false for anything else than the shapes above, and for fields java.time
     *         refuses - 24:00, the 30th of February: the general way decides about those
     */
    boolean read(String value) {
        text = value;
        at = 0;
        end = value.length();
        hasDate = false;
        hasTime = false;
        hasOffset = false;
        hour = 0;
        minute = 0;
        second = 0;
        nanos = 0;
        offsetSeconds = 0;
        while (at < end && text.charAt(at) == ' ') {
            at++;
        }
        while (end > at && text.charAt(end - 1) == ' ') {
            end--;
        }
        boolean christ = text.startsWith(" BC", end - 3);
        if (christ) {
            end -= 3;
        }
        int colon = at + 2;
        if (colon < end && text.charAt(colon) == ':') {
            return !christ && time() && offset() && at == end;
        }
        if (!date(christ)) {
            return false;
        }
        if (at == end) {
            return true;
        }
        char between = text.charAt(at);
        if (between != ' ' && between != 'T') {
            return false;
        }
        at++;
        return time() && offset() && at == end;
    }

    /** Four to six digits of a year, month and day. */
    private boolean date(boolean beforeChrist) {
        int start = at;
        year = 0;
        while (at < end && at - start < 6 && isDigit(text.charAt(at))) {
            year = year * 10 + text.charAt(at++) - '0';
        }
        if (at - start < 4 || !next('-')) {
            return false;
        }
        month = two();
        if (month < 1 || month > 12 || !next('-')) {
            return false;
        }
        day = two();
        if (beforeChrist) {
            year = 1 - year;                           // 1 BC is the year 0
        }
        hasDate = day >= 1 && day <= YearMonth.of(year, month).lengthOfMonth();
        return hasDate;
    }

    /** Hour, minute, second and up to nine digits of a fraction. */
    private boolean time() {
        hour = two();
        if (hour < 0 || hour > 23 || !next(':')) {
            return false;
        }
        minute = two();
        if (minute < 0 || minute > 59) {
            return false;
        }
        hasTime = true;
        if (!next(':')) {
            return true;
        }
        second = two();
        if (second < 0 || second > 59) {
            return false;
        }
        if (next('.')) {
            int scale = 100_000_000;
            int start = at;
            while (at < end && isDigit(text.charAt(at))) {
                if (at - start == 9) {
                    return false; // finer than a nanosecond; mutation-equivalent: the digit left over is no offset either
                }
                nanos += (text.charAt(at++) - '0') * scale;
                scale /= 10;
            }
            return at > start;
        }
        return true;
    }

    /** What stands behind the time, if anything does. */
    private boolean offset() {
        if (at == end) {
            return true;
        }
        next(' ');
        if (next('Z') || next('z')) {
            hasOffset = true;
            return true;
        }
        int sign = next('+') ? 1 : next('-') ? -1 : 0;
        if (sign == 0) {
            return false; // mutation-equivalent: something is left over here, and read() refuses that
        }
        int hours = two();
        int minutes = 0;
        int seconds = 0;
        if (at < end) {
            next(':');
            minutes = two();
        }
        if (at < end) {
            next(':');
            seconds = two();
        }
        if (hours < 0 || minutes < 0 || minutes > 59 || seconds < 0 || seconds > 59) {
            return false;
        }
        offsetSeconds = sign * (hours * 3600 + minutes * 60 + seconds);
        hasOffset = Math.abs(offsetSeconds) <= 18 * 3600;   // all a ZoneOffset holds
        return hasOffset;
    }

    private boolean next(char expected) {
        if (at < end && text.charAt(at) == expected) {
            at++;
            return true;
        }
        return false;
    }

    /** Two digits, or -1. */
    private int two() {
        if (at + 2 > end || !isDigit(text.charAt(at)) || !isDigit(text.charAt(at + 1))) {
            return -1;
        }
        int value = (text.charAt(at) - '0') * 10 + text.charAt(at + 1) - '0';
        at += 2;
        return value;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    boolean hasDate() {
        return hasDate;
    }

    boolean hasTime() {
        return hasTime;
    }

    boolean hasOffset() {
        return hasOffset;
    }

    /** The day as it stands; only with {@link #hasDate}. */
    LocalDate date() {
        return LocalDate.of(year, month, day);
    }

    /** The time of day as it stands, to the nanosecond; midnight where none was written. */
    LocalTime timeOfDay() {
        return LocalTime.of(hour, minute, second, nanos);
    }

    /** Day and time as they stand, whatever the offset; only with {@link #hasDate}. */
    LocalDateTime fields() {
        return LocalDateTime.of(year, month, day, hour, minute, second, nanos);
    }

    /** The point in time; only with {@link #hasDate} and {@link #hasOffset}. */
    OffsetDateTime zoned() {
        return OffsetDateTime.of(fields(), ZoneOffset.ofTotalSeconds(offsetSeconds));
    }

    /** The time of day with its offset; only with {@link #hasOffset}. */
    OffsetTime zonedTime() {
        return OffsetTime.of(LocalTime.of(hour, minute, second, nanos),
                ZoneOffset.ofTotalSeconds(offsetSeconds));
    }
}
