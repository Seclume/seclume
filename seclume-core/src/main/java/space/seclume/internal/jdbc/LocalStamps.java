package space.seclume.internal.jdbc;

import java.sql.Date;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.zone.ZoneOffsetTransition;
import java.time.zone.ZoneRules;
import java.util.Arrays;
import java.util.TimeZone;

/**
 * {@code Timestamp.valueOf(LocalDateTime)} and its relatives, there and back, by arithmetic
 * where that gives the same.
 *
 * <p>The JDK takes the fields through its calendar, for every value anew: two fifths of all that
 * reading ten thousand rows with one such column allocates. The offset of a zone changes twice a year
 * at most, so it is kept for stretches of twelve days, from 1970 to 2100; what lies in a
 * stretch with a change near it, before or after that goes the JDK's way - as does everything
 * in a zone the two halves of the JDK do not agree about.
 */
final class LocalStamps {

    /** A stretch is 2^20 seconds. */
    private static final int STRETCH = 20;
    /** The first of January 2100. */
    private static final long END = 4_102_444_800L;
    private static final long DAY = 86_400L;
    private static final int UNKNOWN = Integer.MIN_VALUE;
    private static final int CHANGES = Integer.MAX_VALUE;

    private static volatile LocalStamps last;

    private final TimeZone zone;
    /** The offset in each stretch, in seconds; written by whoever needs it, always the same. */
    private final int[] offsets = new int[(int) (END >> STRETCH) + 1];

    private final ZoneRules rules;

    private LocalStamps(TimeZone zone) {
        this.zone = zone;
        ZoneRules known;
        try {
            known = zone.toZoneId().getRules();
        } catch (java.time.DateTimeException ofItsOwn) {
            known = null;                        // a zone made by hand, unknown to java.time
        }
        this.rules = known;
        Arrays.fill(offsets, known == null ? CHANGES : UNKNOWN);
    }

    /** For the zone this JVM is in now - for one result, not longer: it can be set. */
    static LocalStamps here() {
        TimeZone zone = TimeZone.getDefault();
        LocalStamps known = last;
        if (known == null || !known.zone.equals(zone)) {
            known = new LocalStamps(zone);
            last = known;
        }
        return known;
    }

    Timestamp of(LocalDateTime fields) {
        long seconds = fields.toEpochSecond(ZoneOffset.UTC);
        if (seconds < 0 || seconds >= END) { // mutation-equivalent: (boundaries) both ways give the same
            return Timestamp.valueOf(fields);
        }
        int offset = offsetNear(seconds);
        if (offset == CHANGES) {
            return Timestamp.valueOf(fields);
        }
        Timestamp at = new Timestamp((seconds - offset) * 1000L);
        at.setNanos(fields.getNano());
        return at;
    }

    /** {@code Date.valueOf(day)}. */
    Date of(LocalDate day) {
        long seconds = day.toEpochDay() * DAY;
        int offset = seconds < 0 || seconds >= END ? CHANGES : offsetNear(seconds); // mutation-equivalent: (boundaries) both ways give the same
        return offset == CHANGES ? Date.valueOf(day) : new Date((seconds - offset) * 1000L);
    }

    /** {@code Time.valueOf(time)}: that time on the first day of 1970. */
    Time of(LocalTime time) {
        int offset = offsetNear(0);
        return offset == CHANGES ? Time.valueOf(time)
                : new Time((time.toSecondOfDay() - offset) * 1000L);
    }

    /** {@code at.toLocalDateTime()}. */
    LocalDateTime fields(Timestamp at) {
        long seconds = Math.floorDiv(at.getTime(), 1000L);
        int offset = seconds < 0 || seconds >= END ? CHANGES : offsetNear(seconds); // mutation-equivalent: (boundaries) both ways give the same
        return offset == CHANGES ? at.toLocalDateTime()
                : LocalDateTime.ofEpochSecond(seconds + offset, at.getNanos(), ZoneOffset.UTC);
    }

    /** {@code date.toLocalDate()}. */
    LocalDate day(Date date) {
        long seconds = Math.floorDiv(date.getTime(), 1000L);
        int offset = seconds < 0 || seconds >= END ? CHANGES : offsetNear(seconds); // mutation-equivalent: (boundaries) both ways give the same
        return offset == CHANGES ? date.toLocalDate()
                : LocalDate.ofEpochDay(Math.floorDiv(seconds + offset, DAY));
    }

    /**
     * The offset in the stretch of {@code seconds}, from 0 to {@link #END}, or {@link #CHANGES}.
     * Whether they count from the epoch in UTC or in the zone makes no difference: a stretch
     * with an offset of its own has no change within a day of it.
     */
    private int offsetNear(long seconds) {
        int stretch = (int) (seconds >> STRETCH);
        int offset = offsets[stretch];
        if (offset == UNKNOWN) {
            offset = offsetIn((long) stretch << STRETCH);
            offsets[stretch] = offset;
        }
        return offset;
    }

    /**
     * The one offset of the stretch from {@code start} on. Looked at from a day before it to a
     * day behind it, as if its local seconds were UTC: no zone is a day away from that.
     */
    private int offsetIn(long start) {
        long from = start - DAY;
        long to = start + (1L << STRETCH) + DAY;
        int offset = rules.getOffset(Instant.ofEpochSecond(from)).getTotalSeconds();
        ZoneOffsetTransition next = rules.nextTransition(Instant.ofEpochSecond(from));
        boolean changes = next != null && next.toEpochSecond() <= to; // mutation-equivalent: (<= to <) a second of the day too much
        return changes || !agrees(from, offset) || !agrees(to, offset) ? CHANGES : offset;
    }

    private static boolean agrees(long seconds, int offset) {
        return Timestamp.valueOf(LocalDateTime.ofEpochSecond(seconds, 0, ZoneOffset.UTC)).getTime()
                == (seconds - offset) * 1000L;
    }
}
