package space.seclume.internal.jdbc;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.zone.ZoneOffsetTransition;
import java.time.zone.ZoneRules;
import java.util.Arrays;
import java.util.TimeZone;

/**
 * {@code Timestamp.valueOf(LocalDateTime)}, by arithmetic where that gives the same.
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
        int stretch = (int) (seconds >> STRETCH);
        int offset = offsets[stretch];
        if (offset == UNKNOWN) {
            offset = offsetIn((long) stretch << STRETCH);
            offsets[stretch] = offset;
        }
        if (offset == CHANGES) {
            return Timestamp.valueOf(fields);
        }
        Timestamp at = new Timestamp((seconds - offset) * 1000L);
        at.setNanos(fields.getNano());
        return at;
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
