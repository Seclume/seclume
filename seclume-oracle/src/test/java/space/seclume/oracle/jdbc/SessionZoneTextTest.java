package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * The zone getString writes behind a TIMESTAMP WITH LOCAL TIME ZONE: ojdbc
 * names the JVM's zone, which a session started at an offset - a JVM in
 * Etc/UTC - read back as "Z".
 */
@Isolated("sets the JVM's default time zone")
class SessionZoneTextTest {

    private static final LocalDateTime SUMMER = LocalDateTime.of(2026, 9, 21, 12, 0);

    private static String in(String jvm, ZoneId session) {
        TimeZone before = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone(jvm));
        try {
            return OraResultSet.sessionZoneText(session, SUMMER);
        } finally {
            TimeZone.setDefault(before);
        }
    }

    @Test
    void aJvmInUtcNamesItsZoneNotZ() {
        assertEquals("Etc/UTC", in("Etc/UTC", ZoneOffset.UTC));
        assertEquals("UTC", in("UTC", ZoneOffset.UTC));
    }

    @Test
    void aRegionSessionKeepsItsName() {
        assertEquals("Europe/Vienna", in("Europe/Vienna", ZoneId.of("Europe/Vienna")));
    }

    @Test
    void anOffsetTheJvmDoesNotHaveThenStaysAnOffset() {
        // Vienna is +02:00 in September; a session moved to +05:00 is not the JVM's zone.
        assertEquals("+05:00", in("Europe/Vienna", ZoneOffset.ofHours(5)));
        assertEquals("Europe/Vienna", in("Europe/Vienna", ZoneOffset.ofHours(2)));
    }
}
