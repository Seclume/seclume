package space.seclume.oracle.fan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import space.seclume.oracle.OracleInstance;

/** FAN event bodies as a 23ai RAC cluster sends them, and what each one concerns. */
class FanEventTest {

    private static final String SERVICE = "database/event/service";

    private static FanEvent event(String body) {
        return FanEvent.parse(SERVICE, body.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void aRecordedEventIsRead() {
        FanEvent event = event("VERSION=1.0 event_type=INSTANCE service=orclcdb "
                + "instance=ORCLCDB1 database=orclcdb db_domain= host=racnodep1 status=up "
                + "reason=USER timestamp=2026-12-22 13:34:09 timezone=+00:00");
        assertEquals("INSTANCE", event.kind());
        assertEquals("ORCLCDB1", event.instance());
        assertEquals("orclcdb", event.database());
        assertEquals("racnodep1", event.host());
        assertEquals("2026-12-22 13:34:09", event.field("timestamp"), "the time joins its date");
        assertNull(event.field("db_domain"), "empty is absent");
        assertFalse(event.isDown());
    }

    @Test
    void whatIsNoFanEventIsNone() {
        assertNull(FanEvent.parse("other/event", "VERSION=1.0 status=down".getBytes(
                StandardCharsets.UTF_8)));
        assertNull(FanEvent.parse(null, new byte[0]));
        assertNull(event("status=down instance=x"), "no VERSION");
        assertNull(event("VERSION=1.0 instance=a instance=b status=down"), "a field twice");
        assertNull(event("VERSION=1.0 in$tance=a status=down"));
        assertNull(event("VERSION=1.0 " + "f=v ".repeat(FanEvent.MAX_FIELDS)));
    }

    private static final OracleInstance ONE = new OracleInstance("ORCLCDB1", "orclpdb",
            "orclcdb", "racnodep1", "example.com");
    private static final OracleInstance TWO = new OracleInstance("ORCLCDB2", "orclpdb",
            "orclcdb", "racnodep2", "example.com");
    private static final OracleInstance OTHER_SERVICE = new OracleInstance("ORCLCDB1", "batch",
            "orclcdb", "racnodep1", "example.com");

    private static void concerns(String body, boolean one, boolean two, boolean otherService) {
        FanEvent event = event(body);
        assertTrue(event.isDown(), body);
        var which = OracleFan.concerns(event);
        assertEquals(one, which != null && which.test(ONE), body + ": instance 1");
        assertEquals(two, which != null && which.test(TWO), body + ": instance 2");
        assertEquals(otherService, which != null && which.test(OTHER_SERVICE),
                body + ": another service on instance 1");
    }

    @Test
    void eachKindOfEventConcernsItsConnections() {
        concerns("VERSION=1.0 event_type=SERVICEMEMBER service=orclpdb.example.com "
                + "instance=ORCLCDB1 database=orclcdb host=racnodep1 status=down reason=USER",
                true, false, false);
        concerns("VERSION=1.0 event_type=SERVICEMEMBER service=orclpdb instance=ORCLCDB2 "
                + "database=orclcdb host=racnodep2 status=down reason=FAILURE",
                false, true, false);
        concerns("VERSION=1.0 event_type=SERVICE service=orclpdb database=orclcdb status=down",
                true, true, false);
        concerns("VERSION=1.0 event_type=INSTANCE service=orclcdb instance=ORCLCDB1 "
                + "database=orclcdb host=racnodep1 status=down reason=USER", true, false, true);
        concerns("VERSION=1.0 event_type=DATABASE service=orclcdb database=orclcdb status=down",
                true, true, true);
        concerns("VERSION=1.0 event_type=NODE host=racnodep2 status=nodedown reason=member_leave",
                false, true, false);
        concerns("VERSION=1.0 event_type=INSTANCE instance=ORCLCDB1 database=otherdb "
                + "status=down", false, false, false);
        concerns("VERSION=1.0 event_type=SERVICEMETRICS status=down", false, false, false);
    }
}
