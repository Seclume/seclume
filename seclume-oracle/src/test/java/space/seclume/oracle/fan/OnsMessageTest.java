package space.seclume.oracle.fan;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** ONS messages as a RAC cluster's ONS sends them (recorded from Oracle 23ai), and malformed ones. */
class OnsMessageTest {

    /** What the ONS of a 23ai RAC node sent after the subscription: a status, then an event. */
    static final String RECORDED = "POST /status HTTP/1.1\r\nVersion: 6\r\nSubscriberID: 1\r\n"
            + "Result: success\r\nMessage: \r\n\r\n"
            + "POST /event HTTP/1.1\r\n"
            + "origin: 00000000.00000000.00000000.0a0014aa!6200 \r\n"
            + "stamp: 000000006b2a7953.00000005\r\nVersion: 6\r\n"
            + "eventType: database/event/service\r\n"
            + "generatingComponent: database/rac/service\r\n"
            + "eventId: 20027@racnodep1:1:1:1797946449\r\ntimezone: +00:00\r\n"
            + "timestamp: 2026-12-22 13:34:09\r\nreason: USER\r\nstatus: up\r\n"
            + "host: racnodep1\r\ndb_domain: \r\ndatabase: orclcdb\r\ninstance: ORCLCDB1\r\n"
            + "service: orclcdb\r\nevent_type: INSTANCE\r\nVERSION: 1.0\r\n"
            + "Content-Length: 176\r\nSubscriberID: 1\r\n\r\n"
            + "VERSION=1.0 event_type=INSTANCE service=orclcdb instance=ORCLCDB1 "
            + "database=orclcdb db_domain= host=racnodep1 status=up reason=USER "
            + "timestamp=2026-12-22 13:34:09 timezone=+00:00";

    private static InputStream in(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void aRecordedStatusAndEventAreRead() throws IOException {
        InputStream in = in(RECORDED);
        OnsMessage status = OnsMessage.read(in);
        assertEquals("/status", status.path());
        assertEquals("success", status.header("result"));
        assertEquals(0, status.body().length);
        OnsMessage event = OnsMessage.read(in);
        assertEquals("/event", event.path());
        assertEquals("database/event/service", event.header("eventType"));
        assertEquals(176, event.body().length);
        assertEquals("6", event.header("Version"), "the protocol's");
        assertEquals("1.0", event.header("VERSION"), "the event's");
        assertNull(OnsMessage.read(in), "the end between messages");
    }

    @Test
    void whatIsWrittenIsReadBack() throws IOException {
        OnsMessage sent = new OnsMessage("/subscribe", Map.of("Subscription", "",
                "SubscriberID", "1"), "body".getBytes(StandardCharsets.UTF_8));
        OnsMessage read = OnsMessage.read(new ByteArrayInputStream(sent.encode()));
        assertEquals("/subscribe", read.path());
        assertEquals("", read.header("Subscription"));
        assertArrayEquals("body".getBytes(StandardCharsets.UTF_8), read.body());
    }

    @Test
    void aHeaderThatWouldBreakTheMessageIsNotWritten() {
        assertThrows(IllegalArgumentException.class, () -> new OnsMessage("/subscribe",
                Map.of("Subscription", "x\r\nContent-Length: 5"), new byte[0]).encode());
        assertThrows(IllegalArgumentException.class, () -> new OnsMessage("/subscribe",
                Map.of("Sub: x", "y"), new byte[0]).encode());
    }

    @Test
    void malformedMessagesEndTheConnection() {
        String[] refused = {
            "GET / HTTP/1.1\r\n\r\n",
            "POST event HTTP/1.1\r\n\r\n",
            "POST /event\r\n\r\n",
            "POST /event HTTP/1.1\r\nno colon here\r\n\r\n",
            "POST /event HTTP/1.1\r\n: value\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 1\r\n\r\nhello",
            "POST /event HTTP/1.1\r\nstatus: up\r\nstatus: down\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: 1e3\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: 65537\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: 9999999\r\n\r\n",
            "POST /event HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort",
            "POST /event HTTP/1.1\r\nVersion: 6",
            "POST /event HTTP/1.1\r\n" + "x".repeat(OnsMessage.MAX_LINE + 1) + ": y\r\n\r\n",
            "POST /event HTTP/1.1\r\n" + "h: v\r\n".repeat(OnsMessage.MAX_HEADERS + 1) + "\r\n",
        };
        for (String text : refused) {
            assertThrows(IOException.class, () -> OnsMessage.read(in(text)),
                    text.length() > 60 ? text.substring(0, 60) : text);
        }
    }

    @Test
    void asManyHeadersAsAllowedAreTaken() throws IOException {
        StringBuilder text = new StringBuilder("POST /event HTTP/1.1\r\n");
        for (int i = 0; i < OnsMessage.MAX_HEADERS; i++) {
            text.append("h").append(i).append(": v\r\n");
        }
        text.append("\r\n");
        assertEquals(OnsMessage.MAX_HEADERS, OnsMessage.read(in(text.toString())).headers().size());
    }
}
