package space.seclume.oracle.fan;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import org.junit.jupiter.api.Timeout;

import com.code_intelligence.jazzer.junit.FuzzTest;

/**
 * The ONS stream is network input: whatever arrives is read as messages and
 * events, or ends the connection with an IOException - nothing else escapes,
 * and nothing is held beyond the limits.
 */
@Timeout(180)
class OnsFuzzTest {

    @FuzzTest(maxDuration = "60s")
    void anyStreamIsReadOrRefused(byte[] bytes) {
        ByteArrayInputStream in = new ByteArrayInputStream(bytes);
        try {
            for (int i = 0; i < 64; i++) {
                OnsMessage message = OnsMessage.read(in);
                if (message == null) {
                    return;
                }
                FanEvent event = FanEvent.parse(message.header("eventType"), message.body());
                if (event != null && event.isDown()) {
                    OracleFan.concerns(event);
                }
            }
        } catch (IOException refused) {
            // a malformed stream ends the connection
        }
    }

    @FuzzTest(maxDuration = "60s")
    void anyBodyIsAnEventOrNone(byte[] bytes) {
        FanEvent event = FanEvent.parse("database/event/service", bytes);
        if (event != null && event.isDown()) {
            OracleFan.concerns(event);
        }
    }
}
