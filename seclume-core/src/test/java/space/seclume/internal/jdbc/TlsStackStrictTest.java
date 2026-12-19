package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/**
 * Under {@code -Dseclume.strict=true} the JDK's TLS is refused, by every name
 * it has: it keeps the session keys, and briefly what it decrypts, on the heap.
 */
class TlsStackStrictTest {

    @Test
    void strictRefusesTheJdksStackByEitherName() {
        for (String name : new String[] {"jsse", "JDK", "Jsse"}) {
            SQLException refused = assertThrows(SQLException.class, () -> TlsStack.of(name, true));
            assertEquals("08001", refused.getSQLState());
            assertTrue(refused.getMessage().contains("seclume.strict=true"), refused.getMessage());
            assertTrue(refused.getMessage().contains("on the heap"), refused.getMessage());
        }
    }

    @Test
    void strictLeavesTheOwnStackAndTheDefault() throws SQLException {
        assertEquals(TlsStack.AUTO, TlsStack.of(null, true));
        assertEquals(TlsStack.AUTO, TlsStack.of("", true));
        assertEquals(TlsStack.AUTO, TlsStack.of("auto", true));
        assertEquals(TlsStack.SECLUME, TlsStack.of("seclume", true));
    }

    @Test
    void withoutStrictTheJdksStackIsHadByName() throws SQLException {
        assertEquals(TlsStack.JSSE, TlsStack.of("jsse", false));
        assertEquals(TlsStack.JSSE, TlsStack.of("jdk", false));
    }

    @Test
    void theRefusalIsRecordedByRuleAndSettingName() throws Exception {
        java.util.List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (jdk.jfr.consumer.RecordingStream stream = new jdk.jfr.consumer.RecordingStream()) {
            stream.enable("space.seclume.ProtectionRefused");
            stream.onEvent("space.seclume.ProtectionRefused", event -> seen.add(
                    event.getString("rule") + " " + event.getString("setting")));
            stream.startAsync();
            long deadline = System.nanoTime() + java.time.Duration.ofSeconds(30).toNanos();
            while (!seen.contains("strict-tls tlsStack") && System.nanoTime() < deadline) {
                assertThrows(SQLException.class, () -> TlsStack.of("jsse", true));
                Thread.sleep(100);
            }
            assertTrue(seen.contains("strict-tls tlsStack"), seen.toString());
        }
    }

    @Test
    void anUnknownStackIsStillAnUnknownStack() {
        SQLException refused = assertThrows(SQLException.class, () -> TlsStack.of("bogus", true));
        assertTrue(refused.getMessage().contains("unknown tls stack"), refused.getMessage());
    }
}
