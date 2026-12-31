package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.Properties;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.TlsMode;

/** The properties win over the URL however they spell a name, and a pin needs TLS to be compared. */
class OptionsBesideTheUrlTest {

    private static JdbcUrl.Parsed parse(String query, String... properties) {
        Properties beside = new Properties();
        for (int i = 0; i < properties.length - 1; i += 2) {
            beside.setProperty(properties[i], properties[i + 1]);
        }
        return JdbcUrl.parse("jdbc:x://h:1/db?" + query, beside, "jdbc:x:", 1);
    }

    @Test
    void thePropertiesWinInAnySpelling() {
        for (String name : new String[] {"tls", "TLS", "t-l-s"}) {
            assertEquals("verify-full", parse("tls=prefer&user=a", name, "verify-full").option("tls"), name);
        }
        assertEquals("sha256/x", parse("tls-Pin=sha256/y", "tlsPin", "sha256/x").option("tlsPin"));
        assertEquals("a", parse("tls=prefer&user=a", "TLS", "off").option("user"), "the others stay");
    }

    @Test
    void oneNameSpeltTwiceIsRefusedUnlessItSaysTheSame() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> parse("user=a", "tls", "off", "TLS", "verify-full"));
        assertTrue(refused.getMessage().contains("one option"), refused.getMessage());
        assertEquals("off", parse("user=a", "tls", "off", "TLS", "off").option("tls"));
    }

    @Test
    void aPinNeedsAHandshake() {
        for (TlsMode without : new TlsMode[] {TlsMode.OFF, TlsMode.PREFER}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> TrustChoice.requireTlsForPin(Map.of("tls-pin", "sha256/x"), without));
            assertTrue(refused.getMessage().contains("tls=" + without.name().toLowerCase()),
                    refused.getMessage());
            TrustChoice.requireTlsForPin(Map.of("tlsRootCert", "/ca.pem"), without);
        }
        TrustChoice.requireTlsForPin(Map.of("tlsPin", "sha256/x"), TlsMode.REQUIRE);
        TrustChoice.requireTlsForPin(Map.of("tlsPin", "sha256/x"), TlsMode.VERIFY_FULL);
    }
}
