package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.TrustChoice;
import space.seclume.secret.CallbackSecretProvider;

/**
 * LOGIN7 carries a SQL login's password in the clear but for a nibble swap
 * and an XOR with 0xA5. Under trustServerCertificate=true the TLS around it
 * ends at whoever answered, so a server in the middle reads the password.
 * It is refused there - before anything is read or sent - unless
 * allowCleartextOverUnverifiedTls says otherwise; a pinned key is a check.
 */
// Isolated: a CI job opts its whole JVM out, and the refusal is the default
// tested here - the property is taken away for the test's duration.
@Isolated
class UncheckedPasswordTest {

    private static TdsSession.Settings settings(boolean trust) {
        return new TdsSession.Settings("127.0.0.1", 1433, "master", "app",
                new CallbackSecretProvider(16, target -> {
                    throw new AssertionError("the password was read");
                }), "seclume", 10_000, trust);
    }

    @Test
    void underTrustServerCertificateTheLoginIsRefusedUnlessToldOtherwise() throws Exception {
        String optedOut = System.clearProperty(TdsSession.Settings.CLEARTEXT_PROPERTY);
        try {
            SQLException refused = assertThrows(SQLException.class,
                    () -> TdsSession.refuseUncheckedPassword(settings(true)));
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("allowCleartextOverUnverifiedTls=true"),
                    refused.getMessage());
            assertTrue(refused.getMessage().endsWith("Nothing was sent"), refused.getMessage());

            TdsSession.refuseUncheckedPassword(settings(false));            // checked
            TdsSession.refuseUncheckedPassword(settings(true).allowingCleartext());
            String pin = "sha256/" + Base64.getEncoder().encodeToString(new byte[32]);
            TrustChoice.using(TrustChoice.of("jdbc:x://h/db?tlsPin=" + pin, null), () -> {
                TdsSession.refuseUncheckedPassword(settings(true));        // pinned: checked
                return null;
            });

            System.setProperty(TdsSession.Settings.CLEARTEXT_PROPERTY, "true");
            TdsSession.refuseUncheckedPassword(settings(true));             // the JVM's default
        } finally {
            if (optedOut != null) {
                System.setProperty(TdsSession.Settings.CLEARTEXT_PROPERTY, optedOut);
            } else {
                System.clearProperty(TdsSession.Settings.CLEARTEXT_PROPERTY);
            }
        }
    }

    /** Every copy of the settings - a failover's among them - carries the opt-out. */
    @Test
    void theOptOutSurvivesTheWayToAnotherServer() {
        TdsSession.Settings allowed = settings(true).allowingCleartext();
        assertTrue(allowed.at(new space.seclume.internal.jdbc.HostList.Host("10.0.0.2", 1433)).allowCleartextOverUnverifiedTls());
    }
}
