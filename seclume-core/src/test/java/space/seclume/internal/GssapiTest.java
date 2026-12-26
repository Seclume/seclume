package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.Test;

/** The library's side of a context, as far as it goes without a KDC. */
class GssapiTest {

    @Test
    void aContextIsClosedOnceHoweverOftenItIsAsked() {
        assumeTrue(Platform.isLinux() && Gssapi.available(), "no libgssapi_krb5 here");
        Gssapi.Context context = Gssapi.initiatePrincipal("mariadb/db.example@EXAMPLE.COM");
        // No ticket and no realm: the exchange fails, and says what the library says.
        IllegalStateException failed = assertThrows(IllegalStateException.class,
                () -> context.step(null, 0, 0));
        assertTrue(failed.getMessage().startsWith("the Kerberos exchange failed"),
                failed.getMessage());
        assertEquals(false, context.complete());
        context.close();
        context.close();
        assertThrows(IllegalStateException.class, () -> context.step(null, 0, 0));
    }
}
