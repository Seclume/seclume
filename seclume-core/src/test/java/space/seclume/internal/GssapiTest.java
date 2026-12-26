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
        assertEquals(false, alive(context), "what it holds is freed");
        context.close();
        assertThrows(IllegalStateException.class, () -> context.step(null, 0, 0));
    }

    private static boolean alive(Gssapi.Context context) {
        try {
            java.lang.reflect.Field arena = context.getClass().getDeclaredField("arena");
            arena.setAccessible(true);
            return ((java.lang.foreign.Arena) arena.get(context)).scope().isAlive();
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    /** Of what is given for a name the library refuses an empty one alone. */
    @Test
    void aNameThatIsNoneIsRefused() {
        assumeTrue(Platform.isLinux() && Gssapi.available(), "no libgssapi_krb5 here");
        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> Gssapi.initiatePrincipal(""));
        assertTrue(refused.getMessage().contains("the service name  was refused"),
                refused.getMessage());
    }
}
