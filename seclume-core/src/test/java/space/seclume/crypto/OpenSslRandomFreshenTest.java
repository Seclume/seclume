package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * Every key made through OpenSSL is made after fresh operating-system entropy
 * went into the calling thread's generators - so that processes cloned from
 * one snapshot (Lambda SnapStart, a cloned VM, a checkpoint nobody told
 * seclume about) do not make the same key shares. The clone itself cannot be
 * made in a unit test; what is checked here is that nothing generates without
 * passing through {@link OpenSslRandom#freshen()}, and that OpenSSL takes the
 * input.
 */
@Isolated
class OpenSslRandomFreshenTest {

    @Test
    void everyEcdhKeyIsMadeAfterFreshInput() {
        Assumptions.assumeTrue(OpenSslRandom.available(), "no OpenSSL here");
        for (NativeEcdh.Group group : NativeEcdh.Group.values()) {
            long before = OpenSslRandom.freshened();
            try (NativeEcdh _ = NativeEcdh.generate(group)) {
                assertEquals(before + 1, OpenSslRandom.freshened(), group + " without fresh input");
            } catch (UnsupportedOperationException notHere) {
                // a group this OpenSSL does not have - nothing was made
            }
        }
    }

    /** A certificate's or a token's own signing key, which does not go through NativeEcdh. */
    @Test
    void aSigningKeyIsMadeAfterFreshInput() {
        Assumptions.assumeTrue(OpenSslRandom.available(), "no OpenSSL here");
        long before = OpenSslRandom.freshened();
        try (PrivateSigningKey _ = SigningKeys.p256()) {
            assertEquals(before + 1, OpenSslRandom.freshened());
        }
    }

    @Test
    void theHybridKeyIsMadeAfterFreshInput() {
        Assumptions.assumeTrue(OpenSslRandom.available(), "no OpenSSL here");
        long before = OpenSslRandom.freshened();
        try (HybridMlKem _ = HybridMlKem.generate()) {
            assertEquals(before + 1, OpenSslRandom.freshened());
        } catch (IllegalStateException noMlKem) {
            Assumptions.abort("no ML-KEM in this OpenSSL: " + noMlKem.getMessage());
        }
    }

    @Test
    void openSslTakesTheInputOnEveryThread() throws Exception {
        Assumptions.assumeTrue(OpenSslRandom.available(), "no OpenSSL here");
        long before = OpenSslRandom.freshened();
        Thread other = Thread.ofPlatform().start(OpenSslRandom::freshen);
        other.join();
        OpenSslRandom.freshen();
        assertEquals(before + 2, OpenSslRandom.freshened());
    }

    @Test
    void withoutOpenSslItIsANoOp() {
        Assumptions.assumeTrue(!OpenSslRandom.available(), "OpenSSL is here");
        long before = OpenSslRandom.freshened();
        OpenSslRandom.freshen();
        assertEquals(before, OpenSslRandom.freshened());
        assertTrue(true);
    }
}
