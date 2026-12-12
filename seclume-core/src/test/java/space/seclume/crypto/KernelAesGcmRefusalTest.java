package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Which refusals of an AF_ALG socket are kept: one that will be the same next time, not one
 * that passes - a full descriptor table at the first connection must not refuse every later
 * one until the JVM restarts.
 */
class KernelAesGcmRefusalTest {

    @Test
    void aKernelOrSandboxThatSaysNoIsKept() {
        for (int errno : new int[] {97, 93, 2, 1, 13}) {
            assertTrue(KernelAesGcm.lasting(errno), "errno " + errno);
        }
    }

    @Test
    void runningOutOfSomethingIsAskedAgain() {
        for (int errno : new int[] {24, 23, 12, 105, 4}) {   // EMFILE ENFILE ENOMEM ENOBUFS EINTR
            assertFalse(KernelAesGcm.lasting(errno), "errno " + errno);
        }
    }
}
