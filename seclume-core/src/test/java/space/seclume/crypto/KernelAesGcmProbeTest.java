package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import space.seclume.internal.Platform;

/**
 * Whether the kernel's AES-GCM is there, and what of the answer is kept. The tests of the
 * cipher itself skip where it is not - and so they would where a fault made it look absent:
 * here it has to be there where it is known to be.
 */
class KernelAesGcmProbeTest {

    /** What lasts is kept; what passes - no descriptor left - is asked again. */
    @Test
    void aLastingAnswerIsKeptAPassingOneAskedAgain() {
        AtomicInteger asked = new AtomicInteger();
        KernelAesGcm.Answer there = new KernelAesGcm.Answer();
        for (int i = 0; i < 3; i++) {
            assertNull(there.get(() -> {
                asked.incrementAndGet();
                return new String[] {null, "lasting"};
            }));
        }
        assertEquals(1, asked.get(), "a lasting yes was asked again");

        asked.set(0);
        KernelAesGcm.Answer refused = new KernelAesGcm.Answer();
        for (int i = 0; i < 3; i++) {
            assertEquals("no AF_ALG", refused.get(() -> {
                asked.incrementAndGet();
                return new String[] {"no AF_ALG", "lasting"};
            }));
        }
        assertEquals(1, asked.get(), "a lasting no was asked again");

        asked.set(0);
        KernelAesGcm.Answer passing = new KernelAesGcm.Answer();
        for (int i = 0; i < 3; i++) {
            assertEquals("EMFILE", passing.get(() -> {
                asked.incrementAndGet();
                return new String[] {"EMFILE", null};
            }));
        }
        assertEquals(3, asked.get(), "a passing no was kept");
    }

    /** On CI's Linux the kernel has it - the sanitizers job runs the cipher there. */
    @Test
    void theKernelHasItWhereItIsKnownToBe() {
        Assumptions.assumeTrue(Platform.isLinux() && System.getenv("CI") != null,
                "only on CI's Linux: a container elsewhere may refuse AF_ALG");
        String[] answer = KernelAesGcm.probe();
        assertNull(answer[0], "AF_ALG refused on CI's Linux: " + answer[0]);
        assertEquals("lasting", answer[1]);
        assertNull(KernelAesGcm.unavailable(), "said unavailable where the probe found it");
    }

    /** Elsewhere it is not Linux's AF_ALG, and that lasts. */
    @Test
    void offLinuxItIsNot() {
        Assumptions.assumeFalse(Platform.isLinux());
        String[] answer = KernelAesGcm.probe();
        assertEquals("AF_ALG is Linux's", answer[0]);
        assertEquals("lasting", answer[1]);
        assertEquals("AF_ALG is Linux's", KernelAesGcm.unavailable());
    }
}
