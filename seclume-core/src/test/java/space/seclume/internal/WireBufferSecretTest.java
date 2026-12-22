package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * A buffer for a message that carries a secret is in secret pages, and stays
 * there as it grows; an ordinary buffer takes none of them. Isolated: the
 * pool is the process's, and the tests count its blocks.
 */
@Isolated
class WireBufferSecretTest {

    @Test
    void aSecretBufferIsInSecretPagesAndStaysThereAsItGrows() {
        SecretMemory.useForTests(length -> Arena.global().allocate(length, 4096).address());
        try {
            int before = SecretMemory.lent();
            try (WireBuffer plain = new WireBuffer(64)) {
                plain.putZeroes(10_000);
                assertEquals(before, SecretMemory.lent(), "an ordinary buffer took secret pages");
            }
            WireBuffer secret = WireBuffer.secret(64);
            assertEquals(before + 1, SecretMemory.lent(), "not in secret pages");
            secret.putZeroes(10_000);
            assertEquals(10_000, secret.position());
            assertEquals(before + 1, SecretMemory.lent(),
                    "grown out of secret pages, or the smaller block kept");
            secret.close();
            assertEquals(before, SecretMemory.lent(), "the block was not given back");
        } finally {
            SecretMemory.useForTests(null);
        }
    }

    @Test
    void withoutSecretPagesTheBufferIsAnOrdinaryOne() {
        SecretMemory.refuseForTests("refused for the test");
        try {
            int before = SecretMemory.lent();
            try (WireBuffer secret = WireBuffer.secret(64)) {
                secret.putZeroes(10_000);
                assertEquals(10_000, secret.position());
                assertEquals(before, SecretMemory.lent());
            }
        } finally {
            SecretMemory.useForTests(null);
        }
    }
}
