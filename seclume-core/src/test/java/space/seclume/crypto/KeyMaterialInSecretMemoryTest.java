package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * Key material and the arithmetic on it are in secret memory, not in the
 * process's ordinary memory where root reads them through
 * {@code /proc/<pid>/mem}: AES round keys, the working values of a
 * Diffie-Hellman exponentiation, AES-GCM-SIV's message keys and keystream.
 * Counted for the whole process, so alone.
 */
@Isolated
class KeyMaterialInSecretMemoryTest {

    private static MemorySegment bytes(Arena arena, int length) {
        MemorySegment segment = arena.allocate(length);
        for (int i = 0; i < length; i++) {
            segment.set(ValueLayout.JAVA_BYTE, i, (byte) (i * 31 + 7));
        }
        return segment;
    }

    @Test
    void anAesKeysRoundKeysAreInSecretMemoryUntilItCloses() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = bytes(arena, 32);
            long before = SecretScope.allocations();
            long open = SecretScope.open();
            AesKey aes = new AesKey(key);
            assertEquals(before + 1, SecretScope.allocations(), "the round keys are not in secret memory");
            assertEquals(open + 1, SecretScope.open());
            aes.close();
            assertEquals(open, SecretScope.open(), "closed, and the secret memory kept");
        }
    }

    @Test
    void aDiffieHellmanExponentiationWorksInSecretMemory() {
        try (Arena arena = Arena.ofConfined()) {
            // A small odd "prime" does for counting: the arithmetic, not the group, is looked at.
            MemorySegment prime = bytes(arena, 64);
            prime.set(ValueLayout.JAVA_BYTE, 0, (byte) 0xff);
            prime.set(ValueLayout.JAVA_BYTE, 63, (byte) 0xfb);
            MemorySegment generator = arena.allocate(1);
            generator.set(ValueLayout.JAVA_BYTE, 0, (byte) 2);
            try (DiffieHellman dh = DiffieHellman.generate(prime, 0, 64, generator, 0, 1, 32)) {
                MemorySegment peer = arena.allocate(64);
                dh.publicValue(peer, 0);
                long before = SecretScope.allocations();
                long open = SecretScope.open();
                try (SecretScope shared = dh.sharedSecret(peer, 0, 64)) {
                    assertTrue(SecretScope.allocations() - before >= 1 + 4 + 4,
                            "the shared secret, its checks and the exponentiation's working values");
                    assertEquals(open + 1, SecretScope.open(), "only the shared secret stays open");
                    assertEquals(64, shared.length());
                }
                assertEquals(open, SecretScope.open());
            }
        }
    }

    @Test
    void aesGcmSivWorksInSecretMemory() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = bytes(arena, 32);
            MemorySegment nonce = bytes(arena, 12);
            MemorySegment plain = bytes(arena, 40);
            MemorySegment sealed = arena.allocate(40 + 16);
            long before = SecretScope.allocations();
            long open = SecretScope.open();
            AesGcmSiv.encrypt(key, 0, 32, nonce, 0, arena.allocate(1), 0, 0, plain, 0, 40, sealed, 0);
            assertTrue(SecretScope.allocations() - before >= 4,
                    "the message keys, the keystream and the round keys are not in secret memory");
            assertEquals(open, SecretScope.open(), "the working memory was left open");
        }
    }
}
