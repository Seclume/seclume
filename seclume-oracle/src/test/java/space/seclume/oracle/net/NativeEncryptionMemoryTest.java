package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * The keys of native network encryption - the AES key, the chains the
 * checksum keys come from, their seed and keystream blocks - are in secret
 * memory while the connection lasts, and all of it is given back when it
 * closes. Counted for the whole process, so alone.
 */
@Isolated
class NativeEncryptionMemoryTest {

    @Test
    void theSessionKeysAreInSecretMemoryAndGoWithTheConnection() {
        try (Arena arena = Arena.ofConfined(); SecretScope shared = SecretScope.allocateShared(64)) {
            for (int i = 0; i < 64; i++) {
                shared.segment().set(ValueLayout.JAVA_BYTE, i, (byte) (i * 13 + 1));
            }
            shared.length(64);
            long open = SecretScope.open();
            NativeEncryption layer = new NativeEncryption(NativeEncryption.AES256,
                    NativeEncryption.SHA256, shared, arena.allocate(16));
            // The AES key, three chains (key and chaining value each), and the
            // seed with the two keystream blocks, which share a piece.
            assertTrue(SecretScope.open() - open >= 1 + 3 * 2 + 1,
                    "only " + (SecretScope.open() - open) + " secret segments held");
            layer.close();
            assertEquals(open, SecretScope.open(), "closed, and secret memory kept");
        }
    }
}
