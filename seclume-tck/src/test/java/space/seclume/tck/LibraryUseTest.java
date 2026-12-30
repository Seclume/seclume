package space.seclume.tck;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.Hmac;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;
import space.seclume.secret.SecretScope;

/**
 * The example from SECRETS-API.md, run: a library signs a webhook payload with
 * an HMAC key that never becomes a Java object - and the heap is searched for
 * the key afterwards.
 */
class LibraryUseTest {

    /**
     * The key comes from another process: made here, it would have been on this heap, and only
     * the garbage collector would decide whether it still is.
     */
    @Test
    void aWebhookIsSignedWithAKeyThatNeverReachesTheHeap(@TempDir Path dir) throws Exception {
        signAndSearch(keyFile(dir));
    }

    /** The same where nothing asks for a collection: what was on the heap would still be there. */
    @Test
    void norWithoutACollectionBeforeTheDump(@TempDir Path dir) throws Exception {
        ChildJvm.Result result = ChildJvm.run(SignAndSearch.class,
                List.of("-XX:+DisableExplicitGC"), List.of(keyFile(dir).toString()), 300);
        assertEquals(0, result.exitCode(), result.output());
    }

    private static void signAndSearch(Path keyFile) throws Exception {
        byte[] payload = "{\"order\": 42}".getBytes(StandardCharsets.UTF_8);
        String signature = sign(SecretProviders.fromUri("file:" + keyFile), payload);
        assertEquals(64, signature.length());

        NoSecretInHeap.assertAbsent(keyFile);
    }

    /** The control: the same key held as a String is found - so the pass above means something. */
    @Test
    void aKeyHeldAsAStringIsFound(@TempDir Path dir) throws Exception {
        Path keyFile = keyFile(dir);
        held = Files.readString(keyFile, StandardCharsets.US_ASCII); // seclume-allow: the control's key
        try {
            AssertionError found = org.junit.jupiter.api.Assertions.assertThrows(
                    AssertionError.class, () -> NoSecretInHeap.assertAbsent(keyFile));
            org.junit.jupiter.api.Assertions.assertTrue(found.getMessage().contains("heap"),
                    found.getMessage());
        } finally {
            held = null;
        }
    }

    private static Path keyFile(Path dir) throws Exception {
        Path keyFile = dir.resolve("webhook-key");
        ChildJvm.Result made = ChildJvm.run(MakeKey.class, List.of(keyFile.toString()), 60);
        assertEquals(0, made.exitCode(), made.output());
        return keyFile;
    }

    /** Writes a new key to the file it is given, in a process of its own. */
    public static final class MakeKey {
        private static final SecureRandom RANDOM = new SecureRandom();

        public static void main(String[] arguments) throws Exception {
            byte[] random = new byte[32]; // seclume-allow: gone with this process
            RANDOM.nextBytes(random);
            // Printable, so the heap search looks for exactly what the file holds.
            Files.writeString(Path.of(arguments[0]), HexFormat.of().formatHex(random),
                    StandardCharsets.US_ASCII);
        }
    }

    /** The first test in a JVM with options of its own. */
    public static final class SignAndSearch {
        public static void main(String[] arguments) throws Exception {
            signAndSearch(Path.of(arguments[0]));
        }
    }

    /** Where the control keeps its String, reachable for the dump. */
    private static volatile String held;

    /** What a library would write: the key read, used and wiped in native memory. */
    static String sign(SecretProvider source, byte[] payload) {
        try (SecretScope key = SecretScope.fromProvider(source);
             Hmac mac = new Hmac(HashAlgorithm.SHA_256, key.secret());
             Arena arena = Arena.ofConfined()) {
            MemorySegment data = arena.allocate(payload.length);
            MemorySegment.copy(payload, 0, data, ValueLayout.JAVA_BYTE, 0, payload.length);
            mac.update(data);
            MemorySegment out = arena.allocate(mac.macLength());
            mac.doFinal(out, 0);
            return HexFormat.of().formatHex(out.toArray(ValueLayout.JAVA_BYTE)); // the signature is public
        }
    }
}
