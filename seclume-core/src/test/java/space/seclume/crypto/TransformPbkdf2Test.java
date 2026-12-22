package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * PBKDF2 over OpenSSL's transforms gives exactly what this library's own code gives: for
 * the hashes and round counts the logins use, for results longer than one hash and one
 * byte short of a whole number of hashes, for keys longer than a block (hashed first), and
 * for salts whose length puts the padding on either side of a block's end - where a hash
 * written by hand goes wrong.
 *
 * <p>Where OpenSSL 3 is there, the transforms have to be taken: a {@code derive} that
 * quietly answered false would fall back to the slower Java code, and no assertion on the
 * result would notice.
 */
class TransformPbkdf2Test {

    @ParameterizedTest(name = "{0}, {1} rounds, {2} bytes, key {3}, salt {4}")
    @CsvSource({
        "SHA_256, 4096, 32, 21, 16",
        "SHA_256, 1, 80, 21, 16",
        "SHA_256, 2, 31, 21, 16",
        "SHA_256, 2, 63, 21, 16",
        "SHA_256, 2, 32, 64, 16",
        "SHA_256, 2, 32, 65, 16",
        "SHA_256, 3, 32, 200, 16",
        "SHA_256, 2, 32, 8, 51",
        "SHA_256, 2, 32, 8, 52",
        "SHA_256, 2, 32, 8, 55",
        "SHA_256, 2, 32, 8, 60",
        "SHA_256, 2, 32, 8, 124",
        "SHA_256, 2, 32, 0, 0",
        "SHA_1, 2, 20, 21, 16",
        "SHA_1, 5, 45, 70, 55",
        "SHA_1, 2, 39, 21, 16",
        "SHA_512, 4096, 64, 21, 16",
        "SHA_512, 3, 32, 21, 16",
        "SHA_512, 2, 64, 128, 107",
        "SHA_512, 2, 64, 129, 108",
        "SHA_512, 2, 64, 300, 124",
        "SHA_384, 10, 100, 21, 16",
        "SHA_384, 2, 48, 8, 111",
    })
    void agreesWithTheJavaCode(HashAlgorithm algorithm, int iterations, int length,
                               int keyLength, int saltLength) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment password = bytes(arena, keyLength, 7);
            MemorySegment salt = bytes(arena, saltLength, 101);
            MemorySegment fromTransforms = arena.allocate(length);
            MemorySegment fromJava = arena.allocate(length);

            boolean done = TransformPbkdf2.derive(algorithm, password, salt, iterations,
                    fromTransforms);
            if (OpenSslSigningKey.available()) {
                assertTrue(done, "OpenSSL is here, yet " + algorithm
                        + " was not derived with its transforms");
            }
            Assumptions.assumeTrue(done, "no OpenSSL transforms here");
            Pbkdf2.deriveInJava(algorithm, password, salt, iterations, fromJava);

            assertArrayEquals(fromJava.toArray(ValueLayout.JAVA_BYTE),
                    fromTransforms.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void md5IsLeftToTheJavaCode() {
        try (Arena arena = Arena.ofConfined()) {
            assertFalse(TransformPbkdf2.derive(HashAlgorithm.MD5, bytes(arena, 8, 1),
                    bytes(arena, 8, 2), 2, arena.allocate(16)));
        }
    }

    private static MemorySegment bytes(Arena arena, int length, int seed) {
        MemorySegment segment = arena.allocate(Math.max(1, length)).asSlice(0, length);
        for (int i = 0; i < length; i++) {
            segment.set(ValueLayout.JAVA_BYTE, i, (byte) (seed + i * 31));
        }
        return segment;
    }
}
