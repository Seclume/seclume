package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.HexFormat;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import space.seclume.Segments;

/**
 * RFC 6070 (PBKDF2-HMAC-SHA-1), a JCA cross-check for SHA-256/512, a hash no native code
 * covers, and which code derives where secret pages are in use and where not.
 */
class Pbkdf2Test {

    @ParameterizedTest
    @CsvSource({
        "1,20,0c60c80f961f0e71f3a9b524af6012062fe037a6",
        "2,20,ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        "4096,20,4b007901b765489abead49d926f721d065a429c1",
    })
    void rfc6070(int iterations, int length, String expected) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment password = Segments.ascii(arena, "password");
            MemorySegment salt = Segments.ascii(arena, "salt");
            MemorySegment out = arena.allocate(length);
            Pbkdf2.derive(HashAlgorithm.SHA_1, password, salt, iterations, out);
            assertEquals(expected, Segments.toHex(out));
        }
    }

    /** The case with several output blocks and a long salt. */
    @Test
    void rfc6070LongCase() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment password = Segments.ascii(arena, "passwordPASSWORDpassword");
            MemorySegment salt = Segments.ascii(arena, "saltSALTsaltSALTsaltSALTsaltSALTsalt");
            MemorySegment out = arena.allocate(25);
            Pbkdf2.derive(HashAlgorithm.SHA_1, password, salt, 4096, out);
            assertEquals("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038", Segments.toHex(out));
        }
    }

    @ParameterizedTest
    @CsvSource({
        "SHA_1,PBKDF2WithHmacSHA1",
        "SHA_256,PBKDF2WithHmacSHA256",
        "SHA_512,PBKDF2WithHmacSHA512",
    })
    void matchesJca(String algorithm, String jcaName) throws Exception {
        HashAlgorithm hash = HashAlgorithm.valueOf(algorithm);
        char[] password = "correct horse battery staple".toCharArray();
        byte[] salt = "seclume-cross-check".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

        for (int length : new int[] {16, 20, 32, 40, 64, 100}) {
            for (int iterations : new int[] {1, 2, 1000}) {
                PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, length * 8);
                String expected = HexFormat.of().formatHex(
                        SecretKeyFactory.getInstance(jcaName).generateSecret(spec).getEncoded());

                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment out = arena.allocate(length);
                    Pbkdf2.derive(hash,
                            Segments.ascii(arena, new String(password)),
                            Segments.bytes(arena, salt),
                            iterations, out);
                    assertEquals(expected, Segments.toHex(out),
                            algorithm + " len=" + length + " iterations=" + iterations);
                }
            }
        }
    }
    /**
     * MD5 is derived by neither native way - the Java code does it, whatever the platform
     * and whether secret pages are in use. Python's {@code hashlib.pbkdf2_hmac('md5', ...)}
     * gave the values.
     */
    @ParameterizedTest
    @CsvSource({
        "1,16,f31afb6d931392daa5e3130f47f9a9b6",
        "2,16,042407b552be345ad6eee2cf2f7ed01d",
        "2,40,042407b552be345ad6eee2cf2f7ed01dd9662d8f0c6950eaec7124aa0c82279ed0b7e2a854d0f29e",
    })
    void md5IsDerivedWhereNoNativeCodeCovers(int iterations, int length, String expected) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment password = Segments.ascii(arena, "password");
            MemorySegment salt = Segments.ascii(arena, "salt");
            MemorySegment out = arena.allocate(length);
            Pbkdf2.derive(HashAlgorithm.MD5, password, salt, iterations, out);
            assertEquals(expected, Segments.toHex(out));
            for (boolean secretPages : new boolean[] {true, false}) {
                MemorySegment again = arena.allocate(length);
                assertEquals(Pbkdf2.Way.JAVA, Pbkdf2.derive(HashAlgorithm.MD5, password, salt,
                        iterations, again, 16, (length + 15) / 16, secretPages));
                assertEquals(expected, Segments.toHex(again), "secret pages " + secretPages);
            }
        }
    }

    /**
     * Where secret pages are in use, OpenSSL's own PBKDF2 is never given the password: it
     * keeps a copy of it in memory of its own. The transforms over secret pages derive there,
     * or the Java code; elsewhere the library's PBKDF2 does, or the Java code. Each way gives
     * the Java code's result.
     */
    @ParameterizedTest
    @EnumSource(value = HashAlgorithm.class, names = {"SHA_1", "SHA_256", "SHA_384", "SHA_512"})
    void secretPagesDecideWhichCodeDerives(HashAlgorithm hash) {
        int length = 40;
        int hashLength = hash.digestLength();
        long blocks = (length + hashLength - 1) / hashLength;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment password = Segments.ascii(arena, "correct horse battery staple");
            MemorySegment salt = Segments.ascii(arena, "seclume-ways");
            MemorySegment expected = arena.allocate(length);
            Pbkdf2.deriveInJava(hash, password, salt, 3, expected);

            boolean transforms = TransformPbkdf2.derive(hash, password, salt, 3,
                    arena.allocate(length));
            MemorySegment secret = arena.allocate(length);
            assertEquals(transforms ? Pbkdf2.Way.TRANSFORMS : Pbkdf2.Way.JAVA,
                    Pbkdf2.derive(hash, password, salt, 3, secret, hashLength, blocks, true),
                    "secret pages in use");
            assertArrayEquals(expected.toArray(ValueLayout.JAVA_BYTE),
                    secret.toArray(ValueLayout.JAVA_BYTE));

            boolean library = NativePbkdf2.derive(hash, password, salt, 3, arena.allocate(length));
            MemorySegment plain = arena.allocate(length);
            assertEquals(library ? Pbkdf2.Way.LIBRARY : Pbkdf2.Way.JAVA,
                    Pbkdf2.derive(hash, password, salt, 3, plain, hashLength, blocks, false),
                    "no secret pages");
            assertArrayEquals(expected.toArray(ValueLayout.JAVA_BYTE),
                    plain.toArray(ValueLayout.JAVA_BYTE));
        }
    }
}
