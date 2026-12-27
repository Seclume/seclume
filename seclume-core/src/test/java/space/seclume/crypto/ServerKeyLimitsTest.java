package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Random;

import org.junit.jupiter.api.Test;

/**
 * What a server may ask of a login's thread and of the memory that is locked for it, and where
 * in a file a client's key may stand.
 */
class ServerKeyLimitsTest {

    private final Random random = new Random(42);

    private byte[] number(int bytes, int last) {
        byte[] number = new byte[bytes];
        random.nextBytes(number);
        number[0] = (byte) 0x81;
        number[bytes - 1] = (byte) last;
        return number;
    }

    private static MemorySegment in(Arena arena, byte[] bytes) {
        MemorySegment segment = arena.allocate(bytes.length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return segment;
    }

    private static void key(byte[] modulus, byte[] exponent) {
        try (Arena arena = Arena.ofConfined()) {
            RsaPublicKey.of(in(arena, modulus), in(arena, exponent)).close();
        }
    }

    private static String refusal(byte[] modulus, byte[] exponent) {
        return assertThrows(IllegalArgumentException.class, () -> key(modulus, exponent))
                .getMessage();
    }

    /**
     * An RSA key comes from a server nobody has checked yet. Its exponent alone decided how
     * long the login's thread computed: four kilobytes of it were forty seconds.
     */
    @Test
    void aKeyThatWouldKeepTheLoginBusyIsRefused() {
        byte[] usual = {1, 0, 1};
        key(number(256, 1), usual);
        key(number(128, 1), usual);
        key(number(2048, 0xff), usual);
        key(number(256, 1), new byte[] {3});
        key(number(256, 1), new byte[] {17});
        key(number(256, 1), number(8, 1));
        byte[] zeroAhead = new byte[257];                 // as DER writes a positive number
        System.arraycopy(number(256, 1), 0, zeroAhead, 1, 256);
        key(zeroAhead, new byte[] {0, 0, 1, 0, 1});

        assertTrue(refusal(number(127, 1), usual).contains("a modulus of 127 bytes - 128 to 2048"));
        assertTrue(refusal(number(2049, 1), usual).contains("a modulus of 2049 bytes - "));
        assertTrue(refusal(number(256, 2), usual).contains("256 bytes, and even"));
        assertTrue(refusal(number(256, 1), number(9, 1)).contains("exponent of 9 bytes"));
        assertTrue(refusal(number(256, 1), new byte[] {2}).contains("ends in 2"));
        assertTrue(refusal(number(256, 1), new byte[] {1}).contains("ends in 1"));
        assertTrue(refusal(number(256, 1), new byte[] {0}).contains("ends in 0"));
        assertTrue(refusal(number(256, 1), new byte[] {0, 0, 1}).contains("of 1 bytes that ends in 1"));
    }

    /** Counts what is asked of it. */
    private static final class Counting implements Arena {
        final Arena inner = Arena.ofConfined();
        long bytes;

        @Override
        public MemorySegment allocate(long size, long alignment) {
            bytes += size;
            return inner.allocate(size, alignment);
        }

        @Override
        public MemorySegment.Scope scope() {
            return inner.scope();
        }

        @Override
        public void close() {
            inner.close();
        }
    }

    /**
     * What an exponentiation works in is as large as its numbers, not as its exponent is long:
     * a reduction for each bit took its own two buffers, half a megabyte of locked memory for
     * one key exchange of 4096 bits.
     */
    @Test
    void anExponentiationWorksInAFewBuffers() {
        int bytes = 128;
        byte[] modulus = number(bytes, 0x6b);
        byte[] base = number(bytes, 0x35);
        byte[] exponent = number(16, 0x4d);
        byte[] expected = new BigInteger(1, base).modPow(new BigInteger(1, exponent),
                new BigInteger(1, modulus)).toByteArray();
        for (boolean secret : new boolean[] {false, true}) {
            try (Counting arena = new Counting(); Arena own = Arena.ofConfined()) {
                int words = BigWords.wordCount(bytes);
                MemorySegment m = own.allocate(bytes);
                MemorySegment b = own.allocate(bytes);
                MemorySegment result = own.allocate(bytes);
                BigWords.fromBytes(in(own, modulus), 0, bytes, m, words);
                BigWords.fromBytes(in(own, base), 0, bytes, b, words);
                if (secret) {
                    BigWords.modPowSecret(b, in(own, exponent), 0, 16, m, words, result, arena);
                } else {
                    BigWords.modPow(b, in(own, exponent), 0, 16, m, words, result, arena);
                }
                MemorySegment out = own.allocate(bytes);
                BigWords.toBytes(result, words, out, 0, bytes);
                assertEquals(new BigInteger(1, expected),
                        new BigInteger(1, out.toArray(ValueLayout.JAVA_BYTE)));
                assertTrue(arena.bytes <= 8L * bytes, arena.bytes + " bytes for numbers of " + bytes);
            }
        }
    }

    private static String block(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'})
                .encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    /** The curve or the certificate ahead of the key: what openssl writes, and what people keep. */
    @Test
    void aClientsKeyIsFoundBehindWhatStandsAheadOfIt() throws Exception {
        for (String curve : new String[] {"secp256r1", "secp384r1"}) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve));
            ECPrivateKey made = (ECPrivateKey) generator.generateKeyPair().getPrivate();
            int size = curve.contains("256") ? 32 : 48;
            byte[] expected = new byte[size];
            byte[] s = made.getS().toByteArray();
            int from = Math.max(0, s.length - size);
            System.arraycopy(s, from, expected, size - (s.length - from), s.length - from);
            String key = block("PRIVATE KEY", made.getEncoded());
            String parameters = block("EC PARAMETERS", new byte[] {6, 8, 42, (byte) 134, 72,
                (byte) 206, 61, 3, 1, 7});
            String certificate = block("CERTIFICATE", number(700, 1));
            for (String file : new String[] {key, parameters + key, certificate + key,
                certificate + parameters + key + certificate, key.replace("\n", "\r\n")}) {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment out = arena.allocate(size);
                    byte[] text = file.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                    assertEquals(size, EcPrivateKeyFile.scalar(in(arena, text), text.length, out,
                            size));
                    assertArrayEquals(expected, out.toArray(ValueLayout.JAVA_BYTE));
                }
            }
            String encrypted = certificate + block("ENCRYPTED PRIVATE KEY", number(300, 1));
            try (Arena arena = Arena.ofConfined()) {
                byte[] text = encrypted.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                String why = assertThrows(IllegalArgumentException.class,
                        () -> EcPrivateKeyFile.scalar(in(arena, text), text.length,
                                arena.allocate(size), size)).getMessage();
                assertTrue(why.startsWith("this private key is encrypted - ")
                        && why.contains("'encrypted' secret provider"), why);
            }
        }
    }
}
