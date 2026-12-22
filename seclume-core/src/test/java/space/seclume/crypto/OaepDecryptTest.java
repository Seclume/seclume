package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** What the JDK wraps with RSA-OAEP, the backend's key unwraps - and nothing else. */
class OaepDecryptTest {

    private static KeyPair pair;
    private static KeyPair other;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pair = generator.generateKeyPair();
        other = generator.generateKeyPair();
    }

    private static PrivateSigningKey backend(KeyPair keys, Arena arena) {
        byte[] der = keys.getPrivate().getEncoded();
        MemorySegment encoded = arena.allocate(der.length);
        MemorySegment.copy(der, 0, encoded, ValueLayout.JAVA_BYTE, 0, der.length);
        return PrivateSigningKey.decode(encoded, der.length);
    }

    private static byte[] wrap(String hash, byte[] key) throws Exception {
        MGF1ParameterSpec mgf = "SHA-1".equals(hash) ? MGF1ParameterSpec.SHA1 : MGF1ParameterSpec.SHA256;
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.ENCRYPT_MODE, pair.getPublic(),
                new OAEPParameterSpec(hash, "MGF1", mgf, PSource.PSpecified.DEFAULT));
        return cipher.doFinal(key);
    }

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    @Test
    void sha1AndSha256WrappedKeysUnwrap() throws Exception {
        Assumptions.assumeTrue(PrivateSigningKey.available(), "no OpenSSL 3 or CNG here");
        byte[] cek = new byte[32];
        RANDOM.nextBytes(cek);
        try (Arena arena = Arena.ofConfined(); PrivateSigningKey key = backend(pair, arena)) {
            for (String[] hash : new String[][] {{"SHA-1", "SHA1"}, {"SHA-256", "SHA256"}}) {
                byte[] wrapped = wrap(hash[0], cek);
                MemorySegment in = arena.allocate(wrapped.length);
                MemorySegment.copy(wrapped, 0, in, ValueLayout.JAVA_BYTE, 0, wrapped.length);
                MemorySegment out = arena.allocate(256);
                int n = key.decryptOaep(hash[1], in, wrapped.length, out);
                assertEquals(32, n, hash[1]);
                assertArrayEquals(cek, out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE), hash[1]);
            }
        }
    }

    /** Nothing wrapped is nothing unwrapped, not a failure; and a closed key unwraps nothing. */
    @Test
    void anEmptyPlaintextIsOneAndAClosedKeyRefuses() throws Exception {
        Assumptions.assumeTrue(PrivateSigningKey.available(), "no OpenSSL 3 or CNG here");
        byte[] wrapped = wrap("SHA-1", new byte[0]);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment in = arena.allocate(wrapped.length);
            MemorySegment.copy(wrapped, 0, in, ValueLayout.JAVA_BYTE, 0, wrapped.length);
            MemorySegment out = arena.allocate(256);
            PrivateSigningKey key = backend(pair, arena);
            assertEquals(0, key.decryptOaep("SHA1", in, wrapped.length, out));
            key.close();
            assertThrows(IllegalStateException.class,
                    () -> key.decryptOaep("SHA1", in, wrapped.length, out));
        }
    }

    @Test
    void anotherKeyOrAnotherHashIsRefused() throws Exception {
        Assumptions.assumeTrue(PrivateSigningKey.available(), "no OpenSSL 3 or CNG here");
        byte[] wrapped = wrap("SHA-1", new byte[32]);
        try (Arena arena = Arena.ofConfined(); PrivateSigningKey wrong = backend(other, arena);
             PrivateSigningKey right = backend(pair, arena)) {
            MemorySegment in = arena.allocate(wrapped.length);
            MemorySegment.copy(wrapped, 0, in, ValueLayout.JAVA_BYTE, 0, wrapped.length);
            MemorySegment out = arena.allocate(256);
            assertThrows(IllegalStateException.class,
                    () -> wrong.decryptOaep("SHA1", in, wrapped.length, out));
            assertThrows(IllegalStateException.class,
                    () -> right.decryptOaep("SHA256", in, wrapped.length, out));
            assertThrows(IllegalArgumentException.class,
                    () -> right.decryptOaep("MD5", in, wrapped.length, out));
        }
        try (Arena arena = Arena.ofConfined(); PrivateSigningKey ec = PrivateSigningKey.generateP256()) {
            MemorySegment in = arena.allocate(wrapped.length);
            assertThrows(IllegalStateException.class,
                    () -> ec.decryptOaep("SHA1", in, wrapped.length, arena.allocate(256)));
        }
    }
}
