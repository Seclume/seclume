package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Signatures made by OpenSSL from a key decoded in native memory, checked by
 * the JDK: RSA PKCS#1 v1.5, RSA-PSS and ECDSA on all three curves, from PEM
 * and from DER. The keys are made by the JDK here, for the test only.
 */
class OpenSslSigningKeyTest {

    private static final byte[] MESSAGE = "header.payload".getBytes(StandardCharsets.US_ASCII);

    private static void assumeOpenSsl() {
        Assumptions.assumeTrue(OpenSslSigningKey.available(), "no OpenSSL 3 here");
    }

    private static byte[] sign(KeyPair pair, boolean pem, String digest, boolean pss) {
        byte[] encoded = pair.getPrivate().getEncoded();
        // The curve ahead of the key, as "openssl ecparam -genkey" writes it.
        byte[] input = pem ? ("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n"
                + "-----END EC PARAMETERS-----\n-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(encoded)
                + "\n-----END PRIVATE KEY-----\n").getBytes(StandardCharsets.US_ASCII) : encoded;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocate(input.length);
            MemorySegment.copy(input, 0, key, ValueLayout.JAVA_BYTE, 0, input.length);
            MemorySegment message = arena.allocate(MESSAGE.length);
            MemorySegment.copy(MESSAGE, 0, message, ValueLayout.JAVA_BYTE, 0, MESSAGE.length);
            MemorySegment out = arena.allocate(OpenSslSigningKey.MAX_SIGNATURE);
            try (OpenSslSigningKey signing = OpenSslSigningKey.decode(key, input.length)) {
                int n = signing.sign(digest, pss, message, MESSAGE.length, out);
                return out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
            }
        }
    }

    @Test
    void rsaPkcs1AndPssFromPemAndDer() throws Exception {
        assumeOpenSsl();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        for (String[] alg : new String[][] {{"SHA256", "SHA256withRSA"},
                {"SHA384", "SHA384withRSA"}, {"SHA512", "SHA512withRSA"}}) {
            for (boolean pem : new boolean[] {true, false}) {
                Signature check = Signature.getInstance(alg[1]);
                check.initVerify(pair.getPublic());
                check.update(MESSAGE);
                assertTrue(check.verify(sign(pair, pem, alg[0], false)), alg[1]);
            }
        }
        Signature pss = Signature.getInstance("RSASSA-PSS");
        pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        pss.initVerify(pair.getPublic());
        pss.update(MESSAGE);
        assertTrue(pss.verify(sign(pair, true, "SHA256", true)), "PS256");
    }

    @Test
    void ecdsaOnAllThreeCurvesAndItsRawForm() throws Exception {
        assumeOpenSsl();
        String[][] curves = {{"secp256r1", "SHA256", "SHA256withECDSA", "32"},
                {"secp384r1", "SHA384", "SHA384withECDSA", "48"},
                {"secp521r1", "SHA512", "SHA512withECDSA", "66"}};
        for (String[] curve : curves) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve[0]));
            KeyPair pair = generator.generateKeyPair();
            byte[] der = sign(pair, true, curve[1], false);
            Signature check = Signature.getInstance(curve[2]);
            check.initVerify(pair.getPublic());
            check.update(MESSAGE);
            assertTrue(check.verify(der), curve[0]);

            int field = Integer.parseInt(curve[3]);
            byte[] raw = OpenSslSigningKey.rawEcdsa(der, field);
            assertEquals(2 * field, raw.length);
            Signature p1363 = Signature.getInstance(curve[2] + "inP1363Format");
            p1363.initVerify(pair.getPublic());
            p1363.update(MESSAGE);
            assertTrue(p1363.verify(raw), curve[0] + " raw");
        }
    }

    @Test
    void theKeyTypeIsKnownAndAMismatchedAlgorithmRefused() throws Exception {
        assumeOpenSsl();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] encoded = generator.generateKeyPair().getPrivate().getEncoded();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocate(encoded.length);
            MemorySegment.copy(encoded, 0, key, ValueLayout.JAVA_BYTE, 0, encoded.length);
            try (OpenSslSigningKey signing = OpenSslSigningKey.decode(key, encoded.length)) {
                assertTrue(signing.is("EC"));
                assertFalse(signing.is("RSA"));
                MemorySegment out = arena.allocate(OpenSslSigningKey.MAX_SIGNATURE);
                assertThrows(IllegalStateException.class,
                        () -> signing.sign("SHA256", true, out, 4, out));
            }
        }
    }

    @Test
    void garbageIsRefusedWithAReason() {
        assumeOpenSsl();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment junk = arena.allocateFrom("not a key");
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> OpenSslSigningKey.decode(junk, 9));
            assertTrue(e.getMessage().contains("could not be read"), e.getMessage());
        }
    }

    /**
     * JWS PS256/PS384/PS512 (RFC 7518, 3.5) wants a salt as long as the
     * digest. RSA-1024 has room for only 62 bytes of salt next to SHA-512:
     * the explicit "digest" salt length makes OpenSSL refuse, where its own
     * default (as long as fits, up to the digest) would sign with 62 bytes -
     * a token every verifier holding to the RFC turns down.
     */
    @Test
    void psWithASaltAsLongAsTheDigestOrNotAtAll() throws Exception {
        assumeOpenSsl();
        // The modulus is sized by the digest it must fail: 16 x 64 bytes of
        // SHA-512 = RSA-1024, whose PSS encoding leaves 62 bytes for salt.
        // Deliberately weak, and only ever a test key.
        int hashLength = MessageDigest.getInstance("SHA-512").getDigestLength();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(16 * hashLength);
        KeyPair small = generator.generateKeyPair();
        assertThrows(IllegalStateException.class, () -> sign(small, false, "SHA512", true));

        Signature pss = Signature.getInstance("RSASSA-PSS");
        pss.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
        pss.initVerify(small.getPublic());
        pss.update(MESSAGE);
        assertTrue(pss.verify(sign(small, false, "SHA384", true)), "PS384 on RSA-1024");
    }

    /** A closed key is refused by every use, not handed to OpenSSL as a null pointer. */
    @Test
    void aClosedKeyIsRefused() throws Exception {
        assumeOpenSsl();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] encoded = generator.generateKeyPair().getPrivate().getEncoded();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocate(encoded.length);
            MemorySegment.copy(encoded, 0, key, ValueLayout.JAVA_BYTE, 0, encoded.length);
            OpenSslSigningKey signing = OpenSslSigningKey.decode(key, encoded.length);
            signing.close();
            signing.close();
            MemorySegment out = arena.allocate(OpenSslSigningKey.MAX_SIGNATURE);
            for (Executable use : List.<Executable>of(
                    () -> signing.is("EC"), signing::publicKey,
                    () -> signing.sign("SHA256", false, out, 4, out))) {
                IllegalStateException e = assertThrows(IllegalStateException.class, use);
                assertEquals("this signing key is closed", e.getMessage());
            }
        }
    }

    /**
     * Where there is no OpenSSL 3, {@code available()} says so - and decoding
     * says why, in LibCrypto's words - rather than failing at a downcall.
     * Where there is, the reason names the file that lacks the functions.
     */
    @Test
    void whetherAndWhyOpenSslIsThere() {
        if (!LibCrypto.available()) {
            assertFalse(OpenSslSigningKey.available());
            assertEquals(LibCrypto.missing(), OpenSslSigningKey.why());
            try (Arena arena = Arena.ofConfined()) {
                IllegalStateException e = assertThrows(IllegalStateException.class,
                        () -> OpenSslSigningKey.decode(arena.allocate(1), 1));
                assertTrue(e.getMessage().endsWith(LibCrypto.missing()), e.getMessage());
            }
        } else {
            assertTrue(OpenSslSigningKey.why().startsWith(LibCrypto.file() + " does not have"),
                    OpenSslSigningKey.why());
        }
    }

    /** OpenSSL's reported length is held to 1 up to the room it was given. */
    @Test
    void aSignatureLengthOutsideItsBufferIsRefused() {
        assertEquals(1, OpenSslSigningKey.signatureLength(1, 256));
        assertEquals(256, OpenSslSigningKey.signatureLength(256, 256));
        assertThrows(IllegalStateException.class, () -> OpenSslSigningKey.signatureLength(0, 256));
        assertThrows(IllegalStateException.class, () -> OpenSslSigningKey.signatureLength(-1, 256));
        assertThrows(IllegalStateException.class,
                () -> OpenSslSigningKey.signatureLength(257, 256));
    }

    /**
     * The PSS parameters as {@code OSSL_PARAM} lays them out on a 64-bit
     * platform (openssl/core.h): key, data type (4, UTF-8 string), data, data
     * size without the terminating zero, return size {@code OSSL_PARAM_UNMODIFIED}.
     */
    @Test
    void theParametersAreLaidOutAsOpenSslReadsThem() {
        Assumptions.assumeTrue(ValueLayout.ADDRESS.byteSize() == 8, "a 64-bit layout");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment params = arena.allocate(3L * 40, 8);
            OpenSslSigningKey.utf8(arena, params, 0, "pad-mode", "pss");
            OpenSslSigningKey.utf8(arena, params, 1, "saltlen", "digest");
            String[][] expected = {{"pad-mode", "pss"}, {"saltlen", "digest"}};
            for (int i = 0; i < 2; i++) {
                long at = 40L * i;
                // Checked for null before they are read: a null read would
                // take the JVM down, not fail the test
                MemorySegment key = params.get(ValueLayout.ADDRESS, at);
                assertNotEquals(MemorySegment.NULL, key, "no key in entry " + i);
                assertEquals(expected[i][0], key.reinterpret(64).getString(0));
                assertEquals(4, params.get(ValueLayout.JAVA_INT, at + 8));
                MemorySegment data = params.get(ValueLayout.ADDRESS, at + 16);
                assertNotEquals(MemorySegment.NULL, data, "no data in entry " + i);
                assertEquals(expected[i][1], data.reinterpret(64).getString(0));
                assertEquals(expected[i][1].length(), params.get(ValueLayout.JAVA_LONG, at + 24));
                assertEquals(-1L, params.get(ValueLayout.JAVA_LONG, at + 32));
            }
            // The array's end: an entry with a null key, as allocated
            assertEquals(MemorySegment.NULL, params.get(ValueLayout.ADDRESS, 80));
        }
    }

    private static byte[] der(int... bytes) {
        byte[] out = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            out[i] = (byte) bytes[i];
        }
        return out;
    }

    private static void assertRefused(String reason, byte[] der, int field) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> OpenSslSigningKey.rawEcdsa(der, field));
        assertEquals(reason, e.getMessage());
    }

    /**
     * r and s right-aligned in their field: a short integer padded with zeros
     * in front, a full-width one with a high first byte as it is, and the zero
     * DER puts before a high bit dropped. Each byte checked where it lands.
     */
    @Test
    void rawEcdsaPadsAndStripsToTheField() {
        // r = 0x7f 0x01 (full width, field 2), s = 0x00 0x80 0x02 (DER's sign zero)
        assertArrayEquals(der(0x7f, 0x01, 0x80, 0x02),
                OpenSslSigningKey.rawEcdsa(der(0x30, 9, 0x02, 2, 0x7f, 0x01,
                        0x02, 3, 0x00, 0x80, 0x02), 2));
        // r = 0x05 (padded to 0x00 0x05), s = 0xff 0xfe (full width)
        assertArrayEquals(der(0x00, 0x05, 0xff, 0xfe),
                OpenSslSigningKey.rawEcdsa(der(0x30, 7, 0x02, 1, 0x05, 0x02, 2, 0xff, 0xfe), 2));
        // The sequence length in the long form, in one and in four bytes
        assertArrayEquals(der(0x00, 0x05, 0x00, 0x06),
                OpenSslSigningKey.rawEcdsa(der(0x30, 0x81, 6, 0x02, 1, 0x05, 0x02, 1, 0x06), 2));
        assertArrayEquals(der(0x00, 0x05, 0x00, 0x06),
                OpenSslSigningKey.rawEcdsa(der(0x30, 0x84, 0, 0, 0, 6,
                        0x02, 1, 0x05, 0x02, 1, 0x06), 2));
    }

    /** Each malformation refused for its own reason, at the edge where it starts. */
    @Test
    void rawEcdsaRefusesAtEachEdge() {
        // Two bytes are enough to read a header from, and this one promises a third
        assertRefused("an invalid DER sequence length header", der(0x30, 0x81), 32);
        // The header complete with nothing after it: no integer, rather than a bad header
        assertRefused("not a DER ECDSA signature", der(0x30, 0x81, 0x00), 32);
        assertRefused("not a DER ECDSA signature", der(0x30, 0x00), 32);
        // Indefinite length (0x80), and five length bytes
        assertRefused("an invalid DER sequence length header",
                der(0x30, 0x80, 0x02, 1, 1, 0x02, 1, 1, 0, 0), 32);
        assertRefused("an invalid DER sequence length header",
                der(0x30, 0x85, 0, 0, 0, 0, 6, 0x02, 1, 1, 0x02, 1, 1), 32);
        // A length with the high bit of four bytes set is large, not negative
        assertRefused("a DER sequence length exceeds input bounds",
                der(0x30, 0x84, 0x80, 0, 0, 6, 0x02, 1, 1, 0x02, 1, 1), 32);
        // A sequence shorter or longer than the input, by one byte
        assertRefused("bytes after the DER sequence",
                der(0x30, 6, 0x02, 1, 1, 0x02, 1, 1, 0x00), 32);
        assertRefused("a DER sequence length exceeds input bounds",
                der(0x30, 7, 0x02, 1, 1, 0x02, 1, 1), 32);
        // A byte inside the sequence after the second integer
        assertRefused("bytes after the two DER integers",
                der(0x30, 7, 0x02, 1, 1, 0x02, 1, 1, 0x00), 32);
        // The last integer ending exactly at the input's end is fine; one past it is not
        assertRefused("a DER integer value exceeds input bounds",
                der(0x30, 6, 0x02, 1, 1, 0x02, 2, 1), 32);
        // One byte over the field is refused unless it is the zero in front
        assertRefused("an ECDSA integer longer than the field",
                der(0x30, 7, 0x02, 2, 0x01, 0x01, 0x02, 1, 1), 1);
    }

    @Test
    void rawEcdsaConvertsValidDerSignature() {
        byte[] r = new byte[32];
        byte[] s = new byte[32];
        r[31] = 1;
        s[31] = 2;
        byte[] der = new byte[2 + 2 + 32 + 2 + 32];
        der[0] = 0x30;
        der[1] = (byte) (der.length - 2);
        der[2] = 0x02;
        der[3] = 32;
        System.arraycopy(r, 0, der, 4, 32);
        der[36] = 0x02;
        der[37] = 32;
        System.arraycopy(s, 0, der, 38, 32);

        byte[] raw = OpenSslSigningKey.rawEcdsa(der, 32);
        assertEquals(64, raw.length);
        assertEquals(1, raw[31]);
        assertEquals(2, raw[63]);
    }

    @Test
    void rawEcdsaRejectsNonDerSequenceTag() {
        byte[] der = new byte[] {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(der, 32));

        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(null, 32));
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(new byte[1], 32));
    }

    @Test
    void rawEcdsaRejectsTruncatedSequenceOrInvalidLengthHeader() {
        byte[] truncatedHeader = new byte[] {0x30, (byte) 0x82, 0x01};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(truncatedHeader, 32));

        byte[] seqTooLong = new byte[] {0x30, 20, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(seqTooLong, 32));
    }

    @Test
    void rawEcdsaRejectsInvalidIntegerTagsAndBounds() {
        byte[] badTag = new byte[] {0x30, 6, 0x03, 1, 1, 0x02, 1, 1};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(badTag, 32));

        byte[] truncatedIntLen = new byte[] {0x30, 1, 0x02};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(truncatedIntLen, 32));

        byte[] intTooLong = new byte[] {0x30, 12, 0x02, 10, 1};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(intTooLong, 32));

        byte[] badSecondTag = new byte[] {0x30, 6, 0x02, 1, 1, 0x03, 1, 1};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(badSecondTag, 32));

        byte[] tooLongForField = new byte[] {0x30, 7, 0x02, 2, 1, 1, 0x02, 1, 1};
        assertThrows(IllegalArgumentException.class, () -> OpenSslSigningKey.rawEcdsa(tooLongForField, 1));
    }
}
