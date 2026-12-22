package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

/**
 * AEAD_AES_256_CBC_HMAC_SHA256 as SQL Server specifies it, written here with
 * the JDK: the driver decrypts it, and refuses every altered byte before it
 * decrypts anything.
 */
class ColumnEncryptionTest {

    private static final byte[] ROOT = new byte[32];

    static {
        for (int i = 0; i < ROOT.length; i++) {
            ROOT[i] = (byte) (i * 7 + 1);
        }
    }

    private static byte[] derived(String which) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(ROOT, "HmacSHA256"));
        return mac.doFinal(("Microsoft SQL Server cell " + which + " key with encryption "
                + "algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256")
                .getBytes(StandardCharsets.UTF_16LE));
    }

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    /** What mssql-jdbc writes for {@code plain}. */
    private static byte[] encrypt(byte[] plain) throws Exception {
        byte[] iv = new byte[16];
        RANDOM.nextBytes(iv);
        Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(derived("encryption"), "AES"),
                new IvParameterSpec(iv));
        byte[] body = aes.doFinal(plain);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(derived("MAC"), "HmacSHA256"));
        mac.update((byte) 1);
        mac.update(iv);
        mac.update(body);
        mac.update((byte) 1);
        byte[] tag = mac.doFinal();
        byte[] out = new byte[1 + 32 + 16 + body.length];
        out[0] = 1;
        System.arraycopy(tag, 0, out, 1, 32);
        System.arraycopy(iv, 0, out, 33, 16);
        System.arraycopy(body, 0, out, 49, body.length);
        return out;
    }

    private static byte[] decrypt(byte[] cell) throws SQLException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment root = arena.allocate(32);
            MemorySegment.copy(ROOT, 0, root, ValueLayout.JAVA_BYTE, 0, 32);
            MemorySegment in = arena.allocate(cell.length);
            MemorySegment.copy(cell, 0, in, ValueLayout.JAVA_BYTE, 0, cell.length);
            MemorySegment out = arena.allocate(cell.length);
            try (ColumnEncryption.CellKey key = ColumnEncryption.derive(root)) {
                int n = ColumnEncryption.decrypt(key, in, 0, cell.length, out);
                return out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
            }
        }
    }

    @Test
    void whatTheJdkEncryptsAsSqlServerSpecifiesComesBack() throws Exception {
        for (int length : new int[] {0, 1, 15, 16, 17, 100}) {
            byte[] plain = new byte[length];
            RANDOM.nextBytes(plain);
            assertArrayEquals(plain, decrypt(encrypt(plain)), length + " bytes");
        }
    }

    @Test
    void everyAlteredByteIsRefusedBeforeDecrypting() throws Exception {
        byte[] cell = encrypt("Grüße".getBytes(StandardCharsets.UTF_16LE));
        for (int i = 0; i < cell.length; i++) {
            byte[] altered = cell.clone();
            altered[i] ^= 0x01;
            SQLException refused = assertThrows(SQLException.class, () -> decrypt(altered),
                    "byte " + i);
            assertEquals("22000", refused.getSQLState(), "byte " + i);
        }
        assertThrows(SQLException.class, () -> decrypt(java.util.Arrays.copyOf(cell, 48)));
        assertThrows(SQLException.class,
                () -> decrypt(java.util.Arrays.copyOf(cell, cell.length - 1)));
    }

    @Test
    void theWrappedKeyIsReadOnlyInItsOneShape() {
        byte[] wrapped = new byte[5 + 4 + 8 + 16];
        wrapped[0] = 1;
        wrapped[1] = 4;
        wrapped[3] = 8;
        assertArrayEquals(new int[] {9, 8, 17}, ColumnEncryption.parts(wrapped));
        wrapped[0] = 2;
        assertNull(ColumnEncryption.parts(wrapped), "another version");
        wrapped[0] = 1;
        wrapped[3] = 40;
        assertNull(ColumnEncryption.parts(wrapped), "a ciphertext past the end");
        wrapped[3] = 0;
        assertNull(ColumnEncryption.parts(wrapped), "no ciphertext");
    }

    @Test
    void theSettingIsEnabledOrDisabled() {
        assertNull(ColumnEncryption.of(Map.of()));
        assertNull(ColumnEncryption.of(Map.of(ColumnEncryption.SETTING, "Disabled")));
        assertThrows(IllegalArgumentException.class,
                () -> ColumnEncryption.of(Map.of(ColumnEncryption.SETTING, "on")));
        assertThrows(IllegalArgumentException.class,
                () -> ColumnEncryption.of(Map.of(ColumnEncryption.SETTING, "Enabled")),
                "no master key");
    }

    @Test
    void aDatetimeRoundsAsTheServerDoes() {
        assertEquals(997, TdsValues.datetimeMillis(299));
        assertEquals(3, TdsValues.datetimeMillis(1));
        assertEquals(7, TdsValues.datetimeMillis(2));
        assertEquals(10, TdsValues.datetimeMillis(3));
        assertEquals(86_399_997, TdsValues.datetimeMillis(25_919_999));
    }
}
