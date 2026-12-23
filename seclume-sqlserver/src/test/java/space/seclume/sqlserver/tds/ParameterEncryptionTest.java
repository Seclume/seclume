package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import space.seclume.sqlserver.tds.ParameterEncryption.Kind;
import space.seclume.sqlserver.tds.ParameterEncryption.Spec;

/**
 * The writing half of Always Encrypted without a server: what the driver
 * encrypts the JDK decrypts as SQL Server specifies it, the types the server
 * names are read and nothing else is, and each value is put into the form its
 * type has once normalized - or refused where that would change it.
 */
class ParameterEncryptionTest {

    private static final byte[] ROOT = new byte[32];

    static {
        for (int i = 0; i < ROOT.length; i++) {
            ROOT[i] = (byte) (i * 11 + 3);
        }
    }

    private static byte[] derived(String which) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(ROOT, "HmacSHA256"));
        return mac.doFinal(("Microsoft SQL Server cell " + which + " key with encryption "
                + "algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256")
                .getBytes(StandardCharsets.UTF_16LE));
    }

    /** {@code plain} encrypted by the driver, as the server receives it. */
    private static byte[] encrypt(byte[] plain, int kind) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment root = arena.allocate(32);
            MemorySegment.copy(ROOT, 0, root, ValueLayout.JAVA_BYTE, 0, 32);
            MemorySegment in = arena.allocate(Math.max(plain.length, 1));
            MemorySegment.copy(plain, 0, in, ValueLayout.JAVA_BYTE, 0, plain.length);
            MemorySegment out = arena.allocate(ColumnEncryption.encryptedLength(plain.length));
            try (ColumnEncryption.CellKey key = ColumnEncryption.derive(root)) {
                int n = ColumnEncryption.encrypt(key, kind, in, plain.length, out);
                assertEquals(ColumnEncryption.encryptedLength(plain.length), n);
                return out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
            }
        }
    }

    /** The JDK's reading of a cell: MAC first, then AES-256-CBC. */
    private static byte[] jdkDecrypt(byte[] cell) throws Exception {
        assertEquals(1, cell[0]);
        byte[] iv = Arrays.copyOfRange(cell, 33, 49);
        byte[] body = Arrays.copyOfRange(cell, 49, cell.length);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(derived("MAC"), "HmacSHA256"));
        mac.update((byte) 1);
        mac.update(iv);
        mac.update(body);
        mac.update((byte) 1);
        assertArrayEquals(mac.doFinal(), Arrays.copyOfRange(cell, 1, 33), "the MAC");
        Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(derived("encryption"), "AES"),
                new IvParameterSpec(iv));
        return aes.doFinal(body);
    }

    @Test
    void whatTheDriverEncryptsTheJdkDecrypts() throws Exception {
        for (int kind : new int[] {1, 2}) {
            for (int length : new int[] {0, 1, 15, 16, 17, 100, 8000}) {
                byte[] plain = new byte[length];
                for (int i = 0; i < length; i++) {
                    plain[i] = (byte) (i * 31 + kind);
                }
                assertArrayEquals(plain, jdkDecrypt(encrypt(plain, kind)),
                        "kind " + kind + ", " + length + " bytes");
            }
        }
    }

    /**
     * Deterministic: the IV is the HMAC of the plaintext under the IV key, so
     * the same value is the same ciphertext - what lets the server compare it.
     * Randomized: never the same twice.
     */
    @Test
    void deterministicIsTheSameCiphertextAndRandomizedIsNot() throws Exception {
        byte[] plain = "Grüße".getBytes(StandardCharsets.UTF_16LE);
        byte[] one = encrypt(plain, 1);
        assertArrayEquals(one, encrypt(plain, 1));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(derived("IV"), "HmacSHA256"));
        assertArrayEquals(Arrays.copyOf(mac.doFinal(plain), 16), Arrays.copyOfRange(one, 33, 49));
        assertFalse(Arrays.equals(encrypt(plain, 2), encrypt(plain, 2)));
    }

    /** And the driver's own reading of it, which the server's rows go through. */
    @Test
    void whatTheDriverEncryptsItDecrypts() throws SQLException {
        byte[] plain = "plain text".getBytes(StandardCharsets.US_ASCII);
        byte[] cell = encrypt(plain, 2);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment root = arena.allocate(32);
            MemorySegment.copy(ROOT, 0, root, ValueLayout.JAVA_BYTE, 0, 32);
            MemorySegment in = arena.allocate(cell.length);
            MemorySegment.copy(cell, 0, in, ValueLayout.JAVA_BYTE, 0, cell.length);
            MemorySegment out = arena.allocate(cell.length);
            try (ColumnEncryption.CellKey key = ColumnEncryption.derive(root)) {
                int n = ColumnEncryption.decrypt(key, in, 0, cell.length, out);
                assertArrayEquals(plain, out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE));
            }
        }
    }

    @Test
    void aTypeIsReadAsTheServerWritesIt() {
        for (String type : new String[] {"bit", "tinyint", "smallint", "int", "bigint", "real",
            "float", "money", "smallmoney", "date", "datetime", "smalldatetime",
            "uniqueidentifier", "decimal(18,4)", "numeric(38,10)", "decimal(1,0)", "time(0)",
            "datetime2(7)", "datetimeoffset(3)", "char(10)", "varchar(max)", "nchar(4000)",
            "nvarchar(max)", "binary(8000)", "varbinary(1)"}) {
            assertEquals(type, ParameterEncryption.parse(type).declaration());
        }
        for (String text : new String[] {"", "xml", "decimal(39,1)", "decimal(5,6)",
            "decimal(0,0)", "time(8)", "char(max)", "nchar(max)", "binary(max)", "char(0)",
            "nvarchar(4001)", "varchar(8001)", "int; drop table t", "INT", "int ",
            "decimal(18, 4)", "sql_variant", "text", "image"}) {
            assertNull(ParameterEncryption.parse(text), text);
        }
    }

    @Test
    void aClashNamesTheParametersTypeAndTheColumns() {
        String spec = " encrypted with (encryption_type = 'RANDOMIZED', encryption_algorithm_name"
                + " = 'AEAD_AES_256_CBC_HMAC_SHA_256', column_encryption_key_name = 'CEK', "
                + "column_encryption_key_database_name = 'db')";
        assertArrayEquals(new String[] {"decimal(1,0)", "decimal(18,4)"},
                ParameterEncryption.clash(206, "Operand type clash: decimal(1,0)" + spec
                        + " is incompatible with decimal(18,4)" + spec
                        + " (error 206, severity 16)"));
        assertArrayEquals(new String[] {"nvarchar(50)", "varchar(3)"},
                ParameterEncryption.clash(402, "The data types nvarchar(50)" + spec
                        + " collation_name = 'Latin1_General_BIN2' and varchar(3)" + spec
                        + " are incompatible in the equal to operator. (error 402, severity 16)"));
        assertNull(ParameterEncryption.clash(206, "Operand type clash: int is incompatible "
                + "with date"));
        assertNull(ParameterEncryption.clash(207, "Operand type clash: decimal(1,0)" + spec
                + " is incompatible with decimal(18,4)" + spec));
        assertNull(ParameterEncryption.clash(206, null));
    }

    @Test
    void aValueIsDeclaredAsNarrowlyAsItAllows() {
        assertEquals("tinyint", ParameterEncryption.derive(5).declaration());
        assertEquals("smallint", ParameterEncryption.derive(-1).declaration());
        assertEquals("int", ParameterEncryption.derive(70_000).declaration());
        assertEquals("bigint", ParameterEncryption.derive(Long.MIN_VALUE).declaration());
        assertEquals("bit", ParameterEncryption.derive(true).declaration());
        assertEquals("nvarchar(3)", ParameterEncryption.derive("abc").declaration());
        assertEquals("nvarchar(1)", ParameterEncryption.derive("").declaration());
        assertEquals("nvarchar(max)", ParameterEncryption.derive("x".repeat(4001)).declaration());
        assertEquals("varbinary(1)", ParameterEncryption.derive(new byte[0]).declaration());
        assertEquals("decimal(5,3)", ParameterEncryption.derive(new BigDecimal("12.340"))
                .declaration());
        assertEquals("decimal(3,3)", ParameterEncryption.derive(new BigDecimal("0.001"))
                .declaration());
        assertEquals("decimal(4,0)", ParameterEncryption.derive(new BigDecimal("1E+3"))
                .declaration());
        assertEquals("datetime2(3)", ParameterEncryption.derive(
                java.sql.Timestamp.valueOf("2026-12-23 10:00:00.123")).declaration());
        assertEquals("time(0)", ParameterEncryption.derive(LocalTime.of(10, 0)).declaration());
        assertEquals("datetimeoffset(7)", ParameterEncryption.derive(
                OffsetDateTime.parse("2026-12-23T10:00:00.0000001+01:00")).declaration());
        assertEquals("nvarchar(1)", ParameterEncryption.derive(null).declaration());
        assertEquals("decimal(1,0)", ParameterEncryption.derive(
                new TdsParameters.TypedNull(java.sql.Types.DECIMAL)).declaration());
        assertNull(ParameterEncryption.derive(new float[] {1f}));
    }

    /** {@code value} normalized as {@code type}, in hex. */
    private static String normalized(Object value, String type) throws SQLException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment plain = arena.allocate(64).fill((byte) 0xa5);
            int n = ParameterEncryption.normalize(value, ParameterEncryption.parse(type), plain);
            assertEquals(-1, plain.asSlice(n).mismatch(arena.allocate(64 - n).fill((byte) 0xa5)),
                    type + " wrote behind its own bytes");
            return HexFormat.of().formatHex(plain.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void aValueIsNormalizedAsRule1Has() throws SQLException {
        assertEquals("2a00000000000000", normalized(42, "int"));
        assertEquals("ffffffffffffffff", normalized(-1, "smallint"));
        assertEquals("0100000000000000", normalized(true, "bit"));
        // money: the high half, then the low; smallmoney the same eight bytes
        assertEquals("ffffffff" + "e034ffff", normalized(new BigDecimal("-5.2"), "smallmoney"));
        assertEquals("ffffffff" + "e034ffff", normalized(new BigDecimal("-5.2"), "money"));
        assertEquals("00000000" + "50340300", normalized(21, "smallmoney"));
        // decimal: the sign, then sixteen bytes of magnitude at the column's scale
        assertEquals("01" + "3ae20100" + "00".repeat(12),
                normalized(new BigDecimal("12.345"), "decimal(18,4)"));
        assertEquals("00" + "39300000" + "00".repeat(12),
                normalized(new BigDecimal("-1.2345"), "decimal(18,4)"));
        // the time types at scale 7, five bytes, whatever the column's scale
        assertEquals("80969800" + "00", normalized(LocalTime.of(0, 0, 1), "time(0)"));
        assertEquals("0000000000" + "844a0b" + "1e00",
                normalized(OffsetDateTime.parse("2026-12-23T00:30:00+00:30"),
                        "datetimeoffset(7)"));
        // datetime: days since 1900, then 1/300 of a second, rounded
        assertEquals("01000000" + "2b010000", normalized(
                LocalDateTime.parse("1900-01-02T00:00:00.997"), "datetime"));
        assertEquals("0000" + "0100", normalized(
                LocalDateTime.parse("1900-01-01T00:00:30"), "smalldatetime"));
        assertEquals("616263", normalized("abc", "char(10)"));
        assertEquals("61006200", normalized("ab", "nvarchar(2)"));
        assertEquals("ff19966f868b11d0b42d00c04fc964ff", normalized(
                java.util.UUID.fromString("6F9619FF-8B86-D011-B42D-00C04FC964FF"),
                "uniqueidentifier"));
    }

    @Test
    void aValueTheTypeCannotHoldIsRefusedNotChanged() {
        assertEquals("22003", refused(new BigDecimal("1.23456"), "decimal(18,4)"));
        assertEquals("22003", refused(new BigDecimal("123456789012345.1"), "decimal(18,4)"));
        assertEquals("22003", refused(256, "tinyint"));
        assertEquals("22003", refused(2, "bit"));
        assertEquals("22003", refused(new BigDecimal("214748.3648"), "smallmoney"));
        assertEquals("22003", refused(new BigDecimal("0.00001"), "money"));
        assertEquals("22018", refused("Grüße", "varchar(10)"));
        assertEquals("22001", refused("eleven char", "char(10)"));
        assertEquals("22001", refused(new byte[9], "varbinary(8)"));
        assertEquals("22008", refused(LocalTime.of(1, 2, 3, 1_000_000), "time(2)"));
        assertEquals("22008", refused(LocalDateTime.parse("2079-06-07T00:00:00"),
                "smalldatetime"));
        // The server checks nothing it cannot read: what does not fit is refused here.
        assertEquals("22008", refused(java.time.LocalDate.of(10000, 1, 1), "date"));
        assertEquals("22008", refused(java.time.LocalDate.of(0, 12, 31), "date"));
        assertEquals("22008", refused(LocalDateTime.of(10000, 1, 1, 0, 0), "datetime2(0)"));
        assertEquals("22008", refused(OffsetDateTime.parse("9999-12-31T23:30:00-01:00"),
                "datetimeoffset(0)"));
        assertEquals("22008", refused(OffsetDateTime.parse("2026-12-23T00:00:00+14:01"),
                "datetimeoffset(0)"));
        assertEquals("22008", refused(OffsetDateTime.parse("2026-12-23T00:00:00+01:00:30"),
                "datetimeoffset(0)"));
        assertEquals("22003", refused(Double.NaN, "float"));
        assertEquals("22003", refused(Double.POSITIVE_INFINITY, "float"));
        assertEquals("22003", refused(Float.NaN, "real"));
        assertEquals("22003", refused(new BigDecimal("1E+1000000000"), "decimal(38,0)"));
        assertEquals("22005", refused("text", "int"));
        assertEquals("22005", refused(1.5d, "decimal(18,4)"));
        assertEquals("22005", refused(1.1d, "real"));
        assertEquals("22018", refused("not a guid", "uniqueidentifier"));
    }

    /** The last value each type takes, and the first it does not. */
    @Test
    void theLimitsOfATypeAreTheServers() throws SQLException {
        Object[][] whole = {
            {"tinyint", 0L, 255L}, {"smallint", -32768L, 32767L},
            {"int", -2147483648L, 2147483647L}};
        for (Object[] one : whole) {
            String type = (String) one[0];
            for (int i = 1; i <= 2; i++) {
                long limit = (Long) one[i];
                assertEquals(HexFormat.of().toHexDigits(Long.reverseBytes(limit)),
                        normalized(limit, type));
                assertEquals(type, ParameterEncryption.derive(limit).declaration());
                long beyond = i == 1 ? limit - 1 : limit + 1;
                assertEquals("22003", refused(beyond, type));
                assertFalse(type.equals(ParameterEncryption.derive(beyond).declaration()));
            }
        }
        assertEquals("bigint", ParameterEncryption.derive(2147483648L).declaration());
        assertEquals("nvarchar(4000)", ParameterEncryption.derive("x".repeat(4000)).declaration());
        assertEquals("varbinary(8000)", ParameterEncryption.derive(new byte[8000]).declaration());
        assertEquals("decimal(5,5)", ParameterEncryption.parse("decimal(5,5)").declaration());

        assertEquals("00000000" + "ffffff7f", normalized(new BigDecimal("214748.3647"), "smallmoney"));
        assertEquals("ffffffff" + "00000080", normalized(new BigDecimal("-214748.3648"), "smallmoney"));
        assertEquals("22003", refused(new BigDecimal("-214748.3649"), "smallmoney"));

        assertEquals("0000c03f", normalized(1.5d, "real"));
        assertEquals("22001", refused("abc", "nvarchar(2)"));
        assertEquals("7f", normalized("\u007f", "varchar(1)"));
        assertEquals("22018", refused("\u0080", "varchar(1)"));
    }

    @Test
    void theFirstAndTheLastDayOfATypeAreTaken() throws SQLException {
        assertEquals("000000", normalized(java.time.LocalDate.of(1, 1, 1), "date"));
        assertEquals("dab937", normalized(java.time.LocalDate.of(9999, 12, 31), "date"));
        assertEquals("462effff" + "00000000",
                normalized(LocalDateTime.parse("1753-01-01T00:00:00"), "datetime"));
        assertEquals("22008", refused(LocalDateTime.parse("1752-12-31T23:59:59"), "datetime"));
        assertEquals("7f242d00" + "00000000",
                normalized(LocalDateTime.parse("9999-12-31T00:00:00"), "datetime"));
        // Rounded up it would be the year 10000.
        assertEquals("22008", refused(LocalDateTime.parse("9999-12-31T23:59:59.999"), "datetime"));
        assertEquals("ffff" + "0000",
                normalized(LocalDateTime.parse("2079-06-06T00:00:00"), "smalldatetime"));
        assertEquals("0000" + "0000",
                normalized(LocalDateTime.parse("1900-01-01T00:00:00"), "smalldatetime"));
        assertEquals("22008", refused(LocalDateTime.parse("1899-12-31T00:00:00"), "smalldatetime"));
    }

    @Test
    void aTimeKeepsItsDigitsBesideItsDate() throws SQLException {
        assertEquals("87e6bed153" + "844a0b",
                normalized(LocalDateTime.parse("2026-12-23T10:00:00.1234567"), "datetime2(7)"));
        // The time in UTC, then the offset in minutes, to fourteen hours either way.
        assertEquals("87e6bed153" + "844a0b" + "4803",
                normalized(OffsetDateTime.parse("2026-12-24T00:00:00.1234567+14:00"),
                        "datetimeoffset(7)"));
        assertEquals("87e6bed153" + "844a0b" + "b8fc",
                normalized(OffsetDateTime.parse("2026-12-22T20:00:00.1234567-14:00"),
                        "datetimeoffset(7)"));
    }

    @Test
    void aDecimalFillsItsPrecisionAndAllItsBytes() throws SQLException {
        String none = "00".repeat(16);
        assertEquals("01" + none, normalized(BigDecimal.ZERO, "decimal(1,0)"));
        assertEquals("01" + none, normalized(new BigDecimal("0E+50"), "decimal(5,0)"));
        assertEquals("01" + "e7030000" + "00".repeat(12), normalized(999, "decimal(3,0)"));
        assertEquals("22003", refused(1000, "decimal(3,0)"));
        // A zero before the point is no digit of it.
        assertEquals("01" + "01000000" + "00".repeat(12),
                normalized(new BigDecimal("0.0001"), "decimal(4,4)"));
        // 2 to the 64th: into the third four bytes, by two carries.
        assertEquals("01" + "00".repeat(8) + "01000000" + "00".repeat(4),
                normalized(new BigDecimal("18446744073709551616"), "decimal(38,0)"));
        assertEquals("00" + "ffffffff3f228a097ac4865aa84c3b4b",
                normalized(new BigDecimal("-" + "9".repeat(38)), "decimal(38,0)"));
        assertEquals("01" + "d20a1feb8ca954ab0000000000000000",
                normalized(new BigDecimal("0.12345678901234567890"), "decimal(38,20)"));
    }

    @Test
    void aRefusalNamesWhatCameAndNotItsValue() {
        assertEquals("a null does not go to an encrypted real column",
                assertThrows(SQLException.class, () -> normalized(null, "real")).getMessage());
        assertEquals("a String does not go to an encrypted real column",
                assertThrows(SQLException.class, () -> normalized("secret", "real")).getMessage());
    }

    private static String refused(Object value, String type) {
        return assertThrows(SQLException.class, () -> normalized(value, type)).getSQLState();
    }

    @Test
    void aSpecIsItsDeclaration() {
        assertEquals(new Spec(Kind.NVARCHAR, ParameterEncryption.MAX, 0, 0),
                ParameterEncryption.parse("nvarchar(max)"));
        assertEquals(ParameterEncryption.parse("nvarchar(3)"), ParameterEncryption.derive("abc"));
    }
}
