package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.WireBuffer;
import space.seclume.secret.SecretScope;
import space.seclume.sqlserver.jdbc.TdsConnection;
import space.seclume.tck.fuzz.HostileTransport;

/**
 * Always Encrypted from the answer's bytes to the getter, without a server: a key wrapped and
 * signed as a key store provider does it, cells encrypted with the JDK, and the descriptions
 * of encrypted and clear columns side by side. Counts the open secrets of the whole process,
 * so alone.
 */
@Isolated
class EncryptedColumnsReadTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] ROOT = new byte[32];

    @TempDir
    static Path dir;
    private static KeyPair master;
    private static byte[] wrapped;
    private static Map<String, String> options;

    @BeforeAll
    static void keys() throws Exception {
        RANDOM.nextBytes(ROOT);
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        master = rsa.generateKeyPair();
        Path pem = Files.writeString(dir.resolve("cmk.pem"),
                "-----BEGIN PRIVATE KEY-----\n" // gitleaks:allow - the header only, the key is made above
                + Base64.getMimeEncoder().encodeToString(master.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
        options = Map.of(ColumnEncryption.SETTING, "Enabled",
                ColumnEncryption.KEY_PREFIX + "provider", "file",
                ColumnEncryption.KEY_PREFIX + "path", pem.toString());
        wrapped = wrap(ROOT);
    }

    // ---- the descriptions ---------------------------------------------------------

    /** A clear column beside an encrypted one is a clear column; the flag alone, without the setting, is nothing. */
    @Test
    void onlyAFlaggedColumnOfASessionWithTheSettingIsEncrypted() {
        Tokens clear = new Tokens().i32(0).u16(1).u8(TdsTypes.INTN).u8(4).bString("clear");
        ColumnMetadata.Parsed both = parse(keyTable(new Tokens().u16(2))
                .raw(ints(clear)).raw(ints(encryptedColumn("secret", new int[] {TdsTypes.INT4}))), true);
        assertEquals("clear", both.columns().get(0).name());
        assertEquals(4, both.columns().get(0).size());
        assertNull(both.encrypted().get(0));
        assertEquals("secret", both.columns().get(1).name());
        ColumnEncryption.Encrypted secret = both.encrypted().get(1);
        assertEquals(TdsTypes.INT4, secret.base().type());
        assertEquals(2, secret.kind(), "randomized");
        ColumnEncryption.Cek key = secret.cek();
        assertEquals(List.of(5, 6, 7, 8L), List.of(key.databaseId(), key.cekId(), key.cekVersion(),
                key.metadataVersion()));
        assertEquals("MSSQL_JAVA_KEYSTORE cmk RSA_OAEP", key.values().get(0).keyStore() + " "
                + key.values().get(0).keyPath() + " " + key.values().get(0).algorithm());

        ColumnMetadata.Parsed off = parse(new Tokens().u16(1).i32(0)
                .u16(1 | ColumnEncryption.ENCRYPTED_FLAG).u8(TdsTypes.INTN).u8(4).bString("n"), false);
        assertEquals("n", off.columns().get(0).name());
        assertNull(off.encrypted());
    }

    /** A column naming a key the table does not have: the answer is malformed. */
    @Test
    void aColumnOfAKeyThatIsNotThereIsRefused() {
        assertThrows(WireBuffer.Truncated.class, () -> parse(keyTable(new Tokens().u16(1))
                .raw(ints(encryptedColumn("n", 1, TdsTypes.INT4))), true));
    }

    /** Each kind of description, with a column after it: one byte misread and its name is not there. */
    @Test
    void everyKindOfDescriptionEndsWhereTheNextColumnBegins() {
        Tokens text = new Tokens().u8(TdsTypes.TEXT).i32(0x7fffffff).collation()
                .u8(2).usString("dbo").usString("notes");              // the table it is from
        Tokens rowversion = new Tokens().u8(TdsTypes.BIGBINARY).u16(8);
        Object[][] kinds = {
            {0, text, 0x7fffffff, null},
            {80, rowversion, 8, "timestamp"},
            {0, new Tokens().u8(TdsTypes.NULLTYPE), 0, null},
            {0, new Tokens().u8(TdsTypes.TIMEN).u8(7), 5, null},
            {0, new Tokens().u8(TdsTypes.INTN).u8(2), 2, null},
            {0, new Tokens().u8(TdsTypes.DECIMALN).u8(17).u8(38).u8(10), 17, null},
        };
        for (Object[] kind : kinds) {
            ColumnMetadata.Parsed parsed = parse(new Tokens().u16(2)
                    .i32((Integer) kind[0]).u16(1).raw(ints((Tokens) kind[1])).bString("first")
                    .i32(0).u16(1).u8(TdsTypes.INTN).u8(4).bString("second"), false);
            TdsColumn first = parsed.columns().get(0);
            assertEquals("first", first.name());
            assertEquals(kind[2], first.size(), "type " + first.type());
            assertEquals(kind[3], first.typeName(), "type " + first.type());
            assertEquals("second", parsed.columns().get(1).name(), "after type " + first.type());
        }
        assertThrows(RuntimeException.class, () -> parse(new Tokens().u16(1).i32(0).u16(1)
                .u8(TdsTypes.TIMEN).u8(8).bString("t"), false), "a scale SQL Server does not have");
    }

    // ---- the key ----------------------------------------------------------------

    /** A length of one's own is kept: here one the key file is longer than. */
    @Test
    void aMaxLengthThatIsSetIsNotReplaced() {
        for (String name : new String[] {"max-length", "maxLength"}) {
            Map<String, String> small = new HashMap<>(options);
            small.put(ColumnEncryption.KEY_PREFIX + name, "64");
            assertThrows(RuntimeException.class, () -> ColumnEncryption.of(small), name);
        }
        assertNotNull(ColumnEncryption.of(options));
    }

    /** Where the ciphertext starts, for a key path longer than one byte counts; and a wrapping without a signature. */
    @Test
    void theWrappingIsReadByItsLengths() {
        byte[] longPath = new byte[5 + 260 + 8 + 4];
        longPath[0] = 1;
        longPath[1] = 4;                                            // 260 bytes of path
        longPath[2] = 1;
        longPath[3] = 8;
        assertArrayEquals(new int[] {265, 8, 273}, ColumnEncryption.parts(longPath));
        assertNull(ColumnEncryption.parts(java.util.Arrays.copyOf(longPath, 273)), "no signature");
    }

    /** A key the master key signed in none of its wrappings: refused, naming where each came from. */
    @Test
    void aKeyOfAnotherMasterKeyNamesItsPaths() {
        byte[] other = wrapped.clone();
        other[other.length - 1] ^= 1;
        ColumnEncryption.Cek key = new ColumnEncryption.Cek(1, 2, 3, 4, List.of(
                new ColumnEncryption.KeyValue(other, "STORE_A", "one", "RSA_OAEP"),
                new ColumnEncryption.KeyValue(other, "STORE_B", "two", "RSA_OAEP")));
        try (ColumnEncryption.Session session = ColumnEncryption.of(options).open()) {
            SQLException refused = assertThrows(SQLException.class, () -> session.key(key));
            assertTrue(refused.getMessage().endsWith("(STORE_A one, STORE_B two)"), refused.getMessage());
        }
    }

    /** A closed session holds no key, no plaintext and no row any more. */
    @Test
    void closingASessionFreesTheKeysAndThePlaintext() throws Exception {
        ColumnEncryption.of(options).open().close();                // one that read nothing
        ColumnEncryption.Cek key = new ColumnEncryption.Cek(1, 2, 3, 4, List.of(
                new ColumnEncryption.KeyValue(wrapped, "STORE", "cmk", "RSA_OAEP")));
        long before = SecretScope.open();
        ColumnEncryption.Session session = ColumnEncryption.of(options).open();
        session.key(key);
        assertTrue(SecretScope.open() >= before + 2, "the AES key and the MAC key");
        MemorySegment plain = session.plain(100);
        plain.fill((byte) 7);
        WireBuffer rows = session.rows();
        rows.putByte((byte) 1);
        session.close();
        assertEquals(before, SecretScope.open(), "closed, and a key kept");
        assertThrows(IllegalStateException.class, () -> plain.get(ValueLayout.JAVA_BYTE, 0));
        assertThrows(RuntimeException.class, () -> rows.getByte(0));
        assertEquals("08003", assertThrows(SQLException.class, () -> session.key(key)).getSQLState());
    }

    // ---- the values ---------------------------------------------------------------

    @Test
    void encryptedCellsAreReadAsTheirRealTypes() throws Exception {
        assertEquals("42", read(new int[] {TdsTypes.INT4}, le(42, 8)));
        assertEquals("-7", read(new int[] {TdsTypes.INT2}, le(-7, 8)));
        assertEquals("200", read(new int[] {TdsTypes.INTN, 1}, le(200, 8)));
        assertEquals("1", read(new int[] {TdsTypes.BITN, 1}, le(1, 8)).replace("true", "1"));
        assertEquals("ab        ", read(new int[] {TdsTypes.BIGCHAR, 10, 0, 9, 4, 0xd0, 0, 0x34},
                "ab".getBytes(StandardCharsets.US_ASCII)));
        assertEquals("Grüße     ", read(new int[] {TdsTypes.NCHAR, 20, 0, 9, 4, 0xd0, 0, 0x34},
                "Grüße".getBytes(StandardCharsets.UTF_16LE)));
        // time is encrypted at scale 7 whatever the column's: 01:02:03.1239999 as time(3)
        long ticks = 37_231_239_999L;
        assertEquals("01:02:03.123", read(new int[] {TdsTypes.TIMEN, 3}, le(ticks, 5)));
        // datetime2 has its date behind the time; at the column's own scale it is taken as well
        long day = java.time.LocalDate.of(2026, 12, 22).toEpochDay() + 719_162;
        assertEquals("2026-12-22 01:02:03.123", read(new int[] {TdsTypes.DATETIME2N, 3},
                join(le(ticks, 5), le(day, 3))));
        assertEquals("2026-12-22 01:02:03.123", read(new int[] {TdsTypes.DATETIME2N, 3},
                join(le(3_723_123, 4), le(day, 3))));
        // and the least and the greatest each type holds
        assertEquals("-32768", read(new int[] {TdsTypes.INT2}, le(-32_768, 8)));
        assertEquals("32767", read(new int[] {TdsTypes.INT2}, le(32_767, 8)));
    }

    /** A signed cell can still say what its column's type cannot hold: refused, not cut off. */
    @Test
    void aValueItsTypeCannotHoldIsRefused() {
        for (Object[] wrong : new Object[][] {
            {new int[] {TdsTypes.INT2}, 32_768L}, {new int[] {TdsTypes.INT2}, -32_769L},
            {new int[] {TdsTypes.INTN, 1}, 256L}, {new int[] {TdsTypes.INTN, 1}, -1L},
            {new int[] {TdsTypes.BITN, 1}, 2L}, {new int[] {TdsTypes.INT4}, 1L << 31}}) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> read((int[]) wrong[0], le((Long) wrong[1], 8)), wrong[1].toString());
            assertEquals("22003", refused.getSQLState(), refused.getMessage());
        }
        assertEquals("22000", assertThrows(SQLException.class,
                () -> read(new int[] {TdsTypes.TIMEN, 3}, new byte[7])).getSQLState());
    }

    /** An authentic cell with padding no encryption makes, or of a type Always Encrypted lacks. */
    @Test
    void brokenPaddingAndForeignTypesAreRefused() {
        for (int[] end : new int[][] {{9, 3}, {0, 0}, {17, 17}, {9, 2, 2, 1, 3}}) {
            byte[] block = new byte[16];
            for (int i = 0; i < end.length; i++) {
                block[16 - end.length + i] = (byte) end[i];
            }
            assertEquals("22000", assertThrows(SQLException.class,
                    () -> value(new int[] {TdsTypes.INT4}, encrypt(block, "NoPadding"), wrapped))
                    .getSQLState());
        }
        assertEquals("0A000", assertThrows(SQLException.class,
                () -> read(new int[] {TdsTypes.XML, 0}, le(1, 8))).getSQLState());
    }

    /**
     * Rows with an encrypted column between clear ones, NULL and empty among them: each cell
     * where it belongs, the types the real ones, and the keys gone with the connection.
     */
    @Test
    void clearColumnsStandBesideTheEncryptedOne() throws Exception {
        Tokens text = new Tokens().i32(0).u16(1).u8(TdsTypes.BIGVARCHAR).u16(20).collation();
        Tokens answer = keyTable(new Tokens().u8(Tds.TOKEN_COLMETADATA).u16(3))
                .raw(ints(text)).bString("a").raw(ints(encryptedColumn("n", new int[] {TdsTypes.INT4})))
                .raw(ints(text)).bString("z");
        byte[] one = encrypt(le(1, 8));
        byte[] two = encrypt(le(2, 8));
        answer.u8(Tds.TOKEN_ROW).u16(0).u16(one.length).raw(ints(one)).u16(2).raw('z', '1');
        answer.u8(Tds.TOKEN_ROW).u16(0xffff).u16(two.length).raw(ints(two)).u16(0);
        answer.u8(Tds.TOKEN_ROW).u16(1).raw('x').u16(0xffff).u16(0xffff);
        answer.u8(Tds.TOKEN_DONE).u16(0x10).u16(0xc1).i64(3);
        long before = SecretScope.open();
        TdsSession session = session(answer.bytes());
        StringBuilder read = new StringBuilder();
        try (Connection c = connection(session);
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select a, n, z from t")) {
            assertEquals("int", rows.getMetaData().getColumnTypeName(2));
            while (rows.next()) {
                read.append('[').append(rows.getString(1)).append('|').append(rows.getString(2))
                        .append('|').append(rows.getString(3)).append(']');
            }
            assertTrue(keys(session).rows().position() < 8, "the rows before the last are kept: "
                    + keys(session).rows().position());
        }
        assertEquals("[|1|z1][null|2|][x|null|null]", read.toString());
        assertEquals(before, SecretScope.open(), "the connection is closed, its keys stayed");
    }

    /** A result without a row has its columns all the same, as their real types. */
    @Test
    void anEmptyResultIsDescribedByTheRealTypes() throws Exception {
        byte[] answer = keyTable(new Tokens().u8(Tds.TOKEN_COLMETADATA).u16(1))
                .raw(ints(encryptedColumn("n", new int[] {TdsTypes.INT4})))
                .u8(Tds.TOKEN_DONE).u16(0x10).u16(0xc1).i64(0).bytes();
        try (Connection c = connection(session(answer));
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select n from t")) {
            assertEquals("int", rows.getMetaData().getColumnTypeName(1));
            assertTrue(!rows.next());
        }
    }

    /** One bit of the cell changed, or a key the master key did not sign: nothing is read. */
    @Test
    void anAlteredCellOrAnUnsignedKeyIsRefused() throws Exception {
        byte[] cell = encrypt(le(42, 8));
        cell[cell.length - 1] ^= 1;
        assertEquals("22000", assertThrows(SQLException.class,
                () -> value(new int[] {TdsTypes.INT4}, cell, wrapped)).getSQLState());
        byte[] forged = wrapped.clone();
        forged[forged.length - 1] ^= 1;
        assertEquals("28000", assertThrows(SQLException.class,
                () -> value(new int[] {TdsTypes.INT4}, encrypt(le(42, 8)), forged)).getSQLState());
    }

    // ---- harness ------------------------------------------------------------------

    private static String read(int[] base, byte[] plain) throws SQLException {
        return value(base, encrypt(plain), wrapped);
    }

    private static String value(int[] base, byte[] cell, byte[] key) throws SQLException {
        byte[] answer = keyTable(new Tokens().u8(Tds.TOKEN_COLMETADATA).u16(1), key)
                .raw(ints(encryptedColumn("n", base)))
                .u8(Tds.TOKEN_ROW).u16(cell.length).raw(ints(cell))
                .u8(Tds.TOKEN_DONE).u16(0x10).u16(0xc1).i64(1).bytes();
        try (Connection c = connection(session(answer));
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select n from t")) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    private static Connection connection(TdsSession session) {
        return TdsConnection.resume(session, space.seclume.internal.jdbc.ConnectionFacts.fresh(
                Connection.TRANSACTION_READ_COMMITTED));
    }

    /** A session with Always Encrypted on, whose server answers {@code answer}. */
    private static TdsSession session(byte[] answer) {
        int length = 8 + answer.length;
        byte[] packet = new byte[length];
        packet[0] = Tds.TYPE_TABULAR_RESULT;
        packet[1] = 1;                                              // end of message
        packet[2] = (byte) (length >> 8);
        packet[3] = (byte) length;
        System.arraycopy(answer, 0, packet, 8, answer.length);
        TdsSession session = TdsSession.resume(HostileTransport.of(packet), 4096, "master",
                "seclume", 16);
        try {
            columnKeys().set(session, ColumnEncryption.of(options).open());
            return session;
        } catch (IllegalAccessException e) {
            throw new AssertionError(e);
        }
    }

    private static ColumnEncryption.Session keys(TdsSession session) {
        try {
            return (ColumnEncryption.Session) columnKeys().get(session);
        } catch (IllegalAccessException e) {
            throw new AssertionError(e);
        }
    }

    private static java.lang.reflect.Field columnKeys() {
        try {
            java.lang.reflect.Field keys = TdsSession.class.getDeclaredField("columnKeys");
            keys.setAccessible(true);
            return keys;
        } catch (NoSuchFieldException e) {
            throw new AssertionError(e);
        }
    }

    private static byte[] join(byte[] first, byte[] second) {
        return new Tokens().raw(ints(first)).raw(ints(second)).bytes();
    }

    private static ColumnMetadata.Parsed parse(Tokens tokens, boolean encryption) {
        byte[] bytes = tokens.bytes();
        try (WireBuffer in = new WireBuffer(bytes.length + 16)) {
            for (byte b : bytes) {
                in.putByte(b);
            }
            in.position(0);
            in.limit(bytes.length);
            ColumnMetadata.Parsed parsed = ColumnMetadata.read(in, 0, encryption);
            assertEquals(bytes.length, parsed.end(), "read to the end");
            return parsed;
        }
    }

    private static Tokens keyTable(Tokens to) {
        return keyTable(to, wrapped);
    }

    /** The table of keys: one key, wrapped once. */
    private static Tokens keyTable(Tokens to, byte[] key) {
        return to.u16(1).i32(5).i32(6).i32(7).i64(8).u8(1).u16(key.length).raw(ints(key))
                .bString("MSSQL_JAVA_KEYSTORE").usString("cmk").bString("RSA_OAEP");
    }

    private static Tokens encryptedColumn(String name, int[] base) {
        return encryptedColumn(name, 0, base);
    }

    private static Tokens encryptedColumn(String name, int key, int... base) {
        return new Tokens().i32(0).u16(1 | ColumnEncryption.ENCRYPTED_FLAG)
                .u8(TdsTypes.BIGVARBINARY).u16(8000).u16(key).i32(0).raw(base)
                .u8(ColumnEncryption.AEAD_AES_256_CBC_HMAC_SHA256).u8(2).u8(1).bString(name);
    }

    private static int[] ints(Tokens tokens) {
        return ints(tokens.bytes());
    }

    private static int[] ints(byte[] bytes) {
        int[] ints = new int[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            ints[i] = bytes[i];
        }
        return ints;
    }

    private static byte[] le(long value, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (value >>> (8 * i));
        }
        return bytes;
    }

    private static byte[] wrap(byte[] key) throws Exception {
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        oaep.init(Cipher.ENCRYPT_MODE, master.getPublic());
        byte[] ciphertext = oaep.doFinal(key);
        byte[] path = "cmk".getBytes(StandardCharsets.UTF_16LE);
        Tokens body = new Tokens().u8(1).u16(path.length).u16(ciphertext.length)
                .raw(ints(path)).raw(ints(ciphertext));
        Signature sign = Signature.getInstance("SHA256withRSA");
        sign.initSign(master.getPrivate());
        sign.update(body.bytes());
        return body.raw(ints(sign.sign())).bytes();
    }

    private static byte[] encrypt(byte[] plain) {
        return encrypt(plain, "PKCS5Padding");
    }

    private static byte[] encrypt(byte[] plain, String padding) {
        try {
            byte[] iv = new byte[16];
            RANDOM.nextBytes(iv);
            Cipher aes = Cipher.getInstance("AES/CBC/" + padding);
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(derived("encryption"), "AES"),
                    new IvParameterSpec(iv));
            byte[] body = aes.doFinal(plain);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(derived("MAC"), "HmacSHA256"));
            mac.update((byte) 1);
            mac.update(iv);
            mac.update(body);
            mac.update((byte) 1);
            HexFormat hex = HexFormat.of();
            return hex.parseHex("01" + hex.formatHex(mac.doFinal()) + hex.formatHex(iv)
                    + hex.formatHex(body));
        } catch (java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    private static byte[] derived(String which) throws java.security.GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(ROOT, "HmacSHA256"));
        return mac.doFinal(("Microsoft SQL Server cell " + which + " key with encryption "
                + "algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256")
                .getBytes(StandardCharsets.UTF_16LE));
    }
}
