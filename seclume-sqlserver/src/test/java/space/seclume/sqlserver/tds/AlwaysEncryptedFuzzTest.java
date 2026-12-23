package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.END_OF_MESSAGE;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.done;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.join;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.packet;

import java.io.ByteArrayOutputStream;
import java.lang.foreign.Arena;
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
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;

import space.seclume.internal.WireBuffer;
import space.seclume.sqlserver.jdbc.TdsConnection;
import space.seclume.tck.fuzz.GetterSweep;
import space.seclume.tck.fuzz.HostileTransport;

/**
 * Always Encrypted's part of an answer is network input like the rest: the
 * table of column keys, each encrypted column's description, and the cells.
 *
 * <ul>
 *   <li>Any COLMETADATA is read or refused as malformed - nothing else escapes.
 *   <li>Any cell is decrypted or refused with 22000 - a cell that is not the
 *       key holder's never reaches the plaintext.
 *   <li>The cell is authentic, but the server lies about the type of its
 *       value: a server holds no column key, yet it can hand a cell of one
 *       column out under another column's description. Whatever the
 *       description says, every getter answers or refuses with an
 *       SQLException.
 * </ul>
 */
@Timeout(1200)
class AlwaysEncryptedFuzzTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] ROOT = new byte[32];
    private static final KeyPair MASTER;
    private static final ColumnEncryption ENCRYPTION;
    private static final byte[] WRAPPED;

    static {
        for (int i = 0; i < ROOT.length; i++) {
            ROOT[i] = (byte) (i * 11 + 3);
        }
        try {
            KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
            rsa.initialize(2048);
            MASTER = rsa.generateKeyPair();
            Path pem = Files.createTempFile("cmk", ".pem");
            pem.toFile().deleteOnExit();
            Files.writeString(pem, "-----BEGIN PRIVATE KEY-----\n" // gitleaks:allow - the header only, the key is made above
                    + Base64.getMimeEncoder().encodeToString(MASTER.getPrivate().getEncoded())
                    + "\n-----END PRIVATE KEY-----\n");
            ENCRYPTION = ColumnEncryption.of(Map.of(ColumnEncryption.SETTING, "Enabled",
                    ColumnEncryption.KEY_PREFIX + "provider", "file",
                    ColumnEncryption.KEY_PREFIX + "path", pem.toString()));
            WRAPPED = wrap(ROOT);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /**
     * Base TYPE_INFOs: the type byte and what describes it - size, precision,
     * scale, collation. The fuzzer keeps the type and may replace the rest.
     */
    private static final List<byte[]> BASES = List.of(
            new byte[] {(byte) TdsTypes.INT4},
            new byte[] {(byte) TdsTypes.INT8},
            new byte[] {(byte) TdsTypes.INTN, 2},
            new byte[] {(byte) TdsTypes.INTN, 1},
            new byte[] {(byte) TdsTypes.BITN, 1},
            new byte[] {(byte) TdsTypes.FLTN, 8},
            new byte[] {(byte) TdsTypes.FLTN, 4},
            new byte[] {(byte) TdsTypes.MONEYN, 8},
            new byte[] {(byte) TdsTypes.DECIMALN, 17, 38, 10},
            new byte[] {(byte) TdsTypes.DATEN},
            new byte[] {(byte) TdsTypes.TIMEN, 3},
            new byte[] {(byte) TdsTypes.DATETIME2N, 7},
            new byte[] {(byte) TdsTypes.DATETIMEOFFSETN, 7},
            new byte[] {(byte) TdsTypes.DATETIMN, 8},
            new byte[] {(byte) TdsTypes.GUID, 16},
            new byte[] {(byte) TdsTypes.BIGCHAR, 10, 0, 0x09, 0x04, (byte) 0xd0, 0x00, 0x34},
            new byte[] {(byte) TdsTypes.NCHAR, 20, 0, 0x09, 0x04, (byte) 0xd0, 0x00, 0x34},
            new byte[] {(byte) TdsTypes.NVARCHAR, 100, 0, 0x09, 0x04, (byte) 0xd0, 0x00, 0x34},
            new byte[] {(byte) TdsTypes.BIGVARCHAR, 100, 0, 0x09, 0x04, (byte) 0xd0, 0x00, 0x34},
            new byte[] {(byte) TdsTypes.BIGBINARY, 4, 0},
            new byte[] {(byte) TdsTypes.BIGVARBINARY, 100, 0});

    // ---- 1: the description ---------------------------------------------------

    @FuzzTest(maxDuration = "60s")
    void anyColumnMetadataIsReadOrRefused(byte[] bytes) {
        try (WireBuffer in = buffer(bytes)) {
            ColumnMetadata.Parsed parsed = ColumnMetadata.read(in, 0, true);
            if (parsed.encrypted() != null) {
                for (ColumnEncryption.Encrypted column : parsed.encrypted()) {
                    if (column != null) {
                        for (ColumnEncryption.KeyValue value : column.cek().values()) {
                            int[] parts = ColumnEncryption.parts(value.encrypted());
                            if (parts != null) {
                                assertTrue(parts[0] >= 5 && parts[1] > 0
                                        && parts[2] < value.encrypted().length);
                            }
                        }
                    }
                }
            }
        } catch (WireBuffer.Truncated malformed) {
            // refused: the connection ends
        }
    }

    // ---- 2: the cell ------------------------------------------------------------

    /**
     * What a server says when it refuses a declaration is read for a type and
     * nothing else: any message, any type text, is a type or nothing - never
     * an exception, and never a type this driver cannot encrypt as.
     */
    @FuzzTest(maxDuration = "60s")
    void anyRefusalIsReadAsATypeOrNothing(FuzzedDataProvider data) {
        int number = data.pickValue(new int[] {206, 402, data.consumeInt()});
        String message = data.consumeRemainingAsString();
        String[] types = ParameterEncryption.clash(number, message);
        if (types != null) {
            for (String type : types) {
                ParameterEncryption.Spec spec = ParameterEncryption.parse(type);
                if (spec != null && !spec.equals(ParameterEncryption.parse(spec.declaration()))) {
                    throw new AssertionError("read back differently: " + type);
                }
            }
        }
        ParameterEncryption.parse(message);
    }

    @FuzzTest(maxDuration = "60s")
    void anyCellIsDecryptedOrRefused(byte[] cell) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment root = arena.allocate(32);
            MemorySegment.copy(ROOT, 0, root, ValueLayout.JAVA_BYTE, 0, 32);
            MemorySegment in = arena.allocate(Math.max(1, cell.length));
            MemorySegment.copy(cell, 0, in, ValueLayout.JAVA_BYTE, 0, cell.length);
            MemorySegment out = arena.allocate(Math.max(1, cell.length));
            try (ColumnEncryption.CellKey key = ColumnEncryption.derive(root)) {
                int n = ColumnEncryption.decrypt(key, in, 0, cell.length, out);
                assertTrue(n >= 0 && n <= cell.length, n + " of " + cell.length);
            } catch (SQLException refused) {
                assertEquals("22000", refused.getSQLState(), refused.getMessage());
            }
        }
    }

    // ---- 3: an authentic cell under a lying description --------------------------

    @FuzzTest(maxDuration = "120s")
    void anAuthenticCellUnderAnyDescriptionIsReadOrRefused(FuzzedDataProvider data) {
        byte[] base = BASES.get(data.consumeInt(0, BASES.size() - 1)).clone();
        if (data.consumeBoolean()) {
            byte[] lie = data.consumeBytes(base.length - 1);
            System.arraycopy(lie, 0, base, 1, lie.length);
        }
        byte[] plain = data.consumeBytes(data.consumeInt(0, 600));
        readAll(answer(base, encrypt(plain)));
    }

    /** The harness reaches the plaintext: honest cells read back as what was encrypted. */
    @Test
    void honestCellsReadBack() throws Exception {
        long eight = 42;
        byte[] int8 = new byte[8];
        for (int i = 0; i < 8; i++) {
            int8[i] = (byte) (eight >>> (8 * i));
        }
        try (Connection c = connection(answer(BASES.get(0), encrypt(int8)));
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select n from t")) {
            assertTrue(rows.next());
            assertEquals(42, rows.getInt(1));
        }
        byte[] text = "Grüße".getBytes(StandardCharsets.UTF_16LE);
        try (Connection c = connection(answer(BASES.get(16), encrypt(text)));
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select n from t")) {
            assertTrue(rows.next());
            assertEquals("Grüße" + " ".repeat(5), rows.getString(1));
        }
    }

    /** Every input of the lying-description target, once: what the regression run covers. */
    @Test
    void everyBaseUnderEveryPlaintextLengthIsReadOrRefused() {
        SecureRandom random = new SecureRandom();
        for (byte[] base : BASES) {
            for (int length : new int[] {0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 16, 17, 20, 33, 600}) {
                byte[] plain = new byte[length];
                random.nextBytes(plain);
                readAll(answer(base, encrypt(plain)));
            }
        }
    }

    // ---- the harness ----------------------------------------------------------------

    /** Reads every column with every getter; a refusal is an SQLException, nothing else. */
    private static void readAll(byte[] answer) {
        try (Connection connection = connection(answer)) {
            GetterSweep.readEverything(connection, "select n from t");
        } catch (SQLException refused) {
            // allowed
        }
    }

    private static Connection connection(byte[] answer) {
        TdsSession session = TdsSession.resume(HostileTransport.of(answer),
                4096, "master", "seclume", 16);
        try {
            java.lang.reflect.Field keys = TdsSession.class.getDeclaredField("columnKeys");
            keys.setAccessible(true);
            keys.set(session, ENCRYPTION.open());
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
        return TdsConnection.resume(session, space.seclume.internal.jdbc.ConnectionFacts.fresh(
                Connection.TRANSACTION_READ_COMMITTED));
    }

    /** COLMETADATA with one key and one encrypted column of {@code base}, a row, DONE. */
    private static byte[] answer(byte[] base, byte[] cell) {
        ByteArrayOutputStream m = new ByteArrayOutputStream();
        m.write(0x81);
        shortLe(m, 1);                                   // one column
        shortLe(m, 1);                                   // one column encryption key
        intLe(m, 5);                                     // database
        intLe(m, 1);                                     // key id
        intLe(m, 1);                                     // key version
        m.writeBytes(new byte[8]);                       // metadata version
        m.write(1);                                      // one wrapping
        shortLe(m, WRAPPED.length);
        m.writeBytes(WRAPPED);
        name1(m, "MSSQL_JAVA_KEYSTORE");
        String path = "cmk";
        shortLe(m, path.length());
        m.writeBytes(path.getBytes(StandardCharsets.UTF_16LE));
        name1(m, "RSA_OAEP");
        intLe(m, 0);                                     // user type
        shortLe(m, 0x0001 | ColumnEncryption.ENCRYPTED_FLAG);
        m.write(TdsTypes.BIGVARBINARY);
        shortLe(m, 8000);
        shortLe(m, 0);                                   // the key's ordinal
        intLe(m, 0);                                     // the base user type
        m.writeBytes(base);
        m.write(ColumnEncryption.AEAD_AES_256_CBC_HMAC_SHA256);
        m.write(2);                                      // randomized
        m.write(1);                                      // normalization rule 1
        name1(m, "n");
        ByteArrayOutputStream row = new ByteArrayOutputStream();
        row.write(0xd1);
        shortLe(row, cell.length);
        row.writeBytes(cell);
        return packet(END_OF_MESSAGE, join(m.toByteArray(), row.toByteArray(), done(1)));
    }

    /** The column key wrapped as a key store provider writes it, signed by the master key. */
    private static byte[] wrap(byte[] cek) throws Exception {
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        oaep.init(Cipher.ENCRYPT_MODE, MASTER.getPublic());
        byte[] ciphertext = oaep.doFinal(cek);
        byte[] path = "cmk".getBytes(StandardCharsets.UTF_16LE);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(1);
        shortLe(out, path.length);
        shortLe(out, ciphertext.length);
        out.writeBytes(path);
        out.writeBytes(ciphertext);
        Signature sign = Signature.getInstance("SHA256withRSA");
        sign.initSign(MASTER.getPrivate());
        sign.update(out.toByteArray());
        out.writeBytes(sign.sign());
        return out.toByteArray();
    }

    private static byte[] encrypt(byte[] plain) {
        try {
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
            return join(new byte[] {1}, tag, iv, body);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static byte[] derived(String which) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(ROOT, "HmacSHA256"));
        return mac.doFinal(("Microsoft SQL Server cell " + which + " key with encryption "
                + "algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256")
                .getBytes(StandardCharsets.UTF_16LE));
    }

    private static WireBuffer buffer(byte[] bytes) {
        WireBuffer in = new WireBuffer(bytes.length + 16);
        for (byte b : bytes) {
            in.putByte(b);
        }
        in.position(0);
        in.limit(bytes.length);
        return in;
    }

    private static void name1(ByteArrayOutputStream out, String value) {
        out.write(value.length());
        out.writeBytes(value.getBytes(StandardCharsets.UTF_16LE));
    }

    private static void shortLe(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write((value >> 8) & 0xff);
    }

    private static void intLe(ByteArrayOutputStream out, int value) {
        shortLe(out, value);
        shortLe(out, value >>> 16);
    }
}
