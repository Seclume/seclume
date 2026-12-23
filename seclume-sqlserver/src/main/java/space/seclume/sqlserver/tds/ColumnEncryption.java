package space.seclume.sqlserver.tds;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import space.seclume.crypto.Aes;
import space.seclume.crypto.AesKey;
import space.seclume.crypto.ConstantTime;
import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.Hmac;
import space.seclume.crypto.PrivateSigningKey;
import space.seclume.internal.WireBuffer;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;
import space.seclume.secret.SecretScope;

/**
 * SQL Server's Always Encrypted: the values of an encrypted column are
 * decrypted and encrypted here, in the driver, and the server never sees them
 * in the clear.
 *
 * <p>Three keys stand between a value and its plaintext:
 *
 * <ul>
 *   <li>the <b>column master key</b>, an RSA key that never leaves the
 *       client's side. Here it is read once from a secret source
 *       ({@code columnMasterKey-provider=file} and its settings, as a
 *       password is) and handed to OpenSSL or CNG, which decrypt with it in
 *       their own memory - see {@link PrivateSigningKey#decryptOaep};</li>
 *   <li>the <b>column encryption key</b>, which the server keeps only wrapped
 *       under the master key and sends with every result that needs it. It is
 *       taken only when its signature, made with the master key, checks out -
 *       a server cannot hand the client a key of its own choosing - and is
 *       unwrapped into secret memory;</li>
 *   <li>the <b>cell keys</b> derived from it: one for AES-256-CBC, one for
 *       HMAC-SHA256 and one for the IV of a deterministic value. Every value's
 *       MAC is checked, in constant time, before a byte of it is decrypted.</li>
 * </ul>
 *
 * <p>Parameters for encrypted columns are encrypted with the same keys - see
 * {@link ParameterEncryption}. The secure enclaves are not done here.
 */
public final class ColumnEncryption {

    /** LOGIN7's feature for Always Encrypted. */
    static final int FEATURE = 0x04;
    /** The version asked for: 1, without enclaves. */
    static final int VERSION = 1;
    /** COLMETADATA's flag on an encrypted column. */
    static final int ENCRYPTED_FLAG = 0x0800;
    /** AEAD_AES_256_CBC_HMAC_SHA256, the only algorithm SQL Server has. */
    static final int AEAD_AES_256_CBC_HMAC_SHA256 = 2;

    /** The setting that turns it on, as mssql-jdbc's: {@code Enabled}, or {@code Disabled}. */
    public static final String SETTING = "columnEncryptionSetting";
    /** The prefix under which the master key's source is configured. */
    public static final String KEY_PREFIX = "columnMasterKey-";
    /** How long a key file may be unless {@code columnMasterKey-max-length} says otherwise. */
    static final int KEY_MAX_LENGTH = 16384;

    private static final Map<String, ColumnEncryption> CONFIGURED = new ConcurrentHashMap<>();

    private final PrivateSigningKey masterKey;
    private final java.security.PublicKey masterPublic;

    private ColumnEncryption(PrivateSigningKey masterKey) {
        this.masterKey = masterKey;
        try {
            this.masterPublic = java.security.KeyFactory.getInstance("RSA").generatePublic(
                    new java.security.spec.X509EncodedKeySpec(masterKey.publicKey()));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalArgumentException("the column master key is not an RSA key", e);
        }
    }

    /**
     * What the options say: null while {@code columnEncryptionSetting} is not
     * {@code Enabled}. Enabled without a master key is refused - there would
     * be nothing to decrypt with.
     *
     * <p>Kept per configuration, as a client certificate's key is
     * ({@code ClientIdentities}): a pool of fifty connections reads the key
     * once, and it is in one place in native memory instead of fifty.
     */
    public static ColumnEncryption of(Map<String, String> options) {
        String setting = options.get(SETTING);
        if (setting == null || setting.isBlank() || setting.equalsIgnoreCase("Disabled")) {
            return null;
        }
        if (!setting.equalsIgnoreCase("Enabled")) {
            throw new IllegalArgumentException(SETTING + " is Enabled or Disabled, not '"
                    + space.seclume.internal.ServerText.printable(setting) + "'");
        }
        Map<String, String> key = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : options.entrySet()) {
            if (entry.getKey().startsWith(KEY_PREFIX)) {
                key.put(entry.getKey().substring(KEY_PREFIX.length()), entry.getValue());
            }
        }
        if (key.isEmpty()) {
            throw new IllegalArgumentException(SETTING + "=Enabled needs the column master key "
                    + "- add " + KEY_PREFIX + "provider and its settings, for example "
                    + KEY_PREFIX + "provider=file and " + KEY_PREFIX + "path=/etc/keys/cmk.pem");
        }
        boolean set = key.keySet().stream()
                .anyMatch(name -> name.replace("-", "").equalsIgnoreCase("maxlength"));
        if (!set) {
            key.put("max-length", String.valueOf(KEY_MAX_LENGTH));
        }
        String cacheKey = new java.util.TreeMap<>(key).toString();
        return CONFIGURED.computeIfAbsent(cacheKey, ignored -> {
            SecretProvider source = SecretProviders.of(new LinkedHashMap<>(key));
            PrivateSigningKey master = PrivateSigningKey.reloadable(() -> {
                try (SecretScope file = SecretScope.fromProvider(source)) {
                    return PrivateSigningKey.decode(file.segment(), file.length());
                }
            }, "the column master key");
            if (!master.is("RSA")) {
                master.close();
                throw new IllegalArgumentException("the column master key is not an RSA key");
            }
            return new ColumnEncryption(master);
        });
    }

    // ---- what COLMETADATA says ------------------------------------------------

    /**
     * One wrapping of a column encryption key.
     *
     * @param encrypted the wrapped key and its signature, as the server keeps it -
     *                  ciphertext under the master key, nothing secret
     */
    public record KeyValue(byte[] encrypted, String keyStore, String keyPath, String algorithm) {
    }

    /** A column encryption key, as many wrappings as it has master keys. */
    public record Cek(int databaseId, int cekId, int cekVersion, long metadataVersion,
                      List<KeyValue> values) {
    }

    /** The table of keys at the start of COLMETADATA. */
    record CekTable(List<Cek> keys, int end) {
    }

    /**
     * What Always Encrypted says of one column.
     *
     * @param base the type its values have once decrypted
     * @param kind 1 deterministic, 2 randomized
     */
    public record Encrypted(Cek cek, int algorithm, int kind, int normalization,
                            ColumnMetadata.TypeInfo base) {
    }

    static CekTable readCekTable(WireBuffer in, int at) {
        int count = ushort(in, at);
        int p = at + 2;
        List<Cek> keys = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int database = in.getIntLe(p);
            int id = in.getIntLe(p + 4);
            int version = in.getIntLe(p + 8);
            long metadata = in.getLongLe(p + 12);
            int values = in.getByte(p + 20) & 0xff;
            p += 21;
            List<KeyValue> wrapped = new ArrayList<>(values);
            for (int v = 0; v < values; v++) {
                int length = ushort(in, p);
                p += 2;
                in.checkAt(p, length); // mutation-equivalent: copyOut checks the same; asked here so that no array is made for bytes that are not there
                byte[] encrypted = new byte[length]; // seclume-allow: a key wrapped under the master key - ciphertext, not a secret
                in.copyOut(p, encrypted, length);
                p += length;
                int chars = in.getByte(p) & 0xff;
                String store = text(in, p + 1, chars);
                p += 1 + chars * 2;
                chars = ushort(in, p);
                String path = text(in, p + 2, chars);
                p += 2 + chars * 2;
                chars = in.getByte(p) & 0xff;
                String algorithm = text(in, p + 1, chars);
                p += 1 + chars * 2;
                wrapped.add(new KeyValue(encrypted, store, path, algorithm));
            }
            keys.add(new Cek(database, id, version, metadata, List.copyOf(wrapped)));
        }
        return new CekTable(List.copyOf(keys), p);
    }

    private static int ushort(WireBuffer in, int at) {
        return (in.getByte(at) & 0xff) | ((in.getByte(at + 1) & 0xff) << 8);
    }

    private static String text(WireBuffer in, int at, int chars) {
        in.checkAt(at, chars * 2); // mutation-equivalent: copyOut checks the same, before the array is made
        byte[] bytes = new byte[chars * 2]; // seclume-allow: a key store's name, a key path, an algorithm - metadata, not a secret
        in.copyOut(at, bytes, bytes.length);
        return new String(bytes, StandardCharsets.UTF_16LE); // seclume-allow: the same metadata
    }

    // ---- a session's keys -------------------------------------------------------

    /** The keys one session has unwrapped; closed with it. */
    public Session open() {
        return new Session();
    }

    /** Column encryption keys unwrapped for one session, and the cell keys derived from them. */
    public final class Session implements AutoCloseable {

        private final Map<List<Object>, CellKey> keys = new java.util.HashMap<>();
        private boolean closed;
        /** The rows rebuilt in the clear - one result at a time, as a session reads them. */
        private WireBuffer rows;
        private Arena plainArena;
        private MemorySegment plain = MemorySegment.NULL;

        private Session() {
        }

        synchronized WireBuffer rows() {
            if (rows == null) {
                rows = new WireBuffer(4096);
            }
            return rows;
        }

        /** Room for one value's plaintext. */
        synchronized MemorySegment plain(int length) {
            if (plain.byteSize() < length) { // mutation-equivalent: a segment of just the length made anew holds the same
                if (plainArena != null) {
                    plain.fill((byte) 0);
                    plainArena.close();
                }
                plainArena = Arena.ofShared();
                plain = plainArena.allocate(Math.max(length, 256));
            }
            return plain;
        }

        /** The cell keys of {@code cek}, unwrapped the first time. */
        synchronized CellKey key(Cek cek) throws SQLException {
            if (closed) {
                throw new SQLException("the session's column keys are closed", "08003");
            }
            List<Object> id = List.of(cek.databaseId(), cek.cekId(), cek.cekVersion(),
                    cek.metadataVersion());
            CellKey key = keys.get(id);
            if (key == null) {
                key = unwrap(cek);
                keys.put(id, key);
            }
            return key;
        }

        @Override
        public synchronized void close() {
            closed = true;
            for (CellKey key : keys.values()) {
                key.close();
            }
            keys.clear(); // mutation-equivalent: the session is closed: key() refuses, and closing a key twice does nothing
            if (rows != null) {
                rows.close();
            }
            if (plainArena != null) {
                plain.fill((byte) 0);
                plainArena.close();
                plainArena = null;
            }
        }
    }

    /** The three keys a value is protected with. */
    static final class CellKey implements AutoCloseable {

        private final AesKey encryption;
        private final SecretScope mac;
        private final SecretScope iv;

        CellKey(AesKey encryption, SecretScope mac, SecretScope iv) {
            this.encryption = encryption;
            this.mac = mac;
            this.iv = iv;
        }

        @Override
        public void close() {
            encryption.close();
            mac.close();
            iv.close();
        }
    }

    private static final String ALGORITHM_TEXT =
            "with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256";
    private static final byte[] ENCRYPTION_LABEL = ("Microsoft SQL Server cell encryption key "
            + ALGORITHM_TEXT).getBytes(StandardCharsets.UTF_16LE); // seclume-allow: a fixed, public label of the key derivation
    private static final byte[] MAC_LABEL = ("Microsoft SQL Server cell MAC key "
            + ALGORITHM_TEXT).getBytes(StandardCharsets.UTF_16LE); // seclume-allow: a fixed, public label of the key derivation
    private static final byte[] IV_LABEL = ("Microsoft SQL Server cell IV key "
            + ALGORITHM_TEXT).getBytes(StandardCharsets.UTF_16LE); // seclume-allow: a fixed, public label of the key derivation

    /**
     * The first wrapping of {@code cek} that the master key signed, unwrapped.
     * A wrapping that is not the master key's - another master key's, or one
     * the server made up - is passed over; none at all is refused.
     */
    private CellKey unwrap(Cek cek) throws SQLException {
        for (KeyValue value : cek.values()) {
            if (!"RSA_OAEP".equalsIgnoreCase(value.algorithm())) {
                continue;
            }
            byte[] wrapped = value.encrypted();
            int[] parts = parts(wrapped);
            if (parts == null || !signedByMaster(wrapped, parts)) {
                continue;
            }
            try (Arena arena = Arena.ofConfined();
                 SecretScope root = SecretScope.allocate(512)) {
                MemorySegment ciphertext = arena.allocate(parts[1]);
                MemorySegment.copy(wrapped, parts[0], ciphertext, ValueLayout.JAVA_BYTE, 0,
                        parts[1]);
                int length;
                try {
                    length = masterKey.decryptOaep("SHA1", ciphertext, parts[1], root.segment());
                } catch (IllegalStateException e) {
                    throw new SQLException("the column encryption key " + cek.cekId()
                            + " could not be unwrapped with the column master key: "
                            + e.getMessage(), "28000", e);
                }
                if (length != 32) {
                    throw new SQLException("the column encryption key " + cek.cekId() + " is "
                            + length + " bytes, not the 32 AEAD_AES_256_CBC_HMAC_SHA256 takes",
                            "28000");
                }
                root.length(length); // mutation-equivalent: what the scope says of itself; derive reads the segment
                return derive(root.segment());
            }
        }
        throw new SQLException("no wrapping of column encryption key " + cek.cekId()
                + " is signed by the configured column master key - the columns are encrypted "
                + "under another master key (" + paths(cek) + ")", "28000");
    }

    private static String paths(Cek cek) {
        StringBuilder out = new StringBuilder();
        for (KeyValue value : cek.values()) {
            out.append(out.isEmpty() ? "" : ", ").append(value.keyStore()).append(' ')
                    .append(space.seclume.internal.ServerText.printable(value.keyPath()));
        }
        return out.toString();
    }

    /**
     * Where the ciphertext starts and how long it is, in the wrapped key:
     * version 1, the key path's length and the ciphertext's, the key path,
     * the ciphertext, the signature. Null for anything else.
     */
    static int[] parts(byte[] wrapped) {
        if (wrapped.length < 5 || wrapped[0] != 1) { // mutation-equivalent: five bytes hold the header alone, which the empty ciphertext below refuses
            return null;
        }
        int pathLength = (wrapped[1] & 0xff) | ((wrapped[2] & 0xff) << 8);
        int cipherLength = (wrapped[3] & 0xff) | ((wrapped[4] & 0xff) << 8);
        int cipherAt = 5 + pathLength;
        if (cipherLength == 0 || (long) cipherAt + cipherLength >= wrapped.length) {
            return null;
        }
        return new int[] {cipherAt, cipherLength, cipherAt + cipherLength};
    }

    /**
     * The signature at the end of the wrapped key: RSA PKCS#1 v1.5 with
     * SHA-256 over everything before it, made with the master key - as
     * mssql-jdbc's key store provider and SqlClient's write it. Public data,
     * checked with the JDK.
     */
    private boolean signedByMaster(byte[] wrapped, int[] parts) {
        int signed = parts[2];
        try {
            java.security.Signature check = java.security.Signature.getInstance("SHA256withRSA");
            check.initVerify(masterPublic);
            check.update(wrapped, 0, signed);
            return check.verify(wrapped, signed, wrapped.length - signed);
        } catch (java.security.GeneralSecurityException e) {
            return false;
        }
    }

    /** The cell keys from the column encryption key: HMAC-SHA256 over a label each. */
    static CellKey derive(MemorySegment root) {
        try (Arena arena = Arena.ofConfined();
             SecretScope encryption = SecretScope.allocate(32)) {
            SecretScope mac = SecretScope.allocate(32);
            SecretScope iv;
            try {
                iv = SecretScope.allocate(32);
            } catch (RuntimeException e) {
                mac.close();
                throw e;
            }
            try {
                label(root, ENCRYPTION_LABEL, encryption.segment(), arena);
                label(root, MAC_LABEL, mac.segment(), arena);
                label(root, IV_LABEL, iv.segment(), arena);
                encryption.length(32); // mutation-equivalent: what the scope says of itself; the keys are read from the segment
                mac.length(32); // mutation-equivalent: what the scope says of itself; the keys are read from the segment
                iv.length(32); // mutation-equivalent: what the scope says of itself; the keys are read from the segment
                return new CellKey(new AesKey(encryption.segment(), 0, 32), mac, iv);
            } catch (RuntimeException e) {
                mac.close();
                iv.close();
                throw e;
            }
        }
    }

    private static void label(MemorySegment key, byte[] label, MemorySegment out, Arena arena) {
        MemorySegment text = arena.allocate(label.length);
        MemorySegment.copy(label, 0, text, ValueLayout.JAVA_BYTE, 0, label.length);
        try (Hmac hmac = new Hmac(HashAlgorithm.SHA_256, key, 0, 32)) {
            hmac.update(text, 0, label.length);
            hmac.doFinal(out, 0);
        }
    }

    /** Version, MAC and IV in front of every encrypted value. */
    private static final int HEADER = 1 + 32 + 16;

    /** The IVs of randomized values. */
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    /** How long the encrypted form of {@code length} bytes of plaintext is. */
    static int encryptedLength(int length) {
        return HEADER + (length / Aes.BLOCK + 1) * Aes.BLOCK;
    }

    /**
     * Encrypts {@code length} bytes of {@code plain} into {@code out}, which
     * has room for {@link #encryptedLength}, and returns how long that is:
     * version 1, the MAC, the IV, and the plaintext under AES-256-CBC with
     * PKCS#7 padding - what {@link #decrypt} reads.
     *
     * <p>{@code kind} 1 is deterministic: the IV is the HMAC of the plaintext
     * under the IV key, so the same value is the same ciphertext and the
     * server can compare it. Anything else is randomized: a fresh IV for
     * every value. The plaintext is copied into {@code out} and encrypted in
     * place there, so {@code out} must be native memory the caller clears if
     * this throws.
     */
    static int encrypt(CellKey key, int kind, MemorySegment plain, int length, MemorySegment out) {
        int padded = (length / Aes.BLOCK + 1) * Aes.BLOCK;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment iv = arena.allocate(32);
            if (kind == 1) {
                try (Hmac hmac = new Hmac(HashAlgorithm.SHA_256, key.iv.segment(), 0, 32)) {
                    hmac.update(plain, 0, length);
                    hmac.doFinal(iv, 0);
                }
            } else {
                byte[] fresh = new byte[16]; // seclume-allow: an IV, public and sent in front of the value
                RANDOM.nextBytes(fresh);
                MemorySegment.copy(fresh, 0, iv, ValueLayout.JAVA_BYTE, 0, 16);
            }
            MemorySegment.copy(plain, 0, out, HEADER, length);
            byte pad = (byte) (padded - length);
            out.asSlice(HEADER + length, padded - length).fill(pad);
            Aes.cbcEncrypt(key.encryption, iv, out, HEADER, out, HEADER, padded);
            out.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            MemorySegment.copy(iv, 0, out, 33, 16);
            MemorySegment one = arena.allocate(1);
            one.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            try (Hmac hmac = new Hmac(HashAlgorithm.SHA_256, key.mac.segment(), 0, 32)) {
                hmac.update(out, 0, 1);                             // the version
                hmac.update(out, 33, 16 + padded);                  // IV and ciphertext
                hmac.update(one, 0, 1);                             // the version's length
                hmac.doFinal(out, 1);
            }
            iv.fill((byte) 0);
            return HEADER + padded;
        }
    }

    /**
     * Decrypts the value of {@code length} bytes at {@code at} into
     * {@code out}, which has room for {@code length} bytes; returns how many
     * bytes of plaintext there are. The MAC is checked first, without an
     * early exit, and a value it does not match is refused before a byte of
     * it is decrypted.
     */
    static int decrypt(CellKey key, MemorySegment source, long at, int length, MemorySegment out)
            throws SQLException {
        int body = length - HEADER;
        if (length < HEADER + Aes.BLOCK || body % Aes.BLOCK != 0
                || source.get(ValueLayout.JAVA_BYTE, at) != 1) {
            throw new SQLException("an encrypted value that is not AEAD_AES_256_CBC_HMAC_SHA256 "
                    + "version 1 (" + length + " bytes)", "22000");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment tag = arena.allocate(32);
            MemorySegment one = arena.allocate(1);
            one.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            try (Hmac hmac = new Hmac(HashAlgorithm.SHA_256, key.mac.segment(), 0, 32)) {
                hmac.update(source, at, 1);                        // the version
                hmac.update(source, at + 33, 16 + body);           // IV and ciphertext
                hmac.update(one, 0, 1);                             // the version's length
                hmac.doFinal(tag, 0);
            }
            if (!ConstantTime.equals(tag, 0, source, at + 1, 32)) {
                throw new SQLException("an encrypted value does not match its MAC - it was "
                        + "altered, or encrypted under another key; nothing of it was decrypted",
                        "22000");
            }
            MemorySegment iv = arena.allocate(16);
            MemorySegment.copy(source, at + 33, iv, 0, 16);
            Aes.cbcDecrypt(key.encryption, iv, source, at + HEADER, out, 0, body);
            int pad = out.get(ValueLayout.JAVA_BYTE, body - 1) & 0xff;
            if (pad < 1 || pad > Aes.BLOCK) {
                throw new SQLException("an encrypted value with broken padding", "22000");
            }
            for (int i = body - pad; i < body; i++) {
                if ((out.get(ValueLayout.JAVA_BYTE, i) & 0xff) != pad) {
                    throw new SQLException("an encrypted value with broken padding", "22000");
                }
            }
            return body - pad;
        }
    }
}
