package space.seclume.field;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.Hkdf;
import space.seclume.internal.Base64Off;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * The data keys of field encryption: a ring of 256-bit keys, each under a
 * number, one of them the key new values are encrypted with.
 *
 * <p>Each key is read once, when the ring is built, from a
 * {@link SecretProvider} - Vault, a cloud secret manager, a file, Vault's
 * transit engine unwrapping a data key ({@code provider=vault-transit}) - into
 * locked native memory, and stays there until {@link #close}. A key is either
 * the 32 bytes themselves or their Base64, which is how a secret manager
 * carries them; nothing else is taken.
 *
 * <pre>
 * try (FieldKeys keys = FieldKeys.builder()
 *         .key(1, SecretProviders.fromUri("vault?address=https://vault:8200&amp;path=secret/data/app&amp;field=field-key-1&amp;..."))
 *         .key(2, SecretProviders.fromUri("vault?...&amp;field=field-key-2"))
 *         .primary(2)
 *         .build()) {
 *     EncryptedColumn ssn = keys.column("patient.ssn", EncryptedColumn.Mode.DETERMINISTIC);
 *     ...
 * }
 * </pre>
 *
 * <h2>Rotation</h2>
 *
 * <p>Every value carries the number of the key it was encrypted with. A new
 * key is added under a new number and made primary; values under the old one
 * still decrypt, and {@link EncryptedColumn#reencrypt} moves them over one at
 * a time - with the plaintext in native memory only. The old key is dropped
 * from the ring when no value uses it any more.
 *
 * <h2>One key per column</h2>
 *
 * <p>A column does not encrypt with the data key itself but with a key derived
 * from it, its name and its mode (HKDF-SHA-256) - and a second key from the
 * same derivation commits every value to the key it was made with. The same value in two columns
 * therefore never has the same ciphertext, even deterministically, and a
 * ciphertext copied from one column into another does not decrypt there.
 */
public final class FieldKeys implements AutoCloseable {

    /** A data key is 256 bits; AES-256-GCM-SIV is what it keys. */
    public static final int KEY_LENGTH = 32;

    private static final MemorySegment SALT = utf8("seclume field encryption v1");

    /**
     * The data keys. Wiped before a checkpoint ({@link #forget}) and read
     * again from {@link #providers} at the next use: a CRaC or SnapStart image
     * of a running application held every data key - and the checkpoint was
     * refused, since these are open secrets.
     */
    private volatile SortedMap<Integer, SecretScope> keys;
    /** Where the keys are read from again; null for a ring that cannot be (a subject's). */
    private final SortedMap<Integer, SecretProvider> providers;
    private final List<Integer> ids;
    private volatile boolean forgotten;
    private final int primary;
    private final Map<String, EncryptedColumn> columns = new HashMap<>();
    private final Map<String, BlindIndex> indexes = new HashMap<>();
    /** Values are encrypted under the read lock; {@link #close} wipes under the write lock. */
    private final ReentrantReadWriteLock use = new ReentrantReadWriteLock();
    private volatile boolean closed;
    /**
     * Whether this ring is closed, for the inventory - an object of its own, as it must not
     * hold the ring: the inventory keeps it weakly, and a check that reached the ring kept
     * every ring ever built (the nightly fuzzing ran out of memory, 09.12.2026).
     */
    private final java.util.concurrent.atomic.AtomicBoolean shut =
            new java.util.concurrent.atomic.AtomicBoolean();

    private FieldKeys(SortedMap<Integer, SecretScope> keys, int primary,
            SortedMap<Integer, SecretProvider> providers) {
        this.keys = keys;
        this.primary = primary;
        this.providers = providers;
        this.ids = List.copyOf(keys.keySet());
    }

    /** The ring {@link #install} made available to code that cannot be handed one. */
    private static volatile FieldKeys installed;

    /**
     * Makes {@code keys} the ring of code that is constructed by a framework
     * rather than handed one - JPA attribute converters, chiefly. The Spring
     * Boot starter installs the ring it builds; closing an installed ring
     * uninstalls it.
     *
     * @param keys the ring, or {@code null} to uninstall
     */
    public static void install(FieldKeys keys) {
        if (keys != null) {
            keys.checkOpen();
        }
        installed = keys;
    }

    /**
     * The installed ring.
     *
     * @throws IllegalStateException if none is - with what to do about it
     */
    public static FieldKeys installed() {
        FieldKeys keys = installed;
        if (keys == null) {
            throw new IllegalStateException("no field encryption keys are installed: configure "
                    + "seclume.field-encryption.keys.<n>.* with the Spring Boot, Quarkus, Micronaut or "
                    + "Helidon integration, or call "
                    + "FieldKeys.install(keys) before the first value is encrypted");
        }
        return keys;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The number new values are encrypted under. */
    public int primary() {
        return primary;
    }

    /** The numbers of the ring, in ascending order. */
    public List<Integer> keyIds() {
        return ids;
    }

    /**
     * The column of this name and mode, made once and then shared.
     *
     * @param name the column's name as the application chooses it, usually
     *             {@code table.column}; it binds every value to the column, so
     *             it must not change while values exist
     */
    public EncryptedColumn column(String name, EncryptedColumn.Mode mode) {
        return column(name, mode, EncryptedColumn.Context.OPTIONAL);
    }

    /**
     * The column of this name and mode, its values bound to a context or not.
     * A column with {@link EncryptedColumn.Context#REQUIRED} refuses a value
     * written or read without one; the keys are the same as without it.
     */
    public EncryptedColumn column(String name, EncryptedColumn.Mode mode,
                                  EncryptedColumn.Context context) {
        return column(name, mode, context, EncryptedColumn.Padding.NONE);
    }

    /**
     * The column of this name and mode, with its context rule and its
     * {@link EncryptedColumn.Padding}. Padding changes what is written, not
     * the keys: the same column with and without it reads each other's values.
     */
    public synchronized EncryptedColumn column(String name, EncryptedColumn.Mode mode,
                                               EncryptedColumn.Context context,
                                               EncryptedColumn.Padding padding) {
        checkOpen();
        if (context == null) {
            throw new IllegalArgumentException("a column needs a context rule");
        }
        if (padding == null) {
            throw new IllegalArgumentException("a column needs a padding; Padding.NONE for none");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("a column needs a name: it is part of its key");
        }
        if (mode == null) {
            throw new IllegalArgumentException("a column needs a mode");
        }
        return columns.computeIfAbsent(mode.name() + '\u0000' + context.name() + '\u0000'
                        + padding.code() + '\u0000' + name,
                ignored -> new EncryptedColumn(this, name, mode, context, padding,
                        derive(name, mode)));
    }

    /**
     * A blind index of this name, size and transform, made once and then shared.
     *
     * @param name      usually the column's, {@code table.column}; part of the key
     * @param bits      1 to 64 - fewer bits, more rows per index value, less said
     *                  about which values are equal ({@link BlindIndex#bitsFor})
     * @param transform what of the value is indexed
     */
    public synchronized BlindIndex blindIndex(String name, int bits, BlindIndex.Transform transform) {
        checkOpen();
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("a blind index needs a name: it is part of its key");
        }
        if (bits < 1 || bits > 64) {
            throw new IllegalArgumentException("a blind index has 1 to 64 bits, not " + bits);
        }
        if (transform == null) {
            throw new IllegalArgumentException("a blind index needs a transform");
        }
        String info = "blind-index\u0000" + transform.code() + "\u0000" + bits + "\u0000" + name;
        return indexes.computeIfAbsent(info, ignored -> new BlindIndex(this, name, bits, transform,
                derive(BLIND_INDEX, info, KEY_LENGTH)));
    }

    /** The flag byte of a blind index's key derivation - neither column mode's. */
    static final byte BLIND_INDEX = 0x42;

    private Map<Integer, SecretScope> derive(String name, EncryptedColumn.Mode mode) {
        return derive(mode.flag(), name, 2 * KEY_LENGTH);
    }

    /**
     * HKDF-SHA-256 of each data key: salt {@code "seclume field encryption v1"},
     * info the mode's flag byte, a zero, and the column's name in UTF-8.
     */
    private Map<Integer, SecretScope> derive(byte flag, String name, int length) {
        Map<Integer, SecretScope> derived = new LinkedHashMap<>();
        try (Arena arena = Arena.ofConfined()) {
            byte[] label = utf8Bytes(name);
            MemorySegment info = arena.allocate(2L + label.length);
            info.set(ValueLayout.JAVA_BYTE, 0, flag);
            info.set(ValueLayout.JAVA_BYTE, 1, (byte) 0);
            MemorySegment.copy(label, 0, info, ValueLayout.JAVA_BYTE, 2, label.length);
            for (Map.Entry<Integer, SecretScope> key : keys.entrySet()) {
                // A column: 64 bytes, its encryption key then its commitment key.
                // A blind index: 32 bytes, its HMAC key.
                SecretScope columnKey = SecretScope.allocate(length);
                try (SecretScope prk = SecretScope.in(arena, KEY_LENGTH)) {
                    Hkdf.extract(HashAlgorithm.SHA_256, SALT, key.getValue().secret(),
                            prk.segment(), 0);
                    Hkdf.expand(HashAlgorithm.SHA_256, prk.segment(), info,
                            columnKey.segment(), 0, length);
                    columnKey.length(length);
                } catch (RuntimeException e) {
                    columnKey.close();
                    derived.values().forEach(SecretScope::close);
                    throw e;
                }
                derived.put(key.getKey(), columnKey);
            }
        }
        return Collections.unmodifiableMap(derived);
    }

    /**
     * Runs {@code work} under the read lock, with the keys there: read again
     * first if a checkpoint made the ring forget them, and again if it did so
     * once more before the lock was taken.
     */
    <T> T underKeys(java.util.function.Supplier<T> work) {
        while (true) {
            if (forgotten) {
                reload();
            }
            Lock read = use.readLock();
            read.lock();
            try {
                if (forgotten && !closed) {
                    continue;                // forgotten again in between: read them again
                }
                return work.get();           // a closed ring is refused by checkOpen
            } finally {
                read.unlock();
            }
        }
    }

    /**
     * Wipes every data key and every key derived from one - before a
     * checkpoint, see {@link space.seclume.internal.Checkpoint}. Columns and
     * indexes stay usable: the next use reads the keys again from their
     * providers, after the restore.
     */
    synchronized void forget() {
        if (closed || forgotten || providers == null) {
            return;
        }
        use.writeLock().lock();
        try {
            for (EncryptedColumn column : columns.values()) {
                column.wipe();
            }
            for (BlindIndex index : indexes.values()) {
                index.wipe();
            }
            keys.values().forEach(SecretScope::close);
            keys = Collections.emptySortedMap();
            forgotten = true;
        } finally {
            use.writeLock().unlock();
        }
    }

    /**
     * After a failed reload, how long every use fails at once with that
     * failure instead of asking the provider again: one Vault or KMS request
     * per database value, right after a restore when the network is not up
     * yet, was a load amplifier and a bill.
     */
    static final long RELOAD_BACKOFF_NANOS = java.util.concurrent.TimeUnit.SECONDS.toNanos(2);

    private long reloadFailedAt;
    private RuntimeException reloadFailure;

    /** Reads the keys again and derives every column's and index's anew. */
    private synchronized void reload() {
        if (!forgotten || closed) {
            return;
        }
        if (reloadFailure != null && System.nanoTime() - reloadFailedAt < RELOAD_BACKOFF_NANOS) { // mutation-equivalent: the boundary is one nanosecond wide
            throw new IllegalStateException("the field keys could not be read again a moment "
                    + "ago - not asked again yet", reloadFailure);
        }
        use.writeLock().lock();
        try {
            SortedMap<Integer, SecretScope> read = new TreeMap<>();
            try {
                for (Map.Entry<Integer, SecretProvider> entry : providers.entrySet()) {
                    read.put(entry.getKey(), Builder.read(entry.getKey(), entry.getValue()));
                }
            } catch (RuntimeException e) {
                read.values().forEach(SecretScope::close);
                reloadFailure = e;
                reloadFailedAt = System.nanoTime();
                throw e;
            }
            reloadFailure = null;
            keys = Collections.unmodifiableSortedMap(read);
            try {
                for (EncryptedColumn column : columns.values()) {
                    column.rekey(derive(column.name(), column.mode()));
                }
                for (Map.Entry<String, BlindIndex> index : indexes.entrySet()) {
                    index.getValue().rekey(derive(BLIND_INDEX, index.getKey(), KEY_LENGTH));
                }
            } catch (RuntimeException e) {
                // Half derived is not to be used: forget it all again.
                for (EncryptedColumn column : columns.values()) {
                    column.wipe();
                }
                for (BlindIndex index : indexes.values()) {
                    index.wipe();
                }
                keys.values().forEach(SecretScope::close);
                keys = Collections.emptySortedMap();
                throw e;
            }
            forgotten = false;
        } finally {
            use.writeLock().unlock();
        }
    }

    void checkOpen() {
        if (closed) {
            throw new IllegalStateException("these field keys are closed - their memory was wiped");
        }
    }

    /** Wipes every data key and every column key. Columns made from this ring stop working. */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        if (installed == this) {
            installed = null;
        }
        use.writeLock().lock();
        try {
            closed = true;
            shut.set(true);
            for (EncryptedColumn column : columns.values()) {
                column.wipe();
            }
            columns.clear();
            for (BlindIndex index : indexes.values()) {
                index.wipe();
            }
            indexes.clear();
            keys.values().forEach(SecretScope::close);
        } finally {
            use.writeLock().unlock();
        }
        if (providers != null) {
            for (SecretProvider provider : providers.values()) {
                try {
                    provider.close();
                } catch (Exception e) {
                    // the keys are wiped; a source that does not close cleanly changes nothing
                }
            }
        }
    }

    @Override
    public String toString() {
        return "FieldKeys[keys=" + ids + ", primary=" + primary
                + (closed ? ", closed" : "") + "]";
    }

    private static MemorySegment utf8(String text) {
        byte[] bytes = utf8Bytes(text);
        MemorySegment segment = Arena.global().allocate(bytes.length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return segment;
    }

    /** A column's name or a constant label: public, part of the schema, not a secret. */
    static byte[] utf8Bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8); // seclume-allow: a column name, not a secret
    }

    /** Collects the keys; {@link #build} reads them. */
    public static final class Builder {

        private final Map<Integer, SecretProvider> providers = new TreeMap<>();
        private Integer primary;
        private boolean listed = true;

        private Builder() {
        }

        /**
         * A data key under {@code id}, read from {@code provider} when the
         * ring is built. The provider stays open with the ring - it is read
         * again after a checkpoint, before which the key is wiped - and is
         * closed with it.
         *
         * @param id a positive number, stored with every value encrypted under
         *           this key - so a number must never be reused for another key
         */
        public Builder key(int id, SecretProvider provider) {
            if (id <= 0) {
                throw new IllegalArgumentException("a key's number is positive, not " + id);
            }
            if (provider == null) {
                throw new IllegalArgumentException("key " + id + " needs a provider");
            }
            if (providers.putIfAbsent(id, provider) != null) {
                throw new IllegalArgumentException("key " + id + " is given twice");
            }
            return this;
        }

        /** The key new values are encrypted with; the highest number if not set. */
        public Builder primary(int id) {
            this.primary = id;
            return this;
        }

        /**
         * Not in the cryptography inventory: a subject's own ring
         * ({@link SubjectKeys}) - one per customer would flood it. The ring
         * that wraps them is there.
         */
        Builder unlisted() {
            this.listed = false;
            return this;
        }

        /** Reads every key; on any failure, none stays in memory. */
        public FieldKeys build() {
            if (providers.isEmpty()) {
                throw new IllegalArgumentException("field encryption needs at least one key");
            }
            int chosen = primary != null ? primary : ((TreeMap<Integer, SecretProvider>) providers)
                    .lastKey();
            if (!providers.containsKey(chosen)) {
                throw new IllegalArgumentException("the primary key " + chosen
                        + " is not among the keys " + providers.keySet());
            }
            SortedMap<Integer, SecretScope> read = new TreeMap<>();
            List<RuntimeException> failures = new ArrayList<>();
            try {
                for (Map.Entry<Integer, SecretProvider> entry : providers.entrySet()) {
                    read.put(entry.getKey(), read(entry.getKey(), entry.getValue()));
                }
            } catch (RuntimeException e) {
                read.values().forEach(SecretScope::close);
                failures.add(e);
            }
            // A subject's ring is made from a key that is not read twice; it
            // is dropped before a checkpoint (SubjectKeys) and made again.
            if (!failures.isEmpty() || !listed) {
                closeAll(providers.values());
            }
            if (!failures.isEmpty()) {
                throw failures.get(0);
            }
            FieldKeys keys = new FieldKeys(Collections.unmodifiableSortedMap(read), chosen,
                    listed ? Collections.unmodifiableSortedMap(new TreeMap<>(providers)) : null);
            if (!listed) {
                return keys;
            }
            space.seclume.internal.Checkpoint.register(keys, FieldKeys::forget);
            Map<Integer, String> sources = new TreeMap<>();
            providers.forEach((id, provider) -> sources.put(id,
                    space.seclume.inventory.CryptoInventory.kindOf(provider)));
            space.seclume.inventory.CryptoInventory.ring(keys, keys.shut::get, sources, chosen,
                    "AES-256-GCM-SIV");
            return keys;
        }

        private static void closeAll(java.util.Collection<SecretProvider> all) {
            for (SecretProvider provider : all) {
                try {
                    provider.close();
                } catch (Exception e) {
                    // nothing was kept from it, or it is being given up
                }
            }
        }

        /** 32 bytes as they are, or their Base64 - decoded off the heap. */
        private static SecretScope read(int id, SecretProvider provider) {
            try (SecretScope given = SecretScope.fromProvider(provider)) {
                SecretScope key = SecretScope.allocate(Math.max(KEY_LENGTH,
                        Base64Off.decodedUpperBound(given.length())));
                try {
                    if (given.length() == KEY_LENGTH) {
                        if (allBase64Text(given)) {
                            // Random bytes are all Base64 characters once in 2^64: this is
                            // text - the Base64 of 24 bytes, a password - and no AES-256 key.
                            throw new IllegalArgumentException("key " + id + " is 32 characters "
                                    + "of text, not 32 random bytes; give the Base64 of a "
                                    + "32-byte key (44 characters)");
                        }
                        MemorySegment.copy(given.secret(), 0, key.segment(), 0, KEY_LENGTH);
                        refuseTrivial(id, key);
                        key.length(KEY_LENGTH);
                        return key;
                    }
                    int decoded;
                    try {
                        decoded = Base64Off.decode(given.segment(), 0, trimmed(given),
                                key.segment(), 0);
                    } catch (RuntimeException notBase64) {
                        throw new IllegalArgumentException("key " + id + " is neither 32 bytes "
                                + "nor their Base64", notBase64);
                    }
                    if (decoded != KEY_LENGTH) {
                        throw new IllegalArgumentException("key " + id + " is " + decoded
                                + " bytes; field encryption takes 32 (AES-256)");
                    }
                    refuseTrivial(id, key);
                    key.length(KEY_LENGTH);
                    return key;
                } catch (RuntimeException e) {
                    key.close();
                    throw e;
                }
            }
        }

        /**
         * A key of 32 zero bytes - a file from /dev/zero, an empty vault
         * field, AAAA...= - is no key: everything under it is readable by
         * anybody who tries the obvious.
         */
        private static void refuseTrivial(int id, SecretScope key) {
            int any = 0;
            int differ = 0;
            byte first = key.segment().get(ValueLayout.JAVA_BYTE, 0);
            for (int i = 0; i < KEY_LENGTH; i++) {
                byte b = key.segment().get(ValueLayout.JAVA_BYTE, i);
                any |= b;
                differ |= b ^ first;
            }
            if (any == 0) {
                throw new IllegalArgumentException("key " + id + " is 32 zero bytes - a file "
                        + "of zeros or an empty field, not a key");
            }
            if (differ == 0) {
                // One byte 32 times: a placeholder filled in, a test value -
                // a key with eight bits of choice, not 256.
                throw new IllegalArgumentException("key " + id + " is one byte repeated 32 "
                        + "times - a placeholder or a test value, not a key");
            }
        }

        private static boolean allBase64Text(SecretScope given) {
            int text = 0;
            for (int i = 0; i < given.length(); i++) {
                int c = given.segment().get(ValueLayout.JAVA_BYTE, i) & 0xff;
                text |= (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' ? 0 : 1;
            }
            return text == 0;
        }

        /** A file or a secret often ends in a line break; Base64 never does. */
        private static int trimmed(SecretScope given) {
            int length = given.length();
            while (length > 0) {
                byte last = given.segment().get(ValueLayout.JAVA_BYTE, length - 1L);
                if (last != '\n' && last != '\r' && last != ' ' && last != '\t') {
                    break;
                }
                length--;
            }
            return length;
        }
    }

}
