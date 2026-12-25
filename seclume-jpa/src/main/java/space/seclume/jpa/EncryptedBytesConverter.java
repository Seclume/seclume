package space.seclume.jpa;

import java.lang.foreign.MemorySegment;

import jakarta.persistence.AttributeConverter;

import space.seclume.field.EncryptedColumn;
import space.seclume.field.EncryptedColumn.Mode;
import space.seclume.field.FieldEncryptionException;
import space.seclume.field.FieldKeys;

/**
 * A {@code byte[]} attribute stored encrypted - a document, a picture, a
 * binary identifier. One subclass per column, as for
 * {@link EncryptedStringConverter}, whose notes on keys, the heap and
 * searching hold here too.
 *
 * <p><b>A value is not bound to its row:</b> a converter is not told which
 * entity it converts, so it encrypts without a context. Whoever can write to
 * the table can copy a value from one row into another of the same column,
 * and it is read there as that row's own. Where that matters - an account to
 * pay to, a role - seal the value with the row's id instead
 * ({@link space.seclume.field.EncryptedColumn#seal(java.lang.foreign.MemorySegment, byte[])}).
 */
public abstract class EncryptedBytesConverter implements AttributeConverter<byte[], byte[]> {

    private final String column;
    private final Mode mode;
    private final FieldKeys keys;
    private volatile Resolved resolved;

    private record Resolved(FieldKeys ring, EncryptedColumn column) {
    }

    /** With the {@link FieldKeys#installed() installed} ring. */
    protected EncryptedBytesConverter(String column, Mode mode) {
        this(null, column, mode);
    }

    /** With the ring a container hands in. */
    protected EncryptedBytesConverter(FieldKeys keys, String column, Mode mode) {
        if (column == null || column.isBlank() || mode == null) {
            throw new IllegalArgumentException("an encrypted attribute needs its column's name "
                    + "and a mode");
        }
        this.keys = keys;
        this.column = column;
        this.mode = mode;
    }

    /**
     * The column: made on first use, from the ring given or installed - and again when another
     * ring is installed. Kept for good, every conversion failed once the first was closed.
     */
    protected final EncryptedColumn column() {
        FieldKeys ring = keys != null ? keys : FieldKeys.installed();
        Resolved now = resolved;
        if (now == null || now.ring() != ring) {
            now = new Resolved(ring, ring.column(column, mode));
            resolved = now;
        }
        return now.column();
    }

    @Override
    public byte[] convertToDatabaseColumn(byte[] attribute) {
        return attribute == null ? null : column().encrypt(MemorySegment.ofArray(attribute));
    }

    @Override
    public byte[] convertToEntityAttribute(byte[] stored) {
        if (stored == null) {
            return null;
        }
        EncryptedColumn encrypted = column();
        byte[] plain = new byte[Math.max(0, encrypted.plaintextLength(stored))];
        try {
            int length = encrypted.decrypt(stored, MemorySegment.ofArray(plain));
            if (length == plain.length) {
                return plain;
            }
            // A padded value: plaintextLength was what it holds at most.
            byte[] exact = java.util.Arrays.copyOf(plain, length);
            java.util.Arrays.fill(plain, (byte) 0);
            return exact;
        } catch (FieldEncryptionException e) {
            throw new FieldEncryptionException(e.getMessage() + " (attribute converted by "
                    + getClass().getName() + ")", e);
        }
    }

    @Override
    public String toString() {
        return getClass().getSimpleName() + "[" + column + ", "
                + mode.name().toLowerCase(java.util.Locale.ROOT) + "]";
    }
}
