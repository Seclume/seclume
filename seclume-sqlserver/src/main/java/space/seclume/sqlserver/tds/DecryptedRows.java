package space.seclume.sqlserver.tds;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import space.seclume.internal.WireBuffer;

/**
 * The rows of a result with Always Encrypted columns, as if those columns had
 * arrived in the clear.
 *
 * <p>On the wire an encrypted column is a {@code varbinary}; what it holds is
 * the value of its real type, normalized and encrypted. Each row is rebuilt
 * here into a buffer of its own: the clear columns copied, the encrypted ones
 * decrypted and put back into the form their type has in a row. Everything
 * after this - the result set, its metadata, every getter - sees the real
 * types and never knows the difference.
 */
final class DecryptedRows {

    private final List<ColumnEncryption.Encrypted> encrypted;
    private final ColumnEncryption.Session keys;
    private final List<TdsColumn> columns;
    private final WireBuffer buffer;
    private final TdsRow row;

    DecryptedRows(List<TdsColumn> wire, List<ColumnEncryption.Encrypted> encrypted,
                  ColumnEncryption.Session keys) throws SQLException {
        this.encrypted = encrypted;
        this.keys = keys;
        List<TdsColumn> real = new ArrayList<>(wire.size());
        for (int i = 0; i < wire.size(); i++) {
            ColumnEncryption.Encrypted crypto = encrypted.get(i);
            TdsColumn column = wire.get(i);
            if (crypto == null) {
                real.add(column);
                continue;
            }
            if (crypto.algorithm() != ColumnEncryption.AEAD_AES_256_CBC_HMAC_SHA256) {
                throw new SQLException("column " + column.name() + " is encrypted with algorithm "
                        + crypto.algorithm() + ", not AEAD_AES_256_CBC_HMAC_SHA256", "0A000");
            }
            if (crypto.normalization() != 1) {
                throw new SQLException("column " + column.name() + " is normalized by rule "
                        + crypto.normalization() + ", not 1", "0A000");
            }
            requireReadable(crypto.base().type(), column.name());
            real.add(crypto.base().column(column.name(), column.nullable(), null));
        }
        this.columns = List.copyOf(real);
        this.buffer = keys.rows();
        this.row = new TdsRow(buffer, columns);
    }

    /** The columns as their real types. */
    List<TdsColumn> columns() {
        return columns;
    }

    /** {@code wire}, read, as the row of the real types. */
    TdsRow decrypt(TdsRow wire) throws SQLException {
        buffer.clear();
        MemorySegment source = wire.source();
        for (int i = 0; i < columns.size(); i++) {
            int length = wire.cellLength(i);
            if (length < 0) {
                row.cell(i, buffer.position(), -1);
                continue;
            }
            int at = wire.cellAt(i);
            ColumnEncryption.Encrypted crypto = encrypted.get(i);
            if (crypto == null) {
                int start = buffer.position();
                buffer.putBytes(source, at, length);
                row.cell(i, start, length);
                continue;
            }
            MemorySegment plain = keys.plain(length);
            int clear = ColumnEncryption.decrypt(keys.key(crypto.cek()), source, at, length,
                    plain);
            int start = buffer.position();
            int written = denormalize(crypto.base(), plain, clear, columns.get(i).name());
            row.cell(i, start, written);
            plain.asSlice(0, clear).fill((byte) 0);
        }
        return row;
    }

    /**
     * Writes the decrypted value into the buffer in the form its type has in
     * a row, and says how long that is. Normalization rule 1 widens the
     * integer types, and {@code bit}, to eight bytes; everything else is
     * already in its row form.
     */
    private int denormalize(ColumnMetadata.TypeInfo base, MemorySegment plain, int length,
                            String name) throws SQLException {
        int type = base.type();
        int size = switch (type) {
            case TdsTypes.INT1, TdsTypes.BIT, TdsTypes.BITN -> 1;
            case TdsTypes.INT2 -> 2;
            case TdsTypes.INT4 -> 4;
            case TdsTypes.INT8 -> 8;
            case TdsTypes.INTN -> base.size();
            default -> -1;
        };
        if (size > 0 && length == 8 && size < 8) { // mutation-equivalent: no type has size 0, and eight bytes copied as a number are the eight bytes
            long value = plain.get(ValueLayout.JAVA_LONG_UNALIGNED.withOrder(
                    java.nio.ByteOrder.LITTLE_ENDIAN), 0);
            long limit = type == TdsTypes.BIT || type == TdsTypes.BITN ? 1
                    : size == 1 ? 0xff : (1L << (size * 8 - 1)) - 1;
            long floor = type == TdsTypes.BIT || type == TdsTypes.BITN || size == 1 ? 0
                    : -(1L << (size * 8 - 1));
            if (value < floor || value > limit) {
                throw new SQLException("an encrypted " + name + " holds " + value
                        + ", which its type cannot", "22003");
            }
            buffer.putBytes(plain, 0, size);
            return size;
        }
        switch (type) {
            case TdsTypes.BIGCHAR, TdsTypes.NCHAR, TdsTypes.BIGBINARY -> {
                // Fixed-length text and binary are encrypted without their
                // padding; in a row they have it.
                buffer.putBytes(plain, 0, length);
                for (int i = length; i < base.size(); i++) { // mutation-equivalent: one byte of padding more lies past the length the cell is given
                    buffer.putByte(type == TdsTypes.BIGBINARY || (type == TdsTypes.NCHAR
                            && (i & 1) == 1) ? 0 : (byte) ' ');
                }
                return Math.max(length, base.size());
            }
            case TdsTypes.TIMEN, TdsTypes.DATETIME2N, TdsTypes.DATETIMEOFFSETN -> {
                return rescale(type, base.scale(), plain, length, name);
            }
            default -> {
                buffer.putBytes(plain, 0, length);
                return length;
            }
        }
    }

    /**
     * The time types are encrypted at scale 7, five bytes of 100 nanoseconds,
     * whatever the column's scale; in a row the time has the column's scale
     * and as many bytes as that takes. The date and the offset after it stay
     * as they are.
     */
    private int rescale(int type, int scale, MemorySegment plain, int length, String name)
            throws SQLException {
        int rest = switch (type) {
            case TdsTypes.DATETIME2N -> 3;
            case TdsTypes.DATETIMEOFFSETN -> 5;
            default -> 0;
        };
        int timeBytes = ColumnMetadata.timeSize(TdsTypes.TIMEN, scale);
        if (length == timeBytes + rest) {
            buffer.putBytes(plain, 0, length);
            return length;
        }
        if (length != 5 + rest) {
            throw new SQLException("an encrypted " + name + " of " + length + " bytes, which "
                    + "is not a time at scale 7", "22000");
        }
        long ticks = 0;
        for (int i = 4; i >= 0; i--) {
            ticks = (ticks << 8) | (plain.get(ValueLayout.JAVA_BYTE, i) & 0xffL);
        }
        for (int i = scale; i < 7; i++) {
            ticks /= 10;
        }
        for (int i = 0; i < timeBytes; i++) {
            buffer.putByte((byte) (ticks >>> (8 * i)));
        }
        buffer.putBytes(plain, 5, rest);
        return timeBytes + rest;
    }

    /** The types Always Encrypted takes are the ones read here; anything else is refused. */
    private static void requireReadable(int type, String name) throws SQLException {
        switch (type) {
            case TdsTypes.XML, TdsTypes.JSON, TdsTypes.VECTOR, TdsTypes.UDT, TdsTypes.SQLVARIANT,
                 TdsTypes.TEXT, TdsTypes.NTEXT, TdsTypes.IMAGE ->
                    throw new SQLException("column " + name + " is encrypted as a type Always "
                            + "Encrypted does not have", "0A000");
            default -> {
            }
        }
    }
}
