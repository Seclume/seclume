package space.seclume.sqlserver.tds;

import java.util.ArrayList;
import java.util.List;

import space.seclume.internal.WireBuffer;

/**
 * Reads the {@code COLMETADATA} token.
 *
 * <p>The token is the key to everything that follows: after it come rows whose
 * bytes cannot be read without it. Its own layout depends on the type of each
 * column, which is why this cannot be a table of fixed offsets but has to be a
 * small parser.
 *
 * <p>The awkward parts, in the order they bite:
 *
 * <ul>
 *   <li>Text types carry a five-byte collation that has to be skipped, binary
 *       ones do not - the same length field, a different tail.</li>
 *   <li>{@code decimal} carries precision and scale, {@code time},
 *       {@code datetime2} and {@code datetimeoffset} carry a scale and
 *       <b>no</b> length, and {@code date} carries neither - three shapes for
 *       what looks like one family.</li>
 *   <li>{@code text}, {@code ntext} and {@code image} are followed by a table
 *       name of as many parts as the server feels like, each with its own
 *       length.</li>
 *   <li>A declared size of {@code 0xffff} does not mean 65535 but {@code MAX} -
 *       and changes the framing of every value in that column.</li>
 * </ul>
 *
 * <p>Getting one of these wrong does not produce an error but a shifted read:
 * the next column starts one byte late, and the values turn into plausible
 * nonsense. That is the reason this class exists on its own and is tested on
 * its own.
 */
public final class ColumnMetadata {

    /** A column count of {@code 0xffff} means: this statement returns no columns. */
    private static final int NO_METADATA = 0xffff;
    /** Length of the collation that follows every text type. */
    private static final int COLLATION_SIZE = 5;
    /** The UserType that marks a {@code binary(8)} as the server's row version. */
    private static final int ROWVERSION = 0x50;

    private ColumnMetadata() {
    }

    /**
     * Reads the token content and returns the columns.
     *
     * @param at the position just after the token byte
     */
    public static Parsed read(WireBuffer in, int at) {
        return read(in, at, false);
    }

    /**
     * Reads the token content; with {@code encryption} - the session has
     * Always Encrypted on - also the table of column encryption keys between
     * the count and the columns, and each encrypted column's description of
     * the type its values have once decrypted.
     */
    public static Parsed read(WireBuffer in, int at, boolean encryption) {
        int count = ushort(in, at);
        int p = at + 2;
        if (count == NO_METADATA) {
            return new Parsed(List.of(), p);
        }
        List<ColumnEncryption.Cek> keys = List.of();
        if (encryption) {
            ColumnEncryption.CekTable table = ColumnEncryption.readCekTable(in, p);
            keys = table.keys();
            p = table.end();
        }
        List<TdsColumn> columns = new ArrayList<>(count);
        List<ColumnEncryption.Encrypted> encrypted = null;
        for (int i = 0; i < count; i++) {
            int userType = in.getIntLe(p);
            p += 4;
            int flags = ushort(in, p);
            p += 2;
            boolean nullable = (flags & 0x0001) != 0;

            TypeInfo info = typeInfo(in, p, false);
            p = info.end();
            ColumnEncryption.Encrypted crypto = null;
            if (encryption && (flags & ColumnEncryption.ENCRYPTED_FLAG) != 0) {
                int ordinal = ushort(in, p);
                p += 2 + 4;                                // the ordinal, the base UserType
                TypeInfo base = typeInfo(in, p, true);
                p = base.end();
                int algorithm = in.getByte(p) & 0xff;
                p++;
                if (algorithm == 0) {                     // a custom algorithm, by name
                    p += 1 + (in.getByte(p) & 0xff) * 2;
                }
                int kind = in.getByte(p) & 0xff;
                int normalization = in.getByte(p + 1) & 0xff;
                p += 2;
                if (ordinal >= keys.size()) {
                    throw WireBuffer.malformed("an encrypted column naming key " + ordinal
                            + " of " + keys.size());
                }
                crypto = new ColumnEncryption.Encrypted(keys.get(ordinal), algorithm, kind,
                        normalization, base);
            }

            int nameChars = in.getByte(p) & 0xff;
            String name = readName(in, p + 1, nameChars);
            p += 1 + nameChars * 2;

            columns.add(info.column(name, nullable, userType == ROWVERSION ? "timestamp" : null));
            if (crypto != null) {
                if (encrypted == null) {
                    encrypted = new ArrayList<>(java.util.Collections.nCopies(count, null));
                }
                encrypted.set(i, crypto);
            }
        }
        return new Parsed(List.copyOf(columns), p,
                encrypted == null ? null : java.util.Collections.unmodifiableList(encrypted));
    }

    /** A TYPE_INFO, read. */
    record TypeInfo(int type, int size, int precision, int scale, boolean plp, String udtName,
                    java.nio.charset.Charset charset, int end) {

        TdsColumn column(String name, boolean nullable, String typeName) {
            return new TdsColumn(name, type, size, precision, scale, nullable, plp,
                    typeName != null ? typeName : udtName, charset);
        }
    }

    /**
     * A TYPE_INFO from {@code at}. A {@code base} one - the type of an
     * encrypted column's values - has no table name after a text type.
     */
    static TypeInfo typeInfo(WireBuffer in, int at, boolean base) {
        int p = at;
        int type = in.getByte(p) & 0xff;
        p++;

        int size = 0;
        int precision = 0;
        int scale = 0;
        boolean plp = false;
        String udtName = null;
        // The code page of single-byte text - see TdsCollation. Read for
        // the national types too, where it goes unused: their bytes are
        // UTF-16 whatever the collation.
        java.nio.charset.Charset charset = null;

        int fixed = TdsTypes.fixedLength(type);
        if (fixed >= 0) {
            size = fixed;
        } else if (type == TdsTypes.DATEN) {
            // The only variable-length type without anything in the
            // description at all - the value carries its own length byte.
            size = 3;
        } else if (type == TdsTypes.TIMEN || type == TdsTypes.DATETIME2N
                || type == TdsTypes.DATETIMEOFFSETN) {
            scale = in.getByte(p) & 0xff;
            p++;
            if (scale > TdsValues.MAX_TIME_SCALE) {
                throw space.seclume.internal.WireBuffer.malformed("a time scale of " + scale);
            }
            size = timeSize(type, scale);
        } else if (type == TdsTypes.XML) {
            // Before the four-byte types, which XML is counted among: its
            // description is not a length but a schema flag and names, and
            // its values are PLP. Read the other way it took four bytes of
            // the flag and the next name for a size, and every column after
            // it - and the rows - from the wrong place: the connection broke
            // on the first xml column anybody selected.
            p = skipXmlInfo(in, p);
            size = TdsColumn.MAX_SIZE;
            plp = true;
        } else if (type == TdsTypes.JSON) {
            // Nothing describes it; every value is chunked.
            size = TdsColumn.MAX_SIZE;
            plp = true;
        } else if (type == TdsTypes.VECTOR) {
            // The largest value in bytes, then the element type.
            size = ushort(in, p);
            scale = in.getByte(p + 2) & 0xff;
            p += 3;
            TdsVector.bytesPerElement(scale);       // a type this driver cannot read: refused
        } else if (type == TdsTypes.UDT) {
            // geography, geometry, hierarchyid: a two-byte size and four
            // names - database, schema, type and the .NET assembly - the
            // last with a two-byte length. Unread, the parser took the
            // first name for a column name and the connection broke on
            // the first geography anybody selected.
            size = ushort(in, p);
            p += 2;
            p += 1 + (in.getByte(p) & 0xff) * 2;      // database
            p += 1 + (in.getByte(p) & 0xff) * 2;      // schema
            int chars = in.getByte(p) & 0xff;
            udtName = readName(in, p + 1, chars);
            p += 1 + chars * 2;
            p += 2 + ushort(in, p) * 2;               // assembly-qualified name
            // Always chunked, whatever the size says: a hierarchyid of at
            // most 892 bytes still arrives as PLP.
            plp = true;
        } else if (TdsTypes.hasFourByteLength(type)) {
            size = in.getIntLe(p);
            p += 4;
            if (type == TdsTypes.TEXT || type == TdsTypes.NTEXT) {
                charset = collation(in, p);
                p += COLLATION_SIZE;
            }
            if (!base) {
                p = skipTableName(in, p);
            }
        } else if (type == TdsTypes.SQLVARIANT) {
            // A four-byte maximum length and nothing else - no collation
            // and no table name, unlike the other four-byte types. What a
            // value actually is travels with the value.
            size = in.getIntLe(p);
            p += 4;
        } else if (TdsTypes.hasTwoByteLength(type)) {
            size = ushort(in, p);
            p += 2;
            if (type == TdsTypes.BIGCHAR || type == TdsTypes.BIGVARCHAR
                    || type == TdsTypes.NCHAR || type == TdsTypes.NVARCHAR) {
                charset = collation(in, p);
                p += COLLATION_SIZE;
            }
            plp = size == TdsColumn.MAX_SIZE;
        } else {
            size = in.getByte(p) & 0xff;
            p++;
            if (type == TdsTypes.DECIMAL || type == TdsTypes.DECIMALN
                    || type == TdsTypes.NUMERIC || type == TdsTypes.NUMERICN) {
                precision = in.getByte(p) & 0xff;
                scale = in.getByte(p + 1) & 0xff;
                p += 2;
            }
        }

        return new TypeInfo(type, size, precision, scale, plp, udtName, charset, p);
    }

    /**
     * How many bytes a time value takes at the given scale: three up to scale
     * 2, four up to 4, five beyond that - plus the date for the two types that
     * carry one.
     */
    static int timeSize(int type, int scale) {
        int timeBytes = scale <= 2 ? 3 : scale <= 4 ? 4 : 5;
        return switch (type) {
            case TdsTypes.TIMEN -> timeBytes;
            case TdsTypes.DATETIME2N -> timeBytes + 3;
            case TdsTypes.DATETIMEOFFSETN -> timeBytes + 5;
            default -> timeBytes;
        };
    }

    /** The five bytes of a collation, as the charset its single-byte text is in. */
    static java.nio.charset.Charset collation(WireBuffer in, int at) {
        return TdsCollation.charset(in.getIntLe(at), in.getByte(at + 4) & 0xff);
    }

    /** The column name in UTF-16LE. */
    private static String readName(WireBuffer in, int at, int chars) {
        char[] text = new char[chars]; // seclume-allow: a column name, protocol text and never a secret
        for (int i = 0; i < chars; i++) {
            text[i] = (char) ((in.getByte(at + i * 2) & 0xff)
                    | ((in.getByte(at + i * 2 + 1) & 0xff) << 8));
        }
        return new String(text); // seclume-allow: a column name, never a secret
    }

    /** {@code text}, {@code ntext} and {@code image} name their table, in parts. */
    private static int skipTableName(WireBuffer in, int at) {
        int parts = in.getByte(at) & 0xff;
        int p = at + 1;
        for (int i = 0; i < parts; i++) {
            int chars = ushort(in, p);
            p += 2 + chars * 2;
        }
        return p;
    }

    /** {@code xml} may name a schema collection - three strings, or none. */
    private static int skipXmlInfo(WireBuffer in, int at) {
        int present = in.getByte(at) & 0xff;
        int p = at + 1;
        if (present == 0) {
            return p;
        }
        p += 1 + (in.getByte(p) & 0xff) * 2;              // database
        p += 1 + (in.getByte(p) & 0xff) * 2;              // owning schema
        int chars = ushort(in, p);
        p += 2 + chars * 2;                               // schema collection
        return p;
    }

    private static int ushort(WireBuffer in, int at) {
        return (in.getByte(at) & 0xff) | ((in.getByte(at + 1) & 0xff) << 8);
    }

    /**
     * The columns and the position just after the token.
     *
     * @param encrypted per column, what Always Encrypted says of it - null for
     *                  a column in the clear, and null as a whole when no
     *                  column is encrypted
     */
    public record Parsed(List<TdsColumn> columns, int end,
                         List<ColumnEncryption.Encrypted> encrypted) {

        public Parsed(List<TdsColumn> columns, int end) {
            this(columns, end, null);
        }

    }
}
