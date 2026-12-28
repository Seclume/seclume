package space.seclume.postgresql;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.UUID;

import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.PostgresTime;

/**
 * The parameters of a prepared statement.
 *
 * <p>They are written in the text format. That is deliberately the first step:
 * it covers every type the server knows without the driver having to bring a
 * binary representation for each single one - and what it does not speak it
 * cannot encode wrongly either. The binary format is added type by type where
 * it pays off, and is noted in {@code PROVENANCE.md} as an open
 * point.
 *
 * <p>No value is built into the SQL text. Parameters go over the wire as
 * parameters, and with that there is no SQL injection - not as an intention,
 * but by construction.
 */
public final class PgParameters {

    /** Format tag: 0 = text, 1 = binary. */
    static final short TEXT_FORMAT = 0;
    static final short BINARY_FORMAT = 1;

    private Object[] values;
    private int count;

    public PgParameters(int expected) {
        this.values = new Object[Math.max(expected, 8)];
    }

    /** The number of parameters set; the gaps in between are NULL. */
    public int count() {
        return count;
    }

    public void clear() {
        Arrays.fill(values, null);
        count = 0;
    }

    /**
     * Sets the parameter with a 1-based index, the way JDBC counts.
     *
     * <p>A {@link SQLException} and not an {@code IllegalArgumentException}
     * for the index, because this is reached straight from
     * {@code setInt(0, ...)} - a caller's off-by-one, and the caller's
     * {@code catch} is written against the JDBC signature. Oracle and SQL
     * Server already refused it this way; these two did not.
     */
    public void set(int index, Object value) throws java.sql.SQLException {
        if (index < 1) {
            throw new java.sql.SQLException(
                    "parameter indexes start at 1, got " + index, "07009");
        }
        if (index > values.length) {
            values = Arrays.copyOf(values, Math.max(index, values.length * 2));
        }
        if (!sendable(value)) {
            throw new java.sql.SQLException(
                    "seclume does not know how to send a " + value.getClass().getName()
                    + " - convert it yourself, or ask for the type", "HY004");
        }
        if (value instanceof BigDecimal decimal) {
            space.seclume.internal.jdbc.TextNumber.writable(decimal);
        }
        space.seclume.internal.jdbc.JdbcDates.sendable(value);
        values[index - 1] = value;
        count = Math.max(count, index);
    }

    /**
     * A batch's row as it was added: its values were accepted one by one then, by
     * {@link #set}. Read from here and never written to.
     */
    public void take(Object[] row) {
        values = row;
        count = row.length;
    }

    /**
     * Whether {@link #encode} has a form for it. Asked when the value is bound: refused
     * only while the message is being written, it left half of one in the send buffer.
     */
    private static boolean sendable(Object value) {
        return switch (value) {
            case null -> true;
            case CharSequence _, Number _, Boolean _, Character _, byte[] _, UUID _ -> true;
            case Timestamp _, Date _, Time _, LocalDateTime _, LocalDate _, LocalTime _ -> true;
            case OffsetDateTime _ -> true;
            case space.seclume.internal.jdbc.NativeValue _ -> true;
            default -> false;
        };
    }

    /** A NULL: it goes with any type. */
    public static final int ANY = -1;
    /** Left to the server: a text, a date - what stands beside the parameter says what it is. */
    public static final int UNSAID = 0;
    private static final int BYTEA = 17;
    /** {@code text}, for a parameter with nothing beside it that would say. */
    public static final int TEXT = 25;

    /**
     * What the first {@code expected} values are to the server: the oid of the type for a
     * number, a boolean, bytes and a UUID, {@link #UNSAID} for the others, {@link #ANY} for
     * NULL. Left to the server, a number was a text wherever no column stood beside it:
     * {@code greatest(?, ?)} of 9 and 10 was 9, and {@code ? + ?} no operator at all.
     */
    public int[] types(int expected) {
        int[] types = new int[expected];
        for (int i = 0; i < expected; i++) {
            types[i] = typeOf(i < count ? values[i] : null);
        }
        return types;
    }

    /** The type one value is sent as - see {@link #types}. */
    public static int typeOf(Object value) {
        return switch (value) {
            case null -> ANY;
            case Integer _ -> 23;                                       // int4
            case Long _ -> 20;                                          // int8
            case Short _, Byte _ -> 21;                                 // int2
            case BigDecimal _, java.math.BigInteger _ -> 1700;          // numeric // seclume-allow: user payload, not a database password
            case Double _ -> 701;                                       // float8
            case Float _ -> 700;                                        // float4
            case Boolean _ -> 16;                                       // bool
            case byte[] _ -> BYTEA;
            case UUID _ -> 2950;                                        // uuid
            // As pgjdbc says them; a java.sql one is left to the server there, too.
            case LocalDate _ -> 1082;                                   // date
            case LocalTime _ -> 1083;                                   // time
            case LocalDateTime _ -> 1114;                               // timestamp
            case OffsetDateTime _ -> 1184;                              // timestamptz
            default -> UNSAID;
        };
    }

    /**
     * What a parameter is that is {@code one} in one row of a batch and {@code other} in
     * another. Two kinds of number are the kind that holds both as they are; said to be
     * nothing, they were compared as texts, and 9 was more than 10.
     */
    public static int common(int one, int other) {
        if (one == ANY || one == other) {
            return other;
        }
        if (other == ANY) {
            return one;
        }
        int wider = NUMBERS.indexOf(one) > NUMBERS.indexOf(other) ? one : other;
        if (!NUMBERS.contains(one) || !NUMBERS.contains(other)) {
            return UNSAID;
        }
        // A float holds neither every long nor every numeric. A numeric does, and is what
        // it was when it is stored as a float again.
        return wider < 700 || one >= 700 && one < 1700 && other >= 700 && other < 1700
                ? wider : 1700;
    }

    /** int2, int4, int8, float4, float8, numeric. */
    private static final java.util.List<Integer> NUMBERS = java.util.List.of(21, 23, 20, 700, 701,
            1700);

    public Object get(int index) {
        return index >= 1 && index <= count ? values[index - 1] : null;
    }

    /** The values bound natively - setSensitive's - for a server error that quotes one. */
    java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive()
            throws java.sql.SQLException {
        java.util.List<space.seclume.internal.jdbc.NativeValue> found = java.util.List.of();
        for (int i = 0; i < count; i++) {
            if (values[i] instanceof space.seclume.internal.jdbc.NativeValue nativeValue) {
                if (found.isEmpty()) {
                    found = new java.util.ArrayList<>();        // hardly any statement has one
                }
                found.add(nativeValue.readable());
            }
        }
        return found;
    }

    /** What the plan these values go to was announced with, or null where nobody said. */
    private int[] announced;

    /**
     * The types of the plan the values go to next. Bytes for a parameter that is a
     * {@code bytea} there go as they are: in text each of them is two hex digits, on the
     * network, under the encryption and to the server. For any other parameter they stay a
     * text, which is what the server makes a value of another type from.
     */
    public void announced(int[] types) {
        announced = types;
    }

    private boolean asBytes(int index) {
        return announced != null && index < announced.length && announced[index] == BYTEA
                && values[index] instanceof byte[]; // seclume-allow: user payload, not a database password
    }

    private void writeFormats(WireBuffer out) {
        for (int i = 0; i < count; i++) {
            if (asBytes(i)) {
                out.putShort((short) count);
                for (int k = 0; k < count; k++) {
                    out.putShort(asBytes(k) ? BINARY_FORMAT : TEXT_FORMAT);
                }
                return;
            }
        }
        // All parameters in the same format - one format tag is enough.
        out.putShort((short) 1);
        out.putShort(TEXT_FORMAT);
    }

    /** Writes the values into the Bind message. */
    void write(WireBuffer out) {
        writeFormats(out);
        out.putShort((short) count);
        for (int i = 0; i < count; i++) {
            Object value = values[i];
            if (value == null) {
                out.putInt(-1);
                continue;
            }
            if (value instanceof space.seclume.internal.jdbc.NativeValue nativeValue) {
                // Straight from the caller's memory into the send buffer. No
                // byte[] in between, which is the whole point - see
                // space.seclume.SensitiveParameters.
                out.putInt(nativeValue.length());
                out.putBytes(nativeValue.memory(), 0, nativeValue.length());
                continue;
            }
            if (value instanceof byte[] bytes) {
                if (asBytes(i)) {
                    out.putInt(bytes.length);
                    out.putBytes(java.lang.foreign.MemorySegment.ofArray(bytes), 0, bytes.length);
                } else {
                    putBytea(out, bytes);
                }
                continue;
            }
            byte[] text = encode(value); // seclume-allow: user payload, not a database password
            out.putInt(text.length);
            out.putBytes(java.lang.foreign.MemorySegment.ofArray(text), 0, text.length);
        }
    }

    /**
     * The text representation PostgreSQL expects for this type.
     *
     * <p>Not {@code toString()}: {@code BigDecimal.toString()} can slip into exponential
     * notation, which the server does accept as a number but rounds differently. A boolean is
     * "true" and not "t": that is what the server stores where one goes into a text.
     */
    private static byte[] encode(Object value) {
        String text = switch (value) {
            case String _, Integer _, Long _ -> value.toString();
            case BigDecimal decimal -> decimal.toPlainString();
            case Timestamp timestamp -> PostgresTime.of(timestamp);
            case Date date -> PostgresTime.of(date);
            // timetz would fill in the session's current offset. Use the same
            // instant and zone as setTime with the JVM's default calendar.
            case Time time -> PostgresTime.of(java.time.Instant.ofEpochMilli(time.getTime())
                    .atZone(java.time.ZoneId.systemDefault()).toOffsetDateTime().toOffsetTime());
            case LocalDateTime dateTime -> PostgresTime.of(dateTime);
            case OffsetDateTime dateTime -> PostgresTime.of(dateTime);
            case LocalDate date -> PostgresTime.of(date);
            case Boolean _, LocalTime _, UUID _, Number _, CharSequence _, Character _ -> value.toString();
            default -> throw new IllegalArgumentException(
                    "seclume does not know how to send a " + value.getClass().getName()
                    + " - convert it yourself, or ask for the type");
        };
        return text.getBytes(StandardCharsets.UTF_8); // seclume-allow: user payload, not a database password
    }

    /** The two hex digits of each byte as they go on the wire, the higher one first. */
    private static final short[] HEX = new short[256]; // seclume-allow: a table of hex digits, not a secret
    /** Bytes encoded at a time: a value of megabytes is not on the heap a second time. */
    private static final int CHUNK = 4096;

    static {
        byte[] digits = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII); // seclume-allow: the sixteen hex digits
        for (int i = 0; i < 256; i++) {
            HEX[i] = (short) (digits[i >> 4] << 8 | digits[i & 0xf]);
        }
    }

    /** {@code bytea} in hex format: {@code \x} and then two chars per byte. */
    private static void putBytea(WireBuffer out, byte[] bytes) {
        out.putInt(Math.addExact(2, Math.multiplyExact(2, bytes.length)));
        out.putByte((byte) '\\');
        out.putByte((byte) 'x');
        byte[] text = new byte[2 * Math.min(bytes.length, CHUNK)]; // seclume-allow: user payload, not a database password
        java.lang.foreign.MemorySegment chunk = java.lang.foreign.MemorySegment.ofArray(text);
        int filled = 0;
        for (byte b : bytes) {
            short pair = HEX[b & 0xff];
            text[filled++] = (byte) (pair >> 8);
            text[filled++] = (byte) pair;
            if (filled == text.length) {
                out.putBytes(chunk, 0, filled);
                filled = 0;
            }
        }
        out.putBytes(chunk, 0, filled);
    }
}
