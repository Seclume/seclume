package space.seclume.mysql;

import java.lang.foreign.MemorySegment;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.Arrays;
import java.util.UUID;

import space.seclume.internal.WireBuffer;
import space.seclume.mysql.wire.MyPackets;

/**
 * The parameters of a prepared statement.
 *
 * <p>{@code COM_STMT_EXECUTE} writes them in three parts: first a bitmask for
 * the NULL values, then two bytes of type tag per parameter, then the values
 * themselves.
 *
 * <p>Numbers go out as numbers - eight bytes for a {@code long} instead of up
 * to twenty digits - everything else as a string with the length in front. That
 * is not a makeshift: MySQL converts a string into the type of the column, and
 * for {@code decimal} or {@code datetime} the text form is the more precise
 * choice, because it introduces no rounding through an intermediate format.
 *
 * <p>No value is built into the SQL text. Parameters go over the wire as
 * parameters - SQL injection is not a danger warded off here, it does not exist
 * at all.
 */
public final class MyParameters {

    private Object[] values;
    private int count;

    public MyParameters(int expected) {
        this.values = new Object[Math.max(expected, 8)];
    }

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
     * <p>A {@link java.sql.SQLException} and not an
     * {@code IllegalArgumentException} for the index: this is reached straight
     * from {@code setInt(0, ...)}, which is a caller's off-by-one, and the
     * caller's {@code catch} is written against the JDBC signature. Oracle and
     * SQL Server already refused it this way; these two did not.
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
     * Whether {@link #encode} has a form for it. Asked when the value is bound: refused
     * only while the message is being written, it left half of one in the send buffer.
     */
    private static boolean sendable(Object value) {
        return switch (value) {
            case null -> true;
            case CharSequence _, Number _, Boolean _, Character _, byte[] _, UUID _ -> true;
            case Timestamp _, Date _, Time _, LocalDateTime _, LocalDate _, LocalTime _ -> true;
            case java.time.OffsetDateTime _ -> true;
            case java.time.Instant _ -> true;
            case space.seclume.internal.jdbc.NativeValue _ -> true;
            default -> false;
        };
    }

    public Object get(int index) {
        return index >= 1 && index <= count ? values[index - 1] : null;
    }

    /** The values bound natively - setSensitive's - for a server error that quotes one. */
    java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive()
            throws java.sql.SQLException {
        // Asked at every execute, and nearly always nothing: a list only for the first one.
        java.util.List<space.seclume.internal.jdbc.NativeValue> found = null;
        for (int i = 0; i < count; i++) {
            if (values[i] instanceof space.seclume.internal.jdbc.NativeValue nativeValue) {
                if (found == null) {
                    found = new java.util.ArrayList<>();
                }
                found.add(nativeValue.readable());
            }
        }
        return found == null ? java.util.List.of() : found;
    }

    /**
     * Whether {@code statement} can take these values as they are. The server decides what a
     * parameter is by the values it has seen, and only ever upwards: once a number was sent, a
     * text is turned into one - {@code "007"} found the rows of 7, and was stored as 7 - and
     * once a double was, a long is. Such a plan is not used for them; a new one is.
     */
    boolean fits(MySession.Prepared statement) {
        byte[] sent = statement.sent();
        for (int i = 0; i < sent.length; i++) {
            int kind = kindOf(value(i));
            if (sent[i] > kind && kind != UNSEEN && (kind == TEXT || sent[i] == DOUBLE)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether {@code statement} takes these values and is afterwards what it was: one that has
     * been sent texts only goes on taking texts.
     */
    boolean leaves(MySession.Prepared statement) {
        byte[] sent = statement.sent();
        for (int i = 0; i < sent.length; i++) {
            if (kindOf(value(i)) > sent[i]) {
                return false;
            }
        }
        return fits(statement);
    }

    /** What a parameter has been to the server, in the order in which it is never taken back. */
    private static final byte UNSEEN = 0;
    private static final byte TEXT = 1;
    private static final byte INTEGER = 2;
    private static final byte DECIMAL = 3;
    private static final byte DOUBLE = 4;

    private static byte kindOf(Object value) {
        return switch (typeOf(value)) {
            case MyTypes.NULL -> UNSEEN;
            case MyTypes.LONGLONG -> INTEGER;
            case MyTypes.NEWDECIMAL -> DECIMAL;
            case MyTypes.DOUBLE -> DOUBLE;
            default -> TEXT;
        };
    }

    /** Writes bitmask, types and values into the execute packet of {@code statement}. */
    void write(WireBuffer out, MySession.Prepared statement) {
        int expected = statement.parameterCount();
        if (expected == 0) {
            return;
        }
        byte[] sent = statement.sent();
        for (int i = 0; i < expected; i++) {
            sent[i] = (byte) Math.max(sent[i], kindOf(value(i)));
        }
        int bitmapLength = (expected + 7) / 8;
        int bitmapAt = out.position();
        out.putZeroes(bitmapLength);
        for (int i = 0; i < expected; i++) {
            if (value(i) == null) {
                int at = bitmapAt + i / 8;
                out.putByteAt(at, (byte) (out.getByte(at) | (1 << (i % 8))));
            }
        }
        // 1 = "the types are in this packet". Without that byte the server
        // expects the types from an earlier execution.
        out.putByte((byte) 1);
        for (int i = 0; i < expected; i++) {
            Object value = value(i);
            out.putShortLe((short) typeOf(value));
        }
        for (int i = 0; i < expected; i++) {
            Object value = value(i);
            if (value != null) {
                writeValue(out, value);
            }
        }
    }

    private Object value(int index) {
        return index < count ? values[index] : null;
    }

    /** The type tag; the upper byte carries the unsigned bit. */
    private static int typeOf(Object value) {
        if (value == null) {
            return MyTypes.NULL;
        }
        if (value instanceof Long || value instanceof Integer || value instanceof Short
                || value instanceof Byte) {
            return MyTypes.LONGLONG;
        }
        if (value instanceof Double || value instanceof Float) {
            return MyTypes.DOUBLE;
        }
        if (value instanceof Boolean) {
            // As a number, not as the text "1": a bit(1) column takes the
            // text as one character, which is eight bits, and the server
            // answers "Data too long for column". Hibernate maps a boolean
            // to bit(1) on MySQL, so this is the ordinary case and not an
            // exotic one.
            return MyTypes.LONGLONG;
        }
        if (value instanceof byte[] || value instanceof UUID) {
            return MyTypes.BLOB;
        }
        if (value instanceof BigDecimal decimal && exact(decimal)
                || value instanceof java.math.BigInteger integer // seclume-allow: a statement parameter, user payload
                        && exact(new BigDecimal(integer))) {
            // As a text it was compared as one: MySQL turns both sides into a double then, and
            // two decimals that differ in the seventeenth digit were the same.
            return MyTypes.NEWDECIMAL;
        }
        return MyTypes.VAR_STRING;
    }

    /**
     * Whether MySQL's own decimal holds it: 65 digits, 30 of them behind the point. It cuts
     * what is larger to 65 nines without an error, even on the way to a double or a text. As
     * a text such a number arrives whole, or is refused where it does not fit.
     */
    private static boolean exact(BigDecimal value) {
        int behind = Math.max(value.scale(), 0);
        return behind <= 30
                && Math.max((long) value.precision() - value.scale(), 0) + behind <= 65;
    }

    private static void writeValue(WireBuffer out, Object value) {
        if (value instanceof Long || value instanceof Integer || value instanceof Short
                || value instanceof Byte) {
            out.putLongLe(((Number) value).longValue());
            return;
        }
        if (value instanceof Double || value instanceof Float) {
            out.putLongLe(Double.doubleToLongBits(((Number) value).doubleValue()));
            return;
        }
        if (value instanceof Boolean flag) {
            out.putLongLe(flag ? 1 : 0);
            return;
        }
        if (value instanceof space.seclume.internal.jdbc.NativeValue nativeValue) {
            // Straight from the caller's memory into the send buffer, with no
            // byte[] in between - see space.seclume.SensitiveParameters. The
            // type tag is VAR_STRING, so the bytes are the value's text.
            MyPackets.writeLengthEncoded(out, nativeValue.length());
            out.putBytes(nativeValue.memory(), 0, nativeValue.length());
            return;
        }
        if (value instanceof byte[] bytes) {
            MyPackets.writeLengthEncoded(out, bytes.length);
            out.putBytes(MemorySegment.ofArray(bytes), 0, bytes.length);
            return;
        }
        if (value instanceof UUID id) {
            // Sixteen bytes, most significant first - what Hibernate's
            // binary(16) column holds. As the thirty-six characters of its
            // text form it would not fit, and the server says so with "Data
            // too long" rather than storing something wrong.
            MyPackets.writeLengthEncoded(out, 16);
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.putByte((byte) (id.getMostSignificantBits() >>> shift));
            }
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.putByte((byte) (id.getLeastSignificantBits() >>> shift));
            }
            return;
        }
        byte[] text = encode(value).getBytes(StandardCharsets.UTF_8); // seclume-allow: user payload, not a database password
        MyPackets.writeLengthEncoded(out, text.length);
        out.putBytes(MemorySegment.ofArray(text), 0, text.length);
    }

    /**
     * The text form MySQL expects for this type.
     *
     * <p>Not {@code toString()}: {@code Boolean.toString()} yields "true",
     * MySQL wants 1 or 0; {@code BigDecimal.toString()} can slip into
     * exponential notation, which the server rounds differently; and a
     * {@code LocalDateTime} carries a 'T' in the middle that MySQL can make
     * nothing of.
     */
    private static String encode(Object value) {
        if (value instanceof Boolean flag) {
            return flag ? "1" : "0";
        }
        if (value instanceof BigDecimal decimal) {
            return decimal.toPlainString();
        }
        if (value instanceof Timestamp timestamp) {
            return space.seclume.internal.jdbc.JdbcDates.fields(timestamp).toString().replace('T', ' ');
        }
        if (value instanceof Date date) {
            return space.seclume.internal.jdbc.JdbcDates.day(date).toString();
        }
        if (value instanceof Time time) {
            return time.toLocalTime().toString();
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime.toString().replace('T', ' ');
        }
        if (value instanceof LocalDate date) {
            return date.toString();
        }
        if (value instanceof LocalTime time) {
            return time.toString();
        }
        if (value instanceof java.time.OffsetDateTime stamp) {
            // A prepared statement has turned it into the connection's
            // zone already (MyPreparedStatement#inZone); what arrives here
            // otherwise is written as its own fields.
            return stamp.toLocalDateTime().toString().replace('T', ' ');
        }
        if (value instanceof java.time.Instant instant) {
            return java.time.LocalDateTime.ofInstant(instant, java.time.ZoneOffset.UTC)
                    .toString().replace('T', ' ');
        }
        if (value instanceof Number || value instanceof CharSequence
                || value instanceof Character) {
            return value.toString();
        }
        throw new IllegalArgumentException(
                "seclume does not know how to send a " + value.getClass().getName()
                + " - convert it yourself, or ask for the type");
    }
}
