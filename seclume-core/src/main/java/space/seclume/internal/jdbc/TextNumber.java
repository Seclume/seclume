package space.seclume.internal.jdbc;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;

import space.seclume.internal.WireBuffer;

/**
 * An integer out of a run of digits, eight bytes per memory access.
 *
 * <p>PostgreSQL and MySQL send a number in their text protocols as the
 * characters of that number, so every value a result carries has to be parsed.
 * The obvious loop reads one byte, checks it, multiplies and goes on - and on a
 * {@link java.lang.foreign.MemorySegment} that is the expensive shape, because
 * a checked access costs the same for one byte as for eight and the cost is per
 * <b>access</b>. Three hundred thousand values, measured by
 * {@code space.seclume.bench.DecodeProbe}:
 *
 * <pre>
 * byte[], a digit at a time              0.69 ms
 * MemorySegment, a digit at a time       2.42 ms
 * MemorySegment, eight bytes per access  0.73 ms
 * </pre>
 *
 * <p>So the segment is not the problem and the heap is not the answer - the
 * same probe measures a segment over a heap array at 4.12 ms, which is worse
 * than either. The number of accesses is the problem, and this is where that is
 * fixed for every driver that speaks a text protocol.
 *
 * <p>The bounds check is why the wide read sits inside a loop rather than in
 * front of it: near the end of the buffer there may not be eight bytes left to
 * read even though the value itself ends well before that. Those last digits
 * are taken one at a time, which is correct and rare.
 */
public final class TextNumber {

    private TextNumber() {
    }

    /** PostgreSQL's numeric, the widest there is: 131072 digits before the point and 16383 behind. */
    static final int MOST_DIGITS = 131_072 + 16_383;

    /**
     * {@code value}, or a refusal if it would be written with more digits than any database
     * takes. Asked before a decimal is written out or given another scale: ten characters of
     * a user's input, {@code 1e99999999}, are a hundred million digits then - minutes of a
     * processor, or an {@code OutOfMemoryError}.
     */
    public static BigDecimal writable(BigDecimal value) throws java.sql.SQLDataException {
        long behind = Math.max(value.scale(), 0);
        // A zero is written without the zeroes before its point.
        long before = value.signum() == 0 ? 1 : Math.max((long) value.precision() - value.scale(), 1);
        if (before + behind > MOST_DIGITS) {
            throw new java.sql.SQLDataException("a number of " + (before + behind) + " digits is "
                    + "more than a database takes", "22003");
        }
        return value;
    }

    /**
     * The whole part of a binary float. Java's own cast has no refusal: 1e300 was
     * {@code Long.MAX_VALUE}, and what is no number 0.
     */
    public static long whole(double value) {
        // Long.MAX_VALUE itself rounds up to 2^63 as a double.
        if (!(value >= -0x1p63 && value < 0x1p63)) {
            throw new NumberOutOfRange("out of range for a long");
        }
        return (long) value;
    }

    /** Truncate towards zero, then check the range before narrowing to a long. */
    static long whole(BigDecimal value) {
        // Avoid expanding a large exponent just to discard the fraction or reject it.
        long digits = (long) value.precision() - value.scale();
        if (value.signum() == 0) {
            return 0;
        }
        if (digits <= 0) { // mutation-equivalent: at 0 digits, setScale below gives 0 as well
            return 0;                             // below one in size: no whole part
        }
        if (digits <= 19) {
            try {
                return value.setScale(0, java.math.RoundingMode.DOWN).longValueExact();
            } catch (ArithmeticException tooLarge) {
                // A nineteen-digit integer can still exceed either limit.
            }
        }
        throw new NumberOutOfRange("out of range for a long");
    }

    /**
     * The decimal integer written at {@code offset}, with an optional leading
     * minus.
     *
     * <p>An empty cell is zero, as the digit-at-a-time loop this replaces also
     * answered. Anything that is not a digit raises
     * {@link NumberFormatException} - the callers turn that into the message
     * and the SQL state their own layer owes, which is why this does not throw
     * {@code SQLException} itself.
     */
    public static long decimal(WireBuffer buffer, int offset, int length) {
        boolean negative = false;
        int i = 0;
        if (length > 0 && buffer.getByte(offset) == '-') {
            negative = true;
            i = 1;
        }
        int capacity = buffer.capacity();
        // Accumulated as a negative number, which reaches Long.MIN_VALUE, and
        // checked at every digit: 18446744073709551621 used to come back as 5.
        long value = 0;
        while (i < length) {
            if (offset + i + 8 <= capacity) {
                long eight = buffer.getLongLe(offset + i);
                int take = Math.min(8, length - i);
                for (int b = 0; b < take; b++) {
                    value = accumulate(value, digit((int) ((eight >>> (b * 8)) & 0xff)));
                }
                i += take;
            } else {
                value = accumulate(value, digit(buffer.getByte(offset + i) & 0xff));
                i++;
            }
        }
        if (negative) {
            return value;
        }
        if (value == Long.MIN_VALUE) {
            throw new NumberOutOfRange("out of range for a long");
        }
        return -value;
    }

    private static long accumulate(long negativeSoFar, int digit) {
        if (negativeSoFar < (Long.MIN_VALUE + digit) / 10) {
            throw new NumberOutOfRange("out of range for a long");
        }
        return negativeSoFar * 10 - digit;
    }



    /**
     * Powers of ten a {@code double} holds exactly - 10^0 to 10^22.
     *
     * <p>The bound is not a guess: 10^23 is the first power of ten that is not
     * representable, and dividing by an inexact power would round twice.
     */
    private static final double[] EXACT_POWERS = new double[23];

    static {
        double power = 1;
        for (int i = 0; i < EXACT_POWERS.length; i++) {
            EXACT_POWERS[i] = power;
            power *= 10;
        }
    }

    /** Below 2^53, so the digits of such a number survive in a double unchanged. */
    private static final int EXACT_DIGITS = 15;

    /**
     * The {@code double} written at {@code offset} as text.
     *
     * <p>The plain shapes - digits, an optional minus, an optional decimal
     * point - are computed from the digits directly: the mantissa as a
     * {@code long}, then <b>one</b> division by a power of ten the double holds
     * exactly. That is correctly rounded because it rounds once, which is the
     * same argument every C library's {@code strtod} fast path rests on, and it
     * is why the two bounds above are what they are rather than round numbers.
     *
     * <p>Everything else - an exponent, {@code NaN}, {@code Infinity}, more
     * than fifteen digits, a second decimal point - falls back to
     * {@link Double#parseDouble}, which is the JDK's correctly rounded parser
     * and which needs the {@code String} this exists to avoid. That path
     * allocates exactly what the old code allocated for every value.
     *
     * <p>Measured over a hundred thousand money-shaped values
     * ({@code space.seclume.bench.NumberProbe}): 5.11 ms through a
     * {@code String}, <b>1.00 ms</b> this way.
     * @throws NumberFormatException if the text is not a floating-point number
     */
    public static double decimalDouble(WireBuffer buffer, int offset, int length)
            throws NumberFormatException {
        long mantissa = 0;
        int digits = 0;
        int fraction = -1;
        boolean negative = false;
        int i = 0;
        if (length > 0 && buffer.getByte(offset) == '-') {
            negative = true;
            i = 1;
        }
        boolean exact = i < length;
        for (; i < length && exact; i++) {
            int character = buffer.getByte(offset + i) & 0xff;
            if (character == '.') {
                exact = fraction < 0;
                fraction = 0;
                continue;
            }
            int digit = character - '0';
            if (digit < 0 || digit > 9 || digits >= EXACT_DIGITS) {
                exact = false;
                break;
            }
            mantissa = mantissa * 10 + digit;
            digits++;
            if (fraction >= 0) {
                fraction++;
            }
        }
        // digits == 0 covers "", "-", "." and ".e3": shapes the fast path would
        // answer with zero and Double.parseDouble refuses. It has to keep
        // refusing them.
        if (!exact || digits == 0 || fraction >= EXACT_POWERS.length) {
            return Double.parseDouble(text(buffer, offset, length).trim());
        }
        // The sign goes on the double, not on the long: -0L is 0L, and a
        // driver that turns "-0.0" into 0.0 has quietly dropped a sign the JDK
        // keeps. The test caught exactly that.
        double value = mantissa;
        if (negative) {
            value = -value;
        }
        return fraction <= 0 ? value : value / EXACT_POWERS[fraction];
    }

    /**
     * The {@code BigDecimal} written at {@code offset} as text, read out of
     * {@code scratch} rather than out of a fresh {@code String}.
     *
     * <p>{@code BigDecimal} can be built from a {@code char[]} directly, so the
     * JDK's own parser does the work and the only thing saved is the object -
     * which is the thing worth saving, because it is one per value. The caller
     * owns the array and keeps it across rows; it must be at least
     * {@code length} long.
     *
     * <p>Measured over a hundred thousand money-shaped values: 3.57 ms through
     * a {@code String}, <b>2.16 ms</b> this way.
     */
    public static BigDecimal bigDecimal(WireBuffer buffer, int offset, int length,
                                        char[] scratch) { // seclume-allow: a column value on its way to a BigDecimal, never a secret
        int start = 0;
        int end = length;
        // trim(), which the String path did, and which a value padded by a
        // server still needs.
        while (start < end && (buffer.getByte(offset + start) & 0xff) <= ' ') {
            start++;
        }
        while (end > start && (buffer.getByte(offset + end - 1) & 0xff) <= ' ') {
            end--;
        }
        BigDecimal small = smallDecimal(buffer, offset + start, end - start);
        if (small != null) {
            return small;
        }
        for (int i = start; i < end; i++) {
            scratch[i - start] = (char) (buffer.getByte(offset + i) & 0xff);
        }
        return new BigDecimal(scratch, 0, end - start);
    }

    /** The most digits whose unscaled value always fits a long. */
    private static final int LONG_DIGITS = 18;

    /**
     * A plain decimal of at most eighteen digits - an optional sign, digits,
     * at most one point - as {@code BigDecimal.valueOf(unscaled, scale)}, or
     * {@code null} for anything else, which the JDK's parser then reads.
     *
     * <p>{@code new BigDecimal("12.50")} is the unscaled value 1250 at scale 2,
     * and so is {@code BigDecimal.valueOf(1250, 2)}: the same value, the same
     * scale, the same {@code equals}. Leading zeros, {@code ".5"}, {@code "5."}
     * and {@code "-0.00"} mean what they mean to the parser; an exponent, a
     * second point, a lone sign or point and more digits go to it.
     */
    static BigDecimal smallDecimal(WireBuffer buffer, int offset, int length) {
        int i = 0;
        boolean negative = false;
        if (length > 0) {
            int first = buffer.getByte(offset) & 0xff;
            if (first == '-' || first == '+') {
                negative = first == '-';
                i = 1;
            }
        }
        long unscaled = 0;
        int digits = 0;
        int point = -1;
        for (; i < length; i++) {
            int character = buffer.getByte(offset + i) & 0xff;
            if (character == '.') {
                if (point >= 0) {
                    return null;
                }
                point = i;
                continue;
            }
            int digit = character - '0';
            if (digit < 0 || digit > 9 || ++digits > LONG_DIGITS) {
                return null;
            }
            unscaled = unscaled * 10 + digit;
        }
        if (digits == 0) {
            return null;
        }
        int scale = point < 0 ? 0 : length - 1 - point;
        return BigDecimal.valueOf(negative ? -unscaled : unscaled, scale);
    }

    /** The bytes as a {@code String} - only on the paths that cannot avoid it. */
    private static String text(WireBuffer buffer, int offset, int length) {
        byte[] bytes = new byte[length]; // seclume-allow: user payload on its way to a number, not a secret
        for (int i = 0; i < length; i++) {
            bytes[i] = buffer.getByte(offset + i);
        }
        return new String(bytes, StandardCharsets.UTF_8); // seclume-allow: user payload, not a secret
    }

    private static int digit(int character) {
        int digit = character - '0';
        if (digit < 0 || digit > 9) {
            throw new NumberFormatException("not a digit in a number in text format");
        }
        return digit;
    }
}
