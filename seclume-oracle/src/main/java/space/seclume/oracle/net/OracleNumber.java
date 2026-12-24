package space.seclume.oracle.net;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import space.seclume.internal.WireBuffer;

/**
 * Oracle's {@code NUMBER} on the wire.
 *
 * <p>Oracle does not send numbers as integers or as floating point but in a
 * format of its own: one exponent byte, then digits to <b>base 100</b>. The
 * format is order-preserving - two numbers compare correctly by comparing
 * their bytes - which is why the index works and why it looks as odd as it
 * does.
 *
 * <p>The rules:
 *
 * <ul>
 *   <li>A single {@code 0x80} is the zero.</li>
 *   <li><b>Positive:</b> the exponent is {@code b0 - 193}, and every following
 *       byte is its base-100 digit <b>plus one</b>. So {@code c1 2b} is
 *       exponent 0 and the digit 42 - the number 42.</li>
 *   <li><b>Negative:</b> everything is complemented. The exponent is
 *       {@code 62 - b0}, a digit is {@code 101 - bi}, and a terminating
 *       {@code 0x66} may follow which is not a digit. Without that
 *       complement the byte order would sort negative numbers the wrong way
 *       round.</li>
 * </ul>
 *
 * <p>The digit plus one exists so that no digit byte is zero - otherwise a
 * value could contain a zero byte, and the format is used in places where
 * that would end a field.
 *
 * <p>Decoding produces a {@code long} where the number is an integer, and
 * decimal text otherwise. Deliberately no {@code BigDecimal} on the way: the
 * caller who wants one builds it from the text, and the caller who calls
 * {@code getLong} never allocates anything at all.
 */
public final class OracleNumber {

    /** The largest number of mantissa bytes Oracle keeps. */
    private static final int MAX_DIGITS = 20;

    /**
     * Writes a whole number the way Oracle wants it, with its length in front.
     *
     * <p>The rules of the format read backwards: group the decimal digits in
     * twos from the decimal point, drop the groups that are zero at either
     * end, and what is left is the mantissa. The exponent counts the groups
     * before the point.
     */
    public static void encode(WireBuffer out, long value) {
        if (value == 0) {
            out.putByte((byte) 1);
            out.putByte((byte) ZERO);
            return;
        }
        if (value == Long.MIN_VALUE) {
            // One value has no positive counterpart; the text path handles it
            // without a detour through an unsigned type.
            encodeText(out, "-9223372036854775808");
            return;
        }
        boolean positive = value > 0;
        long rest = positive ? value : -value;
        int[] groups = new int[MAX_DIGITS];
        int count = 0;
        while (rest > 0) {
            groups[count++] = (int) (rest % BASE);
            rest /= BASE;
        }
        // The groups came out least significant first; the wire wants them the
        // other way round, and the trailing zero groups are not sent at all.
        int[] mantissa = new int[count];
        for (int i = 0; i < count; i++) {
            mantissa[i] = groups[count - 1 - i];
        }
        int length = count;
        while (length > 1 && mantissa[length - 1] == 0) {
            length--;
        }
        write(out, positive, count - 1, mantissa, length);
    }

    /**
     * A decimal given as its unscaled digits and scale - {@code 12.50} as
     * 1250 and 2 - without going through text.
     *
     * <p>A BigDecimal bound as a parameter went through toPlainString and back
     * into digits, a String and a builder per value; in a batch of five
     * thousand rows that was the largest single cost on the client. Base 100
     * wants the point between two groups, so an odd scale takes one more
     * digit; what does not fit a long then goes the text way.
     */
    public static void encodeScaled(WireBuffer out, long unscaled, int scale) {
        if (unscaled == 0) {
            out.putByte((byte) 1);
            out.putByte((byte) ZERO);
            return;
        }
        long value = unscaled;
        int even = scale;
        if (even % 2 != 0) {
            if (Math.abs(value) > Long.MAX_VALUE / 10) {
                encodeText(out, java.math.BigDecimal.valueOf(unscaled, scale).toPlainString());
                return;
            }
            value *= 10;
            even++;
        }
        if (even < 0 || value == Long.MIN_VALUE) {
            encodeText(out, java.math.BigDecimal.valueOf(unscaled, scale).toPlainString());
            return;
        }
        boolean positive = value > 0;
        long rest = positive ? value : -value;
        int[] groups = new int[MAX_DIGITS]; // seclume-allow: digits of a bind value, never a secret
        int count = 0;
        while (rest > 0) {
            groups[count++] = (int) (rest % BASE);
            rest /= BASE;
        }
        int[] mantissa = new int[count]; // seclume-allow: digits of a bind value, never a secret
        for (int i = 0; i < count; i++) {
            mantissa[i] = groups[count - 1 - i];
        }
        int length = count;
        while (length > 1 && mantissa[length - 1] == 0) {
            length--;
        }
        write(out, positive, count - 1 - even / 2, mantissa, length);
    }

    /**
     * The same for a number that does not fit into a {@code long} - a decimal
     * with a point, or one with too many digits.
     *
     * @param decimal plain decimal notation, no exponent
     */
    public static void encodeText(WireBuffer out, String decimal) {
        String text = decimal.trim();
        boolean positive = !text.startsWith("-");
        if (text.startsWith("-") || text.startsWith("+")) {
            text = text.substring(1);
        }
        int point = text.indexOf('.');
        String whole = point < 0 ? text : text.substring(0, point);
        String fraction = point < 0 ? "" : text.substring(point + 1);

        // Pad both sides until the point sits between two groups.
        StringBuilder digits = new StringBuilder();
        if (whole.length() % 2 != 0) {
            digits.append('0');
        }
        digits.append(whole).append(fraction);
        if (fraction.length() % 2 != 0) {
            digits.append('0');
        }
        int wholeGroups = (whole.length() + 1) / 2;

        int total = digits.length() / 2;
        int[] all = new int[total];
        for (int i = 0; i < total; i++) {
            all[i] = (digits.charAt(i * 2) - '0') * 10 + (digits.charAt(i * 2 + 1) - '0');
        }
        int first = 0;
        while (first < total && all[first] == 0) {
            first++;                                   // a leading zero group only moves the point
        }
        if (first == total) {
            out.putByte((byte) 1);
            out.putByte((byte) ZERO);
            return;
        }
        int last = total;
        while (last > first + 1 && all[last - 1] == 0) {
            last--;
        }
        int length = Math.min(last - first, MAX_DIGITS);
        int[] mantissa = new int[length];
        System.arraycopy(all, first, mantissa, 0, length);
        write(out, positive, wholeGroups - first - 1, mantissa, length);
    }

    /**
     * The common tail: exponent byte, then the digits - complemented when the
     * number is negative, and closed by a terminator that is not a digit.
     */
    private static void write(WireBuffer out, boolean positive, int exponent,
                              int[] mantissa, int length) {
        if (exponent > MAX_EXPONENT || exponent < MIN_EXPONENT) {
            // The exponent is seven bits: past them it ran over into the sign, and 1E126
            // was stored as -9.9E125 without a word.
            throw outOfRange(exponent > 0 // mutation-equivalent: (> to >=) an exponent of 0 is in range and does not come here
                    ? "a NUMBER holds values up to 9.99E125, and this one is larger"
                    : "a NUMBER holds values down to 1E-130, and this one is closer to zero");
        }
        boolean terminated = !positive && length < MAX_DIGITS;
        out.putByte((byte) (1 + length + (terminated ? 1 : 0)));
        out.putByte((byte) (positive ? POSITIVE_BIAS + exponent : NEGATIVE_BIAS - exponent));
        for (int i = 0; i < length; i++) {
            out.putByte((byte) (positive ? mantissa[i] + 1 : BASE + 1 - mantissa[i]));
        }
        if (terminated) {
            out.putByte((byte) NEGATIVE_TERMINATOR);
        }
    }

    /** A floating-point value; Oracle's NUMBER has no NaN and no infinity. */
    public static void encodeDouble(WireBuffer out, double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            throw outOfRange("a NUMBER cannot hold " + value);
        }
        encodeText(out, java.math.BigDecimal.valueOf(value).toPlainString());
    }

    /** As the session expects a value that cannot be written - see OracleSession.unsent. */
    private static IllegalArgumentException outOfRange(String what) {
        return new IllegalArgumentException(what, new java.sql.SQLDataException(what, "22003"));
    }

    /** The largest power of a hundred the exponent byte has room for. */
    private static final int MAX_EXPONENT = 62;
    /** And the smallest. */
    private static final int MIN_EXPONENT = -65;
    /** The single byte that is the zero. */
    private static final int ZERO = 0x80;
    /** The exponent offset for positive numbers. */
    private static final int POSITIVE_BIAS = 193;
    /** For negative numbers the exponent is this minus the byte. */
    private static final int NEGATIVE_BIAS = 62;
    /** The byte that closes a negative number; it is not a digit. */
    private static final int NEGATIVE_TERMINATOR = 0x66;
    /** Digits count to base 100. */
    private static final int BASE = 100;

    private OracleNumber() {
    }

    /** Whether the value is the zero - a single byte. */
    public static boolean isZero(MemorySegment in, long at, int length) {
        return length == 0 || (length == 1 && byteAt(in, at) == ZERO);
    }

    /**
     * The value as an integer.
     *
     * <p>Digits after the decimal point are cut off, as
     * {@code ResultSet.getLong} prescribes. An exponent so large that the
     * value does not fit into a {@code long} is an error rather than a
     * silently wrong number.
     */
    public static long toLong(MemorySegment in, long at, int length) {
        if (isZero(in, at, length)) {
            return 0;
        }
        boolean positive = (byteAt(in, at) & 0x80) != 0;
        int exponent = exponentOf(in, at);
        // Accumulated as a negative number, which reaches Long.MIN_VALUE, and
        // checked at every digit: ten base-100 digits wrapped round silently -
        // 18446744073709551621 came back as 5 - and a check on the positive
        // side refused Long.MIN_VALUE, which fits.
        long negative = 0;
        int used = 0;
        for (int i = 1; i < length && used <= exponent; i++) {
            int b = byteAt(in, at + i);
            if (!positive && b == NEGATIVE_TERMINATOR) {
                break;
            }
            int digit = digitOf(b, positive);
            if (negative < (Long.MIN_VALUE + digit) / BASE) {
                throw new ArithmeticException("the number does not fit into a long");
            }
            negative = negative * BASE - digit;
            used++;
        }
        // Trailing zero digits are not sent: 100 is one digit with an exponent
        // of one, so the missing places have to be multiplied back in.
        for (int i = used; i <= exponent; i++) {
            if (negative < Long.MIN_VALUE / BASE) {
                throw new ArithmeticException("the number does not fit into a long");
            }
            negative *= BASE;
        }
        if (!positive) {
            return negative;
        }
        if (negative == Long.MIN_VALUE) {
            throw new ArithmeticException("the number does not fit into a long");
        }
        return -negative;
    }

    /**
     * The value as decimal text, without rounding.
     *
     * <p>Text and not {@code double}: a {@code NUMBER(38)} has more digits
     * than a {@code double} has, and turning it into one loses them without
     * saying so.
     */
    public static String toText(MemorySegment in, long at, int length) {
        if (isZero(in, at, length)) {
            return "0";
        }
        boolean positive = (byteAt(in, at) & 0x80) != 0;
        int exponent = exponentOf(in, at);

        StringBuilder digits = new StringBuilder(); // seclume-allow: a numeric payload value, not a secret
        int first = -1;
        for (int i = 1; i < length; i++) {
            int b = byteAt(in, at + i);
            if (!positive && b == NEGATIVE_TERMINATOR) {
                break;
            }
            int digit = digitOf(b, positive);
            if (first < 0) {
                // The leading digit carries the magnitude and is written as it
                // is; every one after it is a pair and gets padded.
                first = digit;
                digits.append(digit);
            } else {
                if (digit < 10) {
                    digits.append('0');
                }
                digits.append(digit);
            }
        }

        // The point sits after exponent+1 base-100 digits, that is after twice
        // as many decimal ones - minus the padding the leading digit did not
        // get.
        int integerDigits = (exponent + 1) * 2 - (first < 10 ? 1 : 0);
        String text = withPoint(digits.toString(), integerDigits);
        return positive ? text : "-" + text;
    }

    /**
     * The value as a floating-point number - for {@code getDouble}.
     * @throws NumberFormatException if the decoded text is not a number;
     *         JDBC getters translate this to a SQL exception
     */
    public static double toDouble(MemorySegment in, long at, int length)
            throws NumberFormatException {
        if (isZero(in, at, length)) {
            return 0.0;
        }
        // The digits as one integer and a power of ten: where the integer is
        // below 2^53 and the power at most 10^22, both are exact doubles and
        // one multiplication or division rounds once - the double the text
        // would parse to, without the StringBuilder, the two Strings and the
        // parse that cost 218 bytes a value. Anything else, a malformed digit
        // among it, goes the way it always went.
        boolean positive = (byteAt(in, at) & 0x80) != 0; // mutation-equivalent: a negative number taken for positive meets its terminator, or holds more digits than the direct way, and goes the text way to the same double
        long mantissa = 0;
        int count = 0;
        for (int i = 1; i < length; i++) {
            int b = byteAt(in, at + i);
            if (!positive && b == NEGATIVE_TERMINATOR) { // mutation-equivalent: not stopped there, the terminator is no digit and the number goes the text way to the same double
                break;
            }
            int digit = digitOf(b, positive);
            if (digit < 0 || digit >= BASE || (count == 0 && digit == 0) // mutation-equivalent: a zero digit, a leading one or a mantissa at the limit sent the text way comes to the same double
                    || mantissa >= FAST_MANTISSA_LIMIT) {
                return Double.parseDouble(toText(in, at, length));
            }
            mantissa = mantissa * BASE + digit;
            count++;
        }
        int power = 2 * (exponentOf(in, at) + 1 - count);
        if (count == 0 || mantissa >= 1L << 53 || power < -22 || power > 22) { // mutation-equivalent: the mantissa stays below 2^53 by FAST_MANTISSA_LIMIT, and a power of 22 or -22 sent the text way comes to the same double
            return Double.parseDouble(toText(in, at, length));
        }
        double value = power >= 0 ? mantissa * EXACT_POWERS[power] // mutation-equivalent: at a power of 0 both ways multiply or divide by 1
                : mantissa / EXACT_POWERS[-power];
        return positive ? value : -value;
    }

    /** Past this, one more base-100 digit could leave the exactly representable range. */
    private static final long FAST_MANTISSA_LIMIT = (1L << 53) / BASE;

    /** The powers of ten a double holds exactly: 10^0 to 10^22. */
    private static final double[] EXACT_POWERS = {1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7,
        1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22};

    /** The exponent: biased for positive numbers, complemented for negative. */
    private static int exponentOf(MemorySegment in, long at) {
        int first = byteAt(in, at);
        return (first & 0x80) != 0 ? first - POSITIVE_BIAS : NEGATIVE_BIAS - first;
    }

    /** One base-100 digit; negative numbers store it complemented. */
    private static int digitOf(int b, boolean positive) {
        return positive ? b - 1 : BASE + 1 - b;
    }

    /** Puts the decimal point in, padding with zeroes on either side. */
    private static String withPoint(String digits, int integerDigits) {
        StringBuilder text = new StringBuilder(); // seclume-allow: a numeric payload value, not a secret
        if (integerDigits <= 0) {
            text.append("0.");
            text.append("0".repeat(-integerDigits));
            text.append(digits);
        } else if (integerDigits >= digits.length()) {
            text.append(digits);
            text.append("0".repeat(integerDigits - digits.length()));
        } else {
            text.append(digits, 0, integerDigits).append('.')
                    .append(digits, integerDigits, digits.length());
        }
        return trimZeroes(text.toString());
    }

    /** Trailing zeroes after a decimal point say nothing and go. */
    private static String trimZeroes(String text) {
        if (text.indexOf('.') < 0) {
            return text;
        }
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '0') {
            end--;
        }
        if (end > 0 && text.charAt(end - 1) == '.') {
            end--;
        }
        return text.substring(0, end);
    }

    private static int byteAt(MemorySegment in, long at) {
        return in.get(ValueLayout.JAVA_BYTE, at) & 0xff;
    }
}
