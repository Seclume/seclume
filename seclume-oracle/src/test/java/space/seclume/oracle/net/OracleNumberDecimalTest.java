package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigDecimal;
import java.util.HexFormat;
import java.util.SplittableRandom;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * A NUMBER read as text and as a BigDecimal without the builders in between,
 * held against the way it was read before - kept here, digit for digit - for
 * every number a server sends and for bytes no server sends.
 */
class OracleNumberDecimalTest {

    @Test
    void everyNumberReadsAsItDid() {
        for (String text : new String[] {"0", "1", "-1", "10", "100", "-100", "1000000", "0.1",
                "-0.1", "0.01", "0.001", "0.0001", "10.01", "12.5", "-12.50", "99.99", "0.05",
                "1.10", "100.001", "9223372036854775807", "-9223372036854775807",
                "-9223372036854775808", "9223372036854775808", "92233720368547758.07",
                "922337203685477580.7", "9223372036854775800", "0.9223372036854775807",
                "999999999999999999", "99999999999999999999999999999999999999",
                "0.00000000000000000000000000000000000001", "1" + "0".repeat(125),
                "-1" + "0".repeat(20), "1" + "0".repeat(18), "1" + "0".repeat(19),
                "0." + "0".repeat(129) + "1"}) {
            encoded(text);
        }
        SplittableRandom random = new SplittableRandom(20261230);
        for (int i = 0; i < 20_000; i++) {
            long digits = random.nextLong() >> random.nextInt(64);
            encoded(BigDecimal.valueOf(digits, random.nextInt(-20, 40)).toPlainString());
        }
    }

    /** Times ten for an odd scale it is zero, which has no last digit to stop at. */
    @Test
    void theSmallestLongIsWrittenAtEveryScale() {
        for (int scale = -3; scale <= 40; scale++) {
            int places = scale;
            WireBuffer out = new WireBuffer(64);
            assertTimeoutPreemptively(java.time.Duration.ofSeconds(10),
                    () -> OracleNumber.encodeScaled(out, Long.MIN_VALUE, places));
            assertEquals(0, BigDecimal.valueOf(Long.MIN_VALUE, scale)
                    .compareTo(new BigDecimal(OracleNumber.toText(out.segment(), 1, out.position() - 1))));
        }
    }

    /** Whatever the bytes: the same text, the same number, or the same refusal. */
    @Test
    void anyBytesReadAsTheyDid() {
        SplittableRandom random = new SplittableRandom(1230);
        for (int i = 0; i < 100_000; i++) {
            byte[] bytes = new byte[random.nextInt(0, 23)];
            random.nextBytes(bytes);
            if (i % 2 == 0) {
                for (int k = 1; k < bytes.length; k++) {           // digits, mostly
                    bytes[k] = (byte) random.nextInt(0, 104);
                }
            }
            same(bytes);
        }
        same(new byte[] {(byte) 0xc1});                            // an exponent and no digit
        same(new byte[] {0x3e, 0x66});                             // a terminator and no digit
        same(new byte[] {(byte) 0xc1, 1, 2});                      // a leading zero digit
        same(new byte[] {(byte) 0xc0, 2, 1});                      // a trailing one
    }

    /** A value cut off by the end of the memory is refused as it was: nothing behind it is read. */
    @Test
    void aValueCutShortIsNotReadPast() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment two = arena.allocateFrom(ValueLayout.JAVA_BYTE, (byte) 0xc2, (byte) 2);
            assertThrows(IndexOutOfBoundsException.class, () -> OracleNumber.toBigDecimal(two, 0, 3));
            assertThrows(IndexOutOfBoundsException.class, () -> OracleNumber.toText(two, 0, 3));
        }
    }

    private static void encoded(String decimal) {
        try (WireBuffer out = new WireBuffer(64)) {
            OracleNumber.encodeText(out, decimal);
            byte[] bytes = new byte[out.getByte(0) & 0xff];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = out.getByte(i + 1);
            }
            same(bytes);
        }
    }

    private static void same(byte[] bytes) {
        String hex = HexFormat.of().formatHex(bytes);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment in = arena.allocate(Math.max(bytes.length, 1));
            MemorySegment.copy(bytes, 0, in, ValueLayout.JAVA_BYTE, 0, bytes.length);
            String before = before(in, bytes.length);
            assertEquals(before, OracleNumber.toText(in, 0, bytes.length), hex);
            BigDecimal number;
            try {
                number = new BigDecimal(before);
            } catch (NumberFormatException refused) {
                assertThrows(NumberFormatException.class,
                        () -> OracleNumber.toBigDecimal(in, 0, bytes.length), hex);
                return;
            }
            // equals, so the scale as well
            assertEquals(number, OracleNumber.toBigDecimal(in, 0, bytes.length), hex);
        }
    }

    /** {@code OracleNumber.toText} as it was until 0.18.0. */
    private static String before(MemorySegment in, int length) {
        if (length == 0 || length == 1 && at(in, 0) == 0x80) {
            return "0";
        }
        boolean positive = (at(in, 0) & 0x80) != 0;
        int exponent = positive ? at(in, 0) - 193 : 62 - at(in, 0);
        StringBuilder digits = new StringBuilder();
        int first = -1;
        for (int i = 1; i < length; i++) {
            int b = at(in, i);
            if (!positive && b == 0x66) {
                break;
            }
            int digit = positive ? b - 1 : 101 - b;
            if (first < 0) {
                first = digit;
                digits.append(digit);
            } else {
                if (digit < 10) {
                    digits.append('0');
                }
                digits.append(digit);
            }
        }
        int whole = (exponent + 1) * 2 - (first < 10 ? 1 : 0);
        StringBuilder text = new StringBuilder();
        if (whole <= 0) {
            text.append("0.").append("0".repeat(-whole)).append(digits);
        } else if (whole >= digits.length()) {
            text.append(digits).append("0".repeat(whole - digits.length()));
        } else {
            text.append(digits, 0, whole).append('.').append(digits, whole, digits.length());
        }
        int end = text.length();
        if (text.indexOf(".") >= 0) {
            while (end > 0 && text.charAt(end - 1) == '0') {
                end--;
            }
            if (end > 0 && text.charAt(end - 1) == '.') {
                end--;
            }
        }
        return (positive ? "" : "-") + text.substring(0, end);
    }

    private static int at(MemorySegment in, int index) {
        return in.get(ValueLayout.JAVA_BYTE, index) & 0xff;
    }
}
