package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Random;
import java.util.SplittableRandom;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * getDouble on a NUMBER from its base-100 digits, not through the text: the
 * same double as {@code Double.parseDouble(toText(...))} for every value and
 * every malformed one, without the 218 bytes the text cost.
 */
class OracleNumberDoubleTest {

    /** The NUMBER the server would send for {@code decimal}, as a segment of its own. */
    private static MemorySegment number(String decimal) {
        try (WireBuffer out = new WireBuffer(64)) {
            OracleNumber.encodeText(out, decimal);
            int length = out.getByte(0) & 0xff;
            byte[] bytes = new byte[length];
            for (int i = 0; i < length; i++) {
                bytes[i] = out.getByte(1 + i);
            }
            return MemorySegment.ofArray(bytes);
        }
    }

    private static void same(MemorySegment value) {
        int length = (int) value.byteSize();
        String text = OracleNumber.toText(value, 0, length);
        assertEquals(Double.doubleToRawLongBits(Double.parseDouble(text)),
                Double.doubleToRawLongBits(OracleNumber.toDouble(value, 0, length)), text);
    }

    @Test
    void everyNumberIsTheDoubleItsTextIs() {
        SplittableRandom random = new SplittableRandom(20261202);
        for (int i = 0; i < 200_000; i++) {
            int digits = 1 + random.nextInt(38);
            BigInteger unscaled = new BigInteger(digits * 4, new Random(random.nextLong()))
                    .mod(BigInteger.TEN.pow(digits));
            if (unscaled.signum() == 0) {
                continue;
            }
            if (random.nextBoolean()) {
                unscaled = unscaled.negate();
            }
            BigDecimal value = new BigDecimal(unscaled, random.nextInt(-20, digits + 20));
            MemorySegment encoded = number(value.toPlainString());
            same(encoded);
            assertEquals(Double.parseDouble(value.toPlainString()),
                    OracleNumber.toDouble(encoded, 0, (int) encoded.byteSize()),
                    value.toPlainString());
        }
        for (String text : new String[] {"0", "1", "-1", "1.5", "-1.5", "0.25", "0.0001",
                "9007199254740991", "9007199254740992", "9007199254740993",
                "90071992547409.91", "1e22", "1e23", "1e-22", "1e-23", "123456789012345678901234",
                "-0.000000000000000000000000000001"}) {
            same(number(new BigDecimal(text).toPlainString()));
        }
    }

    @Test
    void malformedDigitsGoTheWayTheyAlwaysWent() {
        for (byte[] bytes : new byte[][] {
                {(byte) 193, 0}, {(byte) 193, (byte) 200}, {(byte) 193, 1, 2},
                {62, (byte) 102}, {62, (byte) 150, (byte) 102}, {(byte) 193},
                // A digit of 100 - one past the last - either way round.
                {(byte) 193, (byte) 101}, {(byte) 193, 5, (byte) 101}, {62, 1, (byte) 102},
                {62, 90, 1, (byte) 102}}) {
            MemorySegment value = MemorySegment.ofArray(bytes);
            String text;
            try {
                text = OracleNumber.toText(value, 0, bytes.length);
            } catch (RuntimeException refused) {
                assertThrows(refused.getClass(), () -> OracleNumber.toDouble(value, 0,
                        bytes.length));
                continue;
            }
            double expected;
            try {
                expected = Double.parseDouble(text);
            } catch (NumberFormatException refused) {
                assertThrows(NumberFormatException.class, () -> OracleNumber.toDouble(value, 0,
                        bytes.length), text);
                continue;
            }
            assertEquals(Double.doubleToRawLongBits(expected), Double.doubleToRawLongBits(
                    OracleNumber.toDouble(value, 0, bytes.length)), text);
        }
    }

    @Test
    void aNumberBecomesADoubleWithoutText() throws Exception {
        Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
        Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                .getMethod("getCurrentThreadAllocatedBytes");
        MemorySegment value = number("1234.5");
        int length = (int) value.byteSize();
        double sum = 0;
        for (int i = 0; i < 20_000; i++) {
            sum += OracleNumber.toDouble(value, 0, length);
        }
        long before = (long) allocatedSoFar.invoke(threads);
        for (int i = 0; i < 10_000; i++) {
            sum += OracleNumber.toDouble(value, 0, length);
        }
        long allocated = (long) allocatedSoFar.invoke(threads) - before;
        assertTrue(sum > 0);
        assertTrue(allocated < 10_000, allocated + " bytes for 10 000 values");
    }
}
