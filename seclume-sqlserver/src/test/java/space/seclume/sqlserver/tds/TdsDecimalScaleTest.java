package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.SplittableRandom;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * A decimal's bytes are its digits without the point; the column's scale says
 * where the point goes. getDouble, getFloat, getLong and getBoolean read the
 * value with a scale of 0: a decimal(10,1) holding 1.5 came back as 15.0 -
 * and 3.25 bound into a decimal(10,2) as 325.0 - where getBigDecimal and
 * getString were right. Found against SQL Server 2022 on 02.12.2026.
 */
class TdsDecimalScaleTest {

    /** A DECIMALN value as TDS sends it: the sign byte, then the magnitude little-endian. */
    private static WireBuffer decimal(BigDecimal value) {
        BigInteger magnitude = value.unscaledValue().abs();
        byte[] big = magnitude.toByteArray();
        int bytes = magnitude.bitLength() <= 32 ? 4 : magnitude.bitLength() <= 64 ? 8
                : magnitude.bitLength() <= 96 ? 12 : 16;
        WireBuffer in = new WireBuffer(32);
        in.putByte((byte) (value.signum() < 0 ? 0 : 1));
        for (int i = 0; i < bytes; i++) {
            int from = big.length - 1 - i;
            in.putByte(from >= 0 ? big[from] : 0);
        }
        return in;
    }

    private static double asDouble(BigDecimal value) {
        try (WireBuffer in = decimal(value)) {
            return TdsValues.asDouble(in, TdsTypes.DECIMALN, 0, in.position(), value.scale());
        }
    }

    @Test
    void theScaleIsWhereThePointGoes() {
        assertEquals(1.5, asDouble(new BigDecimal("1.5")));
        assertEquals(-12.345, asDouble(new BigDecimal("-12.345")));
        assertEquals(3.25, asDouble(new BigDecimal("3.25")));
        assertEquals(7.0, asDouble(new BigDecimal("7")));
        assertEquals(1.2345678901234568E21, asDouble(new BigDecimal("1234567890123456789012.5")));
        try (WireBuffer in = decimal(new BigDecimal("7.0"))) {
            assertEquals(7, TdsValues.asLong(in, TdsTypes.DECIMALN, 0, in.position(), 1));
        }
        try (WireBuffer in = decimal(new BigDecimal("1.5"))) {
            assertThrows(NumberFormatException.class,
                    () -> TdsValues.asLong(in, TdsTypes.DECIMALN, 0, in.position(), 1),
                    "1.5 is no long - and not 15");
        }
        try (WireBuffer in = decimal(new BigDecimal("0.0"))) {
            assertFalse(TdsValues.asBoolean(in, TdsTypes.DECIMALN, 0, in.position(), 1));
        }
        try (WireBuffer in = decimal(new BigDecimal("1.0"))) {
            assertTrue(TdsValues.asBoolean(in, TdsTypes.DECIMALN, 0, in.position(), 1));
        }
    }

    @Test
    void everyDecimalIsTheDoubleItsTextIs() {
        SplittableRandom random = new SplittableRandom(20261202);
        for (int i = 0; i < 200_000; i++) {
            int digits = 1 + random.nextInt(38);
            BigInteger unscaled = new BigInteger(digits * 4, new java.util.Random(random.nextLong()))
                    .mod(BigInteger.TEN.pow(digits));
            if (random.nextBoolean()) {
                unscaled = unscaled.negate();
            }
            BigDecimal value = new BigDecimal(unscaled, random.nextInt(digits + 1));
            double expected = Double.parseDouble(value.toPlainString());
            assertEquals(Double.doubleToRawLongBits(expected),
                    Double.doubleToRawLongBits(asDouble(value)), value.toPlainString());
        }
        // The edges of the direct way: 2^53 - 1 and 2^53, scale 22 and 23.
        for (String text : new String[] {"9007199254740991", "9007199254740992",
                "9007199254740993", "0.9007199254740991", "1e-22", "1e-23", "-0.0", "0",
                "9223372036854775807", "18446744073709551615.5"}) {
            BigDecimal value = new BigDecimal(text);
            if (value.scale() < 0) {
                value = value.setScale(0);
            }
            assertEquals(Double.doubleToRawLongBits(Double.parseDouble(value.toPlainString())),
                    Double.doubleToRawLongBits(asDouble(value)), text);
        }
    }

    /** A zero with the sign byte of a negative number: the same double as its text. */
    @Test
    void aNegativeZeroIsWhatItsTextSays() {
        for (int bytes : new int[] {4, 8, 12}) {
            try (WireBuffer in = new WireBuffer(32)) {
                in.putByte((byte) 0);
                for (int i = 0; i < bytes; i++) {
                    in.putByte((byte) 0);
                }
                String text = TdsValues.asText(in, TdsTypes.DECIMALN, 0, in.position(), 2);
                assertEquals(Double.doubleToRawLongBits(Double.parseDouble(text)),
                        Double.doubleToRawLongBits(TdsValues.asDouble(in, TdsTypes.DECIMALN, 0,
                                in.position(), 2)), text);
            }
        }
    }

    @Test
    void aDecimalBecomesADoubleWithoutText() throws Exception {
        Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
        Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                .getMethod("getCurrentThreadAllocatedBytes");
        try (WireBuffer in = decimal(new BigDecimal("1234.50"))) {
            int length = in.position();
            double sum = 0;
            for (int i = 0; i < 20_000; i++) {
                sum += TdsValues.asDouble(in, TdsTypes.DECIMALN, 0, length, 2);
            }
            long before = (long) allocatedSoFar.invoke(threads);
            for (int i = 0; i < 10_000; i++) {
                sum += TdsValues.asDouble(in, TdsTypes.DECIMALN, 0, length, 2);
            }
            long allocated = (long) allocatedSoFar.invoke(threads) - before;
            assertTrue(sum > 0);
            assertTrue(allocated < 10_000, allocated + " bytes for 10 000 values");
        }
    }
}
