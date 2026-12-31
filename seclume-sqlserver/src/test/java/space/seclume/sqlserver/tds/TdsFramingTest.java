package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.SplittableRandom;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * How a value is framed is looked up once per result, numbers are read at
 * their width and not a byte at a time, and a decimal is written from its
 * digits as they are. The same cells, values and bytes as before - and the
 * same refusal where the bytes end early.
 */
class TdsFramingTest {

    private static TdsColumn column(int type, boolean plp) {
        return new TdsColumn("c", type, 40, 18, 2, true, plp, null, null);
    }

    /** One value of every type there is a framing for, NULL where it has one. */
    @Test
    void everyTypeIsFramedAsItsKindSays() throws IOException {
        for (int type = 0; type < 256; type++) {
            int fixed = TdsTypes.fixedLength(type);
            Tokens one = new Tokens();
            int at;
            int length = 3;
            boolean hasNull = true;
            Tokens none = new Tokens();
            if (fixed >= 0) {
                length = fixed;
                at = 0;
                hasNull = false;
            } else if (type == TdsTypes.SQLVARIANT) {
                one.i32(3);
                none.i32(0);
                at = 4;
            } else if (TdsTypes.hasFourByteLength(type)) {
                one.u8(2).raw(1, 2, 0, 0, 0, 0, 0, 0, 0, 0).i32(3);
                none.u8(0);
                at = 15;
            } else if (TdsTypes.hasTwoByteLength(type)) {
                one.u16(3);
                none.u16(0xffff);
                at = 2;
            } else {
                one.u8(3);
                none.u8(0);
                at = 1;
            }
            for (int i = 0; i < length; i++) {
                one.u8(i + 7);
            }
            List<TdsColumn> columns = List.of(column(type, false), column(TdsTypes.INT1, false));
            byte[] bytes = one.u8(0x55).bytes();
            try (WireBuffer in = buffer(bytes)) {
                TdsRow row = new TdsRow(in, columns);
                assertEquals(bytes.length, row.read(0, false), "type " + type);
                assertEquals(at, row.cellAt(0), "type " + type);
                assertEquals(length, row.cellLength(0), "type " + type);
                assertEquals(0x55, row.number(1), "type " + type);
            }
            if (hasNull) {
                try (WireBuffer in = buffer(none.u8(0x55).bytes())) {
                    TdsRow row = new TdsRow(in, columns);
                    row.read(0, false);
                    assertTrue(row.isNull(0), "type " + type);
                    assertEquals(0x55, row.number(1), "type " + type);
                }
            }
            try (WireBuffer in = buffer(new Tokens().i64(2).i32(2).raw(9, 9).i32(0).u8(0x55)
                    .bytes())) {
                TdsRow row = new TdsRow(in, List.of(column(type, true), columns.get(1)));
                row.read(0, false);
                assertEquals(fixed >= 0 ? fixed : 2, row.cellLength(0), "chunked, type " + type);
            }
        }
    }

    @Test
    void numbersAtTheirLimits() {
        long[] values = {0, 1, -1, 0x80, 0x7fffffffL, 0x80000000L, 0xffffffffL, Long.MAX_VALUE,
            Long.MIN_VALUE, 0x0102030405060708L};
        for (long value : values) {
            try (WireBuffer in = buffer(new Tokens().u8(0xee).i64(value).u8(0xee).bytes())) {
                assertEquals(value, TdsValues.asLong(in, TdsTypes.INT8, 1, 8, 0));
                assertEquals((int) value, TdsValues.asLong(in, TdsTypes.INT4, 1, 4, 0));
                assertEquals((short) value, TdsValues.asLong(in, TdsTypes.INT2, 1, 2, 0));
                assertEquals(Double.doubleToRawLongBits(Double.longBitsToDouble(value)),
                        Double.doubleToRawLongBits(
                                TdsValues.asDouble(in, TdsTypes.FLT8, 1, 8, 0)));
            }
        }
        // 23:59:59.9999999, the most a time of five bytes holds, in ticks.
        try (WireBuffer in = buffer(new Tokens().raw(0xff, 0xbf, 0x69, 0x2a, 0xc9).bytes())) {
            assertEquals("23:59:59.9999999", TdsValues.asText(in, TdsTypes.TIMEN, 0, 5, 7));
        }
    }

    /** What an earlier message left behind the valid bytes is not read into a value. */
    @Test
    void aNumberCutShortIsRefused() {
        try (WireBuffer in = buffer(new Tokens().i64(-1).i64(-1).bytes())) {
            for (int length : new int[] {1, 2, 4, 8}) {
                in.position(0);
                in.limit(length - 1);
                assertThrows(WireBuffer.Truncated.class,
                        () -> TdsValues.asLong(in, TdsTypes.INTN, 0, length, 0), "" + length);
                assertThrows(WireBuffer.Truncated.class,
                        () -> TdsValues.asLong(in, TdsTypes.INTN, -1, length, 0), "" + length);
            }
            for (int length = 4; length <= 9; length++) {
                int size = length;
                in.limit(length - 1);
                assertThrows(WireBuffer.Truncated.class, () -> TdsValues.asBigDecimal(in,
                        TdsTypes.DECIMALN, 0, size, 2), "decimal " + length);
            }
            for (int length = 3; length <= 5; length++) {
                int size = length;
                in.limit(length - 1);
                assertThrows(WireBuffer.Truncated.class, () -> TdsValues.asText(in,
                        TdsTypes.TIMEN, 0, size, 7), "time " + length);
            }
        }
    }

    @Test
    void wideTextReadsAsTheDecoderReadsIt() {
        TdsValues.Scratch scratch = new TdsValues.Scratch();
        for (String text : new String[] {"", "a", "Grüße", "\u0000", "a\u0000b", "\u00ff",
                "\u0100", "\u00ff\u0100", "\u0100\u00ff", "aaaa\u20ac", "東京 🙂", "\ufeffx",
                "x".repeat(500), "x".repeat(500) + "\u0101", "z"}) {
            check(text.getBytes(StandardCharsets.UTF_16LE), scratch);
        }
        check(new byte[] {0x00, (byte) 0xd8}, scratch);              // half a pair
        check(new byte[] {'a', 0, 0x00, (byte) 0xdc, 'b', 0}, scratch);
        check(new byte[] {'a', 0, 'b'}, scratch);                    // half a character
    }

    private static void check(byte[] bytes, TdsValues.Scratch scratch) {
        String expected = new String(bytes, 0, bytes.length / 2 * 2, StandardCharsets.UTF_16LE);
        try (WireBuffer in = buffer(bytes)) {
            for (TdsValues.Scratch with : new TdsValues.Scratch[] {scratch, null}) {
                assertEquals(expected, TdsValues.asText(in, TdsTypes.NVARCHAR, 0, bytes.length, 0,
                        StandardCharsets.ISO_8859_1, with));
            }
        }
    }

    /** A decimal on the wire: its own scale, its sign, sixteen bytes of magnitude. */
    @Test
    void aDecimalIsWrittenAsItsDigitsSay() throws Exception {
        for (String text : new String[] {"0", "0.00", "-0.01", "1", "-1", "12.50", "1E+3",
                "-1E+17", "999999999999999999", "-999999999999999999", "9.99999999999999999",
                "0.999999999999999999", "0.000000000000000001", "1000000000000000000",
                "9223372036854775807", "-9223372036854775808", "0.0000000000000000001",
                "12345678901234567890123456789012345678", "0.1234567890123456789", "1E-38",
                "-1E-38", "0E-38", "0.99999999999999999999999999999999999999",
                "-0.12345678901234567890123456789012345678"}) {
            decimal(new BigDecimal(text));
        }
        // Every length at every scale: the largest number of each.
        for (int digits = 1; digits <= 38; digits++) {
            for (int scale = 0; scale <= 38; scale++) {
                BigDecimal most = new BigDecimal("9".repeat(digits)).scaleByPowerOfTen(-scale);
                decimal(most);
                decimal(most.negate());
            }
        }
        for (String text : new String[] {"1E-39", "9".repeat(39), "0." + "9".repeat(39),
                "1E+38"}) {
            TdsParameters parameters = new TdsParameters();
            try (WireBuffer out = new WireBuffer(64)) {
                java.sql.SQLException refused = org.junit.jupiter.api.Assertions.assertThrows(
                        java.sql.SQLException.class, () -> {
                            parameters.set(1, new BigDecimal(text));
                            parameters.writeAll(out);
                        }, text);
                assertEquals("22003", refused.getSQLState());
            }
        }
        SplittableRandom random = new SplittableRandom(30);
        for (int i = 0; i < 20_000; i++) {
            decimal(BigDecimal.valueOf(random.nextLong() >> random.nextInt(64),
                    random.nextInt(0, 39)));
        }
    }

    private static void decimal(BigDecimal value) throws Exception {
        TdsParameters parameters = new TdsParameters();
        parameters.set(1, value);
        try (WireBuffer out = new WireBuffer(64)) {
            parameters.writeAll(out);
            int scale = Math.max(value.scale(), 0);
            Tokens expected = new Tokens().raw(0, 0, TdsTypes.DECIMALN, 17, 38, scale, 17,
                    value.signum() < 0 ? 0 : 1);
            byte[] magnitude = value.setScale(scale, RoundingMode.UNNECESSARY).unscaledValue()
                    .abs().toByteArray();
            for (int i = 0; i < 16; i++) {
                expected.u8(i < magnitude.length ? magnitude[magnitude.length - 1 - i] : 0);
            }
            byte[] written = new byte[out.position()];
            out.copyOut(0, written, written.length);
            assertArrayEquals(expected.bytes(), written, value.toString());
        }
        String declared = parameters.types()[0];
        assertTrue(declared.matches("decimal\\(38,\\d+\\)"), declared);
        assertTrue(Integer.parseInt(declared.substring(11, declared.length() - 1))
                >= Math.max(value.scale(), 0), declared + " for " + value);
    }

    private static WireBuffer buffer(byte[] bytes) {
        WireBuffer in = new WireBuffer(Math.max(bytes.length, 1));
        in.putBytes(MemorySegment.ofArray(bytes));
        in.limit(bytes.length);
        in.position(0);
        return in;
    }
}
