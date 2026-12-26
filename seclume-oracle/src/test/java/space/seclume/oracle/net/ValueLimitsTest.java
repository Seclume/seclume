package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.lang.foreign.MemorySegment;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/** The first and the last value Oracle has, and the first one beyond. */
class ValueLimitsTest {

    /** The bytes of one bound value, its length left out. */
    private static byte[] bound(Object value) throws SQLException {
        TtcBinds binds = new TtcBinds();
        binds.set(1, value);
        try (WireBuffer out = new WireBuffer(64)) {
            binds.putValues(out);
            byte[] bytes = new byte[out.getByte(1) & 0xff];      // behind the row's own byte
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = out.getByte(2 + i);
            }
            return bytes;
        }
    }

    private static String refused(Object value) {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> bound(value), String.valueOf(value));
        assertTrue(refused.getCause() instanceof SQLException, "the session says it as one");
        return refused.getMessage();
    }

    private static String number(String value) {
        try (WireBuffer out = new WireBuffer(64)) {
            OracleNumber.encodeText(out, value);
            return OracleNumber.toText(out.segment(), 1, out.getByte(0) & 0xff);
        }
    }

    @Test
    void aNumberFromTheSmallestToTheLargest() {
        String largest = "99" + "0".repeat(124);
        String smallest = "0." + "0".repeat(129) + "1";
        for (String value : new String[] {largest, "-" + largest, smallest, "-" + smallest}) {
            assertEquals(0, new java.math.BigDecimal(value).compareTo(
                    new java.math.BigDecimal(number(value))), value);
        }
        assertTrue(assertThrows(IllegalArgumentException.class, () -> number("1" + "0".repeat(126)))
                .getMessage().contains("larger"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> number("0." + "0".repeat(130) + "1")).getMessage().contains("closer to zero"));
    }

    /** java.time's year 0 is 1 BC, which Oracle writes as -1; it has no year 0. */
    @Test
    void aDateFromTheFirstYearToTheLast() throws Exception {
        for (int[] year : new int[][] {{9999, 199, 199}, {1, 100, 101}, {0, 100, 99},
            {-43, 100, 56}, {-4711, 53, 88}}) {
            byte[] bytes = bound(LocalDate.of(year[0], 3, 15).atStartOfDay());
            assertArrayEquals(new byte[] {(byte) year[1], (byte) year[2], 3, 15},
                    java.util.Arrays.copyOf(bytes, 4), "the year " + year[0]);
            assertEquals(LocalDateTime.of(year[0], 3, 15, 0, 0),
                    OracleDate.localDateTime(MemorySegment.ofArray(bytes), 0, bytes.length));
        }
        for (int year : new int[] {10_000, -4712, 50_000}) {
            assertTrue(refused(LocalDate.of(year, 1, 1).atStartOfDay())
                    .endsWith("the year " + year));
        }
    }

    @Test
    void aMomentIsJudgedByItsYearInUtc() throws Exception {
        byte[] last = bound(OffsetDateTime.parse("+10000-01-01T00:30:00+02:00"));
        assertArrayEquals(new byte[] {(byte) 199, (byte) 199, 12, 31},
                java.util.Arrays.copyOf(last, 4));
        refused(OffsetDateTime.parse("9999-12-31T23:30:00-02:00"));
        refused(OffsetDateTime.MAX);
        refused(OffsetDateTime.MIN);
    }

    @Test
    void theYearBeforeTheFirstIsNoMinusZero() throws SQLException {
        byte[] oneBc = {100, 99, 3, 15, 1, 1, 1};
        assertEquals("0000-03-15 00:00:00",
                OracleDate.toText(MemorySegment.ofArray(oneBc), 0, 7));
        // And a year Oracle should not have stays what it says.
        byte[] none = {100, 100, 3, 15, 1, 1, 1};
        assertEquals(LocalDateTime.of(0, 3, 15, 0, 0),
                OracleDate.localDateTime(MemorySegment.ofArray(none), 0, 7));
    }

    /** An output value goes as far as the answer does, and no byte further. */
    @Test
    void anOutputEndsWithTheAnswer() {
        try (WireBuffer in = new WireBuffer(16)) {
            int size = (int) in.segment().byteSize();
            for (int i = 0; i < size; i++) {
                in.putByte((byte) i);
            }
            ByteArrayOutputStream value = new ByteArrayOutputStream();
            assertEquals(size, TtcResult.copyReturned(in, 6, size - 6, value));
            assertEquals(size - 6, value.size());
            assertEquals(6, TtcResult.copyReturned(in, 6, 0, value), "a NULL has no bytes");
            for (int length : new int[] {size - 5, size + 7, -1}) {
                assertTrue(assertThrows(WireBuffer.Truncated.class,
                        () -> TtcResult.copyReturned(in, 6, length, value)).getMessage()
                        .contains("an answer that has fewer left"), "a length of " + length);
            }
        }
    }
}
