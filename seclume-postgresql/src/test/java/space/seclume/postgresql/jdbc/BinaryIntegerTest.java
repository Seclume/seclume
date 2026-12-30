package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.postgresql.PgSession;
import space.seclume.postgresql.Row;

/**
 * Binary numbers of every width a server can send, honest or not: four and eight bytes are
 * read in one or two accesses, the others byte by byte, and all of them say the same.
 */
class BinaryIntegerTest {

    private static final int INT8 = 20;
    private static final int FLOAT4 = 700;
    private static final int FLOAT8 = 701;

    /** A result of one row and one binary column, with other bytes on both sides of it. */
    private static PgResultSet row(int oid, long value, int width) throws Exception {
        WireBuffer wire = new WireBuffer(64);
        wire.putInt(0x5a5a5a5a);
        int at = wire.position();
        for (int i = width - 1; i >= 0; i--) {
            wire.putByte((byte) (i < 8 ? value >> (8 * i) : 0));
        }
        wire.putInt(0x5a5a5a5a);
        return row(oid, wire, at, width, wire.position());
    }

    private static PgResultSet row(int oid, WireBuffer wire, int at, int width, int end)
            throws Exception {
        List<PgSession.Field> fields = List.of(new PgSession.Field("n", 0, (short) 0, oid,
                (short) width, -1, (short) 1));
        Constructor<Row> make = Row.class.getDeclaredConstructor(WireBuffer.class, List.class,
                int[].class, int[].class);
        make.setAccessible(true);
        ResultBlock block = new ResultBlock(fields);
        block.append(make.newInstance(wire, fields, new int[] {at}, new int[] {width}));
        // As the channel hands a buffer over: what was read ends at the limit.
        wire.position(0);
        wire.limit(end);
        block.adopt(empty -> wire);
        PgResultSet result = new PgResultSet(block, null, true);
        assertTrue(result.next());
        return result;
    }

    @Test
    void everyWidthKeepsItsValueAndSign() throws Exception {
        long[] values = {0, 1, -1, 127, -128, 255, 32767, -32768, 65535, 0x7fffffffL, -0x80000000L,
                0x80000000L, 0xffffffffL, 0x1_0000_0000L, 0x7fffffff_80000000L,
                0x80000000_7fffffffL, Long.MAX_VALUE, Long.MIN_VALUE, 0x0123456789abcdefL};
        for (int width = 1; width <= 8; width++) {
            for (long value : values) {
                int unused = 64 - 8 * width;
                long expected = value << unused >> unused;
                try (PgResultSet result = row(INT8, value, width)) {
                    assertEquals(expected, result.getLong(1), value + " in " + width + " bytes");
                    assertEquals(Long.toString(expected), result.getString(1));
                }
            }
        }
    }

    @Test
    void floatsKeepEveryBit() throws Exception {
        for (double value : new double[] {0.0, -0.0, 1.5, -1e300, Double.MIN_VALUE,
                Double.NEGATIVE_INFINITY, Double.NaN}) {
            try (PgResultSet result = row(FLOAT8, Double.doubleToRawLongBits(value), 8)) {
                assertEquals(value, result.getDouble(1));
            }
            try (PgResultSet result = row(FLOAT4, Float.floatToRawIntBits((float) value), 4)) {
                assertEquals((float) value, result.getFloat(1));
            }
        }
    }

    @Test
    void aWidthNoIntegerHasIsRefused() throws Exception {
        for (int width : new int[] {0, 9, 16}) {
            try (PgResultSet result = row(INT8, 1, width)) {
                assertEquals("22018", assertThrows(SQLException.class,
                        () -> result.getLong(1)).getSQLState(), width + " bytes");
            }
        }
    }

    /** What lies in the buffer behind the bytes received is an earlier answer's, not this one's. */
    @Test
    void nothingBehindTheBytesReceivedIsRead() throws Exception {
        for (int width : new int[] {4, 8}) {
            for (int missing = 1; missing <= width; missing++) {
                WireBuffer wire = new WireBuffer(64);
                wire.putZeroes(32);
                try (PgResultSet result = row(INT8, wire, 8, width, 8 + width - missing)) {
                    assertThrows(WireBuffer.Truncated.class, () -> result.getLong(1),
                            width + " bytes, " + missing + " of them missing");
                }
            }
        }
    }
}
