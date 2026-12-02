package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.mysql.BinaryValues;
import space.seclume.mysql.MyRow;
import space.seclume.mysql.MySession;
import space.seclume.mysql.MyTypes;
import space.seclume.mysql.ValueCells;

/**
 * A DECIMAL arrives as text in the binary protocol as well, and getDouble on
 * one went through a String and a trim: 128 bytes a row of a prepared select,
 * where the text protocol already read the digits in place. The same answer
 * as {@code Double.parseDouble(text.trim())} for every shape, without the
 * String for the plain ones.
 */
class BinaryDecimalDoubleTest {

    private static final List<MySession.Field> ONE_DECIMAL = List.of(
            new MySession.Field("s", "t", "c", "c", 63, 0, MyTypes.NEWDECIMAL, 0, 2));

    /** One binary row holding {@code text}, both as the row and as the block a result set reads. */
    private static ValueCells[] cells(String text) throws Exception {
        byte[] digits = text.getBytes(StandardCharsets.US_ASCII);
        WireBuffer buffer = new WireBuffer(64);
        buffer.putByte((byte) 0);                       // the binary row's header
        buffer.putByte((byte) 0);                       // the NULL bitmap: nothing is NULL
        buffer.putByte((byte) digits.length);
        buffer.putBytes(MemorySegment.ofArray(digits));
        Constructor<MyRow> make = MyRow.class.getDeclaredConstructor(WireBuffer.class,
                List.class, boolean.class);
        make.setAccessible(true);
        MyRow row = make.newInstance(buffer, ONE_DECIMAL, true);
        Method start = MyRow.class.getDeclaredMethod("start", int.class, int.class);
        start.setAccessible(true);
        start.invoke(row, 0, buffer.position());
        MyResultBlock block = new MyResultBlock(ONE_DECIMAL, true, false);
        block.append(row);
        block.select(0);
        return new ValueCells[] {row, block};
    }

    @Test
    void everyShapeReadsAsParseDoubleReadsIt() throws Exception {
        for (String text : new String[] {"1.50", "-1.50", "0", "-0.00", "123456789.123456",
                "99999999999999999999.99", "1e3", " 7.25", "7.25 ", ".5", "5.", "-.5",
                "0.000000000000000001", "12345678901234567890123456789012345.5"}) {
            double expected = Double.parseDouble(text.trim());
            for (ValueCells cells : cells(text)) {
                assertEquals(Double.doubleToRawLongBits(expected),
                        Double.doubleToRawLongBits(BinaryValues.toDouble(cells, 0)),
                        text + " through " + cells.getClass().getSimpleName());
            }
        }
    }

    @Test
    void whatParseDoubleRefusesIsStillRefused() throws Exception {
        for (String text : new String[] {"", "-", ".", "1.2.3", "abc"}) {
            for (ValueCells cells : cells(text)) {
                assertThrows(NumberFormatException.class, () -> BinaryValues.toDouble(cells, 0),
                        "'" + text + "' through " + cells.getClass().getSimpleName());
            }
        }
    }

    @Test
    void aPlainDecimalAllocatesNothing() throws Exception {
        // By reflection: the module does not read jdk.management, nor should it for a test.
        Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
        Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                .getMethod("getCurrentThreadAllocatedBytes");
        for (ValueCells cells : cells("1234.50")) {
            double sum = 0;
            for (int i = 0; i < 20_000; i++) {          // warm, so the JIT has settled
                sum += BinaryValues.toDouble(cells, 0);
            }
            long before = (long) allocatedSoFar.invoke(threads);
            for (int i = 0; i < 10_000; i++) {
                sum += BinaryValues.toDouble(cells, 0);
            }
            long allocated = (long) allocatedSoFar.invoke(threads) - before;
            assertTrue(sum > 0);
            // A String per value was over a megabyte here; a few hundred bytes
            // of measuring noise are not a value's worth.
            assertTrue(allocated < 10_000, cells.getClass().getSimpleName() + " allocated "
                    + allocated + " bytes for 10 000 values");
        }
    }
}
