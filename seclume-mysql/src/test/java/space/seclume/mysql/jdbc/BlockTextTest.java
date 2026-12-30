package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;
import space.seclume.mysql.MyRow;
import space.seclume.mysql.MySession;
import space.seclume.mysql.MyTypes;

/**
 * Text out of a result block goes through one reused array into the String,
 * as PostgreSQL's does: a fresh array per value was a third of what a row of
 * text allocated. The reuse must not mix values up, nor read past the rows.
 */
class BlockTextTest {

    /** A text-protocol block of one row, one VARCHAR cell per value. */
    private static MyResultBlock block(String... values) throws Exception {
        List<MySession.Field> fields = new ArrayList<>();
        WireBuffer buffer = new WireBuffer(64);
        for (String value : values) {
            fields.add(new MySession.Field("s", "t", "c", "c", 45, 0, MyTypes.VAR_STRING, 0, 0));
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            if (bytes.length < 251) {
                buffer.putByte((byte) bytes.length);
            } else {
                buffer.putByte((byte) 0xfc).putUnsignedLe(bytes.length, 2);
            }
            buffer.putBytes(MemorySegment.ofArray(bytes));
        }
        Constructor<MyRow> make = MyRow.class.getDeclaredConstructor(WireBuffer.class,
                List.class, boolean.class);
        make.setAccessible(true);
        MyRow row = make.newInstance(buffer, fields, false);
        Method start = MyRow.class.getDeclaredMethod("start", int.class, int.class);
        start.setAccessible(true);
        start.invoke(row, 0, buffer.position());
        MyResultBlock block = new MyResultBlock(fields, false, false);
        block.append(row);
        block.select(0);
        return block;
    }

    @Test
    void valuesComeBackWholeWhateverCameBefore() throws Exception {
        String longer = "x".repeat(300) + "-end";
        MyResultBlock block = block("short", longer, "Grüße, 東京 🙂", "", "again");
        for (int round = 0; round < 2; round++) {
            assertEquals("short", text(block, 0));
            assertEquals(longer, text(block, 1), "past the first size of the array");
            assertEquals("Grüße, 東京 🙂", text(block, 2));
            assertEquals("", text(block, 3));
            assertEquals("again", text(block, 4), "nothing left over from the longer value");
        }
    }

    @Test
    void bytesComeBackWholeAndAreTheCallersOwn() throws Exception {
        String longer = "x".repeat(70_000) + "-end";
        MyResultBlock block = block("short", "", longer.substring(0, 60_000), "Grüße, 東京 🙂");
        assertArrayEquals("short".getBytes(StandardCharsets.UTF_8), bytes(block, 0));
        assertArrayEquals(new byte[0], bytes(block, 1));
        assertArrayEquals(longer.substring(0, 60_000).getBytes(StandardCharsets.UTF_8),
                bytes(block, 2));
        assertArrayEquals("Grüße, 東京 🙂".getBytes(StandardCharsets.UTF_8), bytes(block, 3));
        byte[] first = bytes(block, 0);
        java.util.Arrays.fill(first, (byte) 0);
        assertArrayEquals("short".getBytes(StandardCharsets.UTF_8), bytes(block, 0),
                "an array handed out is no window onto the rows");
    }

    /** What an earlier, longer result left in the memory behind the rows stays there. */
    @Test
    void noBytesPastTheRowsAreHandedOut() throws Exception {
        MyResultBlock block = block("abc");
        int at = block.offset(0);
        assertThrows(WireBuffer.Truncated.class, () -> block.bytesAt(at, 4));
        assertThrows(WireBuffer.Truncated.class, () -> block.bytesAt(at + 1, 3));
        assertThrows(WireBuffer.Truncated.class, () -> block.bytesAt(-1, 2));
        assertThrows(WireBuffer.Truncated.class, () -> block.bytesAt(at, -1));
        assertThrows(WireBuffer.Truncated.class,
                () -> block.bytesAt(Integer.MAX_VALUE, Integer.MAX_VALUE));
    }

    /** Four and eight bytes are read at once, the other widths byte by byte: one answer. */
    @Test
    void numbersOfEveryWidthAreReadLowestByteFirst() throws Exception {
        String cell = "\u0001\u007fz\u0000Zq\u0002~\u0003";
        MyResultBlock block = block("ab", cell, "\u00ff\u00ff\u00ff\u00ff");
        byte[] raw = cell.getBytes(StandardCharsets.UTF_8);
        for (int width = 0; width <= 8; width++) {
            long expected = 0;
            for (int i = 0; i < width; i++) {
                expected |= (raw[i] & 0xffL) << (8 * i);
            }
            assertEquals(expected, block.unsignedAt(block.offset(1), width), width + " bytes");
        }
        // The sign bit of either half stays where it is.
        int high = block.offset(2);
        assertEquals(0xbfc3bfc3L, block.unsignedAt(high, 4));
        assertEquals(0xbfc3bfc3_bfc3bfc3L, block.unsignedAt(high, 8));
    }

    @Test
    void noNumberIsReadPastTheRows() throws Exception {
        MyResultBlock block = block("12345678");
        int at = block.offset(0);
        for (int width : new int[] {2, 4, 8}) {
            block.unsignedAt(at + 8 - width, width);
            for (int past = 1; past <= width; past++) {
                int from = at + 8 - width + past;
                assertThrows(WireBuffer.Truncated.class, () -> block.unsignedAt(from, width),
                        width + " bytes, " + past + " past the end");
            }
        }
        assertThrows(WireBuffer.Truncated.class,
                () -> block.unsignedAt(Integer.MAX_VALUE, 8));
        assertThrows(WireBuffer.Truncated.class, () -> block.unsignedAt(-1, 4));
    }

    private static byte[] bytes(MyResultBlock block, int column) {
        return block.bytesAt(block.offset(column), block.length(column));
    }

    @Test
    void nothingPastTheRowsIsRead() throws Exception {
        MyResultBlock block = block("abc");
        int at = block.offset(0);
        assertThrows(WireBuffer.Truncated.class, () -> block.textAt(at, 4));
        assertThrows(WireBuffer.Truncated.class, () -> block.textAt(-1, 2));
        assertThrows(WireBuffer.Truncated.class, () -> block.textAt(at, -1));
    }

    @Test
    void aValueAllocatesItsStringAndNoMore() throws Exception {
        MyResultBlock block = block("text-123");
        Object threads = java.lang.management.ManagementFactory.getThreadMXBean();
        Method allocatedSoFar = Class.forName("com.sun.management.ThreadMXBean")
                .getMethod("getCurrentThreadAllocatedBytes");
        String[] kept = new String[10_000];               // so that no String can be elided
        for (int i = 0; i < 20_000; i++) {
            kept[i % kept.length] = text(block, 0);
        }
        long before = (long) allocatedSoFar.invoke(threads);
        for (int i = 0; i < kept.length; i++) {
            kept[i] = text(block, 0);
        }
        long perValue = ((long) allocatedSoFar.invoke(threads) - before) / kept.length;
        assertEquals("text-123", kept[kept.length - 1]);
        // A String of eight Latin-1 characters is 48 bytes, its array and itself;
        // a second array for the copy on the way made it 72.
        assertTrue(perValue <= 56, perValue + " bytes per value");
    }

    private static String text(MyResultBlock block, int column) {
        return block.textAt(block.offset(column), block.length(column));
    }
}
