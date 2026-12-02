package space.seclume.mysql.jdbc;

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
