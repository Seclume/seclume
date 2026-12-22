package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * How a dump's structure is read for the check after redaction: every kind
 * of GC root is structure, none of it a value; a dump that does not hold
 * together is refused rather than half read.
 */
class StructureReadingTest {

    @TempDir
    Path directory;

    private Path write(String name, byte[] bytes) throws IOException {
        return Files.write(directory.resolve(name), bytes);
    }

    @Test
    void everyKindOfRootIsStructure() throws IOException {
        TestHprof h = new TestHprof(8);
        ByteArrayOutputStream heap = h.heap;
        TestHprof.u1(heap, 0xff); h.id(heap, 1);                               // unknown root
        TestHprof.u1(heap, 0x01); h.id(heap, 2); h.id(heap, 3);                // JNI global
        TestHprof.u1(heap, 0x02); h.id(heap, 4); TestHprof.u4(heap, 1); TestHprof.u4(heap, 2);  // JNI local
        TestHprof.u1(heap, 0x04); h.id(heap, 5); TestHprof.u4(heap, 1);        // native stack
        TestHprof.u1(heap, 0x06); h.id(heap, 6); TestHprof.u4(heap, 1);        // thread block
        TestHprof.u1(heap, 0x07); h.id(heap, 7);                               // monitor used
        TestHprof.u1(heap, 0x08); h.id(heap, 8); TestHprof.u4(heap, 1); TestHprof.u4(heap, 2);  // thread object
        TestHprof.u1(heap, 0xfe); TestHprof.u4(heap, 0); h.id(heap, 9);        // heap dump info
        h.byteArray(0x10, "value".getBytes(StandardCharsets.US_ASCII), new long[1]);
        h.finish();
        h.end();
        Path dump = write("roots.hprof", h.file.toByteArray());

        List<long[]> values = new ArrayList<>();
        Attribution.structure(dump, (position, length) -> values.add(new long[] {position, length}));
        assertEquals(1, values.size(), "only the array's elements are a value");
        assertEquals(5, values.get(0)[1]);
    }

    @Test
    void aNameShorterThanItsIdIsRefused() throws IOException {
        TestHprof h = new TestHprof(8);
        h.record(0x01, new byte[4]);
        IOException e = assertThrows(IOException.class,
                () -> Attribution.structure(write("name.hprof", h.file.toByteArray())));
        assertTrue(e.getMessage().contains("shorter than its id"), e.getMessage());
    }

    @Test
    void anUnknownSubRecordIsRefused() throws IOException {
        TestHprof h = new TestHprof(8);
        TestHprof.u1(h.heap, 0x77);
        h.finish();
        IOException e = assertThrows(IOException.class,
                () -> Attribution.structure(write("unknown.hprof", h.file.toByteArray())));
        assertTrue(e.getMessage().contains("unknown heap dump sub record 0x77"), e.getMessage());
    }

    @Test
    void aSubRecordRunningPastItsRecordIsRefused() throws IOException {
        TestHprof h = new TestHprof(8);
        TestHprof.u1(h.heap, 0x01);
        h.id(h.heap, 1);                         // the second id is missing
        h.finish();
        h.byteArray(0x20, new byte[16], new long[1]);
        h.finish();
        IOException e = assertThrows(IOException.class,
                () -> Attribution.structure(write("past.hprof", h.file.toByteArray())));
        assertTrue(e.getMessage().contains("runs past its record's end"), e.getMessage());
    }

    /** The fill over a pattern in native memory is the fill over the same bytes on the heap. */
    @Test
    void aFillOverNativeMemoryIsTheFillOverTheSameBytes() {
        byte[] pattern = {(byte) 0xc3, 0x29, 'a', (byte) 0x81, 0x01, 'b'};
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inNative = arena.allocate(pattern.length);
            MemorySegment.copy(MemorySegment.ofArray(pattern), 0, inNative, 0, pattern.length);
            for (Redactor.Fill fill : Redactor.Fill.values()) {
                assertArrayEquals(fill.over(pattern), fill.over(inNative), fill.name());
            }
        }
        assertArrayEquals(new byte[] {(byte) 0xaa, 0x00, '*'},
                Redactor.Fill.VARINT_CHARS.over(new byte[] {(byte) 0x80, 0x01, 'x'}));
    }
}
