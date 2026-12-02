package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Test;

/**
 * A buffer that grows lets go of the memory it grew out of. With one shared
 * arena for every segment nothing was freed before the connection closed: a
 * buffer grown to 64 MB held 127 MB of native memory, for as long as the
 * pooled connection lived. The old segment is zeroed and then released - so
 * reaching it afterwards fails rather than reading zeros.
 */
class WireBufferGrowReleaseTest {

    @Test
    void theSegmentGrownOutOfIsReleased() {
        try (WireBuffer buffer = new WireBuffer(64)) {
            buffer.putInt(0x01020304);
            MemorySegment first = buffer.segment();
            buffer.ensureCapacity(4096);
            assertThrows(IllegalStateException.class, () -> first.get(ValueLayout.JAVA_BYTE, 0),
                    "the segment the buffer grew out of was kept");
            assertEquals(0x01020304, buffer.getInt(0), "what was written did not move along");
            MemorySegment second = buffer.segment();
            buffer.ensureCapacity(1 << 20);
            assertThrows(IllegalStateException.class, () -> second.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals(0x01020304, buffer.getInt(0));
        }
    }

    @Test
    void theLastSegmentIsReleasedOnClose() {
        WireBuffer buffer = new WireBuffer(64);
        buffer.ensureCapacity(8192);
        MemorySegment grown = buffer.segment();
        buffer.close();
        assertThrows(IllegalStateException.class, () -> grown.get(ValueLayout.JAVA_BYTE, 0));
    }
}
