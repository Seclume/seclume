package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * An arena whose every allocation is a secret scope: aligned as asked, of the
 * size asked, and freed - every scope of it - when the arena closes.
 */
@Isolated("counts SecretScope.open(), which is process-wide")
class SecretMemoryArenaTest {

    @Test
    void anAllocationIsAlignedAndOfTheSizeAsked() {
        try (SecretMemoryArena arena = SecretMemoryArena.ofConfined()) {
            for (long alignment : new long[] {1, 2, 8, 16, 64, 4096}) {
                MemorySegment segment = arena.allocate(24, alignment);
                assertEquals(24, segment.byteSize());
                assertEquals(0, segment.address() % alignment, "alignment " + alignment);
                segment.fill((byte) 7);
                assertEquals(7, segment.get(ValueLayout.JAVA_BYTE, 23));
            }
            assertEquals(0, arena.allocate(0, 1).byteSize());
            assertEquals(16, arena.allocate(16).byteSize());
            assertSame(arena.scope(), arena.allocate(1).scope());
        }
    }

    @Test
    void whatIsNoSizeOrNoAlignmentIsRefused() {
        try (SecretMemoryArena arena = SecretMemoryArena.ofShared()) {
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(-1, 1));
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(8, 0));
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(8, -8));
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(8, 3));
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(Integer.MAX_VALUE, 2));
        }
    }

    @Test
    void closingFreesEveryScopeOnceAndTheSegmentsWithIt() {
        long before = SecretScope.open();
        SecretMemoryArena arena = SecretMemoryArena.ofShared();
        MemorySegment first = arena.allocate(32, 8);
        arena.allocate(32, 8);
        arena.allocate(32, 8);
        assertEquals(before + 3, SecretScope.open());
        assertTrue(first.scope().isAlive());
        arena.close();
        assertEquals(before, SecretScope.open());
        assertFalse(first.scope().isAlive());
        arena.close();
        assertEquals(before, SecretScope.open(), "a second close freed again");
    }
}
