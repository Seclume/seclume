package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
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
            // Behind an odd size too, in the same block.
            arena.allocate(3, 1);
            assertEquals(0, arena.allocate(8, 8).address() % 8);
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

    /** Small pieces come from one scope, a larger one has its own, and none lies in another. */
    @Test
    void closingFreesEveryScopeOnceAndTheSegmentsWithIt() {
        long before = SecretScope.open();
        SecretMemoryArena arena = SecretMemoryArena.ofShared();
        MemorySegment first = arena.allocate(32, 8);
        arena.allocate(32, 8);
        arena.allocate(192, 8);
        assertEquals(before + 1, SecretScope.open(), "256 bytes are one scope");
        arena.allocate(1, 1);
        assertEquals(before + 2, SecretScope.open());
        arena.allocate(5000, 8);
        assertEquals(before + 3, SecretScope.open());
        assertTrue(first.scope().isAlive());
        arena.close();
        assertEquals(before, SecretScope.open());
        assertFalse(first.scope().isAlive());
        arena.close();
        assertEquals(before, SecretScope.open(), "a second close freed again");
        assertThrows(IllegalStateException.class, () -> arena.allocate(8));
    }

    /**
     * Refused, and still the owner's to close: the flag was set first, and the owner's close
     * then did nothing - what was in it was neither wiped nor given back.
     */
    @Test
    void anotherThreadCannotCloseAConfinedOneAndTheOwnerStillCan() throws Exception {
        for (SecretMemoryArena one : new SecretMemoryArena[] {SecretMemoryArena.ofConfined(),
            SecretMemoryArena.ofScratch()}) {
            MemorySegment segment = one.allocate(16);
            Throwable[] thrown = {null};
            Thread other = Thread.ofPlatform().start(() -> {
                try {
                    one.close();
                } catch (Throwable refused) {
                    thrown[0] = refused;
                }
            });
            other.join();
            assertTrue(thrown[0] instanceof WrongThreadException, String.valueOf(thrown[0]));
            assertTrue(segment.scope().isAlive());
            one.close();
            assertFalse(segment.scope().isAlive());
        }
        SecretMemoryArena shared = SecretMemoryArena.ofShared();
        MemorySegment segment = shared.allocate(16);
        Thread.ofPlatform().start(shared::close).join();
        assertFalse(segment.scope().isAlive());
    }

    @Test
    void whatIsCutFromOnePieceIsZeroAndApart() {
        for (SecretMemoryArena one : new SecretMemoryArena[] {SecretMemoryArena.ofConfined(),
            SecretMemoryArena.ofScratch()}) {
            try (SecretMemoryArena arena = one) {
                java.util.List<MemorySegment> pieces = new java.util.ArrayList<>();
                java.util.Random sizes = new java.util.Random(5);
                for (int i = 0; i < 300; i++) {
                    long alignment = 1L << sizes.nextInt(6);
                    MemorySegment piece = arena.allocate(sizes.nextInt(200), alignment);
                    assertEquals(0, piece.address() % alignment);
                    for (long at = 0; at < piece.byteSize(); at++) {
                        assertEquals(0, piece.get(ValueLayout.JAVA_BYTE, at), "of another piece");
                    }
                    piece.fill((byte) (i + 1));
                    pieces.add(piece);
                }
                for (int i = 0; i < pieces.size(); i++) {
                    MemorySegment piece = pieces.get(i);
                    for (long at = 0; at < piece.byteSize(); at++) {
                        assertEquals((byte) (i + 1), piece.get(ValueLayout.JAVA_BYTE, at));
                    }
                }
            }
        }
    }

    /** Where there are no secret pages a scratch arena takes ordinary memory, and wipes it. */
    @Test
    void aScratchArenaWipesOrdinaryMemoryBeforeItGoes() {
        SecretMemory.offForTests = true;
        try {
            long scopes = SecretScope.allocations();
            Arena ordinary = Arena.ofConfined();
            java.util.List<MemorySegment> given = new java.util.ArrayList<>();
            boolean[] wiped = new boolean[1];
            SecretMemoryArena arena = new SecretMemoryArena(new Arena() {
                @Override
                public MemorySegment allocate(long size, long alignment) {
                    given.add(ordinary.allocate(size, alignment));
                    return given.getLast();
                }

                @Override
                public MemorySegment.Scope scope() {
                    return ordinary.scope();
                }

                @Override
                public void close() {
                    wiped[0] = given.stream().allMatch(piece -> piece.elements(
                            ValueLayout.JAVA_BYTE).allMatch(b -> b.get(ValueLayout.JAVA_BYTE, 0)
                                    == 0));
                    ordinary.close();
                }
            }, true, null);
            arena.allocate(64).fill((byte) 9);
            arena.allocate(1000).fill((byte) 9);
            assertEquals(2, given.size());
            arena.close();
            assertTrue(wiped[0], "freed with what was in it");
            assertEquals(scopes, SecretScope.allocations(), "no page was locked for it");
            try (Arena own = Arena.ofConfined()) {
                assertEquals(10, SecretMemoryArena.scratch(own, 10).byteSize());
            }
        } finally {
            SecretMemory.offForTests = false;
        }
    }
}
