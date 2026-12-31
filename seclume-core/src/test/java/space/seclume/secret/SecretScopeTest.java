package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import space.seclume.Segments;

@org.junit.jupiter.api.parallel.Isolated
class SecretScopeTest {

    /**
     * The zeroing proof. The arena belongs to the test here, so the segment is
     * still readable after {@code close()} - and has to be zero then.
     */
    @Test
    void closeZeroesTheSegment() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment view;
            try (SecretScope scope = SecretScope.in(arena, 32)) {
                MemorySegment secret = scope.segment();
                MemorySegment.copy(Segments.ascii(arena, "hunter2-hunter2-hunter2-hunter2!"), 0,
                        secret, 0, 32);
                scope.length(32);
                assertEquals("hunter2-hunter2-hunter2-hunter2!",
                        new String(Segments.toBytes(scope.secret()), StandardCharsets.US_ASCII));
                view = secret;
            }
            for (long i = 0; i < view.byteSize(); i++) {
                assertEquals(0, view.get(ValueLayout.JAVA_BYTE, i), "byte " + i + " is not zero");
            }
        }
    }

    @Test
    void fromProviderFillsAndReportsLength() {
        try (SecretScope scope = SecretScope.fromProvider(
                new CallbackSecretProvider(64, target -> {
                    target.set(ValueLayout.JAVA_BYTE, 0, (byte) 'a');
                    target.set(ValueLayout.JAVA_BYTE, 1, (byte) 'b');
                    return 2;
                }))) {
            assertEquals(2, scope.length());
            assertEquals("6162", Segments.toHex(scope.secret()));
        }
    }

    /** If the provider fails, no open segment is left behind. */
    @Test
    void failingProviderReleasesTheScope() {
        long before = SecretScope.allocations();
        assertThrows(SecretUnavailableException.class, () -> SecretScope.fromProvider(
                new CallbackSecretProvider(16, target -> {
                    throw new SecretUnavailableException("nope");
                })));
        assertEquals(before + 1, SecretScope.allocations());
    }

    @Test
    void closedScopeRefusesAccess() {
        SecretScope scope = SecretScope.allocate(16);
        scope.close();
        scope.close();
        assertThrows(IllegalStateException.class, scope::secret);
        assertThrows(IllegalStateException.class, scope::segment);
    }

    /** No {@code toString} may show the content. */
    @Test
    void toStringHasNoContent() {
        try (Arena arena = Arena.ofConfined();
             SecretScope scope = SecretScope.in(arena, 8)) {
            MemorySegment.copy(Segments.ascii(arena, "secret!!"), 0, scope.segment(), 0, 8);
            scope.length(8);
            assertFalse(scope.toString().contains("secret"));
            assertTrue(scope.toString().startsWith("SecretScope["));
        }
    }

    @Test
    void allocationCounterCountsEveryScope() {
        long before = SecretScope.allocations();
        try (SecretScope first = SecretScope.allocate(8);
             SecretScope second = SecretScope.allocate(8)) {
            assertTrue(first.length() == 0 && second.length() == 0);
        }
        assertEquals(before + 2, SecretScope.allocations());
    }

    /**
     * A confined scope closed from the wrong thread used to mark itself closed
     * and then fail in the wipe - the secret stayed, unwiped, and the owner's
     * own close() did nothing any more. Now the wrong thread is refused and
     * the scope is still open for its owner (review, 28.09.2026).
     */
    @Test
    void closingFromAnotherThreadIsRefusedAndTheOwnerCanStillWipe() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            SecretScope scope = SecretScope.in(arena, 16);
            scope.segment().fill((byte) 0x41);
            scope.length(16);
            long openBefore = SecretScope.open();

            Throwable[] seen = new Throwable[1];
            Thread other = new Thread(() -> {
                try {
                    scope.close();
                } catch (Throwable t) {
                    seen[0] = t;
                }
            });
            other.start();
            other.join();

            assertTrue(seen[0] instanceof WrongThreadException, String.valueOf(seen[0]));
            assertEquals(16, scope.length(), "the scope must still be open for its owner");
            assertEquals(openBefore, SecretScope.open());

            MemorySegment view = scope.segment();
            scope.close();
            for (long i = 0; i < view.byteSize(); i++) {
                assertEquals(0, view.get(ValueLayout.JAVA_BYTE, i), "byte " + i + " is not zero");
            }
        }
    }

    /** One thread's own: no other can read or close it, and closing it stops no other. */
    @Test
    void aConfinedScopeIsItsThreadsAlone(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path file = java.nio.file.Files.writeString(dir.resolve("s"), "geheim\n");
        long open = SecretScope.open();
        try (SecretScope own = SecretScope.allocateConfined(8);
             SecretScope read = SecretScope.fromProviderConfined(new FileSecretProvider(file, 64));
             SecretScope trusted = SecretScope.fromProviderConfined(new TrustingSecretProvider(
                     new FileSecretProvider(file, 64), null));
             SecretScope shared = SecretScope.fromProvider(new FileSecretProvider(file, 64));
             // It may ask another thread, and that one could not write.
             SecretScope others = SecretScope.fromProviderConfined(new CallbackSecretProvider(6,
                     target -> {
                         var writer = new java.util.concurrent.FutureTask<>(() -> {
                             target.set(java.lang.foreign.ValueLayout.JAVA_BYTE, 0, (byte) 'x');
                             return 1;
                         });
                         Thread.ofPlatform().start(writer);
                         try {
                             return writer.get();
                         } catch (Exception e) {
                             throw new IllegalStateException(e);
                         }
                     }))) {
            assertEquals(open + 5, SecretScope.open());
            assertEquals(6, read.length());
            assertEquals(6, trusted.length());
            assertEquals(1, others.length());
            Thread other = new Thread(() -> { });
            assertEquals(java.util.List.of(false, false, false, true, true),
                    java.util.stream.Stream.of(own, read, trusted, shared, others)
                            .map(scope -> scope.segment().isAccessibleBy(other)).toList());
        }
        assertEquals(open, SecretScope.open());
    }

    /**
     * The gauge while others open and close: never below what is open, never above. It was the
     * difference of two counters read one after the other, and went far below zero.
     */
    @Test
    @org.junit.jupiter.api.Timeout(120)
    void theGaugeIsNeverOutsideWhatIsOpen() throws Exception {
        int workers = 2;
        long open = SecretScope.open();
        java.util.concurrent.CountDownLatch start = new java.util.concurrent.CountDownLatch(1);
        java.util.List<Thread> threads = new java.util.ArrayList<>();
        java.util.concurrent.atomic.AtomicReference<Throwable> failed =
                new java.util.concurrent.atomic.AtomicReference<>();
        for (int i = 0; i < workers; i++) {
            threads.add(Thread.ofPlatform().start(() -> {
                try {
                    start.await();
                    for (int round = 0; round < 200_000; round++) {
                        SecretScope.allocateConfined(64).close();      // one at a time
                    }
                } catch (Throwable failure) {
                    failed.set(failure);
                }
            }));
        }
        start.countDown();
        long least = open;
        long most = open;
        while (threads.stream().anyMatch(Thread::isAlive)) {
            for (int i = 0; i < 1_000; i++) {
                long now = SecretScope.open();
                least = Math.min(least, now);
                most = Math.max(most, now);
            }
        }
        for (Thread thread : threads) {
            thread.join();
        }
        assertEquals(null, failed.get());
        assertTrue(least >= open, "as low as " + least + " with " + open + " open throughout");
        assertTrue(most <= open + workers, "as high as " + most + " with " + workers + " more at most");
        assertEquals(open, SecretScope.open());
    }
}
