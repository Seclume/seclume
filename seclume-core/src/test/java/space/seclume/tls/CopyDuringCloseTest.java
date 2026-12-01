package space.seclume.tls;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/**
 * snapshot or freeze on one thread, close or a refusal on another, at the same moment: no record
 * may go out under a record number that has been given away. The moment is made by a write lock
 * that lets the other thread's step happen right before it is taken.
 */
class CopyDuringCloseTest {

    private final Arena arena = Arena.ofShared();
    private final Wire wire = new Wire();
    private final MemorySegment out = arena.allocate(256);
    private final TlsConnection connection = connection();

    @AfterEach
    void release() {
        arena.close();
    }

    @Test
    void withoutACopyCloseSaysGoodbye() {
        connection.close();
        assertTrue(wire.written > 0);
        assertTrue(wire.closed);
    }

    @Test
    void aCopyMadeWhileItClosesMeansNoGoodbye() throws Exception {
        if (meanwhile(() -> connection.snapshot(out, 0), connection::close)) {
            assertEquals(0, wire.written, "a record under a number given away");
        }
        assertTrue(wire.closed);
    }

    @Test
    void frozenWhileItClosesItIsHandedOnWhole() throws Exception {
        if (meanwhile(() -> connection.freeze(out, 0), connection::close)) {
            assertEquals(0, wire.written, "a record under a number given away");
            assertFalse(wire.closed, "a frozen connection's socket is left alone");
        }
    }

    @Test
    void aCopyMadeWhileItAbortsMeansNoAlert() throws Exception {
        if (meanwhile(() -> connection.snapshot(out, 0), this::abort)) {
            assertEquals(0, wire.written, "a record under a number given away");
        }
        assertTrue(wire.closed);
    }

    @Test
    void frozenWhileItAbortsItIsHandedOnWhole() throws Exception {
        if (meanwhile(() -> connection.freeze(out, 0), this::abort)) {
            assertEquals(0, wire.written);
            assertFalse(wire.closed);
        }
    }

    /** Nothing at all is sent once a copy is out, however the connection ends. */
    @Test
    void withACopyOutNothingIsSent() {
        connection.snapshot(out, 0);
        connection.close();
        assertEquals(0, wire.written);
        assertTrue(wire.closed);
    }

    @Test
    void withACopyOutNoAlertIsSent() {
        connection.snapshot(out, 0);
        abort();
        assertEquals(0, wire.written);
        assertTrue(wire.closed);
    }

    @Test
    void frozenItSendsNothingAndLeavesTheSocket() {
        connection.freeze(out, 0);
        connection.close();
        assertEquals(0, wire.written);
        assertFalse(wire.closed);
    }

    @Test
    void withoutACopyAbortSaysWhy() {
        abort();
        assertTrue(wire.written > 0);
        assertTrue(wire.closed);
    }

    @Test
    void ofTwoThatFreezeAtOnceOneIsRefused() throws Exception {
        before(() -> connection.freeze(out, 0));
        MemorySegment second = arena.allocate(256);
        IllegalStateException refused =
                assertThrows(IllegalStateException.class, () -> connection.freeze(second, 0));
        assertEquals(0, second.get(ValueLayout.JAVA_BYTE, 0), "the same state, written down twice");
        assertEquals("this connection is already frozen", refused.getMessage());
    }

    @Test
    void frozenMeanwhileItCannotBeCopied() throws Exception {
        before(() -> connection.freeze(out, 0));
        IllegalStateException refused =
                assertThrows(IllegalStateException.class, () -> connection.snapshot(arena.allocate(256), 0));
        assertEquals("this connection is frozen", refused.getMessage());
    }

    /** What a refusal says is what happened: closed, not frozen. */
    @Test
    void closedMeanwhileItIsNeitherFrozenNorCopied() throws Exception {
        before(connection::close);
        assertEquals("this connection is already closed",
                assertThrows(IllegalStateException.class, () -> connection.freeze(out, 0)).getMessage());
        assertEquals("this connection is closed",
                assertThrows(IllegalStateException.class, () -> connection.snapshot(out, 0)).getMessage());
    }

    /**
     * The freeze already holds the write lock, past its own check, when the connection is
     * closed or refuses: the close does not wait for it, so the two must still agree on
     * whose the socket is. Either the freeze is refused, the socket closed and nothing of
     * the state left in the caller's memory - or it is frozen and the socket left alone.
     * Before, a close in that moment closed the socket of a connection that was then
     * handed on: 128 of 30 000 rounds on a two-processor machine. No hook reaches inside
     * the encoding, so this is many rounds of the two let go at once.
     */
    @Test
    void closedWhileItIsFrozenItIsNeverHandedOnDead() throws Exception {
        race(TlsConnection::close);
    }

    @Test
    void abortedWhileItIsFrozenItIsNeverHandedOnDead() throws Exception {
        race(it -> abort(it));
    }

    private void race(Consumer<TlsConnection> end) throws Exception {
        byte[] blob = FrozenConnections.blob(new byte[] {0});
        MemorySegment in = arena.allocate(blob.length);
        MemorySegment.copy(blob, 0, in, ValueLayout.JAVA_BYTE, 0, blob.length);
        MemorySegment nothing = arena.allocate(out.byteSize());
        ExecutorService threads = Executors.newFixedThreadPool(2);
        try {
            for (int round = 0; round < 5_000; round++) {
                Wire wire = new Wire();
                TlsConnection connection = TlsConnection.thaw(wire, in, 0, blob.length);
                out.fill((byte) 0);
                CyclicBarrier go = new CyclicBarrier(2);
                Future<Boolean> frozen = threads.submit(() -> {
                    go.await();
                    try {
                        connection.freeze(out, 0);
                        return true;
                    } catch (IllegalStateException refused) {
                        return false;
                    }
                });
                Future<?> ended = threads.submit(() -> {
                    go.await();
                    end.accept(connection);
                    return null;
                });
                boolean made = frozen.get(10, TimeUnit.SECONDS);
                ended.get(10, TimeUnit.SECONDS);
                if (made) {
                    assertFalse(wire.closed, "round " + round + ": handed on with its socket closed");
                    assertEquals(0, wire.written, "round " + round + ": a record after it was handed on");
                } else {
                    assertTrue(wire.closed, "round " + round + ": neither handed on nor closed");
                    assertEquals(-1L, out.mismatch(nothing),
                            "round " + round + ": a refused freeze left its state behind");
                }
            }
        } finally {
            threads.shutdownNow();
        }
    }

    private void abort() {
        abort(connection);
    }

    private static void abort(TlsConnection it) {
        try {
            Method abort = TlsConnection.class.getDeclaredMethod("abort", int.class);
            abort.setAccessible(true);
            abort.invoke(it, TlsAlertException.BAD_RECORD_MAC);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    /**
     * One thread is on its way to the write lock to make a copy when another ends the
     * connection; the copy is made - or refused - before that one has the lock.
     *
     * @return whether there is a copy
     */
    private boolean meanwhile(Runnable copy, Runnable end) throws Exception {
        CountDownLatch copying = new CountDownLatch(1);
        CountDownLatch ending = new CountDownLatch(1);
        CountDownLatch copied = new CountDownLatch(1);
        AtomicBoolean made = new AtomicBoolean();
        Thread copier = new Thread(() -> {
            try {
                copy.run();
                made.set(true);
            } catch (IllegalStateException refused) {
                // closed by then: no copy, and a goodbye is in order
            } finally {
                copied.countDown();
            }
        }, "copier");
        set(new ReentrantLock() {
            @Override
            public void lock() {
                if (Thread.currentThread() == copier) {
                    copying.countDown();
                    await(ending);
                }
                super.lock();
            }

            @Override
            public boolean tryLock() {
                if (ending.getCount() > 0) {
                    ending.countDown();
                    await(copied);
                }
                return super.tryLock();
            }
        });
        copier.start();
        await(copying);
        end.run();
        ending.countDown();
        copier.join(10_000);
        return made.get();
    }

    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(10, TimeUnit.SECONDS), "the threads did not meet");
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    private void set(ReentrantLock lock) throws Exception {
        Field writing = TlsConnection.class.getDeclaredField("writing");
        writing.setAccessible(true);
        writing.set(connection, lock);
    }

    /** Has {@code step} happen on the way to the write lock, the next time it is taken. */
    private void before(Runnable step) throws Exception {
        set(new ReentrantLock() {
            private boolean done;

            private void step() {
                if (!done) {
                    done = true;
                    assertDoesNotThrow(step::run);
                }
            }

            @Override
            public void lock() {
                step();
                super.lock();
            }
        });
    }

    private TlsConnection connection() {
        byte[] blob = FrozenConnections.blob(new byte[] {0});
        MemorySegment in = arena.allocate(blob.length);
        MemorySegment.copy(blob, 0, in, ValueLayout.JAVA_BYTE, 0, blob.length);
        return TlsConnection.thaw(wire, in, 0, blob.length);
    }

    /** Counts what is sent, and whether it was closed. */
    private static final class Wire implements Transport {

        int written;
        boolean closed;

        @Override
        public int read(ByteBuffer into) throws IOException {
            return -1;
        }

        @Override
        public int write(ByteBuffer from) throws IOException {
            int n = from.remaining();
            written += n;
            from.position(from.limit());
            return n;
        }

        @Override
        public boolean isOpen() {
            return !closed;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
