package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** A cancellation goes to the execution it is for, or nowhere. */
@Timeout(30)
class CancelGateTest {

    @Test
    void oneThatComesTooLateIsNotSent() throws SQLException {
        CancelGate gate = new CancelGate();
        assertNull(gate.running());
        AtomicInteger sent = new AtomicInteger();
        CancelGate.Run run = gate.begin();
        assertSame(run, gate.running());
        assertTrue(run.whileRunning(sent::incrementAndGet));
        run.close();
        assertNull(gate.running());
        assertFalse(run.whileRunning(sent::incrementAndGet));
        CancelGate.send(run, sent::incrementAndGet);
        assertEquals(1, sent.get());
        CancelGate.send(null, sent::incrementAndGet);
        assertEquals(2, sent.get(), "without an execution to ask it goes out");
    }

    /** An execution within another - a cursor's next block - gives back the outer one. */
    @Test
    void theOuterExecutionIsRunningAgain() {
        CancelGate gate = new CancelGate();
        try (CancelGate.Run outer = gate.begin()) {
            CancelGate.Run inner = gate.begin();
            assertSame(inner, gate.running());
            inner.close();
            assertSame(outer, gate.running());
        }
    }

    /** Whoever cancels late is on another thread, and must not wait there for good. */
    @Test
    void anotherThreadIsToldThatItIsOver() throws Exception {
        CancelGate.Run run = new CancelGate().begin();
        run.close();
        var late = new java.util.concurrent.FutureTask<>(() -> run.whileRunning(() -> {
            throw new SQLException("sent into the next statement");
        }));
        Thread.ofVirtual().start(late);
        assertFalse(late.get(10, TimeUnit.SECONDS));
    }

    /** The next statement must not go out while the cancellation is still on its way. */
    @Test
    void theEndWaitsForOneThatIsOnItsWay() throws Exception {
        CancelGate gate = new CancelGate();
        CancelGate.Run run = gate.begin();
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch arrive = new CountDownLatch(1);
        AtomicBoolean arrived = new AtomicBoolean();
        Thread cancel = Thread.ofVirtual().start(() -> {
            try {
                run.whileRunning(() -> {
                    sending.countDown();
                    try {
                        arrive.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    arrived.set(true);
                });
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        });
        assertTrue(sending.await(10, TimeUnit.SECONDS));
        AtomicBoolean early = new AtomicBoolean();
        Thread end = Thread.ofPlatform().start(() -> {
            run.close();
            early.set(!arrived.get());
        });
        end.join(200);
        assertTrue(end.isAlive(), "the statement ended before its cancellation had arrived");
        arrive.countDown();
        end.join();
        cancel.join();
        assertFalse(early.get());
    }
}
