package space.seclume;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLTimeoutException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.Deadline;

class RequestDeadlineTest {

    @Test
    void outsideARequestNothingIsSet() {
        assertFalse(RequestDeadline.isSet());
        assertTrue(RequestDeadline.remaining().isEmpty());
        assertEquals(42, RequestDeadline.nanosLeft(System.nanoTime(), 42));
    }

    /** An inner deadline cannot outlast the outer one. */
    @Test
    void theEarlierDeadlineHolds() {
        RequestDeadline.run(Duration.ofSeconds(20), () -> {
            long outer = RequestDeadline.remaining().orElseThrow().toMillis();
            assertTrue(outer <= 20_000 && outer > 10_000, "outer " + outer);
            RequestDeadline.run(Duration.ofSeconds(60), () -> assertTrue(
                    RequestDeadline.remaining().orElseThrow().toMillis() <= 20_000));
            RequestDeadline.run(Duration.ofMillis(10), () -> assertTrue(
                    RequestDeadline.remaining().orElseThrow().toMillis() <= 10));
        });
        assertFalse(RequestDeadline.isSet());
    }

    @Test
    void aPassedDeadlineSendsNoStatement() throws Exception {
        boolean[] stopped = {false};
        SQLTimeoutException refused = RequestDeadline.call(Duration.ZERO,
                () -> assertThrows(SQLTimeoutException.class,
                        () -> Deadline.forStatement(30, () -> stopped[0] = true, null)));
        assertEquals("HYT00", refused.getSQLState());
        assertFalse(stopped[0]);
    }

    /** The statement's cancellation runs at the request's deadline, not at the query timeout. */
    @Test
    void theStatementIsCancelledWhenTheRequestRunsOut() throws Exception {
        CountDownLatch cancelled = new CountDownLatch(1);
        long started = System.nanoTime();
        RequestDeadline.call(Duration.ofMillis(150), () -> {
            try (Deadline deadline = Deadline.forStatement(30, cancelled::countDown, null)) {
                assertTrue(cancelled.await(5, TimeUnit.SECONDS));
                assertTrue(deadline.expired());
                SQLTimeoutException timeout = assertThrows(SQLTimeoutException.class,
                        deadline::check);
                assertTrue(timeout.getMessage().contains("request's deadline"),
                        timeout.getMessage());
            }
            return null;
        });
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(took < 3000, "took " + took + " ms");
    }

    /** Inside a longer request the statement's own timeout holds, and says so; none is none. */
    @Test
    void aShorterQueryTimeoutHoldsInsideTheRequest() throws Exception {
        CountDownLatch cancelled = new CountDownLatch(1);
        RequestDeadline.call(Duration.ofSeconds(60), () -> {
            try (Deadline deadline = Deadline.forStatement(1, cancelled::countDown, null)) {
                assertTrue(cancelled.await(10, TimeUnit.SECONDS), "the query timeout was ignored");
                String told = assertThrows(SQLTimeoutException.class, deadline::check).getMessage();
                assertTrue(told.contains("query timeout"), told);
            }
            try (Deadline none = Deadline.forStatement(0, () -> { }, null)) {
                assertFalse(none.expired());
            }
            return null;
        });
    }

    /** Without a request deadline the query timeout is what it was. */
    @Test
    void outsideARequestTheQueryTimeoutStands() throws Exception {
        try (Deadline deadline = Deadline.forStatement(0, () -> { }, null)) {
            assertTrue(deadline == Deadline.NONE);
        }
    }
}
