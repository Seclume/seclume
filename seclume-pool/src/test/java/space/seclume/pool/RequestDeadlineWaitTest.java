package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import space.seclume.RequestDeadline;

/** A borrow inside a request deadline waits the time the request has left, not the pool's timeout. */
class RequestDeadlineWaitTest {

    private static PoolSettings oneConnection() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setConnectionTimeout(Duration.ofSeconds(20));
        return settings;
    }

    @Test
    @SuppressWarnings("try")
    void theWaitEndsWithTheRequest() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), oneConnection());
             Connection held = pool.getConnection()) {
            long started = System.nanoTime();
            SQLTransientConnectionException waited = RequestDeadline.call(
                    Duration.ofMillis(200), () -> assertThrows(
                            SQLTransientConnectionException.class, pool::getConnection));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took >= 150 && took < 5000, "waited " + took + " ms");
            assertTrue(waited.getMessage().contains("request's deadline"), waited.getMessage());
        }
    }

    @Test
    void aRequestPastItsDeadlineIsGivenNothing() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), oneConnection())) {
            pool.getConnection().close();               // a free one is there
            SQLTransientConnectionException refused = RequestDeadline.call(Duration.ZERO,
                    () -> assertThrows(SQLTransientConnectionException.class,
                            pool::getConnection));
            assertTrue(refused.getMessage().contains("had passed"), refused.getMessage());
            assertEquals(1, pool.statistics().timeouts(), "counted as one nobody got in time");
            try (Connection after = pool.getConnection()) {
                assertTrue(after.isValid(1), "the pool is as it was");
            }
        }
    }

    /** The immediate borrow keeps the same rule: a request past its deadline gets nothing. */
    @Test
    void theImmediateBorrowGivesNothingPastTheDeadline() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), oneConnection())) {
            pool.getConnection().close();               // a free, warm one is there
            assertThrows(SQLTransientConnectionException.class, () -> RequestDeadline.call(
                    Duration.ZERO, pool::getConnectionIfReady));
            assertEquals(1, pool.statistics().timeouts());
            try (Connection after = pool.getConnectionIfReady()) {
                assertTrue(after != null, "without a deadline it lends as before");
            }
        }
    }

    /** The lane supplier's own time comes out of the budget. */
    @Test
    void aSlowLaneSupplierSpendsTheBudget() throws Exception {
        PoolSettings settings = oneConnection();
        settings.setMaximumPoolSize(2);
        settings.setLanes(java.util.Map.of("report", 1));
        settings.setLane(() -> {
            try {
                Thread.sleep(150);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return "report";
        });
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
            assertThrows(SQLTransientConnectionException.class, () -> RequestDeadline.call(
                    Duration.ofMillis(40), pool::getConnection));
            assertEquals(java.util.Map.of("report", 0), pool.lanesInUse(), "no place kept");
            assertEquals(0, pool.statistics().active());
            try (Connection after = pool.getConnection()) {
                assertTrue(after.isValid(1));
            }
        }
    }

    /** A full lane until the deadline is a timeout, counted as one and named as the request's. */
    @Test
    @SuppressWarnings("try")
    void aFullLaneUntilTheDeadlineIsCountedAsATimeout() throws Exception {
        PoolSettings settings = oneConnection();
        settings.setMaximumPoolSize(2);
        settings.setConnectionTimeout(Duration.ofMillis(750));
        settings.setLanes(java.util.Map.of("report", 1));
        settings.setLane(() -> "report");
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection held = pool.getConnection()) {
            long before = pool.statistics().timeouts();
            SQLTransientConnectionException full = assertThrows(SQLTransientConnectionException.class,
                    () -> RequestDeadline.call(Duration.ofMillis(50), pool::getConnection));
            assertTrue(full.getMessage().contains("request's deadline"), full.getMessage());
            assertEquals(before + 1, pool.statistics().timeouts());
            assertEquals(java.util.Map.of("report", 1), pool.lanesInUse());
        }
    }
}
