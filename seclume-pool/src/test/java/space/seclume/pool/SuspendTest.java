package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Giving up every connection for a checkpoint, and filling again after the
 * restore - the pool side of seclume-crac.
 */
@Timeout(30)
class SuspendTest {

    @Test
    void suspendGivesUpEveryConnectionAndOpensNoneUntilResume() throws Exception {
        StubDataSource source = new StubDataSource();
        PoolSettings settings = new PoolSettings();
        settings.setName("suspend");
        settings.setMaximumPoolSize(3);
        settings.setMinimumIdle(2);
        settings.setValidationTimeout(Duration.ofMillis(250));      // housekeeping every 250 ms
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            pool.warmup();
            Connection borrowed = pool.getConnection();
            assertEquals(2, source.openedCount());

            pool.suspend();
            assertEquals(1, pool.statistics().total(), "the idle one is closed at once");
            borrowed.close();
            assertEquals(0, pool.statistics().total(), "the borrowed one goes on its return");

            Thread.sleep(1000);                     // four housekeeping rounds
            assertEquals(0, pool.statistics().total(), "housekeeping refilled a suspended pool");
            assertEquals(2, source.openedCount());

            pool.resume();
            for (int i = 0; i < 40 && pool.statistics().total() < 2; i++) {
                Thread.sleep(100);
            }
            assertEquals(2, pool.statistics().total(), "the pool did not fill again");
            assertTrue(source.openedCount() >= 4, "not opened afresh");

            pool.suspend();
            for (int i = 0; i < 40 && !pool.isDrained(); i++) {
                Thread.sleep(100);
            }
            assertTrue(pool.isDrained(), "the refill must return all its permits");
            assertEquals(0, pool.totalCount());
        }
    }

    @Test
    void suspensionDuringWarmupClosesTheLateLoginAndStopsTheNextOne() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(2);
        settings.setValidationTimeout(Duration.ofMinutes(1));
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            source.beforeReturn(() -> {
                assertFalse(pool.isDrained(), "the login still holds a permit");
                pool.suspend();
            });
            pool.warmup();
            assertEquals(1, source.openedCount());
            assertTrue(source.handedOut().getFirst().closed.get());
            assertEquals(0, pool.idleCount());
            assertTrue(pool.isDrained());
            pool.warmup();
            assertEquals(1, source.openedCount());
            pool.resume();
            source.beforeReturn(() -> { });
            pool.warmup();
            assertEquals(2, pool.idleCount());
            assertFalse(pool.isDrained());
        }
    }

    @Test
    void aReplacementLoginCanOutliveTheConnectionItReplaces() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMinimumIdle(0);
        settings.setShutdownTimeout(Duration.ZERO);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings);
             Connection handle = pool.getConnection()) {
            source.beforeReturn(() -> {
                pool.close(Duration.ZERO);
                assertEquals(0, pool.totalCount());
                assertFalse(pool.isDrained(), "a replacement is still inside the driver");
            });
            var refused = org.junit.jupiter.api.Assertions.assertThrows(java.sql.SQLException.class,
                    () -> pool.renew(((PooledConnection) handle).entry()));
            assertEquals("08003", refused.getSQLState());
            assertTrue(source.handedOut().getLast().closed.get());
            assertTrue(pool.isDrained());
        }
    }

    @Test
    void aNewBorrowDuringSuspensionAlsoRetiresOnReturn() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMinimumIdle(0);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings);
             var executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            pool.suspend();
            executor.submit(() -> {
                try (Connection connection = pool.getConnection()) {
                    assertEquals(1, pool.totalCount());
                    assertTrue(connection.isValid(1));
                }
                return null;
            }).get();
            assertEquals(0, pool.totalCount());
            assertTrue(source.handedOut().getFirst().closed.get());
            assertTrue(pool.isDrained());
            assertEquals(1, source.openedCount());
        }
    }

    @Test
    void warmupSharesTheLimitWithForegroundBorrows() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(1);
        settings.setValidationTimeout(Duration.ofMinutes(1));
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings);
             Connection held = pool.getConnection()) {
            assertTrue(held.isValid(1));
            pool.warmup();
            assertEquals(1, source.openedCount());
            assertEquals(0, pool.idleCount());
        }
    }
}
