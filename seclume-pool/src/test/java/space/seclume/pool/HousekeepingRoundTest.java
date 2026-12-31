package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/** One reading of the clock for a whole sweep, including the two exact timeout boundaries. */
class HousekeepingRoundTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(0);
        settings.setMaxLifetime(Duration.ZERO);
        settings.setValidationTimeout(Duration.ofMinutes(5));
        return settings;
    }

    @Test
    void theSweepRetiresOnlyTheSurplusAndOnlyPastTheLimit() throws Exception {
        PoolSettings settings = settings();
        settings.setMinimumIdle(1);
        Duration limit = Duration.ofMinutes(10);
        settings.setIdleTimeout(limit);
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            try (Connection first = pool.getConnection(); Connection second = pool.getConnection()) {
                assertFalse(first.isClosed());
                assertFalse(second.isClosed());
            }
            long returned = System.nanoTime();
            for (PoolEntry entry : pool.entries) {
                entry.markReturned(returned);
            }
            Housekeeping housekeeping = new Housekeeping(pool);
            housekeeping.sweepIdle(returned + limit.toNanos());
            assertEquals(2, pool.idleCount());
            housekeeping.sweepIdle(returned + limit.toNanos() + 1);
            assertEquals(1, pool.idleCount());
            assertEquals(1, pool.totalCount());
        }
    }

    @Test
    void aKeepaliveReservesTheConnectionAndOnlyRunsWhenDue() {
        Duration interval = Duration.ofMinutes(5);
        for (boolean enabled : new boolean[] {false, true}) {
            PoolSettings settings = settings();
            settings.setKeepaliveTime(enabled ? interval : Duration.ZERO);
            try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
                List<PoolEntry.State> checks = new ArrayList<>();
                Connection probe = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                        new Class<?>[] {Connection.class}, (self, method, args) -> switch (method.getName()) {
                            case "isValid" -> {
                                checks.add(pool.entries.getFirst().state());
                                yield true;
                            }
                            case "close" -> null;
                            default -> throw new AssertionError(method);
                        });
                PoolEntry entry = new PoolEntry(probe, true, false, Connection.TRANSACTION_READ_COMMITTED);
                pool.entries.add(entry);
                pool.park(entry);
                long returned = System.nanoTime();
                entry.markReturned(returned);
                Housekeeping housekeeping = new Housekeeping(pool);
                housekeeping.sweepIdle(returned + interval.toNanos());
                assertTrue(checks.isEmpty());
                housekeeping.sweepIdle(returned + interval.toNanos() + 1);
                assertEquals(enabled ? List.of(PoolEntry.State.RESERVED) : List.of(), checks);
                assertEquals(PoolEntry.State.IDLE, entry.state());
                housekeeping.sweepIdle(returned + interval.toNanos() + 1);
                assertEquals(enabled ? 1 : 0, checks.size(), "asked again though it just answered");
            }
        }
    }

    @Test
    void theHousekeeperRestoresTheInterruptWhenItStops() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings())) {
            Thread worker = new Thread(new Housekeeping(pool));
            worker.setDaemon(true);
            worker.start();
            worker.interrupt();
            worker.join(5000);
            assertFalse(worker.isAlive());
            assertTrue(worker.isInterrupted());
        }
    }

    @Test
    void theRunningHousekeeperReportsAnOverdueBorrow() throws Exception {
        PoolSettings settings = settings();
        settings.setValidationTimeout(Duration.ofMillis(250));
        settings.setLeakDetectionThreshold(Duration.ofMillis(1));
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection held = pool.getConnection()) {
            long start = System.nanoTime();
            while (pool.leaksReported.sum() == 0 && System.nanoTime() - start < 5_000_000_000L) {
                Thread.sleep(20);
            }
            assertTrue(pool.leaksReported.sum() > 0);
            assertFalse(held.isClosed());
        }
    }
}
