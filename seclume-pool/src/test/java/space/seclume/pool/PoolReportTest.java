package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/** The time, rank and origin of each borrow in the operator's two views of the pool. */
class PoolReportTest {

    private static final Pattern HELD = Pattern.compile("out for (\\d+) ms");

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(4);
        settings.setMinimumIdle(0);
        return settings;
    }

    @Test
    void onlyTheThreeOldestBorrowsAreNamedInOrderWithAtMostSixFrames() throws Exception {
        PoolSettings settings = settings();
        settings.setLeakDetectionThreshold(Duration.ofHours(1));
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection first = pool.getConnection(); Connection second = pool.getConnection();
             Connection third = pool.getConnection(); Connection fourth = pool.getConnection()) {
            assertFalse(first.isClosed() || second.isClosed() || third.isClosed() || fourth.isClosed());
            long now = System.nanoTime();
            int age = 0;
            for (PoolEntry entry : pool.entries) {
                Throwable trace = new Throwable();
                StackTraceElement[] frames = new StackTraceElement[7];
                for (int i = 0; i < frames.length; i++) {
                    frames[i] = new StackTraceElement("orders.Shop", "frame" + i, "Shop.java", 10);
                }
                trace.setStackTrace(frames);
                entry.markBorrowed(now - ++age * 1_000_000_000L, trace);
            }
            String text = PoolReport.timedOut(pool);
            long elapsed = (System.nanoTime() - now) / 1_000_000L;
            Matcher times = HELD.matcher(text);
            for (long expected : new long[] {4000, 3000, 2000}) {
                assertTrue(times.find(), text);
                long actual = Long.parseLong(times.group(1));
                assertTrue(actual >= expected && actual <= expected + elapsed, text);
            }
            assertFalse(times.find(), text);
            assertTrue(text.contains("Shop.frame5"), text);
            assertFalse(text.contains("Shop.frame6"), text);
        }
    }

    @Test
    void theReportDistinguishesBorrowedAndIdleEntriesAndCountsAdoptions() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings())) {
            assertFalse(pool.report().contains("handed on"));
            try (Connection held = pool.getConnection()) {
                pool.getConnection().close();
                assertFalse(held.isClosed());
                pool.adopted.increment();
                long now = System.nanoTime();
                pool.entries.getFirst().markBorrowed(now - 3_000_000_000L, null);
                String report = pool.report();
                long elapsed = (System.nanoTime() - now) / 1_000_000L;
                assertTrue(report.contains("handed on 0, taken in 1"), report);
                assertTrue(report.contains("#1 IN_USE"), report);
                assertTrue(report.contains("#2 IDLE"), report);
                assertTrue(report.contains(", idle for "), report);
                assertEquals(1L, report.lines().filter(line -> line.contains("no stack:")).count());
                Matcher times = HELD.matcher(report);
                assertTrue(times.find(), report);
                long actual = Long.parseLong(times.group(1));
                assertTrue(actual >= 3000 && actual <= 3000 + elapsed, report);
                assertFalse(times.find(), report);
            }
        }
    }
}
