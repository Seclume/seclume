package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;
import org.junit.jupiter.api.Test;

/**
 * What a pool says of itself while something is wrong: how many are out, for how long, and with
 * which settings. Each of these numbers was wrong in a way that looked right (review, 31.12.2026).
 */
class PoolDiagnosticsTest {

    private static final Pattern OUT_FOR = Pattern.compile("out for (\\d+) ms");

    private static PoolSettings one() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setConnectionTimeout(Duration.ofMillis(120));
        return settings;
    }

    /** The event named every borrow the pool had ever seen as the connections in use: 21 of 1. */
    @Test
    void aWaitIsRecordedWithTheConnectionsInUse() throws Exception {
        Path file = Files.createTempFile("wait", ".jfr");
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), one())) {
            for (int i = 0; i < 20; i++) {
                pool.getConnection().close();
            }
            try (Connection held = pool.getConnection(); Recording recording = new Recording()) {
                recording.enable("space.seclume.PoolWait").withThreshold(Duration.ofMillis(50));
                recording.start();
                assertThrows(SQLTransientConnectionException.class, pool::getConnection);
                recording.stop();
                recording.dump(file);
                assertFalse(held.isClosed());
            }
            List<RecordedEvent> waits = RecordingFile.readAllEvents(file);
            assertEquals(1, waits.size());
            assertEquals(1, waits.getFirst().getLong("inUse"));
            assertTrue(waits.getFirst().getBoolean("timedOut"));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    /** Not timed, a connection out for a moment was reported as out since the clock's own zero. */
    @Test
    void aBorrowNobodyTimedHasNoDuration() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), one());
             Connection held = pool.getConnection()) {
            assertFalse(held.isClosed());
            String report = pool.report();
            assertFalse(OUT_FOR.matcher(report).find(), report);
            assertTrue(report.contains(", out, not timed"), report);
            String refused = assertThrows(SQLTransientConnectionException.class,
                    pool::getConnection).getMessage();
            assertFalse(OUT_FOR.matcher(refused).find(), refused);
            assertTrue(refused.contains("(1 of 1 in use"), refused);
            assertTrue(refused.contains("no stack traces and no times: leak detection is off"),
                    refused);
        }
    }

    /** Timed for a listener or for the leak detection: the time since it was handed out. */
    @Test
    void aTimedBorrowIsOutSinceItWasHandedOut() throws Exception {
        for (boolean leaks : new boolean[] {true, false}) {
            StubDataSource slow = new StubDataSource();
            slow.delayEachConnect(300);
            PoolSettings settings = one();
            settings.setConnectionTimeout(Duration.ofSeconds(5));
            if (leaks) {
                settings.setLeakDetectionThreshold(Duration.ofMinutes(1));
            }
            try (SeclumePool pool = new SeclumePool(slow, settings)) {
                if (!leaks) {
                    pool.listen(new PoolListener() {
                    });
                }
                try (Connection held = pool.getConnection()) {
                    assertFalse(held.isClosed());
                    Matcher out = OUT_FOR.matcher(pool.report());
                    assertTrue(out.find(), pool.report());
                    assertTrue(Long.parseLong(out.group(1)) < 200,
                            "opening it took 300 ms, and it was just handed out: " + out.group());
                }
            }
        }
    }

    /** The time a connection took to open was told twice: as the wait, and as part of the use. */
    @Test
    void theWaitIsNotPartOfTheUse() throws Exception {
        StubDataSource slow = new StubDataSource();
        slow.delayEachConnect(300);
        PoolSettings settings = one();
        settings.setConnectionTimeout(Duration.ofSeconds(5));
        long[] told = new long[2];
        try (SeclumePool pool = new SeclumePool(slow, settings)) {
            pool.listen(new PoolListener() {
                @Override
                public void acquired(long waitedNanos) {
                    told[0] = waitedNanos;
                }

                @Override
                public void released(long heldNanos) {
                    told[1] = heldNanos;
                }
            });
            long handed;
            try (Connection held = pool.getConnection()) {
                handed = System.nanoTime();
                assertFalse(held.isClosed());
                Thread.sleep(20);
            }
            long used = System.nanoTime() - handed;
            assertTrue(told[0] >= 290_000_000L, "waited " + told[0]);
            assertTrue(told[1] >= 20_000_000L, "held " + told[1]);
            // What the caller saw, and what lies between the pool's clock and its own.
            assertTrue(told[1] < used + 200_000_000L, "held " + told[1] + " of " + used);
        }
    }

    /** Set to four and an eighth of a second meanwhile, the pool of one waited that and said "1 of 4". */
    @Test
    void settingsChangedAfterwardsDoNotReachThePool() throws Exception {
        PoolSettings settings = one();
        settings.setConnectionTimeout(Duration.ofMillis(600));
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection held = pool.getConnection()) {
            assertFalse(held.isClosed());
            settings.setMaximumPoolSize(4);
            settings.setConnectionTimeout(Duration.ofMillis(50));
            settings.setName("another");
            assertTrue(pool.report().contains("maximum 1"), pool.report());
            long began = System.nanoTime();
            String refused = assertThrows(SQLTransientConnectionException.class,
                    pool::getConnection).getMessage();
            assertTrue(System.nanoTime() - began >= 590_000_000L, "it waited its own time");
            assertTrue(refused.startsWith("seclume-pool - ") && refused.contains("(1 of 1 in use"),
                    refused);
            assertEquals(1, pool.settings().getMaximumPoolSize());
        }
    }

    @Test
    void aRunningPoolsOwnSettingsRefuseEverySetter() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), one())) {
            PoolSettings own = pool.settings();
            assertSame(own, pool.settings());
            int setters = 0;
            for (Method setter : PoolSettings.class.getMethods()) {
                if (!setter.getName().startsWith("set")) {
                    continue;
                }
                setters++;
                Object same = PoolSettings.class.getMethod(setter.getName().replaceFirst("set",
                        setter.getParameterTypes()[0] == boolean.class ? "is" : "get")).invoke(own);
                InvocationTargetException refused = assertThrows(InvocationTargetException.class,
                        () -> setter.invoke(own, same), setter.getName());
                assertEquals(IllegalStateException.class, refused.getCause().getClass(),
                        setter.getName());
            }
            assertTrue(setters >= 20, "only " + setters + " setters were found");
        }
    }

    /** Every setting reaches the pool: a field added later and forgotten in the copy fails here. */
    @Test
    void theCopyHasEverySetting() throws Exception {
        PoolSettings given = new PoolSettings();
        given.setName("orders");
        given.setMaximumPoolSize(7);
        given.setMinimumIdle(3);
        given.setConnectionTimeout(Duration.ofSeconds(11));
        given.setIdleTimeout(Duration.ofSeconds(12));
        given.setMaxLifetime(Duration.ofSeconds(1300));
        given.setCredentialMargin(Duration.ofSeconds(14));
        given.setCredentialSpread(Duration.ofSeconds(15));
        given.setLanes(Map.of("report", 2));
        given.setOtherLaneLimit(4);
        Supplier<String> lane = () -> "report";
        given.setLane(lane);
        Supplier<Instant> expiry = () -> null;
        given.setCredentialExpiry(expiry);
        given.setKeepaliveTime(Duration.ofSeconds(160));
        given.setShutdownTimeout(Duration.ofSeconds(17));
        given.setSessionContext(() -> null);
        given.setResetSql("ROLLBACK");
        given.setValidationTimeout(Duration.ofSeconds(18));
        given.setValidationBypassWindow(Duration.ofMillis(190));
        given.setLeakDetectionThreshold(Duration.ofSeconds(200));
        given.setWarmup(true);
        given.setStatementCacheSize(21);
        given.setRenewBrokenConnections(false);
        given.setMaximumConcurrentLogins(5);
        PoolSettings untouched = new PoolSettings();
        PoolSettings copy = given.fixed();
        for (Field field : PoolSettings.class.getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers()) || field.getName().equals("fixed")
                    || field.isSynthetic()) {
                continue;
            }
            field.setAccessible(true);
            assertNotEquals(field.get(untouched), field.get(given),
                    field.getName() + " is not set above, so this test does not see it copied");
            assertEquals(field.get(given), field.get(copy), field.getName());
        }
    }
}
