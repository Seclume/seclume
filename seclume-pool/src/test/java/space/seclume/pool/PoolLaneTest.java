package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

/** A lane takes its share of the pool and no more; the others are not held up by it. */
@SuppressWarnings("try")
class PoolLaneTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(4);
        settings.setConnectionTimeout(Duration.ofMillis(300));
        settings.setLanes(Map.of("report", 2));
        return settings;
    }

    @Test
    void aFullLaneWaitsWhileTheOthersBorrow() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings())) {
            Connection one = PoolLane.call("report", pool::getConnection);
            Connection two = PoolLane.call("report", pool::getConnection);
            long began = System.nanoTime();
            SQLTransientConnectionException full = assertThrows(
                    SQLTransientConnectionException.class,
                    () -> PoolLane.call("report", pool::getConnection));
            assertTrue(full.getMessage().contains("lane report had all its 2"), full.getMessage());
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began) >= 250,
                    "it waited its connection timeout");
            try (Connection web = pool.getConnection();
                 Connection other = PoolLane.call("web", pool::getConnection)) {
                assertNotNull(web, "the pool had connections free for everybody else");
                assertNotNull(other, "a lane not listed is not limited");
            }
            assertEquals(Map.of("report", 2), pool.lanesInUse());
            one.close();
            try (Connection three = PoolLane.call("report", pool::getConnection)) {
                assertEquals(Map.of("report", 2), pool.lanesInUse());
            }
            two.close();
            assertEquals(Map.of("report", 0), pool.lanesInUse());
        }
    }

    /** A connection coming back frees its lane's place for the borrower waiting in it. */
    @Test
    void aWaitInTheLaneEndsWhenOneOfItsOwnComesBack() throws Exception {
        PoolSettings settings = settings();
        settings.setConnectionTimeout(Duration.ofSeconds(5));
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
            Connection one = PoolLane.call("report", pool::getConnection);
            Connection two = PoolLane.call("report", pool::getConnection);
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(200);
                    one.close();
                } catch (InterruptedException | SQLException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (Connection three = PoolLane.call("report", pool::getConnection)) {
                assertNotNull(three);
            }
            two.close();
        }
    }

    @Test
    void theSupplierNamesTheLaneAndEachOtherLaneHasItsOwnLimit() throws Exception {
        PoolSettings settings = settings();
        settings.setLanes(Map.of());
        settings.setOtherLaneLimit(1);
        String[] tenant = {"acme"};
        settings.setLane(() -> tenant[0]);
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection acme = pool.getConnection()) {
            assertThrows(SQLTransientConnectionException.class, pool::getConnection);
            tenant[0] = "globex";
            try (Connection globex = pool.getConnection()) {
                assertEquals(Map.of("acme", 1, "globex", 1), pool.lanesInUse());
            }
            assertNull(pool.getConnectionIfReady(), "a lane's borrow is an ordinary one");
            tenant[0] = null;
            try (Connection none = pool.getConnection()) {
                assertNotNull(none, "no lane, no limit");
            }
        }
    }

    @Test
    void aSupplierThatFailsRefusesTheBorrow() throws Exception {
        PoolSettings settings = settings();
        settings.setLane(() -> {
            throw new IllegalStateException("no request");
        });
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
            SQLException refused = assertThrows(SQLException.class, pool::getConnection);
            assertEquals("08004", refused.getSQLState());
        }
    }

    /**
     * A borrow whose session context cannot be had gives its place back once, not twice: each
     * request without a tenant would have made the lane one connection wider.
     */
    @Test
    void aBorrowThatFailsAfterTakingItsPlaceGivesItBackOnce() throws Exception {
        PoolSettings settings = settings();
        boolean[] known = {false};
        settings.setSessionContext(() -> {
            if (!known[0]) {
                throw new IllegalStateException("no tenant");
            }
            return Map.of();
        });
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
            for (int i = 0; i < 5; i++) {
                assertThrows(IllegalStateException.class,
                        () -> PoolLane.call("report", pool::getConnection));
            }
            known[0] = true;
            assertEquals(Map.of("report", 0), pool.lanesInUse());
            try (Connection one = PoolLane.call("report", pool::getConnection);
                 Connection two = PoolLane.call("report", pool::getConnection)) {
                assertThrows(SQLTransientConnectionException.class,
                        () -> PoolLane.call("report", pool::getConnection), "a third in a lane of 2");
            }
        }
    }

    /**
     * The time waited in the lane counts towards the connection timeout: what is left of it is
     * waited in the pool, here for a server that refuses new connections.
     */
    @Test
    void theWaitInTheLaneIsPartOfTheTimeout() throws Exception {
        StubDataSource stub = new StubDataSource();
        java.util.concurrent.atomic.AtomicBoolean refuses =
                new java.util.concurrent.atomic.AtomicBoolean();
        javax.sql.DataSource source = (javax.sql.DataSource) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {javax.sql.DataSource.class},
                (self, method, args) -> {
                    if (method.getName().equals("getConnection") && refuses.get()) {
                        throw new SQLTransientConnectionException("refused", "08001");
                    }
                    return method.invoke(stub, args);
                });
        PoolSettings settings = settings();
        settings.setLanes(Map.of("report", 1));
        settings.setConnectionTimeout(Duration.ofMillis(1500));
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            Connection held = PoolLane.call("report", pool::getConnection);
            refuses.set(true);
            Thread returns = Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(700);
                    pool.detach(held).close();     // the place comes back, the connection does not
                } catch (InterruptedException | SQLException e) {
                    throw new IllegalStateException(e);
                }
            });
            long began = System.nanoTime();
            assertThrows(SQLTransientConnectionException.class,
                    () -> PoolLane.call("report", pool::getConnection));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began);
            returns.join();
            assertTrue(took >= 1300 && took < 2000, "1500 ms in all, not " + took);
            assertEquals(Map.of("report", 0), pool.lanesInUse());
        }
    }

    @Test
    void aPoolWithoutLanesCountsNone() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection one = pool.getConnection()) {
            assertNotNull(one);
            assertEquals(Map.of(), pool.lanesInUse());
        }
    }

    /** A connection handed on is no longer the lane's: its place is free, as the pool's slot is. */
    @Test
    void aDetachedConnectionGivesItsPlaceBack() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings())) {
            for (int i = 0; i < 3; i++) {
                pool.detach(PoolLane.call("report", pool::getConnection)).close();
                assertEquals(Map.of("report", 0), pool.lanesInUse());
            }
        }
    }

    /** The wait is recorded with its lane: the number an operator looks for. */
    @Test
    void theWaitIsRecordedWithItsLane() throws Exception {
        java.nio.file.Path file = java.nio.file.Files.createTempFile("lane", ".jfr");
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings())) {
            Connection one = PoolLane.call("report", pool::getConnection);
            Connection two = PoolLane.call("report", pool::getConnection);
            try (jdk.jfr.Recording recording = new jdk.jfr.Recording()) {
                // A threshold above zero: only then does a wait whose end was not
                // marked fall short of it and go unrecorded - at zero every event
                // commits, ended or not.
                recording.enable("space.seclume.PoolLaneWait").withThreshold(Duration.ofMillis(50));
                recording.start();
                assertThrows(SQLTransientConnectionException.class,
                        () -> PoolLane.call("report", pool::getConnection));
                recording.stop();
                recording.dump(file);
            }
            one.close();
            two.close();
            java.util.List<jdk.jfr.consumer.RecordedEvent> waits =
                    jdk.jfr.consumer.RecordingFile.readAllEvents(file);
            assertEquals(1, waits.size());
            assertEquals("report", waits.get(0).getString("lane"));
            assertEquals(2, waits.get(0).getLong("inUse"));
            assertTrue(waits.get(0).getBoolean("timedOut"));
            long waited = waits.get(0).getDuration().toMillis();
            assertTrue(waited >= 250 && waited < 5000, "the event is as long as the wait: " + waited);
        } finally {
            java.nio.file.Files.deleteIfExists(file);
        }
    }

    /** A lane that would not be counted is refused, not let through: the limit's limit. */
    @Test
    void moreLanesThanCanBeCountedAreRefused() throws Exception {
        PoolSettings settings = settings();
        settings.setOtherLaneLimit(1);
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings)) {
            for (int i = 0; i < PoolLanes.MOST_OTHER_LANES; i++) {
                PoolLane.call("tenant-" + i, pool::getConnection).close();
            }
            SQLTransientConnectionException refused = assertThrows(
                    SQLTransientConnectionException.class,
                    () -> PoolLane.call("one-more", pool::getConnection));
            assertEquals("08004", refused.getSQLState());
            PoolLane.call("tenant-0", pool::getConnection).close();
        }
    }

    /**
     * The names are the callers' - a tenant, a user: after 4,096 of them every new one was
     * refused for as long as the pool lived, with all its connections free.
     */
    @Test
    void lanesNobodyUsesAnyMoreMakeRoom() throws Exception {
        PoolSettings settings = settings();
        settings.setOtherLaneLimit(1);
        PoolLanes lanes = PoolLanes.of(settings);
        lanes.keptNanos = 0;
        PoolLanes.Lane held = PoolLane.call("held", lanes::current);
        lanes.enter(held, 0);
        for (int i = 0; i < 3 * PoolLanes.MOST_OTHER_LANES; i++) {
            PoolLanes.Lane lane = PoolLane.call("tenant-" + i, lanes::current);
            lanes.enter(lane, 0);
            lane.free.release();
        }
        // The one in use is still counted: its second borrow finds it full.
        org.junit.jupiter.api.Assertions.assertSame(held, PoolLane.call("held", lanes::current));
        assertThrows(SQLTransientConnectionException.class, () -> lanes.enter(held, 0));
        assertTrue(lanes.inUse().size() <= PoolLanes.MOST_OTHER_LANES, "too many are kept");
    }

    /** Kept for its time to the nanosecond, and looked through once a second at most. */
    @Test
    void aLaneIsForgottenWhenItsTimeIsOver() throws Exception {
        long kept = java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
        long second = java.util.concurrent.TimeUnit.SECONDS.toNanos(1);
        PoolSettings settings = settings();
        settings.setOtherLaneLimit(1);
        // A first look in vain, and then pairs of a time and whether there is room by then.
        for (long[] look : new long[][] {{0, kept, 1},
            {kept - 1, kept, 0, kept + second - 2, 0, kept + second - 1, 1}}) {
            PoolLanes lanes = PoolLanes.of(settings);
            long began = System.nanoTime();
            long[] now = {began};
            lanes.clock = () -> now[0];
            lanes.keptNanos = kept;
            for (int i = 0; i < PoolLanes.MOST_OTHER_LANES; i++) {
                PoolLane.call("tenant-" + i, lanes::current);
            }
            now[0] = began + look[0];
            assertThrows(SQLTransientConnectionException.class,
                    () -> PoolLane.call("one more", lanes::current));
            for (int i = 1; i + 1 < look.length; i += 2) {
                now[0] = began + look[i];
                if (look[i + 1] == 1) {
                    assertEquals("one more", PoolLane.call("one more", lanes::current).name);
                } else {
                    assertThrows(SQLTransientConnectionException.class,
                            () -> PoolLane.call("one more", lanes::current));
                }
            }
        }
    }

    @Test
    void aLimitOutsideThePoolIsRefused() {
        PoolSettings settings = settings();
        settings.setLanes(Map.of("report", 4));                    // as large as the pool: allowed
        new SeclumePool(new StubDataSource(), settings).close();
        settings.setOtherLaneLimit(0);
        assertThrows(IllegalArgumentException.class, () -> settings.setOtherLaneLimit(-1));
        settings.setLanes(Map.of("report", 5));
        assertThrows(IllegalArgumentException.class,
                () -> new SeclumePool(new StubDataSource(), settings).close());
        settings.setLanes(Map.of("report", 0));
        assertThrows(IllegalArgumentException.class,
                () -> new SeclumePool(new StubDataSource(), settings).close());
    }

    /** Closing the pool ends a wait in a full lane at once, configured lane or not. */
    @Test
    void closingThePoolEndsAWaitInALane() throws Exception {
        for (boolean configuredLane : new boolean[] {true, false}) {
            PoolSettings settings = settings();
            settings.setMaximumPoolSize(2);
            settings.setConnectionTimeout(java.time.Duration.ofSeconds(20));
            if (configuredLane) {
                settings.setLanes(Map.of("report", 1));
            } else {
                settings.setLanes(Map.of());
                settings.setOtherLaneLimit(1);
            }
            SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
            Connection held = PoolLane.call("report", pool::getConnection);
            java.util.concurrent.CompletableFuture<Throwable> second =
                    java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                        try {
                            PoolLane.call("report", pool::getConnection).close();
                            return null;
                        } catch (Throwable t) {
                            return t;
                        }
                    });
            long until = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
            while (Thread.getAllStackTraces().keySet().stream().noneMatch(t ->
                    java.util.Arrays.stream(t.getStackTrace()).anyMatch(
                            f -> f.getMethodName().equals("enter")
                                    && f.getClassName().endsWith("PoolLanes")))) {
                assertTrue(System.nanoTime() < until, "the second borrow never waited in the lane");
                Thread.sleep(10);
            }
            long started = System.nanoTime();
            pool.close(java.time.Duration.ZERO);
            Throwable failed = second.get(5, java.util.concurrent.TimeUnit.SECONDS);
            long took = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took < 2000, "the lane's wait went on " + took + " ms after close");
            assertTrue(failed instanceof java.sql.SQLException
                    && failed.getMessage().contains("closed"), String.valueOf(failed));
            held.close();
        }
    }
}
