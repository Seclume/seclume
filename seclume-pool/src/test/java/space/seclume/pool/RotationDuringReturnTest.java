package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A connection given back while {@code rotateSecret(true)} runs passed the return's checks
 * before the rotation and is parked after the rotation closed the idle connections. It is
 * closed wherever it is found idle - by a borrow, by a borrow that does not wait, by
 * housekeeping - and never lent again. A rotation that leaves the idle connections standing
 * lends them until they come back. Either way, an idle connection a rotation closes takes its
 * cached statements with it.
 */
@Timeout(60)
class RotationDuringReturnTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(5));
        settings.setShutdownTimeout(Duration.ZERO);
        return settings;
    }

    /** The one connection, borrowed and given back with a rotation inside its return. */
    private static StubDataSource.StubConnection returnedDuringARotation(
            SeclumePool pool, StubDataSource source) throws Exception {
        AtomicBoolean rotated = new AtomicBoolean();
        StubDataSource.StubConnection physical;
        try (Connection handle = pool.getConnection()) {
            physical = source.handedOut().getFirst();
            assertSame(physical.proxy, ((PooledConnection) handle).delegate());
            physical.whenTakenBack = () -> {
                if (rotated.compareAndSet(false, true)) {
                    pool.rotateSecret(true);
                }
            };
        }
        assertTrue(rotated.get(), "no rotation ran inside the return - the test proves nothing");
        assertFalse(physical.closed.get(), "retired at the return - the test proves nothing");
        return physical;
    }

    private static StubDataSource fronted() {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.fronted = true);
        return source;
    }

    @Test
    void aBorrowDoesNotGetIt() throws Exception {
        StubDataSource source = fronted();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            StubDataSource.StubConnection old = returnedDuringARotation(pool, source);
            try (Connection next = pool.getConnection()) {
                assertNotSame(old.proxy, ((PooledConnection) next).delegate(),
                        "a connection of the old login was lent after the rotation");
            }
            assertTrue(old.closed.get(), "the old login is still open");
            assertEquals(2, source.openedCount());
        }
    }

    @Test
    void aBorrowThatDoesNotWaitDoesNotGetIt() throws Exception {
        StubDataSource source = fronted();
        PoolSettings settings = settings();
        settings.setValidationBypassWindow(Duration.ofMinutes(1));   // not stale: only the mark counts
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            StubDataSource.StubConnection old = returnedDuringARotation(pool, source);
            try (Connection ready = pool.getConnectionIfReady()) {
                assertNull(ready, "a connection of the old login was lent at once after the rotation");
            }
            assertEquals(1, source.openedCount(), "a borrow that does not wait opened one");
            assertEquals(java.util.List.of(true, false), old.lentSaid, "lent once, and once only");
        }
    }

    @Test
    void housekeepingClosesItWithoutABorrow() throws Exception {
        StubDataSource source = fronted();
        PoolSettings settings = settings();
        settings.setValidationTimeout(Duration.ofMillis(250));      // a housekeeping round each 250 ms
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            StubDataSource.StubConnection old = returnedDuringARotation(pool, source);
            // A dozen rounds: a pool that never closes it fails here soon, not after a long wait.
            long until = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (!old.closed.get() && System.nanoTime() < until) {
                Thread.sleep(20);
            }
            assertTrue(old.closed.get(), "housekeeping left the old login idle in the pool");
            assertEquals(1, source.openedCount(), "nothing was borrowed");
        }
    }

    /** Without closing the idle ones, the rotation costs nothing at once: they are lent until they come back. */
    @Test
    void aRotationThatLeavesTheIdleOnesLendsThemUntilTheyComeBack() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection first = pool.getConnection()) {
                assertFalse(first.isClosed());
            }
            StubDataSource.StubConnection idle = source.handedOut().getFirst();
            assertEquals(0, pool.rotateSecret(false));
            try (Connection again = pool.getConnection()) {
                assertSame(idle.proxy, ((PooledConnection) again).delegate(),
                        "an idle connection was closed by a rotation that leaves them standing");
            }
            assertTrue(idle.closed.get(), "not retired when it came back");
            assertEquals(1, source.openedCount());
        }
    }

    /** The plans belong to the session: an idle connection a rotation closes closes them first. */
    @Test
    void anIdleConnectionARotationClosesTakesItsCachedStatements() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            try (Connection handle = pool.getConnection();
                 PreparedStatement statement = handle.prepareStatement("select 1")) {
                assertFalse(statement.isClosed());
            }
            StubDataSource.StubConnection idle = source.handedOut().getFirst();
            FakePreparedStatement cached = idle.prepared.getFirst();
            assertEquals(0, cached.closes.get(), "the cache did not keep it - the test proves nothing");
            assertEquals(1, pool.rotateSecret(true));
            assertTrue(idle.closed.get());
            assertEquals(1, cached.closes.get(), "the cached statement was left to the closed session");
        }
    }
}
