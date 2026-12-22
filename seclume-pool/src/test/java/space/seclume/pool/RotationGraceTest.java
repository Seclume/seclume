package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * rotateSecret retired connections on their return only: one held for good -
 * a batch, a leak - kept the old login until maxLifetime, which is what a
 * rotation after a leaked password is meant to end. With a grace, it is
 * closed under its borrower once the grace is over; one borrowed after the
 * rotation is not touched.
 */
@Timeout(30)
class RotationGraceTest {

    @Test
    void aConnectionHeldOverTheGraceIsClosed() throws Exception {
        StubDataSource source = new StubDataSource();
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            Connection held = pool.getConnection();
            pool.rotateSecret(true, Duration.ofMillis(200));
            Connection fresh = pool.getConnection();
            long until = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (!held.isClosed() && System.nanoTime() < until) {
                Thread.sleep(20);
            }
            assertTrue(held.isClosed(), "the old login was kept past the grace");
            assertTrue(source.handedOut().get(0).closed.get(), "the driver's connection is open");
            assertFalse(fresh.isClosed(), "a connection of the new login was closed");
            fresh.close();
            held.close();                                // a no-op now, and no harm
        }
    }

    /** Within the grace the borrower keeps its connection; the idle ones go at once, counted. */
    @Test
    void withinTheGraceTheConnectionStaysAndTheIdleOnesAreCounted() throws Exception {
        StubDataSource source = new StubDataSource();
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(3);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            Connection held = pool.getConnection();
            Connection idle = pool.getConnection();
            idle.close();
            assertEquals(1, pool.rotateSecret(true, Duration.ofSeconds(5)),
                    "the idle connection closed at once was not counted");
            Thread.sleep(300);
            assertFalse(held.isClosed(), "closed before its grace was over");
            held.close();
        }
    }

    /**
     * The statement cache belongs to the borrower's thread: closed from the grace thread
     * while the borrower took or gave back a statement, it broke in the one thread and the
     * other - a ConcurrentModificationException ended the grace's loop, and the other
     * old-login connections were never closed. The grace closes the connection only; the
     * cache goes when the borrower gives the connection back.
     */
    @Test
    void theGraceLeavesTheBorrowersStatementCacheToTheBorrower() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.cacheable = true);
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            Connection held = pool.getConnection();
            try (PreparedStatement statement = held.prepareStatement("select 1")) {
                assertFalse(statement.isClosed());           // closed, it stays in the cache
            }
            StubDataSource.StubConnection physical = source.handedOut().getFirst();
            FakePreparedStatement cached = physical.prepared.getFirst();
            assertEquals(0, cached.closes.get(), "the cache did not keep it - the test proves nothing");
            pool.rotateSecret(false, Duration.ZERO);
            // The driver's connection, not the handle: the grace marks the handle closed
            // first and closes the driver's connection last, after anything it does to the
            // cache.
            long until = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (!physical.closed.get() && System.nanoTime() < until) {
                Thread.sleep(10);
            }
            assertTrue(physical.closed.get(), "the grace did not close the old login");
            assertTrue(held.isClosed());
            assertTrue(cached.closedBy == null,
                    "the borrower's statement cache was closed from " + cached.closedBy);
            held.close();
            assertSame(Thread.currentThread(), cached.closedBy,
                    "the cache was not closed when the borrower gave the connection back");
        }
    }
}
