package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A drain closes the connections it picks: the free ones at once, a lent one
 * when it comes back - never under its borrower - and leaves the others.
 */
@Timeout(30)
class DrainTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(4);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return settings;
    }

    @Test
    void theFreeOnesPickedCloseAtOnceTheLentOneOnItsReturn() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection a = pool.getConnection();
            Connection b = pool.getConnection();
            Connection c = pool.getConnection();
            b.close();
            c.close();
            StubDataSource.StubConnection first = source.handedOut().get(0);
            StubDataSource.StubConnection second = source.handedOut().get(1);
            StubDataSource.StubConnection third = source.handedOut().get(2);

            int closed = pool.drain(connection -> connection != third.proxy);

            assertEquals(1, closed, "the free one picked");
            assertTrue(second.closed.get());
            assertFalse(third.closed.get(), "one not picked was closed");
            assertFalse(first.closed.get(), "closed under its borrower");
            assertFalse(a.isClosed());
            try (Statement statement = a.createStatement()) {
                assertFalse(statement.isClosed(), "the borrower's work was disturbed");
            }
            a.close();
            assertTrue(first.closed.get(), "lent again after the drain");
            assertEquals(1, pool.drained());
            assertEquals(1, pool.idleCount());
        }
    }

    @Test
    void aPickedConnectionIsNeverLentAgain() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            Connection a = pool.getConnection();
            StubDataSource.StubConnection first = source.handedOut().get(0);
            pool.drain(connection -> connection == first.proxy);
            a.close();
            assertTrue(first.closed.get());
            try (Connection next = pool.getConnection()) {
                assertEquals(2, source.handedOut().size(), "a new one, not the drained one");
                assertFalse(next.isClosed());
            }
        }
    }

    @Test
    void aPredicateThatFailsKeepsTheConnection() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings())) {
            pool.getConnection().close();
            assertEquals(0, pool.drain(connection -> {
                throw new IllegalStateException("cannot tell");
            }));
            assertEquals(1, pool.idleCount());
        }
    }
}
