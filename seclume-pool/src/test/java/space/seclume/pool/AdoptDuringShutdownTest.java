package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class AdoptDuringShutdownTest {
    /** The two ends of the race: close() did not see the entry, or it did and has closed it. */
    @Test
    void whoClosesTheConnectionIsWhoeverHadItsEntry() throws Exception {
        SeclumePool pool = new SeclumePool(new StubDataSource(), new PoolSettings());
        Connection jdbc = new StubDataSource().getConnection();
        PoolEntry entry = new PoolEntry(jdbc, true, false, Connection.TRANSACTION_READ_COMMITTED);
        pool.refuseIfShut(entry);                            // open: nothing to say
        pool.close(Duration.ZERO);
        pool.entries.add(entry);
        SQLException unseen = assertThrows(SQLException.class, () -> pool.refuseIfShut(entry));
        assertFalse(unseen instanceof SeclumePool.Shut, "nobody closed it: it stays the caller's");
        assertEquals("this pool is closed", unseen.getMessage());
        assertTrue(pool.entries.isEmpty());
        SQLException seen = assertThrows(SQLException.class, () -> pool.refuseIfShut(entry));
        assertInstanceOf(SeclumePool.Shut.class, seen, "the entry was gone: close() had it");
        assertEquals("08003", seen.getSQLState());
    }

    @Test
    void whatIsAdoptedCountsAsBorrowed() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMinimumIdle(0);
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection handle = pool.adopt(new StubDataSource().getConnection())) {
            assertFalse(handle.isClosed());
            assertEquals(1, pool.activeCount());
        }
    }

    @Test
    void shutdownFinishesWhileAdoptionIsReadingTheDefaults() throws Exception {
        var entered = new CountDownLatch(1);
        var proceed = new CountDownLatch(1);
        var closed = new AtomicBoolean();
        var loader = getClass().getClassLoader();
        Connection jdbc = (Connection) Proxy.newProxyInstance(loader, new Class<?>[] {Connection.class},
                (target, method, args) -> switch (method.getName()) {
                    case "getMetaData" -> {
                        entered.countDown();
                        if (!proceed.await(10, TimeUnit.SECONDS)) {
                            throw new AssertionError("test timed out");
                        }
                        yield null;
                    }
                    case "getAutoCommit" -> true;
                    case "isReadOnly", "isWrapperFor" -> false;
                    case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                    case "isClosed" -> closed.get();
                    case "close" -> {
                        closed.set(true);
                        yield null;
                    }
                    default -> null;
                });
        var source = (DataSource) Proxy.newProxyInstance(loader, new Class<?>[] {DataSource.class},
                (target, method, args) -> { throw new AssertionError(method); });
        var settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setShutdownTimeout(Duration.ZERO);
        try (var pool = new SeclumePool(source, settings)) {
            var task = new FutureTask<>(() -> pool.adopt(jdbc));
            Thread.startVirtualThread(task);
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                pool.close(Duration.ZERO);
            } finally {
                proceed.countDown();
            }
            try (var handle = task.get(5, TimeUnit.SECONDS)) {
                fail("adopt returned after shutdown, active=" + pool.activeCount()
                        + ", closed=" + handle.isClosed());
            } catch (ExecutionException rejected) {
                assertInstanceOf(SQLException.class, rejected.getCause());
                assertEquals(0, pool.totalCount());
                assertFalse(closed.get(), "a refused connection remains the caller's");
            }
        }
    }
}
