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
