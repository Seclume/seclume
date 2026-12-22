package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import space.seclume.RequestDeadline;

/** A borrow inside a request deadline waits the time the request has left, not the pool's timeout. */
class RequestDeadlineWaitTest {

    private static PoolSettings oneConnection() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setConnectionTimeout(Duration.ofSeconds(20));
        return settings;
    }

    @Test
    @SuppressWarnings("try")
    void theWaitEndsWithTheRequest() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), oneConnection());
             Connection held = pool.getConnection()) {
            long started = System.nanoTime();
            SQLTransientConnectionException waited = RequestDeadline.call(
                    Duration.ofMillis(200), () -> assertThrows(
                            SQLTransientConnectionException.class, pool::getConnection));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took >= 150 && took < 5000, "waited " + took + " ms");
            assertTrue(waited.getMessage().contains("request's deadline"), waited.getMessage());
        }
    }

    @Test
    void aRequestPastItsDeadlineIsGivenNothing() throws Exception {
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), oneConnection())) {
            pool.getConnection().close();               // a free one is there
            SQLTransientConnectionException refused = RequestDeadline.call(Duration.ZERO,
                    () -> assertThrows(SQLTransientConnectionException.class,
                            pool::getConnection));
            assertTrue(refused.getMessage().contains("had passed"), refused.getMessage());
            assertEquals(1, pool.statistics().timeouts(), "counted as one nobody got in time");
            try (Connection after = pool.getConnection()) {
                assertTrue(after.isValid(1), "the pool is as it was");
            }
        }
    }
}
