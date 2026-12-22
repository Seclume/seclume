package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A login under way while {@code rotateSecret(true)} runs may have used the old password, and
 * is parked after the rotation closed the idle connections. It used to sit there and be lent
 * once more; now it is closed wherever it is found idle, and the borrower gets a new login.
 */
@Timeout(60)
class RotationDuringLoginTest {

    @Test
    void aLoginRacingARotationThatClosesIdleConnectionsIsNotLent() throws Exception {
        StubDataSource source = new StubDataSource();
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(1);
        settings.setConnectionTimeout(Duration.ofSeconds(5));
        settings.setValidationTimeout(Duration.ofMillis(250));
        AtomicReference<SeclumePool> rotating = new AtomicReference<>();
        AtomicBoolean once = new AtomicBoolean();
        source.beforeReturn(connection -> {
            SeclumePool pool = rotating.get();
            if (pool != null && once.compareAndSet(false, true)) {
                pool.rotateSecret(true);                 // while this login is under way
            }
        });
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            try (Connection held = pool.getConnection()) {
                int before = source.openedCount();
                rotating.set(pool);
                // Housekeeping refills to minimumIdle: that login races the rotation.
                long until = System.nanoTime() + Duration.ofSeconds(20).toNanos();
                while (!(once.get() && pool.statistics().idle() == 1)
                        && System.nanoTime() < until) {
                    Thread.sleep(10);
                }
                assertTrue(once.get(), "no login ran into the rotation - the test proves nothing");
                StubDataSource.StubConnection racing = source.handedOut().get(before);
                try (Connection next = pool.getConnection()) {
                    assertNotSame(racing.proxy, ((PooledConnection) next).delegate(),
                            "a login of the old password was lent after the rotation");
                }
                assertTrue(racing.closed.get(), "the old-password login is still open");
                assertEquals(held.isClosed(), false);
            }
        }
    }
}
