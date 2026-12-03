package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The rebuild of a broken borrowed connection logs in anew - and the pool can
 * close while that login runs. Its sweep closed the old connection and could
 * not see the new one: an authenticated session, with its keys, that nothing
 * referenced and nothing would ever close.
 */
@Timeout(60)
class RenewDuringCloseTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        settings.setValidationBypassWindow(Duration.ofMinutes(5));
        return settings;
    }

    @Test
    void aPoolClosedDuringTheReloginClosesTheNewConnection() throws SQLException {
        StubDataSource source = new StubDataSource();
        AtomicReference<SeclumePool> created = new AtomicReference<>();
        SeclumePool pool = new SeclumePool(source, settings());
        created.set(pool);
        Connection borrowed = pool.getConnection();
        source.handedOut().get(0).broken = true;
        // The second login is the rebuild: the pool closes while it runs.
        source.beforeReturn(() -> {
            if (source.openedCount() == 2) {
                created.get().close(Duration.ZERO);
            }
        });

        SQLException failed = assertThrows(SQLException.class, borrowed::createStatement);

        assertEquals("08006", failed.getSQLState(), "the borrower hears of the first failure");
        assertEquals(2, source.openedCount());
        assertTrue(source.handedOut().get(1).closed.get(),
                "the connection opened for the rebuild outlived the pool");
        assertTrue(source.handedOut().get(0).closed.get());
    }

    @Test
    void theRebuiltConnectionNamesTheHandle() throws SQLException {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.fronted = true);
        try (SeclumePool pool = new SeclumePool(source, settings());
             Connection borrowed = pool.getConnection()) {
            assertSame(borrowed, source.handedOut().get(0).frontedBy);
            source.handedOut().get(0).broken = true;

            try (Statement statement = borrowed.createStatement()) {
                assertNotNull(statement);
            }

            assertSame(borrowed, source.handedOut().get(1).frontedBy,
                    "the new connection's metadata and results named the driver's own connection");
        }
    }
}
