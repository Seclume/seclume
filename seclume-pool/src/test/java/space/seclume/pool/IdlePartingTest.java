package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;

/**
 * Free connections from one pool into another: {@link SeclumePool#partIdle} and
 * {@link SeclumePool#adoptIdle}. What must not happen is a way round a rule - a connection
 * that outlives its lifetime, or an old password, by changing pools.
 *
 * <p>No database: the connections are stand-ins.
 */
class IdlePartingTest {

    private final AtomicInteger logins = new AtomicInteger();

    @Test
    void aFreeConnectionGoesOverAndIsLentThereWithoutALogin() throws Exception {
        try (SeclumePool from = new SeclumePool(source(), settings());
             SeclumePool to = new SeclumePool(noDatabase(), settings())) {
            from.getConnection().close();
            SeclumePool.Parted parted = from.partIdle();
            assertNotNull(parted);
            assertEquals(0, from.totalCount());
            assertNull(from.partIdle(), "nothing else was free");
            assertTrue(to.adoptIdle(parted.connection(), parted.age()));
            assertEquals(1, to.idleCount());
            try (Connection lent = to.getConnection()) {          // its source would refuse
                assertTrue(lent.isValid(1));
            }
            assertEquals(1, logins.get());
        }
    }

    @Test
    void aLentConnectionIsNotGiven() throws Exception {
        try (SeclumePool from = new SeclumePool(source(), settings());
             Connection lent = from.getConnection()) {
            assertNull(from.partIdle());
            assertFalse(lent.isClosed());
        }
    }

    @Test
    void theLifetimeCountsFromTheLogin() throws Exception {
        PoolSettings bounded = settings();
        bounded.setMaxLifetime(Duration.ofMinutes(30));
        try (SeclumePool to = new SeclumePool(noDatabase(), bounded)) {
            assertFalse(to.adoptIdle(connection(true), Duration.ofMinutes(30)));
            assertEquals(0, to.totalCount());
            assertTrue(to.adoptIdle(connection(true), Duration.ofMinutes(29)));
            SeclumePool.Parted on = to.partIdle();
            assertTrue(on.age().compareTo(Duration.ofMinutes(29)) >= 0,
                    "the age was forgotten on the way: " + on.age());
        }
    }

    @Test
    void aLoginFromBeforeTheRotationIsRefused() throws Exception {
        try (SeclumePool to = new SeclumePool(noDatabase(), settings())) {
            to.rotateSecret(true);
            assertFalse(to.adoptIdle(connection(true), Duration.ofSeconds(5)));
            Thread.sleep(50);
            assertTrue(to.adoptIdle(connection(true), Duration.ofMillis(1)),
                    "one from after it was refused as well");
        }
    }

    @Test
    void aRotatedConnectionIsNotGiven() throws Exception {
        try (SeclumePool from = new SeclumePool(source(), settings())) {
            from.getConnection().close();
            from.rotateSecret(false);
            assertNull(from.partIdle());
            assertEquals(0, from.totalCount());
        }
    }

    @Test
    void whereTheCredentialEndsNothingGoesOrComes() throws Exception {
        PoolSettings ending = settings();
        ending.setCredentialExpiry(() -> Instant.now().plusSeconds(3600));
        PoolSettings unknown = settings();
        unknown.setMaxLifetime(Duration.ofMinutes(30));
        unknown.setCredentialExpiry(() -> {
            throw new IllegalStateException("cannot say");
        });
        for (PoolSettings one : new PoolSettings[] {ending, unknown}) {
            try (SeclumePool pool = new SeclumePool(source(), one)) {
                pool.getConnection().close();
                assertNull(pool.partIdle());
                assertFalse(pool.adoptIdle(connection(true), Duration.ofSeconds(1)));
                assertEquals(1, pool.totalCount());
            }
        }
    }

    @Test
    void refusalsCostNoPermit() throws Exception {
        PoolSettings one = settings();
        one.setMaximumPoolSize(1);
        try (SeclumePool to = new SeclumePool(noDatabase(), one)) {
            for (int i = 0; i < 5; i++) {
                assertFalse(to.adoptIdle(connection(false), Duration.ZERO), "it does not answer");
            }
            assertTrue(to.adoptIdle(connection(true), Duration.ZERO));
            assertFalse(to.adoptIdle(connection(true), Duration.ZERO), "past its size");
            assertEquals(1, to.totalCount());
        }
    }

    @Test
    void aPoolGivingUpItsConnectionsDoesNotRefill() throws Exception {
        PoolSettings stocked = settings();
        stocked.setMinimumIdle(2);
        stocked.setValidationTimeout(Duration.ofMillis(250));
        try (SeclumePool from = new SeclumePool(source(), stocked)) {
            from.warmup();
            assertNotNull(from.partIdle());
            assertNotNull(from.partIdle());
            int before = logins.get();
            Thread.sleep(1200);
            assertEquals(before, logins.get(), "it logged in anew for those that left");
            from.getConnection().close();                         // a borrower still gets one
            assertEquals(before + 1, logins.get());
        }
    }

    @Test
    void aClosedPoolGivesAndTakesNothing() throws Exception {
        SeclumePool pool = new SeclumePool(source(), settings());
        pool.close();
        assertThrows(SQLException.class, pool::partIdle);
        assertFalse(pool.adoptIdle(connection(true), Duration.ZERO));
        assertEquals(0, pool.totalCount());
    }

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setName("idle-parting-test");
        settings.setMaximumPoolSize(4);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(1));
        return settings;
    }

    private DataSource source() {
        return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    logins.incrementAndGet();
                    return connection(true);
                });
    }

    private static DataSource noDatabase() {
        return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    throw new SQLException("no database in this test: " + method.getName());
                });
    }

    /** Read committed, auto-commit on, open; {@code answers} is what isValid says. */
    private static Connection connection(boolean answers) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) ->
                        switch (method.getName()) {
                            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                            case "getAutoCommit" -> true;
                            case "isValid" -> answers;
                            case "equals" -> proxy == args[0];
                            case "hashCode" -> System.identityHashCode(proxy);
                            case "toString" -> "stand-in";
                            default -> {
                                Class<?> type = method.getReturnType();
                                yield type == boolean.class ? (Object) false
                                        : type == int.class ? (Object) 0
                                        : type == long.class ? (Object) 0L : null;
                            }
                        });
    }
}
