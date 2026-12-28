package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.sql.Statement;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * Who logs in next when only one may at a time: a borrower, the stock keeping, a connection that
 * broke. The waiters' safety net is lengthened, so that each is served because it was woken.
 *
 * <p>Isolated: the safety net is the pool's, for every pool in the JVM.
 */
@Isolated
@Timeout(60)
class LoginTurnsTest {

    /** What happens at a login before it goes through, by the thread that logs in. */
    private interface Login {
        void begin(boolean housekeeper) throws SQLException;
    }

    private final StubDataSource behind = new StubDataSource();
    private final ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor();
    private final CountDownLatch letGo = new CountDownLatch(1);
    private long first;
    private long most;

    @BeforeEach
    void lengthenTheSafetyNet() {
        first = SeclumePool.PARK_NANOS;
        most = SeclumePool.PARK_MAX_NANOS;
        SeclumePool.PARK_NANOS = TimeUnit.MINUTES.toNanos(1);
        SeclumePool.PARK_MAX_NANOS = TimeUnit.MINUTES.toNanos(1);
    }

    @AfterEach
    void restoreIt() {
        SeclumePool.PARK_NANOS = first;
        SeclumePool.PARK_MAX_NANOS = most;
        letGo.countDown();
        threads.shutdownNow();
    }

    private DataSource source(Login login) {
        return (DataSource) Proxy.newProxyInstance(LoginTurnsTest.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, arguments) -> {
                    if (!method.getName().equals("getConnection")) {
                        return method.invoke(behind, arguments);
                    }
                    login.begin(Thread.currentThread().getName().endsWith("-housekeeper"));
                    return behind.getConnection();
                });
    }

    private static PoolSettings settings(int minimumIdle, Duration timeout) {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(3);
        settings.setMinimumIdle(minimumIdle);
        settings.setMaximumConcurrentLogins(1);
        settings.setConnectionTimeout(timeout);
        settings.setValidationTimeout(Duration.ofMillis(250));   // a housekeeping round each
        settings.setValidationBypassWindow(Duration.ofMinutes(5));
        return settings;
    }

    /** Borrows and keeps it: a connection given back would wake somebody too. */
    private Future<?> borrower(SeclumePool pool, CountDownLatch served) {
        return threads.submit(() -> {
            try (Connection connection = pool.getConnection()) {
                served.countDown();
                letGo.await();
                return connection.isClosed();
            }
        });
    }

    private static void untilWaiting(SeclumePool pool, int n) throws InterruptedException {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (pool.waitingCount() < n) {
            assertTrue(System.nanoTime() < until, "nobody started waiting");
            Thread.sleep(1);
        }
        Thread.sleep(50);   // and has gone to sleep
    }

    private static void hold(CountDownLatch latch) throws SQLException {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("interrupted", "08006", e);
        }
    }

    @Test
    void whoWaitsForTheTurnIsWokenWhenALoginHasEnded() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> hold(slow)),
                settings(0, Duration.ofSeconds(50)))) {
            CountDownLatch served = new CountDownLatch(3);
            for (int i = 0; i < 3; i++) {
                borrower(pool, served);
            }
            untilWaiting(pool, 3);
            slow.countDown();
            assertTrue(served.await(10, TimeUnit.SECONDS), "a place was free and a waiter slept");
            letGo.countDown();
        }
    }

    @Test
    void aRefusedLoginIsTriedAgainAfterThePauseAndNotAfterTheSafetyNet() throws Exception {
        AtomicBoolean refused = new AtomicBoolean();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (refused.compareAndSet(false, true)) {
                throw new SQLTransientConnectionException("too many clients", "53300");
            }
        }), settings(0, Duration.ofSeconds(50)))) {
            CountDownLatch served = new CountDownLatch(1);
            borrower(pool, served);
            assertTrue(served.await(10, TimeUnit.SECONDS), "nobody tried again");
            letGo.countDown();
        }
    }

    @Test
    void aLoginForStockTakesItsTurnToo() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        AtomicInteger forStock = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (housekeeper) {
                forStock.incrementAndGet();
            } else {
                hold(slow);
            }
        }), settings(1, Duration.ofSeconds(50)))) {
            CountDownLatch served = new CountDownLatch(1);
            borrower(pool, served);
            Thread.sleep(900);   // several rounds of housekeeping
            assertEquals(0, forStock.get(), "a second login at once");
            slow.countDown();
            assertTrue(served.await(10, TimeUnit.SECONDS));
            CountDownLatch others = new CountDownLatch(2);
            borrower(pool, others);
            borrower(pool, others);
            assertTrue(others.await(10, TimeUnit.SECONDS),
                    "a round whose turn it was not kept a connection's permit");
            letGo.countDown();
        }
    }

    @Test
    void aLoginForStockGivesItsPlaceBack() throws Exception {
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> { }),
                settings(1, Duration.ofSeconds(5)))) {
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (pool.idleCount() < 1) {
                assertTrue(System.nanoTime() < until, "no stock was opened");
                Thread.sleep(5);
            }
            try (Connection one = pool.getConnection(); Connection two = pool.getConnection();
                 Connection three = pool.getConnection()) {
                assertFalse(one.isClosed() || two.isClosed() || three.isClosed());
            }
        }
    }

    @Test
    void whoWaitsIsWokenByALoginForStockThatFailed() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        CountDownLatch begun = new CountDownLatch(1);
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (housekeeper) {
                begun.countDown();
                hold(slow);
                throw new SQLException("not for the housekeeper", "28000");
            }
        }), settings(1, Duration.ofSeconds(50)))) {
            assertTrue(begun.await(10, TimeUnit.SECONDS));
            CountDownLatch served = new CountDownLatch(1);
            borrower(pool, served);
            untilWaiting(pool, 1);
            slow.countDown();
            assertTrue(served.await(10, TimeUnit.SECONDS), "a place was free and a waiter slept");
            letGo.countDown();
        }
    }

    // ---- a connection that broke -------------------------------------------

    @Test
    void aBrokenConnectionWaitsForItsTurnToBeReplaced() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        AtomicInteger logins = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (logins.incrementAndGet() == 2) {
                hold(slow);
            }
        }), settings(0, Duration.ofSeconds(20)));
             Connection mine = pool.getConnection()) {
            CountDownLatch served = new CountDownLatch(1);
            borrower(pool, served);
            untilWaiting(pool, 1);
            behind.handedOut().getFirst().broken = true;
            Future<Boolean> renewed = threads.submit(() -> {
                try (Statement statement = mine.createStatement()) {
                    return statement != null;
                }
            });
            Thread.sleep(200);
            assertFalse(renewed.isDone(), "neither waited nor failed");
            assertEquals(2, logins.get(), "a second login at once");
            slow.countDown();
            assertTrue(renewed.get(10, TimeUnit.SECONDS));
            assertEquals(1, pool.statistics().renewed());
            letGo.countDown();
        }
    }

    @Test
    void aBrokenConnectionWhoseTurnDoesNotComeIsReportedInTime() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        AtomicInteger logins = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (logins.incrementAndGet() == 2) {
                hold(slow);
            }
        }), settings(0, Duration.ofMillis(400)));
             Connection mine = pool.getConnection()) {
            borrower(pool, new CountDownLatch(1));
            untilWaiting(pool, 1);
            behind.handedOut().getFirst().broken = true;
            SQLException broke = assertThrows(SQLException.class, mine::createStatement);
            assertEquals(1, broke.getSuppressed().length);
            assertNotNull(broke.getSuppressed()[0].getMessage());
            assertTrue(broke.getSuppressed()[0].getMessage().contains("no login could begin"),
                    broke.getSuppressed()[0].getMessage());
            assertEquals(2, logins.get(), "it logged in without a turn");
            assertEquals(1, pool.statistics().timeouts());
            slow.countDown();
            letGo.countDown();
        }
    }

    @Test
    void whoWaitsIsWokenWhenABrokenConnectionHasBeenReplaced() throws Exception {
        CountDownLatch slow = new CountDownLatch(1);
        CountDownLatch begun = new CountDownLatch(1);
        AtomicInteger logins = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (logins.incrementAndGet() == 2) {
                begun.countDown();
                hold(slow);
            }
        }), settings(0, Duration.ofSeconds(50)));
             Connection mine = pool.getConnection()) {
            behind.handedOut().getFirst().broken = true;
            Future<Boolean> renewed = threads.submit(() -> {
                try (Statement statement = mine.createStatement()) {
                    return statement != null;
                }
            });
            assertTrue(begun.await(10, TimeUnit.SECONDS));
            CountDownLatch served = new CountDownLatch(1);
            borrower(pool, served);
            untilWaiting(pool, 1);
            slow.countDown();
            assertTrue(renewed.get(10, TimeUnit.SECONDS));
            assertTrue(served.await(10, TimeUnit.SECONDS), "a place was free and a waiter slept");
            letGo.countDown();
        }
    }

    @Test
    void aBrokenConnectionThatCannotBeReplacedGivesItsTurnBack() throws Exception {
        AtomicInteger logins = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(source(housekeeper -> {
            if (logins.incrementAndGet() == 2) {
                throw new SQLException("the password is not that any more", "28P01");
            }
        }), settings(0, Duration.ofSeconds(5)));
             Connection mine = pool.getConnection()) {
            behind.handedOut().getFirst().broken = true;
            assertThrows(SQLException.class, mine::createStatement);
            assertEquals(2, logins.get());
            try (Connection next = pool.getConnection()) {
                assertFalse(next.isClosed());
            }
        }
    }
}
