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

    /** A pool of one whose free connection keeps a prepared statement, run {@code whenClosed}. */
    private static FakePreparedStatement kept(SeclumePool pool, StubDataSource source,
            Runnable whenClosed) throws SQLException {
        try (Connection lent = pool.getConnection()) {
            source.handedOut().get(0).cacheable = true;
            try (java.sql.PreparedStatement used = lent.prepareStatement("select 1")) {
                assertNotNull(used);
            }
        }
        FakePreparedStatement statement = source.handedOut().get(0).prepared.get(0);
        assertFalse(statement.closed, "not kept");
        statement.whenClosed = whenClosed;
        return statement;
    }

    private static PoolSettings one() {
        PoolSettings one = settings();
        one.setMaximumPoolSize(1);
        one.setStatementCacheSize(4);
        return one;
    }

    @Test
    void whatIsGivenTakesNoStatementAlongAndLeavesItsPlace() throws Exception {
        StubDataSource source = new StubDataSource();
        try (SeclumePool from = new SeclumePool(source, one())) {
            FakePreparedStatement statement = kept(from, source, () -> { });
            SeclumePool.Parted parted = from.partIdle();
            assertTrue(statement.closed, "the next pool cannot know of it");
            assertFalse(parted.connection().isClosed());
            assertTrue(from.report().contains("handed on 1, taken in 0"), from.report());
            from.getConnection().close();                         // a place for another
            assertEquals(2, source.openedCount());
            assertNotNull(from.partIdle());
            assertTrue(from.adoptIdle(parted.connection(), parted.age()));
            assertTrue(from.report().contains("handed on 2, taken in 1"), from.report());
        }
    }

    /** Someone who began to wait while a connection was leaving opens one in its place. */
    @Test
    void whoeverWaitsIsToldOfThePlace() throws Exception {
        PoolSettings patient = one();
        patient.setConnectionTimeout(Duration.ofSeconds(20));
        StubDataSource source = new StubDataSource();
        long parks = SeclumePool.PARK_NANOS;
        SeclumePool.PARK_NANOS = Duration.ofSeconds(60).toNanos();   // no look without a signal
        try (SeclumePool from = new SeclumePool(source, patient)) {
            java.util.concurrent.FutureTask<Boolean> waits = new java.util.concurrent.FutureTask<>(
                    () -> {
                        try (Connection lent = from.getConnection()) {
                            return lent.isValid(1);
                        }
                    });
            kept(from, source, () -> {
                Thread borrower = Thread.ofPlatform().daemon().start(waits);
                while (borrower.getState() != Thread.State.TIMED_WAITING) {
                    Thread.onSpinWait();
                }
            });
            assertNotNull(from.partIdle());
            assertTrue(waits.get(10, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            SeclumePool.PARK_NANOS = parks;
        }
    }

    @Test
    void aPoolClosedMeanwhileGivesNothing() throws Exception {
        StubDataSource source = new StubDataSource();
        SeclumePool from = new SeclumePool(source, one());
        FakePreparedStatement[] statement = new FakePreparedStatement[1];
        statement[0] = kept(from, source, () -> {
            statement[0].whenClosed = null;
            from.close(Duration.ZERO);
        });
        assertNull(from.partIdle(), "it is close()'s, which closed it");
        assertTrue(source.handedOut().get(0).closed.get());
    }

    @Test
    void aPoolWithoutALifetimeGivesAndOneWithItGivesNothingTooOld() throws Exception {
        PoolSettings endless = settings();
        endless.setMaxLifetime(Duration.ZERO);
        try (SeclumePool from = new SeclumePool(source(), endless)) {
            from.getConnection().close();
            assertNotNull(from.partIdle());
        }
        PoolSettings bounded = settings();
        bounded.setMaxLifetime(Duration.ofMinutes(30));
        try (SeclumePool from = new SeclumePool(source(), bounded)) {
            assertTrue(from.adoptIdle(connection(true),
                    Duration.ofMinutes(30).minusMillis(200)));
            Thread.sleep(250);
            assertNull(from.partIdle());
            assertEquals(0, from.totalCount());
        }
    }

    /** The login's own end counts, whatever the source says by now. */
    @Test
    void aLoginThatEndsIsNotGivenAndOneThatNeverDoesIs() throws Exception {
        java.util.concurrent.atomic.AtomicReference<Instant> ends =
                new java.util.concurrent.atomic.AtomicReference<>(Instant.now().plusSeconds(3600));
        PoolSettings expiring = settings();
        expiring.setCredentialExpiry(ends::get);
        try (SeclumePool from = new SeclumePool(source(), expiring)) {
            from.getConnection().close();
            ends.set(null);
            assertNull(from.partIdle());
            from.getConnection().close();
            assertNotNull(from.partIdle());
        }
    }

    @Test
    void aSessionWhoseResetWasRefusedIsNotGiven() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(connection -> connection.sessionReset = new space.seclume.SessionReset() {
            @Override
            public boolean sessionStateChanged() {
                return true;
            }

            @Override
            public boolean resetSessionState() {
                return true;
            }

            @Override
            public boolean resetOwed() {
                return true;
            }

            @Override
            public void settleReset() throws SQLException {
                throw new SQLException("refused (decoy)");
            }
        });
        try (SeclumePool from = new SeclumePool(source, settings())) {
            try (Connection lent = from.getConnection();
                 java.sql.Statement used = lent.createStatement()) {
                assertNotNull(used);
            }
            assertNull(from.partIdle());
            assertEquals(0, from.totalCount());
        }
    }

    /** A stand-in that answers isValid after {@code meanwhile}, and notes what it is asked for. */
    private static Connection asked(Runnable meanwhile, java.util.List<Object> types) {
        Connection plain = connection(true);
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    if (method.getName().equals("isValid")) {
                        meanwhile.run();
                    }
                    if (method.getName().equals("isWrapperFor")) {
                        types.add(args[0]);
                    }
                    return method.invoke(plain, args);
                });
    }

    @Test
    void whatHappensToThePoolWhileItAsksCounts() throws Exception {
        java.util.List<Object> types = new java.util.ArrayList<>();
        try (SeclumePool to = new SeclumePool(noDatabase(), one())) {
            assertFalse(to.adoptIdle(asked(() -> to.rotateSecret(false), types), Duration.ZERO));
            assertEquals(0, to.totalCount());
            assertTrue(to.adoptIdle(connection(true), Duration.ZERO), "its place was not given back");
            assertNotNull(to.partIdle());
            assertFalse(to.adoptIdle(asked(to::close, types), Duration.ZERO));
            assertEquals(0, to.totalCount());
        }
    }

    /** A pool that looks for leaks has the statements of an adopted connection traced too. */
    @Test
    void theLeakDetectionReachesWhatWasAdopted() throws Exception {
        for (Duration threshold : new Duration[] {Duration.ZERO, Duration.ofMinutes(5)}) {
            PoolSettings settings = settings();
            settings.setLeakDetectionThreshold(threshold);
            java.util.List<Object> types = new java.util.ArrayList<>();
            try (SeclumePool to = new SeclumePool(noDatabase(), settings)) {
                assertTrue(to.adoptIdle(asked(() -> { }, types), Duration.ZERO));
                assertEquals(!threshold.isZero(),
                        types.contains(space.seclume.OpenStatements.class));
            }
        }
    }
}
