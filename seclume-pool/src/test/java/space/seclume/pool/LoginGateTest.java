package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** How many logins a pool begins at once - see {@link LoginGate}. */
@Timeout(60)
class LoginGateTest {

    private static final long MILLI = 1_000_000L;
    private static final SQLException BUSY = new SQLTransientConnectionException("busy", "08004");

    /** One round: every place taken at {@code now}, every login through after {@code took}. */
    private static int round(LoginGate gate, long now, long took) {
        int entered = 0;
        while (gate.tryEnter(now)) {
            entered++;
        }
        for (int i = 0; i < entered; i++) {
            gate.succeeded(now, now + took);
        }
        return entered;
    }

    @Test
    void aHealthyDatabaseIsLoggedInToWithMoreAndMoreAtOnce() {
        LoginGate gate = new LoginGate(20);
        List<Integer> rounds = new ArrayList<>();
        for (int i = 1; i <= 6; i++) {
            rounds.add(round(gate, i * 100 * MILLI, 10 * MILLI));
        }
        assertEquals(4, rounds.get(0));
        assertTrue(rounds.get(1) > 4 && rounds.get(2) > rounds.get(1), rounds.toString());
        assertEquals(20, rounds.get(5), "never past the most: " + rounds);
    }

    @Test
    void aPoolSmallerThanTheFirstFewIsTheLimit() {
        assertEquals(2, round(new LoginGate(2), 0, MILLI));
        assertEquals(1, round(new LoginGate(0), 0, MILLI));
    }

    @Test
    void aRoundThatIsRefusedHalvesItOnceAndKeepsEverybodyOff() {
        LoginGate gate = new LoginGate(20);
        for (int i = 0; i < 4; i++) {
            assertTrue(gate.tryEnter(0));
        }
        for (int i = 0; i < 4; i++) {
            gate.refused(0, MILLI, BUSY);
        }
        assertEquals(2, gate.allowed(), "four refusals of one round are one piece of news");
        assertSame(BUSY, gate.refusal());
        assertFalse(gate.tryEnter(MILLI));
        assertEquals(0, gate.free(MILLI));
        long left = gate.pauseLeft(MILLI);
        assertTrue(left >= MILLI / 2 && left < 2 * MILLI, "" + left);

        long later = MILLI + left;
        assertTrue(gate.tryEnter(later));
        gate.succeeded(later, later + MILLI);
        assertNull(gate.refusal());
        assertEquals(2, gate.free(later + MILLI));
    }

    @Test
    void refusalAfterRefusalTheWaitGrowsAndEndsSomewhere() {
        LoginGate gate = new LoginGate(20);
        long now = 0;
        long last = 0;
        for (int i = 0; i < 20; i++) {
            assertTrue(gate.tryEnter(now), "round " + i);
            gate.refused(now, now + 1, BUSY);
            now += 1;
            last = gate.pauseLeft(now);
            now += last;
        }
        assertEquals(1, gate.allowed());
        assertTrue(last >= 50 * MILLI && last <= 150 * MILLI, "" + last);
    }

    @Test
    void loginsFarSlowerThanUsualHalveItAndAreGotUsedTo() {
        LoginGate gate = new LoginGate(20);
        for (int i = 1; i <= 4; i++) {
            round(gate, i * 1000 * MILLI, 10 * MILLI);
        }
        int before = gate.allowed();
        round(gate, 5 * 1000 * MILLI, 400 * MILLI);
        assertTrue(gate.allowed() < before, before + " -> " + gate.allowed());

        // Further away from now on: that is not a slow database for good.
        for (int i = 6; i <= 65; i++) {
            round(gate, i * 1000 * MILLI, 400 * MILLI);
        }
        assertEquals(20, gate.allowed());
    }

    @Test
    void afterAQuietTimeItBeginsWithAFewAgain() {
        LoginGate gate = new LoginGate(20);
        long now = 0;
        for (int i = 0; i < 6; i++) {
            round(gate, now += 100 * MILLI, 10 * MILLI);
        }
        assertEquals(20, gate.allowed());
        assertEquals(LoginGate.FIRST, round(gate, now + LoginGate.QUIET_NANOS + 20 * MILLI, MILLI));
    }

    @Test
    void aTimeIsQuietWhenNobodyLogsInAndItLastedLongerThanThat() {
        LoginGate gate = new LoginGate(20);
        long now = 0;
        for (int i = 0; i < 6; i++) {
            round(gate, now += 100 * MILLI, 10 * MILLI);
        }
        long ended = now + 10 * MILLI;
        assertTrue(gate.tryEnter(ended + LoginGate.QUIET_NANOS));
        assertEquals(20, gate.allowed(), "just as long is not longer");
        assertTrue(gate.tryEnter(ended + 3 * LoginGate.QUIET_NANOS));
        assertEquals(20, gate.allowed(), "a login was still under way");
    }

    /** What is allowed after logins one after the other, each beginning when the last one ended. */
    private static int allowedAfter(long... took) {
        LoginGate gate = new LoginGate(20);
        long now = 0;
        for (long one : took) {
            assertTrue(gate.tryEnter(now));
            gate.succeeded(now, now + one);
            now += one;
        }
        return gate.allowed();
    }

    @Test
    void slowIsMoreThanFourTimesTheUsualAndFiftyMilliseconds() {
        assertEquals(4, allowedAfter(10 * MILLI, 90 * MILLI));
        assertEquals(2, allowedAfter(10 * MILLI, 90 * MILLI + 1));
    }

    @Test
    void whatIsUsualDriftsUpByAnEighthAndNeverStandsStill() {
        long usual = 800 + 800 / 8 + 1;
        assertEquals(4, allowedAfter(800, MILLI, 4 * usual + 50 * MILLI));
        assertEquals(2, allowedAfter(800, MILLI, 4 * usual + 50 * MILLI + 1));
    }

    @Test
    void aLoginThatBeganWhenItWasLoweredIsOfTheNextRound() {
        assertEquals(1, allowedAfter(10 * MILLI, 400 * MILLI, 400 * MILLI));
    }

    @Test
    void aPlaceThatIsTakenIsNotFree() {
        LoginGate gate = new LoginGate(20);
        assertTrue(gate.tryEnter(0));
        assertEquals(3, gate.free(0));
    }

    @Test
    void aFailureThatIsNotAboutLoadChangesNothing() {
        LoginGate gate = new LoginGate(20);
        assertTrue(gate.tryEnter(0));
        gate.failed(MILLI);
        assertEquals(4, gate.allowed());
        assertEquals(4, gate.free(MILLI));
    }

    @Test
    void whoHasToHaveAPlaceWaitsForOneAndNotForever() throws Exception {
        LoginGate gate = new LoginGate(1);
        long began = System.nanoTime();
        assertTrue(gate.enter(began));
        assertFalse(gate.enter(System.nanoTime() + 20 * MILLI));
        try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Boolean> waiting = threads.submit(
                    () -> gate.enter(System.nanoTime() + TimeUnit.SECONDS.toNanos(30)));
            Thread.sleep(20);
            gate.succeeded(began, System.nanoTime());
            assertTrue(waiting.get(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void whoHasToHaveAPlaceGetsItWhenThePauseIsOverAndNotAtTheDeadline() throws Exception {
        LoginGate gate = new LoginGate(1);
        long began = System.nanoTime();
        assertTrue(gate.tryEnter(began));
        gate.refused(began, began + 200 * MILLI, BUSY);   // nobody before then
        assertTrue(gate.enter(began + TimeUnit.SECONDS.toNanos(20)));
        long took = System.nanoTime() - began;
        assertTrue(took >= 200 * MILLI && took < TimeUnit.SECONDS.toNanos(10), "" + took);
    }

    // ---- in a pool ---------------------------------------------------------

    /** Counts how many logins run at once, and holds each for a while. */
    private static DataSource counted(DataSource behind, AtomicInteger now, AtomicInteger most,
                                      long millis, AtomicBoolean refusing) {
        return (DataSource) java.lang.reflect.Proxy.newProxyInstance(LoginGateTest.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, arguments) -> {
                    if (!method.getName().equals("getConnection")) {
                        return method.invoke(behind, arguments);
                    }
                    most.accumulateAndGet(now.incrementAndGet(), Math::max);
                    try {
                        Thread.sleep(millis);
                        if (refusing.get()) {
                            throw new SQLTransientConnectionException("too many clients", "53300");
                        }
                        return behind.getConnection();
                    } finally {
                        now.decrementAndGet();
                    }
                });
    }

    private static PoolSettings settings(int size, int logins) {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(size);
        settings.setMinimumIdle(0);
        settings.setMaximumConcurrentLogins(logins);
        settings.setConnectionTimeout(Duration.ofSeconds(20));
        return settings;
    }

    @Test
    void aColdPoolAskedByEverybodyAtOnceStaysAtTheConfiguredLimitAndServesAll() throws Exception {
        AtomicInteger most = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(counted(new StubDataSource(), new AtomicInteger(),
                most, 5, new AtomicBoolean()), settings(30, 3))) {
            borrowAtOnce(pool, 30);
            assertEquals(3, most.get());
        }
    }

    @Test
    void withoutALimitItGrowsPastTheFirstFew() throws Exception {
        AtomicInteger most = new AtomicInteger();
        try (SeclumePool pool = new SeclumePool(counted(new StubDataSource(), new AtomicInteger(),
                most, 5, new AtomicBoolean()), settings(40, 0))) {
            borrowAtOnce(pool, 40);
            assertTrue(most.get() > LoginGate.FIRST && most.get() < 40, "" + most.get());
        }
    }

    @Test
    void aDatabaseThatRefusesIsNotStormedAndServesOnceItIsBack() throws Exception {
        AtomicInteger logins = new AtomicInteger();
        AtomicBoolean refusing = new AtomicBoolean(true);
        DataSource behind = new StubDataSource();
        DataSource source = counted(behind, new AtomicInteger() {
        }, logins, 0, refusing);
        AtomicInteger attempts = new AtomicInteger();
        DataSource counting = (DataSource) java.lang.reflect.Proxy.newProxyInstance(
                LoginGateTest.class.getClassLoader(), new Class<?>[] {DataSource.class},
                (proxy, method, arguments) -> {
                    if (method.getName().equals("getConnection")) {
                        attempts.incrementAndGet();
                        return source.getConnection();
                    }
                    return method.invoke(source, arguments);
                });
        try (SeclumePool pool = new SeclumePool(counting, settings(40, 0));
             var threads = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> borrows = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                borrows.add(threads.submit(() -> {
                    try (Connection connection = pool.getConnection()) {
                        return connection.isClosed();
                    }
                }));
            }
            Thread.sleep(1000);
            int tried = attempts.get();
            assertTrue(tried < 60, "40 waiters tried " + tried + " logins in a second");
            refusing.set(false);
            for (Future<?> borrow : borrows) {
                borrow.get(10, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void whoRunsOutOfTimeIsToldWhatTheServerSaid() {
        PoolSettings settings = settings(2, 0);
        settings.setConnectionTimeout(Duration.ofMillis(200));
        try (SeclumePool pool = new SeclumePool(counted(new StubDataSource(), new AtomicInteger(),
                new AtomicInteger(), 0, new AtomicBoolean(true)), settings)) {
            SQLException late = assertThrows(SQLTransientConnectionException.class, pool::getConnection);
            assertTrue(late.getMessage().contains("too many clients"), late.getMessage());
        }
    }

    private static void borrowAtOnce(SeclumePool pool, int count) throws Exception {
        CountDownLatch all = new CountDownLatch(count);
        try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> borrows = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                borrows.add(threads.submit(() -> {
                    try (Connection connection = pool.getConnection()) {
                        all.countDown();
                        // Held until everybody has one: each needs a login of its own.
                        return all.await(15, TimeUnit.SECONDS) && !connection.isClosed();
                    }
                }));
            }
            for (Future<?> borrow : borrows) {
                assertEquals(true, borrow.get(20, TimeUnit.SECONDS));
            }
        }
    }
}
