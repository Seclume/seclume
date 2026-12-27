package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Connections opened together do not end together. With one lifetime for all, a pool of
 * twenty closed and opened twenty in the same second, every half an hour, each login with its
 * call to the secret source.
 */
class LifetimeSpreadTest {

    private static final Duration HALF_AN_HOUR = Duration.ofMinutes(30);

    private static PoolEntry entry(Duration age) throws Exception {
        return new PoolEntry(new StubDataSource().getConnection(), age.toNanos());
    }

    @Test
    void eachConnectionHasAShareOfItsOwnAndNoneLivesLonger() {
        long most = HALF_AN_HOUR.toNanos();
        long least = HALF_AN_HOUR.minusSeconds(45).toNanos();
        assertEquals(most, PoolEntry.lifetimeNanos(most, 0));
        long before = most + 1;
        for (int place = 0; place < PoolEntry.PLACES; place++) {
            long lifetime = PoolEntry.lifetimeNanos(most, place);
            assertTrue(lifetime < before && lifetime >= least, place + ": " + lifetime);
            before = lifetime;
        }
        assertTrue(before < least + Duration.ofSeconds(1).toNanos(), "the whole fortieth is used");
        // Whatever the longest is, nothing overflows.
        assertTrue(PoolEntry.lifetimeNanos(Long.MAX_VALUE, PoolEntry.PLACES - 1) > 0);
    }

    @Test
    void aShortLifetimeStandsAsItIs() {
        for (int place : new int[] {0, 1, PoolEntry.PLACES - 1}) {
            assertEquals(250_000_000L, PoolEntry.lifetimeNanos(250_000_000L, place));
            assertEquals(10_000_000_000L, PoolEntry.lifetimeNanos(10_000_000_000L, place));
        }
    }

    @Test
    void thePoolAsksTheEntry() throws Exception {
        Set<Boolean> answers = new HashSet<>();
        long now = System.nanoTime();
        for (int i = 0; i < 2_000; i++) {
            // In the middle of the spread: some are past theirs, some are not.
            answers.add(entry(HALF_AN_HOUR.minusSeconds(22)).isPastLifetime(HALF_AN_HOUR, now));
            assertTrue(entry(HALF_AN_HOUR.plusSeconds(1)).isPastLifetime(HALF_AN_HOUR, now));
            assertFalse(entry(HALF_AN_HOUR.minusSeconds(46)).isPastLifetime(HALF_AN_HOUR, now));
            assertFalse(entry(HALF_AN_HOUR.plusDays(9)).isPastLifetime(Duration.ZERO, now));
        }
        assertEquals(Set.of(true, false), answers);
    }

    @Test
    void theLastInstantOfALifetimeIsPartOfIt() throws Exception {
        Duration most = Duration.ofSeconds(5);        // short: without a spread
        PoolEntry entry = entry(Duration.ZERO);
        long created = -entry.ageNanos(0);
        assertFalse(entry.isPastLifetime(most, created + most.toNanos()));
        assertTrue(entry.isPastLifetime(most, created + most.toNanos() + 1));
    }

    /** Housekeeping does not come by in this test: the return and the borrow look themselves. */
    @Test
    void aConnectionPastItsLifetimeIsNeitherKeptNorLent() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setValidationTimeout(Duration.ofMinutes(1));
        settings.setValidationBypassWindow(Duration.ofMinutes(1));
        settings.setIdleTimeout(Duration.ZERO);
        settings.setMaxLifetime(Duration.ofMillis(400));
        StubDataSource source = new StubDataSource();
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            pool.getConnection().close();
            assertEquals(1, pool.idleCount(), "young: it is kept");
            Thread.sleep(500);
            try (Connection lent = pool.getConnection()) {
                assertTrue(source.handedOut().get(0).closed.get(), "it was lent past its lifetime");
                assertEquals(2, source.openedCount());
                Thread.sleep(500);
                assertFalse(lent.isClosed(), "a borrow is not cut short");
            }
            assertEquals(0, pool.idleCount(), "it was kept past its lifetime");
            assertTrue(source.handedOut().get(1).closed.get());
        }
    }
}
