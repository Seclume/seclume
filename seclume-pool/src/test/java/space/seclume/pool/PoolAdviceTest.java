package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import space.seclume.OpenStatements.Opened;
import space.seclume.ServerCapacity;
import space.seclume.ServerCapacity.Capacity;

/** The warning must reach the operator, with the right numbers and at the promised rate. */
class PoolAdviceTest {

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setName("orders-advice-test");
        settings.setMaximumPoolSize(10);
        return settings;
    }

    private static final class Warnings extends Handler implements AutoCloseable {
        private final Logger log = Logger.getLogger(SeclumePool.class.getName());
        private final Thread caller = Thread.currentThread();
        private final List<String> messages = new ArrayList<>();

        Warnings() {
            log.addHandler(this);
        }

        @Override
        public void publish(LogRecord record) {
            if (Thread.currentThread() == caller && record.getMessage().startsWith("orders-advice-test")) {
                messages.add(record.getMessage());
            }
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
            log.removeHandler(this);
        }
    }

    @Test
    void theFirstTenLeaksAndEveryThousandthAreReported() {
        PoolAdvice advice = new PoolAdvice(settings());
        try (Warnings warnings = new Warnings()) {
            List<Opened> unused = List.of(new Opened(null, null, null));
            for (int i = 1; i < 1000; i++) {
                advice.statementsLeaked(unused);
            }
            assertEquals(10, warnings.messages.size());
            String tenth = warnings.messages.getLast();
            assertTrue(tenth.contains("(10 time(s) so far)"), tenth);
            assertTrue(tenth.contains("(nothing run)"), tenth);
            assertTrue(tenth.contains("no stack traces"), tenth);

            StackTraceElement caller = new StackTraceElement("orders.Shop", "place", "Shop.java", 12);
            StackTraceElement driver = new StackTraceElement("space.seclume.postgresql.Statement",
                    "prepare", "Statement.java", 1);
            advice.statementsLeaked(List.of(new Opened(null, "select ?",
                    new StackTraceElement[] {driver, caller})));
            assertEquals(11, warnings.messages.size());
            String last = warnings.messages.getLast();
            assertTrue(last.contains("(1000 time(s) so far)"), last);
            assertTrue(last.contains("select ?"), last);
            assertTrue(last.contains("orders.Shop.place(Shop.java:12)"), last);
            assertFalse(last.contains("Statement.prepare"), last);
            assertFalse(last.contains("no stack traces"), last);
            assertEquals(1000L, advice.statementLeaks());

            PoolAdvice another = new PoolAdvice(settings());
            another.statementsLeaked(List.of(new Opened(null, "select 1",
                    new StackTraceElement[] {driver})));
            assertTrue(warnings.messages.getLast().endsWith("select 1"), "all of it is the library");
        }
    }

    @Test
    void theFirstConnectionAlreadyCountsAndTwoFullPoolsFitWithoutAWarning() throws Exception {
        assertNull(PoolAdvice.capacityWarning("orders", 10, new Capacity(100, 81)));
        ServerCapacity capacity = () -> new Capacity(100, 91);
        try (Warnings warnings = new Warnings();
             Connection connection = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                     new Class<?>[] {Connection.class}, (self, method, args) -> switch (method.getName()) {
                         case "isWrapperFor" -> args[0] == ServerCapacity.class;
                         case "unwrap" -> capacity;
                         case "close" -> null;
                         default -> throw new AssertionError(method);
                     })) {
            new PoolAdvice(settings()).warnAboutCapacity(connection);
            assertEquals(1, warnings.messages.size());
            String message = warnings.messages.getFirst();
            assertTrue(message.contains("room for 10, which is 1 instance(s)"), message);
        }
    }

    @Test
    void theLeakWarningGivesTheAgeAndOnlyAfterTheThreshold() throws Exception {
        PoolSettings settings = settings();
        settings.setMinimumIdle(0);
        settings.setValidationTimeout(Duration.ofMinutes(5));
        settings.setLeakDetectionThreshold(Duration.ofSeconds(2));
        try (SeclumePool pool = new SeclumePool(new StubDataSource(), settings);
             Connection held = pool.getConnection(); Warnings warnings = new Warnings()) {
            assertFalse(held.isClosed());
            long start = System.nanoTime();
            pool.entries.getFirst().markBorrowed(start, new Throwable());
            Housekeeping housekeeping = new Housekeeping(pool);
            housekeeping.reportLeaks(start + 2_000_000_000L);
            assertTrue(warnings.messages.isEmpty());
            housekeeping.reportLeaks(start + 2_001_000_000L);
            assertEquals(1, warnings.messages.size());
            assertTrue(warnings.messages.getFirst().contains("in use for 2001 ms"));
        }
    }

    @Test
    void anUnreadableExpiryNamesTheBoundOnceWithoutLoggingTheExceptionMessage() {
        for (Duration lifetime : List.of(Duration.ZERO, Duration.ofMinutes(30))) {
            PoolSettings settings = settings();
            settings.setMaxLifetime(lifetime);
            settings.setCredentialMargin(Duration.ofSeconds(15));
            settings.setCredentialExpiry(() -> {
                throw new IllegalStateException("detail from the provider");
            });
            CredentialClock clock = new CredentialClock(settings);
            try (Warnings warnings = new Warnings()) {
                clock.times();
                assertEquals(1, warnings.messages.size(), "the first time says it");
                clock.times();
                assertEquals(1, warnings.messages.size());
                String message = warnings.messages.getFirst();
                assertTrue(message.contains(lifetime.isZero() ? "PT15S until" : "maxLifetime (PT30M)"), message);
                assertFalse(message.contains("detail from the provider"), message);
            }
        }
    }

    @Test
    void deadlinesAreClampedOnBothSidesOfTheClock() {
        Instant origin = Instant.EPOCH;
        long limit = Long.MAX_VALUE / 4;
        assertEquals(42L, CredentialClock.nanoTimeOf(42, origin, Instant.MIN, Duration.ZERO));
        assertEquals(Long.MAX_VALUE, CredentialClock.nanoTimeOf(42, origin, Instant.MAX, Duration.ZERO));
        Instant far = origin.plusNanos(limit);
        assertEquals(Long.MAX_VALUE, CredentialClock.nanoTimeOf(42, origin, far, Duration.ZERO));
        assertEquals(42 + limit - 1, CredentialClock.nanoTimeOf(42, origin, far, Duration.ofNanos(1)));
    }
}
