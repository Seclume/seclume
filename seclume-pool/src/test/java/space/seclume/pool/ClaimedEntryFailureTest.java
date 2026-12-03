package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A connection the pool has taken out of its free slots belongs to nobody
 * until it is lent, parked or retired. Whatever comes out of the driver in
 * between - an unchecked exception from isValid, an Error from reading the
 * reset answer or from the rollback on return - must not leave it in that
 * state: it still holds a permit, so every one of them made the pool one
 * connection smaller for good, and a pool of one could never lend again.
 */
@Timeout(60)
class ClaimedEntryFailureTest {

    /** Wraps every connection of {@code stub}; {@code failing} decides per call. */
    private static DataSource wrapping(StubDataSource stub, String method, AtomicBoolean failing,
            java.util.function.Supplier<Throwable> failure) {
        return (DataSource) Proxy.newProxyInstance(ClaimedEntryFailureTest.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (self, m, a) -> {
                    if (!m.getName().equals("getConnection")) {
                        return m.invoke(stub, a);
                    }
                    Connection real = stub.getConnection();
                    return Proxy.newProxyInstance(ClaimedEntryFailureTest.class.getClassLoader(),
                            new Class<?>[] {Connection.class}, (c, cm, ca) -> {
                                if (cm.getName().equals(method) && failing.get()) {
                                    throw failure.get();
                                }
                                try {
                                    return cm.invoke(real, ca);
                                } catch (InvocationTargetException e) {
                                    throw e.getCause();
                                }
                            });
                });
    }

    private static PoolSettings onlyOne() {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return settings;
    }

    @Test
    void anUncheckedFailureOfIsValidRetiresTheConnectionInsteadOfLosingIt() throws SQLException {
        StubDataSource stub = new StubDataSource();
        AtomicBoolean failing = new AtomicBoolean();
        PoolSettings settings = onlyOne();
        settings.setValidationBypassWindow(Duration.ZERO);       // every borrow asks isValid
        try (SeclumePool pool = new SeclumePool(wrapping(stub, "isValid", failing,
                () -> new IllegalStateException("a driver that throws from isValid (decoy)")),
                settings)) {
            pool.getConnection().close();
            failing.set(true);
            // Answered as "not valid": the connection is retired and a new one opened.
            try (Connection next = pool.getConnection()) {
                assertTrue(next != null);
            }
            failing.set(false);
            try (Connection again = pool.getConnection()) {
                assertTrue(again.isValid(1), "the permit of the connection isValid threw on was lost");
            }
            assertEquals(1, pool.totalCount());
        }
    }

    @Test
    void anErrorWhileTheResetAnswerIsReadRetiresTheConnection() throws SQLException {
        StubDataSource stub = new StubDataSource();
        AtomicBoolean failing = new AtomicBoolean(true);
        stub.beforeReturn(connection -> connection.sessionReset = new space.seclume.SessionReset() {
            private volatile boolean owed;

            @Override
            public boolean sessionStateChanged() {
                return false;
            }

            @Override
            public boolean resetSessionState() {
                owed = true;
                return true;
            }

            @Override
            public boolean resetOwed() {
                return owed;
            }

            @Override
            public boolean resetAnswered() {
                return true;
            }

            @Override
            public void settleReset() {
                owed = false;
                if (failing.get()) {
                    throw new StackOverflowError("a reset answer nested without end (decoy)");
                }
            }
        });
        try (SeclumePool pool = new SeclumePool(stub, onlyOne())) {
            try (Connection used = pool.getConnection();
                 Statement statement = used.createStatement()) {   // used: the reset is sent on return
                assertNotNull(statement);
            }
            assertThrows(StackOverflowError.class, () -> {
                try (Connection never = pool.getConnection()) {
                    fail("the reset failed before a connection was handed out: " + never);
                }
            });
            failing.set(false);
            try (Connection again = pool.getConnection()) {
                assertTrue(again.isValid(1), "the permit of the connection whose reset threw was lost");
            }
            assertTrue(stub.handedOut().get(0).closed.get(),
                    "the session whose reset answer was never read is closed, not lent");
        }
    }

    @Test
    void anErrorFromTheRollbackOnReturnStillGivesTheConnectionBack() throws SQLException {
        StubDataSource stub = new StubDataSource();
        AtomicBoolean failing = new AtomicBoolean(true);
        try (SeclumePool pool = new SeclumePool(wrapping(stub, "rollback", failing,
                () -> new StackOverflowError("a rollback answer nested without end (decoy)")),
                onlyOne())) {
            Connection borrowed = pool.getConnection();
            borrowed.setAutoCommit(false);
            assertThrows(StackOverflowError.class, borrowed::close);
            failing.set(false);
            try (Connection again = pool.getConnection()) {
                assertTrue(again.isValid(1), "the connection whose rollback threw kept its permit");
            }
            assertTrue(stub.handedOut().get(0).closed.get(),
                    "a connection whose rollback did not finish is closed, not lent again");
        }
    }
}
