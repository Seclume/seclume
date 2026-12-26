package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;

/**
 * A connection the pool cannot take in costs it nothing.
 *
 * <p>{@link SeclumePool#adopt} takes a permit first and asks the connection
 * for its state after. A connection that could not answer - closed, broken -
 * used to throw out of {@code adopt} with the permit still taken, and the pool
 * was one connection smaller for the rest of its life: at size 1, every later
 * adopt and every borrow was refused as "full". Found in review, 20.10.2026.
 *
 * <p>No database: the connections are stand-ins that answer the handful of
 * questions {@code adopt} asks, and the pool is never asked to open one.
 */
class AdoptRefusalTest {

    @Test
    void aConnectionThatCannotSayItsIsolationIsRefusedAndThePermitGoesBack() throws Exception {
        try (SeclumePool pool = new SeclumePool(noDatabase(), settings(1))) {
            Connection broken = connection(true);
            assertThrows(SQLException.class, () -> pool.adopt(broken));
            assertEquals(0, pool.totalCount());

            Connection working = connection(false);
            Connection handle = pool.adopt(working);
            assertEquals(1, pool.totalCount());
            assertSame(working, pool.detach(handle));
            assertEquals(0, pool.totalCount());
        }
    }

    @Test
    void manyRefusalsLeaveThePoolItsFullSize() throws Exception {
        try (SeclumePool pool = new SeclumePool(noDatabase(), settings(2))) {
            for (int i = 0; i < 10; i++) {
                assertThrows(SQLException.class, () -> pool.adopt(connection(true)));
            }
            Connection first = pool.adopt(connection(false));
            Connection second = pool.adopt(connection(false));
            assertEquals(2, pool.totalCount());
            pool.detach(first);
            pool.detach(second);
        }
    }

    /**
     * A pool that has opened none has the level it hands out from the driver, not from what the
     * borrower before the move had chosen: every later one ran SERIALIZABLE because that one had.
     */
    @Test
    void theLevelABorrowerChoseBeforeTheMoveIsNotThePoolsDefault() throws Exception {
        int[] level = {Connection.TRANSACTION_SERIALIZABLE};
        java.sql.DatabaseMetaData says = (java.sql.DatabaseMetaData) Proxy.newProxyInstance(
                Connection.class.getClassLoader(), new Class<?>[] {java.sql.DatabaseMetaData.class},
                (proxy, method, args) -> method.getName().equals("getDefaultTransactionIsolation")
                        ? (Object) Connection.TRANSACTION_REPEATABLE_READ : null);
        Connection plain = connection(false);
        Connection moved = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getMetaData":
                            return says;
                        case "getTransactionIsolation":
                            return level[0];
                        case "setTransactionIsolation":
                            level[0] = (Integer) args[0];
                            return null;
                        case "equals":
                            return proxy == args[0];
                        default:
                            return method.invoke(plain, args);
                    }
                });
        try (SeclumePool pool = new SeclumePool(noDatabase(), settings(1))) {
            Connection handle = pool.adopt(moved);
            assertEquals(Connection.TRANSACTION_SERIALIZABLE, handle.getTransactionIsolation(),
                    "whoever moved goes on as it was");
            handle.close();
            assertEquals(Connection.TRANSACTION_REPEATABLE_READ, level[0]);
            try (Connection next = pool.getConnection()) {
                assertEquals(Connection.TRANSACTION_REPEATABLE_READ, next.getTransactionIsolation());
            }
        }
    }

    private static PoolSettings settings(int max) {
        PoolSettings settings = new PoolSettings();
        settings.setName("adopt-refusal-test");
        settings.setMaximumPoolSize(max);
        settings.setStatementCacheSize(0);
        settings.setConnectionTimeout(Duration.ofSeconds(1));
        return settings;
    }

    /** From a driver that does not say what its sessions begin with, the level that came is kept. */
    @Test
    void theLevelThatCameIsKeptWhereTheDriverSaysNothing() throws Exception {
        java.util.List<Object> set = new java.util.concurrent.CopyOnWriteArrayList<>();
        Connection plain = connection(false);
        int[] level = {Connection.TRANSACTION_SERIALIZABLE};
        Connection silent = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getMetaData":
                            throw new SQLException("no metadata here");
                        case "getTransactionIsolation":
                            return level[0];
                        case "setTransactionIsolation":
                            level[0] = (Integer) args[0];
                            set.add(args[0]);
                            return null;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        default:
                            return method.invoke(plain, args);
                    }
                });
        try (SeclumePool pool = new SeclumePool(noDatabase(), settings(1))) {
            Connection handle = pool.adopt(silent);
            handle.setTransactionIsolation(Connection.TRANSACTION_READ_UNCOMMITTED);
            handle.close();
            assertEquals(java.util.List.of(Connection.TRANSACTION_READ_UNCOMMITTED,
                    Connection.TRANSACTION_SERIALIZABLE), set);
        }
    }

    /** A data source the pool must not need here. */
    private static DataSource noDatabase() {
        return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    throw new SQLException("no database in this test: " + method.getName());
                });
    }

    /**
     * A stand-in: read committed, auto-commit on, open - or, when
     * {@code broken}, one that throws for its isolation as a closed one does.
     */
    private static Connection connection(boolean broken) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getTransactionIsolation":
                            if (broken) {
                                throw new SQLException("this connection is closed", "08003");
                            }
                            return Connection.TRANSACTION_READ_COMMITTED;
                        case "getAutoCommit":
                            return true;
                        case "isReadOnly":
                        case "isClosed":
                            return false;
                        case "isValid":
                            return true;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return broken ? "broken stand-in" : "stand-in";
                        default:
                            Class<?> type = method.getReturnType();
                            if (type == boolean.class) {
                                return false;
                            }
                            if (type == int.class) {
                                return 0;
                            }
                            if (type == long.class) {
                                return 0L;
                            }
                            return null;
                    }
                });
    }

    /** A stand-in whose network timeout is kept, and every change of it recorded. */
    private static Connection timed(int millis, java.util.List<Integer> set) {
        Connection plain = connection(false);
        int[] now = {millis};
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getNetworkTimeout":
                            return now[0];
                        case "setNetworkTimeout":
                            now[0] = (Integer) args[1];
                            set.add(now[0]);
                            return null;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        default:
                            return method.invoke(plain, args);
                    }
                });
    }

    /**
     * A network timeout the borrower of another pool had chosen came with the connection, and
     * stayed: it closed the connection under whoever borrowed it here next. It goes back to
     * what this pool's own connections have.
     */
    @Test
    void aNetworkTimeoutThatCameAlongIsPutBackToThePoolsOwn() throws Exception {
        java.util.List<Integer> none = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (SeclumePool pool = new SeclumePool(noDatabase(), settings(1))) {
            pool.adopt(timed(1500, none)).close();
            assertEquals(java.util.List.of(0), none, "a pool that opened none has none");
        }
        java.util.List<Integer> own = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<Integer> foreign = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<Integer> same = new java.util.concurrent.CopyOnWriteArrayList<>();
        DataSource source = (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getConnection")) {
                        return timed(7000, own);
                    }
                    throw new SQLException("not in this test: " + method.getName());
                });
        PoolSettings settings = settings(3);
        settings.setMinimumIdle(0);
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            pool.getConnection().close();
            pool.adopt(timed(1500, foreign)).close();
            assertEquals(java.util.List.of(7000), foreign);
            pool.adopt(timed(7000, same)).close();
            assertEquals(java.util.List.of(), same, "nothing to put back");
            assertEquals(java.util.List.of(), own);
        }
    }
}
