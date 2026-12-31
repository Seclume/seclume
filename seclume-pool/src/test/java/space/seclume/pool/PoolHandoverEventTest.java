package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.sql.DataSource;

import jdk.jfr.consumer.RecordingStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.jfr.Observed;

/**
 * Every detach and adopt is recorded as a PoolHandover event - the one the
 * metrics bridges count as seclume.pool.handovers - with the pool, the
 * direction and whether it worked. A refused adopt counts as failed.
 *
 * <p>No database: stand-in connections answer what adopt asks.
 */
@Timeout(120)
class PoolHandoverEventTest {

    private static final String POOL = "handover-event-test";

    @Test
    void detachAndAdoptAreRecordedWithTheirOutcome() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (RecordingStream stream = new RecordingStream()) {
            stream.enable("space.seclume.PoolHandover");
            stream.onEvent("space.seclume.PoolHandover", event -> seen.add(
                    event.getString("pool") + " " + event.getString("direction") + " "
                    + event.getBoolean("succeeded")));
            stream.startAsync();
            awaitReading(seen);

            try (SeclumePool pool = new SeclumePool(noDatabase(), settings())) {
                assertThrows(SQLException.class, () -> pool.adopt(standIn(true)));
                Connection handle = pool.adopt(standIn(false));
                pool.detach(handle);
                assertThrows(SQLException.class, () -> pool.detach(handle));
                // The same for connections nobody has borrowed.
                Connection free = standIn(false);
                pool.adoptIdle(free, Duration.ZERO);
                pool.adoptIdle(free, Duration.ofSeconds(-1));
                pool.partIdle();
                // And one the pool's own end came across, and closed with the rest.
                PoolEntry taken = new PoolEntry(standIn(false));
                pool.close(Duration.ZERO);
                assertThrows(SeclumePool.Shut.class, () -> pool.refuseIfShut(taken));
            }

            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            while (ours(seen).size() < 8 && System.nanoTime() < deadline) {
                Thread.sleep(50);
            }
            assertEquals(List.of(POOL + " adopt false", POOL + " adopt true",
                    POOL + " detach true", POOL + " detach false",
                    POOL + " adopt true", POOL + " adopt false", POOL + " detach true",
                    POOL + " adopt false"), ours(seen));
        }
    }

    /** This pool's events only: a marker still in flight is not one of them. */
    private static List<String> ours(List<String> seen) {
        return seen.stream().filter(line -> line.startsWith(POOL + " ")).toList();
    }

    /** The stream reads on its own schedule: a marker that arrives tells it does. */
    private static void awaitReading(List<String> seen) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (System.nanoTime() < deadline) {
            Observed.poolHandover("marker", "detach", true);
            Thread.sleep(100);
            if (seen.stream().anyMatch(line -> line.startsWith("marker "))) {
                return;
            }
        }
        throw new AssertionError("the recording stream never delivered an event");
    }

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setName(POOL);
        settings.setMaximumPoolSize(1);
        settings.setStatementCacheSize(0);
        settings.setConnectionTimeout(Duration.ofSeconds(1));
        return settings;
    }

    private static DataSource noDatabase() {
        return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    throw new SQLException("no database here: " + method.getName());
                });
    }

    /** Read committed and auto-commit; when {@code broken}, it cannot say its isolation. */
    private static Connection standIn(boolean broken) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "getTransactionIsolation" -> {
                        if (broken) {
                            throw new SQLException("closed", "08003");
                        }
                        yield Connection.TRANSACTION_READ_COMMITTED;
                    }
                    case "getAutoCommit", "isValid" -> true;
                    case "isReadOnly", "isClosed" -> false;
                    case "equals" -> args != null && proxy == args[0];
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "toString" -> "stand-in";
                    default -> {
                        Class<?> type = method.getReturnType();
                        // Each one boxed on its own: as one conditional, 0 and 0L
                        // made it numeric, and the null of any other type was
                        // unboxed - a NullPointerException instead of null.
                        yield type == boolean.class ? (Object) false
                                : type == int.class ? (Object) 0
                                : type == long.class ? (Object) 0L : null;
                    }
                });
    }
}
