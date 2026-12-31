package space.seclume;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class RetryUnconfirmedRollbackTest {
    private final List<String> events = new ArrayList<>();
    private boolean failRollback = true;

    private DataSource source() {
        var loader = getClass().getClassLoader();
        Connection jdbc = (Connection) Proxy.newProxyInstance(loader,
                new Class<?>[] {Connection.class}, (target, method, args) -> {
                    return switch (method.getName()) {
                        case "getAutoCommit" -> true;
                        case "isClosed" -> false;
                        case "setAutoCommit" -> {
                            events.add("auto=" + args[0]);
                            yield null;
                        }
                        case "rollback" -> {
                            events.add("rollback");
                            if (failRollback) {
                                throw new SQLTimeoutException("rollback did not reach the server");
                            }
                            yield null;
                        }
                        case "commit", "close", "abort" -> {
                            events.add(method.getName());
                            yield null;
                        }
                        default -> throw new AssertionError(method);
                    };
                });
        return (DataSource) Proxy.newProxyInstance(loader, new Class<?>[] {DataSource.class},
                (target, method, args) -> {
                    if (!method.getName().equals("getConnection")) {
                        throw new AssertionError(method);
                    }
                    events.add("borrow");
                    return jdbc;
                });
    }

    @Test
    void sqlFailureAndUnconfirmedRollbackLeaveAutoCommitOff() {
        var original = new SQLException("cancelled after insert", "42000");
        assertSame(original, assertThrows(SQLException.class,
                () -> Retry.inTransaction(source(), c -> { throw original; })));
        assertInstanceOf(SQLTimeoutException.class, original.getSuppressed()[0]);
        assertFalse(events.contains("auto=true"), events.toString());
    }

    @Test
    void runtimeFailureAndUnconfirmedRollbackLeaveAutoCommitOff() {
        var original = new IllegalStateException("cancelled after insert");
        assertSame(original, assertThrows(IllegalStateException.class,
                () -> Retry.inTransaction(source(), c -> { throw original; })));
        assertFalse(events.contains("auto=true"), events.toString());
    }

    @Test
    void successfulRollbackAllowsRestoration() {
        failRollback = false;
        assertThrows(SQLException.class, () -> Retry.inTransaction(source(), c -> {
            throw new SQLException("work", "42000");
        }));
        assertEquals(List.of("borrow", "auto=false", "rollback", "auto=true", "close"), events);
    }

    @Test
    void expiredDeadlineDoesNotStartWork() {
        try {
            RequestDeadline.call(Duration.ZERO, () -> Retry.transaction(source(), c -> {
                events.add("work");
                return true;
            }));
        } catch (SQLException expected) {
            // The test only constrains whether an expired request can start work.
        }
        assertFalse(events.contains("work"), events.toString());
    }
}
