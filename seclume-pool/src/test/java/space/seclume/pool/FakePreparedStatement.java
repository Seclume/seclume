package space.seclume.pool;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A prepared statement with the settings a borrower can change, for the
 * statement cache.
 *
 * <p>{@link StubDataSource}'s statements refuse every getter, so the cache
 * never learns their defaults and keeps none of them: through the stub the
 * cache's whole keep-and-restore path is never run. This one answers like a
 * driver: the getters read what the setters wrote, and each method can be
 * told to fail.
 */
final class FakePreparedStatement {

    final PreparedStatement proxy;
    volatile int maxRows;
    volatile int queryTimeout;
    volatile int fetchSize;
    volatile int maxFieldSize;
    volatile int fetchDirection = ResultSet.FETCH_FORWARD;
    volatile boolean closeOnCompletion;
    volatile boolean closed;
    final AtomicInteger closes = new AtomicInteger();
    /** Run when it is closed. */
    volatile Runnable whenClosed;
    /** The thread that closed it last, or null. */
    volatile Thread closedBy;
    final AtomicInteger clearParameters = new AtomicInteger();
    final AtomicInteger clearWarnings = new AtomicInteger();
    final AtomicInteger clearBatch = new AtomicInteger();
    /** Setter calls, by name - a restore sets only what differs. */
    final List<String> setters = new CopyOnWriteArrayList<>();
    /** Methods that throw from now on - a driver whose statement broke. */
    final Set<String> failing = ConcurrentHashMap.newKeySet();
    /** Methods that throw unchecked from now on. */
    final Set<String> failingUnchecked = ConcurrentHashMap.newKeySet();
    /** What the last execution left unread, or null. */
    volatile ResultSet resultSet;
    /** How often it was executed. */
    final AtomicInteger executions = new AtomicInteger();
    /** The arguments getMoreResults was called with. */
    final List<Object> moreResults = new CopyOnWriteArrayList<>();

    FakePreparedStatement() {
        this.proxy = (PreparedStatement) Proxy.newProxyInstance(
                FakePreparedStatement.class.getClassLoader(), new Class<?>[] {PreparedStatement.class},
                (self, method, args) -> {
                    String name = method.getName();
                    if (failing.contains(name)) {
                        throw new SQLException(name + " failed");
                    }
                    if (failingUnchecked.contains(name)) {
                        throw new IllegalStateException(name + " failed");
                    }
                    if (name.startsWith("set")) {
                        setters.add(name);
                    }
                    return switch (name) {
                        case "getMaxRows" -> maxRows;
                        case "setMaxRows" -> {
                            maxRows = (int) args[0];
                            yield null;
                        }
                        case "getQueryTimeout" -> queryTimeout;
                        case "setQueryTimeout" -> {
                            queryTimeout = (int) args[0];
                            yield null;
                        }
                        case "getFetchSize" -> fetchSize;
                        case "setFetchSize" -> {
                            fetchSize = (int) args[0];
                            yield null;
                        }
                        case "getMaxFieldSize" -> maxFieldSize;
                        case "setMaxFieldSize" -> {
                            maxFieldSize = (int) args[0];
                            yield null;
                        }
                        case "getFetchDirection" -> fetchDirection;
                        case "setFetchDirection" -> {
                            fetchDirection = (int) args[0];
                            yield null;
                        }
                        case "isCloseOnCompletion" -> closeOnCompletion;
                        case "closeOnCompletion" -> {
                            closeOnCompletion = true;
                            yield null;
                        }
                        case "clearParameters" -> {
                            clearParameters.incrementAndGet();
                            yield null;
                        }
                        case "clearWarnings" -> {
                            clearWarnings.incrementAndGet();
                            yield null;
                        }
                        case "clearBatch" -> {
                            clearBatch.incrementAndGet();
                            yield null;
                        }
                        case "close" -> {
                            closedBy = Thread.currentThread();
                            closes.incrementAndGet();
                            closed = true;
                            Runnable hook = whenClosed;
                            if (hook != null) {
                                hook.run();
                            }
                            yield null;
                        }
                        case "isClosed" -> closed;
                        // What a driver says once the result of the last execution
                        // is read: none left - the cache asks before it keeps one.
                        case "getResultSet" -> resultSet;
                        case "executeQuery" -> {
                            executions.incrementAndGet();
                            resultSet = rows((PreparedStatement) self);
                            yield resultSet;
                        }
                        case "getMoreResults" -> {
                            moreResults.add(args == null ? "none" : args[0]);
                            yield false;
                        }
                        case "getConnection" -> null;     // the pool answers with its handle
                        case "hashCode" -> System.identityHashCode(self);
                        case "equals" -> self == args[0];
                        case "toString" -> "FakePreparedStatement";
                        default -> throw new SQLException("the fake statement does not implement " + name);
                    };
                });
    }

    /** A type of the driver's own that its results implement - for an unwrap to it. */
    interface VendorResult {
    }

    /** A result as a driver hands it out: it names the driver's statement as its own. */
    private static ResultSet rows(PreparedStatement statement) {
        boolean[] closed = {false};
        return (ResultSet) Proxy.newProxyInstance(FakePreparedStatement.class.getClassLoader(),
                new Class<?>[] {ResultSet.class, VendorResult.class, space.seclume.Sensitive.class},
                (self, method, args) -> switch (method.getName()) {
                    case "length" -> (int) args[0];
                    case "readInto" -> {
                        ((java.lang.foreign.MemorySegment) args[1]).set(
                                java.lang.foreign.ValueLayout.JAVA_BYTE, 0, (byte) 42);
                        yield 1;
                    }
                    case "getStatement" -> statement;
                    case "isWrapperFor" -> ((Class<?>) args[0]).isInstance(self);
                    case "unwrap" -> {
                        if (!((Class<?>) args[0]).isInstance(self)) {
                            throw new SQLException("not a wrapper for " + args[0]);
                        }
                        yield self;
                    }
                    case "next" -> false;
                    case "close" -> {
                        closed[0] = true;
                        yield null;
                    }
                    case "isClosed" -> closed[0];
                    case "hashCode" -> System.identityHashCode(self);
                    case "equals" -> self == args[0];
                    case "toString" -> "FakeResultSet";
                    default -> throw new SQLException("the fake result does not implement "
                            + method.getName());
                });
    }

    /** A connection whose every prepareStatement hands out this one statement. */
    Connection connection() {
        Preparing preparing = new Preparing();
        preparing.next = this;
        return preparing.connection;
    }

    /** A connection that prepares a new fake statement for each call, and keeps them. */
    static final class Preparing {
        final List<FakePreparedStatement> prepared = new CopyOnWriteArrayList<>();
        final List<String> texts = new CopyOnWriteArrayList<>();
        /** Handed out by the next prepare instead of a new one. */
        FakePreparedStatement next;
        /** Applied to each new statement before it is handed out: a driver's defaults. */
        java.util.function.Consumer<FakePreparedStatement> defaults = statement -> { };
        final Connection connection = (Connection) Proxy.newProxyInstance(
                FakePreparedStatement.class.getClassLoader(), new Class<?>[] {Connection.class},
                (self, method, args) -> switch (method.getName()) {
                    case "prepareStatement" -> {
                        FakePreparedStatement statement = next != null ? next : new FakePreparedStatement();
                        next = null;
                        defaults.accept(statement);
                        prepared.add(statement);
                        texts.add((String) args[0]);
                        yield statement.proxy;
                    }
                    case "hashCode" -> System.identityHashCode(self);
                    case "equals" -> self == args[0];
                    case "toString" -> "Preparing";
                    default -> throw new SQLException("not used: " + method.getName());
                });
    }
}
