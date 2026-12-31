package space.seclume.pool;

import java.io.PrintWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

import javax.sql.DataSource;

/**
 * A {@code DataSource} that hands out countable connections without a database
 * having to run.
 *
 * <p>The mechanics of a pool - size, reuse, timeout, returning,
 * replacing broken ones - does not depend on the database. Checking it here
 * makes the tests fast and, which weighs more, independent of whether a server
 * happens to run on the machine. The test against the real server then checks
 * that the assumptions hold there too.
 */
final class StubDataSource implements DataSource {

    /** A connection that records what happens to it. */
    static final class StubConnection {

        final Connection proxy;
        final AtomicBoolean closed = new AtomicBoolean();
        final AtomicInteger rollbacks = new AtomicInteger();
        volatile boolean autoCommit = true;
        volatile boolean readOnly;
        volatile int isolation = Connection.TRANSACTION_READ_COMMITTED;
        volatile boolean valid = true;
        space.seclume.SessionReset sessionReset;
        final AtomicInteger validations = new AtomicInteger();
        /** From now on every call fails the way a dropped socket fails. */
        volatile boolean broken;
        String brokenState = "08006";
        volatile String catalog;
        volatile String schema;
        volatile int holdability = java.sql.ResultSet.CLOSE_CURSORS_AT_COMMIT;
        volatile java.util.Map<String, Class<?>> typeMap = new java.util.HashMap<>();
        /** The client info the server would hold, as a driver keeps it: cleared by null. */
        final java.util.Map<String, String> clientInfo = new java.util.concurrent.ConcurrentHashMap<>();
        volatile int networkTimeout;
        final AtomicInteger statements = new AtomicInteger();
        final List<StubStatement> statementsHandedOut = new CopyOnWriteArrayList<>();
        /**
         * Whether {@code prepareStatement(String)} hands out statements that answer like a
         * driver's, so that the pool's statement cache keeps them - see
         * {@link FakePreparedStatement}.
         */
        volatile boolean cacheable;
        final List<FakePreparedStatement> prepared = new CopyOnWriteArrayList<>();
        /** Whether it can say which of {@link #prepared} are open, as seclume's drivers can. */
        volatile boolean listsOpen;
        /** The session context the server would hold - see {@link StubContext}. */
        final java.util.Map<String, String> context = new java.util.concurrent.ConcurrentHashMap<>();
        /** Whether it can be unwrapped to a {@link space.seclume.SessionContext}. */
        volatile boolean takesContext;
        final AtomicInteger commits = new AtomicInteger();
        /** Whether it is a driver connection a pool tells when it is lent - see {@code Fronted}. */
        volatile boolean fronted;
        /** What the pool told it, in order. */
        final List<Boolean> lentSaid = new CopyOnWriteArrayList<>();
        /** The handle the pool last put in front of it, or null. */
        volatile Connection frontedBy;
        /**
         * Run when the pool tells a fronted connection it is no longer lent: inside its
         * return, after the checks that may retire it and before it is parked.
         */
        volatile Runnable whenTakenBack;
        private final space.seclume.internal.jdbc.Fronted frontedView =
                new space.seclume.internal.jdbc.Fronted() {
                    @Override
                    public void front(Connection handle) {
                        frontedBy = handle;
                    }

                    @Override
                    public void lent(boolean lent) {
                        lentSaid.add(lent);
                        Runnable hook = whenTakenBack;
                        if (!lent && hook != null) {
                            hook.run();
                        }
                    }
                };
        private final StubContext contextWriter = new StubContext() {
            @Override
            public void setSessionContext(String name, String value) {
                context.put(java.util.Objects.requireNonNull(name),
                        java.util.Objects.requireNonNull(value));
            }

            @Override
            public StubConnection stub() {
                return StubConnection.this;
            }
        };

        StubConnection() {
            this.proxy = (Connection) Proxy.newProxyInstance(
                    Connection.class.getClassLoader(), new Class<?>[] {Connection.class},
                    new Handler(this));
        }
    }

    /** The session context of a stub connection - and, for a test, the connection behind it. */
    interface StubContext extends space.seclume.SessionContext {
        StubConnection stub();
    }

    interface VendorStatement {
    }

    /** The little of a statement that these tests need: is it still open. */
    static final class StubStatement {

        final java.sql.Statement proxy;
        final AtomicBoolean closed = new AtomicBoolean();
        /** How often it was asked whether it is closed. */
        final AtomicInteger closedAsked = new AtomicInteger();
        boolean failClose;

        StubStatement(Class<?> type) {
            this.proxy = (java.sql.Statement) Proxy.newProxyInstance(
                    StubStatement.class.getClassLoader(),
                    new Class<?>[] {type, VendorStatement.class},
                    (self, method, args) -> switch (method.getName()) {
                        case "isWrapperFor" -> ((Class<?>) args[0]).isInstance(self);
                        case "unwrap" -> {
                            Class<?> requested = (Class<?>) args[0];
                            if (!requested.isInstance(self)) {
                                throw new SQLException("unsupported statement type");
                            }
                            yield self;
                        }
                        case "close" -> {
                            if (failClose) {
                                throw new SQLException("the statement is still open");
                            }
                            closed.set(true);
                            yield null;
                        }
                        case "isClosed" -> {
                            closedAsked.incrementAndGet();
                            yield closed.get();
                        }
                        case "execute" -> false;
                        case "toString" -> "StubStatement";
                        case "hashCode" -> System.identityHashCode(self);
                        case "equals" -> self == args[0];
                        default -> throw new SQLException(
                                "the stub statement does not implement " + method.getName());
                    });
        }
    }

    /** Answers exactly the calls the pool really makes. */
    private record Handler(StubConnection state) implements InvocationHandler {

        @Override
        public Object invoke(Object proxy, Method method, Object[] given) throws SQLException {
            // A method without parameters is called with null, not with an empty array.
            Object[] args = given != null ? given : new Object[0];
            // A connection that has broken answers nothing any more - that is
            // what a dropped socket looks like from up here.
            // Except what a driver answers from memory: whether it is closed,
            // and what it can be unwrapped to.
            if (state.broken && !method.getName().equals("close")
                    && !method.getName().equals("isClosed")
                    && !method.getName().equals("isWrapperFor")
                    && !method.getName().equals("unwrap")) {
                throw new SQLException("the connection to the server was lost", state.brokenState);
            }
            return switch (method.getName()) {
                case "isWrapperFor" -> (args[0] == space.seclume.SessionReset.class
                        && state.sessionReset != null)
                        || ((args[0] == space.seclume.SessionContext.class
                        || args[0] == StubContext.class) && state.takesContext)
                        || (args[0] == space.seclume.internal.jdbc.Fronted.class && state.fronted)
                        || (args[0] == space.seclume.OpenStatements.class && state.listsOpen);
                case "unwrap" -> {
                    if (args[0] == space.seclume.SessionReset.class && state.sessionReset != null) {
                        yield state.sessionReset;
                    }
                    if ((args[0] == space.seclume.SessionContext.class || args[0] == StubContext.class)
                            && state.takesContext) {
                        yield state.contextWriter;
                    }
                    if (args[0] == space.seclume.internal.jdbc.Fronted.class && state.fronted) {
                        yield state.frontedView;
                    }
                    if (args[0] == space.seclume.OpenStatements.class && state.listsOpen) {
                        yield new space.seclume.OpenStatements() {
                            @Override
                            public List<Opened> openStatements() {
                                return state.prepared.stream().filter(one -> !one.closed)
                                        .map(one -> new Opened(one.proxy, null, null)).toList();
                            }

                            @Override
                            public void traceStatements(boolean on) {
                                // there is no trace to show
                            }
                        };
                    }
                    throw new SQLException("not a wrapper");
                }
                case "createStatement", "prepareStatement", "prepareCall" -> {
                    if (state.cacheable && method.getName().equals("prepareStatement")
                            && args.length == 1) {
                        FakePreparedStatement statement = new FakePreparedStatement();
                        state.prepared.add(statement);
                        yield statement.proxy;
                    }
                    state.statements.incrementAndGet();
                    StubStatement statement = new StubStatement(method.getReturnType());
                    state.statementsHandedOut.add(statement);
                    yield statement.proxy;
                }
                case "setSavepoint" -> (java.sql.Savepoint) Proxy.newProxyInstance(
                        StubDataSource.class.getClassLoader(),
                        new Class<?>[] {java.sql.Savepoint.class},
                        (self, m, a) -> switch (m.getName()) {
                            case "getSavepointName" -> args.length > 0 ? args[0] : "unnamed";
                            case "getSavepointId" -> 1;
                            case "toString" -> "StubSavepoint";
                            case "hashCode" -> System.identityHashCode(self);
                            case "equals" -> self == a[0];
                            default -> throw new SQLException(
                                    "the stub savepoint does not implement " + m.getName());
                        });
                case "setCatalog" -> {
                    state.catalog = (String) args[0];
                    yield null;
                }
                case "getCatalog" -> state.catalog;
                case "setSchema" -> {
                    state.schema = (String) args[0];
                    yield null;
                }
                case "getSchema" -> state.schema;
                case "setHoldability" -> {
                    state.holdability = (int) args[0];
                    yield null;
                }
                case "getHoldability" -> state.holdability;
                case "setTypeMap" -> {
                    @SuppressWarnings("unchecked")
                    java.util.Map<String, Class<?>> map = (java.util.Map<String, Class<?>>) args[0];
                    state.typeMap = map;
                    yield null;
                }
                case "getTypeMap" -> state.typeMap;
                case "setClientInfo" -> {
                    if (args[0] instanceof java.util.Properties all) {
                        state.clientInfo.clear();
                        all.stringPropertyNames().forEach(name ->
                                state.clientInfo.put(name, all.getProperty(name)));
                    } else if (args[1] == null) {
                        state.clientInfo.remove((String) args[0]);
                    } else {
                        state.clientInfo.put((String) args[0], (String) args[1]);
                    }
                    yield null;
                }
                case "getClientInfo" -> {
                    if (args.length == 0) {
                        java.util.Properties all = new java.util.Properties();
                        all.putAll(state.clientInfo);
                        yield all;
                    }
                    yield state.clientInfo.get((String) args[0]);
                }
                case "setNetworkTimeout" -> {
                    state.networkTimeout = (int) args[1];
                    yield null;
                }
                case "getNetworkTimeout" -> state.networkTimeout;
                case "close" -> {
                    state.closed.set(true);
                    for (StubStatement statement : state.statementsHandedOut) {
                        statement.closed.set(true);       // as a driver closes them with it
                    }
                    yield null;
                }
                case "isClosed" -> state.closed.get();
                case "isValid" -> {
                    state.validations.incrementAndGet();
                    yield state.valid && !state.closed.get();
                }
                case "getAutoCommit" -> state.autoCommit;
                case "setAutoCommit" -> {
                    state.autoCommit = (boolean) args[0];
                    yield null;
                }
                case "isReadOnly" -> state.readOnly;
                case "setReadOnly" -> {
                    state.readOnly = (boolean) args[0];
                    yield null;
                }
                case "getTransactionIsolation" -> state.isolation;
                case "setTransactionIsolation" -> {
                    state.isolation = (int) args[0];
                    yield null;
                }
                case "rollback" -> {
                    state.rollbacks.incrementAndGet();
                    yield null;
                }
                case "abort" -> {
                    state.closed.set(true);
                    yield null;
                }
                case "commit" -> {
                    state.commits.incrementAndGet();
                    yield null;
                }
                case "clearWarnings" -> null;
                case "getWarnings" -> null;
                case "toString" -> "StubConnection";
                case "hashCode" -> System.identityHashCode(proxy);
                case "equals" -> proxy == args[0];
                default -> throw new SQLException(
                        "the stub does not implement " + method.getName());
            };
        }
    }

    private final List<StubConnection> handedOut = new CopyOnWriteArrayList<>();
    private final AtomicInteger opened = new AtomicInteger();
    private volatile SQLException failure;
    private volatile long delayMillis;

    /** From now on every connect fails - like a dead database. */
    void failWith(SQLException failure) {
        this.failure = failure;
    }

    void succeedAgain() {
        this.failure = null;
        this.uncheckedFailure = null;
    }

    private volatile RuntimeException uncheckedFailure;
    private volatile java.util.function.Consumer<StubConnection> beforeReturn;

    /**
     * From now on every connect fails unchecked - the way a secret provider
     * that cannot deliver, or a malformed handshake, reaches the pool.
     */
    void failUncheckedWith(RuntimeException failure) {
        this.uncheckedFailure = failure;
    }

    /** Runs {@code hook} after each login, just before the connection is handed back. */
    void beforeReturn(Runnable hook) {
        this.beforeReturn = connection -> hook.run();
    }

    /**
     * Runs {@code hook} with each new connection after its login, just before
     * it is handed back - the connection itself, since with logins in parallel
     * the last one in {@link #handedOut()} may be another thread's.
     */
    void beforeReturn(java.util.function.Consumer<StubConnection> hook) {
        this.beforeReturn = hook;
    }

    void delayEachConnect(long millis) {
        this.delayMillis = millis;
    }

    int openedCount() {
        return opened.get();
    }

    List<StubConnection> handedOut() {
        return handedOut;
    }

    @Override
    public Connection getConnection() throws SQLException {
        if (failure != null) {
            throw failure;
        }
        if (uncheckedFailure != null) {
            throw uncheckedFailure;
        }
        if (delayMillis > 0) {
            try {
                Thread.sleep(delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        opened.incrementAndGet();
        StubConnection connection = new StubConnection();
        handedOut.add(connection);
        java.util.function.Consumer<StubConnection> hook = beforeReturn;
        if (hook != null) {
            hook.accept(connection);
        }
        return connection.proxy;
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        throw new SQLException("not used in these tests");
    }

    @Override
    public PrintWriter getLogWriter() {
        return null;
    }

    @Override
    public void setLogWriter(PrintWriter out) {
        // not used
    }

    @Override
    public void setLoginTimeout(int seconds) {
        // not used
    }

    @Override
    public int getLoginTimeout() {
        return 0;
    }

    @Override
    public Logger getParentLogger() {
        return Logger.getGlobal();
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        throw new SQLException("not a wrapper");
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) {
        return false;
    }
}
