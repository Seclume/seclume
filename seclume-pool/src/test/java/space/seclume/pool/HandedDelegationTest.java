package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The statements the pool lends write every method of their interface out,
 * and each must hand its call on to the driver's statement: the same method,
 * the same arguments, the driver's answer back. Written out by hand, one
 * could call a neighbour - setInt handing on to setLong, getString(String)
 * to getString(int) - and nothing else would notice. getConnection() and
 * unwrapping to a JDBC interface return pool handles.
 */
class HandedDelegationTest {

    /** One call that reached the driver's statement. */
    private record Call(Method method, Object[] arguments) {
    }

    @Test
    void everyConnectionExtensionDelegatesOnlyDuringItsBorrow() throws Exception {
        PoolSettings settings = new PoolSettings();
        settings.setMinimumIdle(0);
        settings.setMaximumPoolSize(1);
        try (var pool = new SeclumePool(new StubDataSource(), settings)) {
            for (Class<?> type : List.of(space.seclume.SessionContext.class, space.seclume.RoundTrips.class,
                    space.seclume.ServerCapacity.class, space.seclume.ServerIdleLimit.class,
                    space.seclume.Pipelined.class, space.seclume.Bulk.Loading.class, space.seclume.Flight.class, space.seclume.Secured.class,
                    space.seclume.OpenStatements.class, space.seclume.SessionReset.class)) {
                for (boolean yes : new boolean[] {true, false}) {
                    checkExtension(pool, type, yes);
                }
            }
        }
    }

    private static void checkExtension(SeclumePool pool, Class<?> type, boolean yes) throws Exception {
        List<Call> calls = new ArrayList<>();
        Map<Method, Object> answers = new java.util.HashMap<>();
        Object driver = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (self, method, args) -> {
                    calls.add(new Call(method, args));
                    return answers.computeIfAbsent(method, m -> answer(m.getReturnType(), yes));
                });
        List<Method> methods = Arrays.stream(type.getMethods())
                .filter(m -> !Modifier.isStatic(m.getModifiers())).toList();
        Object view;
        try (Connection handle = pool.getConnection()) {
            view = BorrowViews.view((PooledConnection) handle, type, driver);
            assertTrue(type.isInstance(view), type.getName());
            for (Method method : methods) {
                Object[] args = arguments(method.getParameterTypes());
                Object result = method.invoke(view, args);
                assertEquals(1, calls.size(), method.toString());
                Call call = calls.removeFirst();
                assertEquals(method, call.method());
                if (args.length > 0) {
                    org.junit.jupiter.api.Assertions.assertArrayEquals(args, call.arguments());
                }
                if (method.getReturnType() == space.seclume.Pipeline.Deferred.class) {
                    // A view of the driver's answer: aDeferredQueryIsTheBorrowersOwn.
                    assertTrue(result != null && result != answers.get(method), method.toString());
                    continue;
                }
                assertEquals(answers.get(method), result, method.toString());
            }
        }
        for (Method method : methods) {
            Throwable failure = org.junit.jupiter.api.Assertions.assertThrows(InvocationTargetException.class,
                    () -> method.invoke(view, arguments(method.getParameterTypes())), method.toString()).getCause();
            if (Arrays.asList(method.getExceptionTypes()).contains(java.sql.SQLException.class)) {
                assertEquals("08003", ((java.sql.SQLException) failure).getSQLState());
            } else {
                assertTrue(failure instanceof IllegalStateException, method.toString());
            }
        }
        assertTrue(calls.isEmpty(), calls.toString());
    }

    /**
     * A pipelined query reaches the driver with the driver's own statement - it buffers no
     * other - and comes back as the borrower's: the rows name the handed statement, and
     * after the return nothing of it reaches the driver.
     */
    @Test
    void aDeferredQueryIsTheBorrowersOwn() throws Exception {
        java.sql.ResultSet rows = (java.sql.ResultSet) answer(java.sql.ResultSet.class, true);
        List<PreparedStatement> buffered = new ArrayList<>();
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        space.seclume.Pipelined driver = (space.seclume.Pipelined) Proxy.newProxyInstance(
                space.seclume.Pipelined.class.getClassLoader(),
                new Class<?>[] {space.seclume.Pipelined.class}, (self, method, args) -> {
                    buffered.add((PreparedStatement) args[0]);
                    return (space.seclume.Pipeline.Deferred) () -> {
                        asked.incrementAndGet();
                        return rows;
                    };
                });
        PreparedStatement own = (PreparedStatement) Proxy.newProxyInstance(
                PreparedStatement.class.getClassLoader(), new Class<?>[] {PreparedStatement.class},
                (self, method, arguments) -> switch (method.getName()) {
                    case "isClosed" -> false;          // asked before a result is handed
                    case "hashCode" -> System.identityHashCode(self);
                    case "equals" -> self == arguments[0];
                    default -> null;
                });
        PoolSettings settings = new PoolSettings();
        settings.setMinimumIdle(0);
        settings.setMaximumPoolSize(1);
        try (var pool = new SeclumePool(new StubDataSource(), settings)) {
            Connection handle = pool.getConnection();
            space.seclume.Pipeline.Deferred kept = whileBorrowed(own, rows, handle, driver, buffered,
                    asked);
            handle.close();
            asked.set(0);
            assertEquals("08003", org.junit.jupiter.api.Assertions.assertThrows(
                    java.sql.SQLException.class, kept::get).getSQLState());
            assertEquals(0, asked.get(), "reached the driver after the return");
        }
    }

    private static space.seclume.Pipeline.Deferred whileBorrowed(PreparedStatement own,
            java.sql.ResultSet rows, Connection handle, space.seclume.Pipelined driver,
            List<PreparedStatement> buffered,
            java.util.concurrent.atomic.AtomicInteger asked) throws Exception {
        try (PreparedStatement foreign = new HandedPreparedStatement(own, handle(false));
             PreparedStatement plain = new HandedPreparedStatement(own, handle);
             PreparedStatement cached = CachedPreparedStatement.wrap(new StatementCache(1),
                     "select 1", own, handle)) {
            var view = (space.seclume.Pipelined) BorrowViews.view((PooledConnection) handle,
                    space.seclume.Pipelined.class, driver);
            for (PreparedStatement handed : List.of(plain, cached)) {
                buffered.clear();
                asked.set(0);
                space.seclume.Pipeline.Deferred later = view.deferQuery(handed);
                assertEquals(1, buffered.size());
                assertSame(own, buffered.get(0), "the driver's own statement");
                assertEquals(0, asked.get(), "asked for before it was wanted");
                java.sql.ResultSet result = later.get();
                assertSame(handed, result.getStatement());
                assertSame(rows, ((HandedResultSet) result).delegate());
                assertSame(result, later.get(), "the same result, the same object");
            }
            buffered.clear();
            space.seclume.Pipeline.Deferred kept = view.deferQuery(foreign);
            assertSame(foreign, buffered.get(0), "another borrow's statement is not opened up");
            return kept;
        }
    }

    @Test
    void everyMethodOfAStatementReachesTheDriversStatement() throws Exception {
        check(Statement.class, (driver, handle) -> new HandedStatement(driver, handle));
    }

    @Test
    void everyMethodOfAPreparedStatementReachesTheDriversStatement() throws Exception {
        check(PreparedStatement.class,
                (driver, handle) -> new HandedPreparedStatement(driver, handle));
    }

    @Test
    void everyMethodOfACallableStatementReachesTheDriversStatement() throws Exception {
        check(CallableStatement.class,
                (driver, handle) -> new HandedCallableStatement(driver, handle));
    }

    private interface Wrapping<S extends Statement> {
        S wrap(S driver, Connection handle);
    }

    private static <S extends Statement> void check(Class<S> type, Wrapping<S> wrapping)
            throws Exception {
        for (boolean yes : new boolean[] {true, false}) {
            check(type, wrapping, yes);
        }
    }

    /** One round: the driver answers each boolean with {@code yes}, and everything else with its own object. */
    private static <S extends Statement> void check(Class<S> type, Wrapping<S> wrapping,
                                                    boolean yes) throws Exception {
        List<Call> calls = new ArrayList<>();
        Map<Method, Object> answers = new java.util.HashMap<>();
        S driver = type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (self, method, arguments) -> {
                    calls.add(new Call(method, arguments == null ? new Object[0] : arguments));
                    return answers.computeIfAbsent(method, m -> answer(m.getReturnType(), yes));
                }));
        Connection handle = handle(false);
        S handed = wrapping.wrap(driver, handle);
        assertSame(handle, handed.getConnection(), "getConnection() is the pool's handle");
        assertTrue(calls.isEmpty(), "getConnection() asked the driver's statement");

        int checked = 0;
        for (Method method : type.getMethods()) {
            if (Modifier.isStatic(method.getModifiers()) || method.getName().equals("getConnection")) {
                continue;
            }
            Object[] arguments = arguments(method.getParameterTypes());
            calls.clear();
            Object answered;
            try {
                answered = handed.getClass().getMethod(method.getName(), method.getParameterTypes())
                        .invoke(handed, arguments);
            } catch (InvocationTargetException e) {
                throw new AssertionError(describe(method) + " threw", e.getCause());
            }
            assertEquals(1, calls.size(), describe(method) + " asked the driver "
                    + calls.size() + " times");
            Call call = calls.get(0);
            assertEquals(method.getName(), call.method().getName(), describe(method)
                    + " handed on to " + describe(call.method()));
            assertTrue(Arrays.equals(method.getParameterTypes(),
                    call.method().getParameterTypes()), describe(method) + " handed on to "
                    + describe(call.method()));
            assertTrue(Arrays.deepEquals(arguments, call.arguments()), describe(method)
                    + " changed its arguments: " + Arrays.deepToString(call.arguments()));
            Object expected = answers.get(call.method());
            if (answered instanceof HandedResultSet rows) {
                // A result is lent as a view naming the handed statement - over the driver's.
                assertSame(handed, rows.getStatement(), describe(method)
                        + " returned a result that names another statement");
                answered = rows.delegate();
            }
            if (method.getReturnType().isPrimitive()) {
                assertEquals(expected, answered, describe(method)
                        + " did not return the driver's answer");
            } else {
                assertSame(expected, answered, describe(method)
                        + " did not return the driver's answer");
            }
            checked++;
        }
        assertTrue(checked > 40, "only " + checked + " methods were checked");
    }

    /**
     * The result view hands every call on as the statements do, and names the handed
     * statement instead of the driver's.
     */
    @Test
    void everyMethodOfAResultSetReachesTheDriversResult() throws Exception {
        for (boolean yes : new boolean[] {true, false}) {
            List<Call> calls = new ArrayList<>();
            Map<Method, Object> answers = new java.util.HashMap<>();
            java.sql.ResultSet driver = (java.sql.ResultSet) Proxy.newProxyInstance(
                    java.sql.ResultSet.class.getClassLoader(), new Class<?>[] {java.sql.ResultSet.class},
                    (self, method, arguments) -> {
                        calls.add(new Call(method, arguments == null ? new Object[0] : arguments));
                        return answers.computeIfAbsent(method, m -> answer(m.getReturnType(), yes));
                    });
            Statement statement = (Statement) answer(Statement.class, yes);
            java.sql.ResultSet handed = HandedResultSet.of(driver, null, statement, handle(false));
            assertSame(statement, handed.getStatement(), "the result names the handed statement");
            assertTrue(calls.isEmpty(), "getStatement() asked the driver's result");
            int checked = 0;
            for (Method method : java.sql.ResultSet.class.getMethods()) {
                if (Modifier.isStatic(method.getModifiers()) || method.getName().equals("getStatement")
                        || method.getName().equals("unwrap") || method.getName().equals("isWrapperFor")) {
                    continue;
                }
                Object[] arguments = arguments(method.getParameterTypes());
                calls.clear();
                Object answered;
                try {
                    answered = HandedResultSet.class.getMethod(method.getName(),
                            method.getParameterTypes()).invoke(handed, arguments);
                } catch (InvocationTargetException e) {
                    throw new AssertionError(describe(method) + " threw", e.getCause());
                }
                assertEquals(1, calls.size(), describe(method) + " asked the driver "
                        + calls.size() + " times");
                Call call = calls.get(0);
                assertEquals(method.getName(), call.method().getName(), describe(method));
                assertTrue(Arrays.equals(method.getParameterTypes(),
                        call.method().getParameterTypes()), describe(method) + " handed on to "
                        + describe(call.method()));
                assertTrue(Arrays.deepEquals(arguments, call.arguments()), describe(method)
                        + " changed its arguments");
                Object expected = answers.get(call.method());
                if (method.getReturnType().isPrimitive()) {
                    assertEquals(expected, answered, describe(method));
                } else {
                    assertSame(expected, answered, describe(method));
                }
                checked++;
            }
            assertTrue(checked > 180, "only " + checked + " methods were checked");
        }
    }

    /** A pool handle that answers isClosed() with {@code closed}, and null to the rest. */
    private static Connection handle(boolean closed) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (self, method, arguments) -> method.getName().equals("isClosed") ? closed : null);
    }

    @Test
    void afterTheReturnNoMethodOfAStatementReachesTheDriver() throws Exception {
        refusesAfterTheReturn(Statement.class, HandedStatement::new);
    }

    @Test
    void afterTheReturnNoMethodOfAPreparedStatementReachesTheDriver() throws Exception {
        refusesAfterTheReturn(PreparedStatement.class, HandedPreparedStatement::new);
    }

    @Test
    void afterTheReturnNoMethodOfACallableStatementReachesTheDriver() throws Exception {
        refusesAfterTheReturn(CallableStatement.class, HandedCallableStatement::new);
    }

    /**
     * The connection is back in the pool: every call but close(), isClosed() and
     * getConnection() is refused with 08003 and never reaches the driver's statement, which
     * is the next borrower's session by now (review, 15.12.2026).
     */
    private static <S extends Statement> void refusesAfterTheReturn(Class<S> type,
            Wrapping<S> wrapping) throws Exception {
        List<Method> reached = new ArrayList<>();
        S driver = type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (self, method, arguments) -> {
                    reached.add(method);
                    return answer(method.getReturnType(), false);
                }));
        S handed = wrapping.wrap(driver, handle(true));
        int refused = 0;
        for (Method method : type.getMethods()) {
            String name = method.getName();
            if (Modifier.isStatic(method.getModifiers()) || name.equals("getConnection")
                    || name.equals("close") || name.equals("isClosed")) {
                continue;
            }
            try {
                handed.getClass().getMethod(name, method.getParameterTypes())
                        .invoke(handed, arguments(method.getParameterTypes()));
                throw new AssertionError(describe(method) + " was not refused");
            } catch (InvocationTargetException e) {
                assertTrue(e.getCause() instanceof java.sql.SQLException, describe(method)
                        + " threw " + e.getCause());
                assertEquals("08003", ((java.sql.SQLException) e.getCause()).getSQLState(),
                        describe(method));
            }
            refused++;
        }
        assertTrue(reached.isEmpty(), "reached the driver after the return: " + reached);
        assertTrue(refused > 40, "only " + refused + " methods were checked");
        handed.close();
        assertEquals(1, reached.size(), "close() still reaches the driver");
    }

    /** Arguments no two parameters of one method share where it matters: each its own value. */
    private static Object[] arguments(Class<?>[] types) {
        Object[] values = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            values[i] = value(types[i], i);
        }
        return values;
    }

    private static Object value(Class<?> type, int position) {
        if (type == int.class) {
            return 11 + position;
        }
        if (type == long.class) {
            return 21L + position;
        }
        if (type == boolean.class) {
            return position % 2 == 0;
        }
        if (type == double.class) {
            return 1.5 + position;
        }
        if (type == float.class) {
            return 2.5f + position;
        }
        if (type == short.class) {
            return (short) (31 + position);
        }
        if (type == byte.class) {
            return (byte) (41 + position);
        }
        if (type == String.class) {
            return "argument-" + position;
        }
        if (type == Class.class) {
            return String.class; // Exercise delegation for a type the handle does not implement.
        }
        if (type == int[].class) {
            return new int[] {position};
        }
        if (type == String[].class) {
            return new String[] {"column-" + position};
        }
        if (type == byte[].class) {
            return new byte[] {(byte) position};
        }
        if (type == Map.class) {
            return Map.of();
        }
        return null;
    }

    /**
     * What the stand-in for the driver answers: for a boolean {@code yes}, for
     * another primitive a value no default is, for a reference an object of
     * its own - so that a wrapper that answered null, true or false, or zero,
     * instead of handing the driver's answer on, is caught.
     */
    private static Object answer(Class<?> type, boolean yes) {
        if (type == void.class) {
            return null;
        }
        if (type == boolean.class || type == Boolean.class) {
            return yes;
        }
        if (type == space.seclume.ServerCapacity.Capacity.class) {
            return new space.seclume.ServerCapacity.Capacity(100, 10);
        }
        if (type == space.seclume.Bulk.Loaded.class) {
            return new space.seclume.Bulk.Loaded(7, "COPY");
        }
        if (type == java.time.Duration.class) {
            return java.time.Duration.ofSeconds(30);
        }
        if (type == java.security.cert.X509Certificate.class) {
            try {
                var factory = javax.net.ssl.TrustManagerFactory.getInstance("PKIX");
                factory.init((java.security.KeyStore) null);
                return ((javax.net.ssl.X509TrustManager) factory.getTrustManagers()[0]).getAcceptedIssuers()[0];
            } catch (java.security.GeneralSecurityException e) {
                throw new AssertionError(e);
            }
        }
        if (type.isInterface()) {
            return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                    (self, method, arguments) -> switch (method.getName()) {
                        case "hashCode" -> System.identityHashCode(self);
                        case "equals" -> self == arguments[0];
                        case "toString" -> "answer of the driver";
                        default -> null;
                    });
        }
        if (type.isArray()) {
            return java.lang.reflect.Array.newInstance(type.getComponentType(), 1);
        }
        if (type == Object.class) {
            return new Object();
        }
        if (type == String.class) {
            return new String("the driver's answer".toCharArray());
        }
        if (type == java.math.BigDecimal.class) {
            return new java.math.BigDecimal("12.5");
        }
        if (type == java.io.Reader.class) {
            return new java.io.StringReader("the driver's answer");
        }
        if (type == java.io.InputStream.class) {
            return new java.io.ByteArrayInputStream(new byte[] {1});
        }
        if (type == java.net.URL.class) {
            try {
                return java.net.URI.create("https://example.org/answer").toURL();
            } catch (java.net.MalformedURLException e) {
                throw new IllegalStateException(e);
            }
        }
        if (type == java.sql.Date.class) {
            return new java.sql.Date(86_400_000L);
        }
        if (type == java.sql.Time.class) {
            return new java.sql.Time(3_600_000L);
        }
        if (type == java.sql.Timestamp.class) {
            return new java.sql.Timestamp(1_000_000L);
        }
        if (type == java.sql.SQLWarning.class) {
            return new java.sql.SQLWarning("the driver's answer");
        }
        if (type == int.class) {
            return 42;
        }
        if (type == long.class) {
            return 43L;
        }
        if (type == double.class) {
            return 4.25;
        }
        if (type == float.class) {
            return 5.25f;
        }
        if (type == short.class) {
            return (short) 44;
        }
        if (type == byte.class) {
            return (byte) 45;
        }
        throw new IllegalArgumentException("no answer of type " + type);
    }

    private static String describe(Method method) {
        return method.getName() + Arrays.toString(Arrays.stream(method.getParameterTypes())
                .map(Class::getSimpleName).toArray());
    }
}
