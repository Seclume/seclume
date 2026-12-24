package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLClientInfoException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executor;

import javax.sql.ConnectionEvent;
import javax.sql.ConnectionEventListener;
import javax.sql.StatementEvent;
import javax.sql.StatementEventListener;
import javax.transaction.xa.XAResource;

import org.junit.jupiter.api.Test;

/**
 * The connection a transaction manager holds, as all four drivers share it:
 * one session behind a {@code Connection} handle and an {@code XAResource};
 * every call on the handle reaching that session as it was made; a handle
 * that was given back - closed, or replaced by a newer one - refusing
 * everything; closing the handle telling the listeners and leaving the
 * session alone; a broken line, and only that, reported as fatal; and
 * closing the XA connection ending the session and whatever goes with it.
 */
class DriverXaConnectionContractTest {

    /** One call that reached the session. */
    private record Call(Method method, Object[] arguments, Object result) {
    }

    /** The driver's own connection: what reached it, what it answered, and how it closed. */
    private static final class Session implements InvocationHandler {
        final List<Call> calls = new ArrayList<>();
        final List<Connection> fronts = new ArrayList<>();
        SQLException failure;
        SQLException closeFailure;
        int closes;
        boolean closed;

        Connection connection() {
            return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[] {Connection.class}, this);
        }

        /** A session something can stand in front of, the way the drivers' are. */
        Connection fronted() {
            return (Connection) Proxy.newProxyInstance(Fronted.class.getClassLoader(),
                    new Class<?>[] {Connection.class, Fronted.class}, this);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] arguments) throws Throwable {
            Object[] given = arguments == null ? new Object[0] : arguments.clone();
            switch (method.getName()) {
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "equals":
                    return proxy == given[0];
                case "toString":
                    return "session";
                case "front":
                    fronts.add((Connection) given[0]);
                    return null;
                case "close":
                    closes++;
                    closed = true;
                    if (closeFailure != null) {
                        throw closeFailure;
                    }
                    return null;
                case "isClosed":
                    return closed;
                default:
                    break;
            }
            if (failure != null) {
                calls.add(new Call(method, given, failure));
                throw failure;
            }
            Object result = answer(method.getReturnType());
            calls.add(new Call(method, given, result));
            return result;
        }
    }

    /** Hears what the XA connection tells its listeners. */
    private static final class Listener implements ConnectionEventListener {
        final List<ConnectionEvent> closed = new ArrayList<>();
        final List<ConnectionEvent> errors = new ArrayList<>();

        @Override
        public void connectionClosed(ConnectionEvent event) {
            closed.add(event);
        }

        @Override
        public void connectionErrorOccurred(ConnectionEvent event) {
            errors.add(event);
        }
    }

    /** What the session answers for a method returning {@code type}. */
    private static Object answer(Class<?> type) {
        if (type == void.class) {
            return null;
        } else if (type == boolean.class) {
            return true;
        } else if (type == int.class) {
            return 7;
        } else if (type == String.class) {
            return "answer";
        } else if (type == Properties.class) {
            Properties properties = new Properties();
            properties.setProperty("ApplicationName", "answer");
            return properties;
        } else if (type == Map.class) {
            return Map.of("POINT", String.class);
        } else if (type == Object.class) {
            return "unwrapped";
        } else if (type == java.sql.SQLWarning.class) {
            return new java.sql.SQLWarning("answer");
        } else if (type.isInterface()) {
            return opaque(type);
        }
        throw new AssertionError("no answer of a " + type);
    }

    /** What the application passes for a parameter of {@code type}. */
    private static Object argument(Class<?> type, int position) {
        if (type == int.class) {
            return 10 + position;
        } else if (type == boolean.class) {
            return true;
        } else if (type == String.class) {
            return "argument " + position;
        } else if (type == String[].class) {
            return new String[] {"id"};
        } else if (type == int[].class) {
            return new int[] {1};
        } else if (type == Object[].class) {
            return new Object[] {"element"};
        } else if (type == Properties.class) {
            return new Properties();
        } else if (type == Map.class) {
            return Map.of();
        } else if (type == Class.class) {
            return Connection.class;
        } else if (type == Executor.class) {
            return (Executor) Runnable::run;
        } else if (type.isInterface()) {
            return opaque(type);
        }
        throw new AssertionError("no argument of a " + type);
    }

    /** An instance of an interface that is only passed along, never used. */
    private static Object opaque(Class<?> type) {
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, arguments) -> switch (method.getName()) {
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == arguments[0];
                    case "toString" -> "a " + type.getSimpleName();
                    default -> throw new AssertionError("passed along, not used: " + method);
                });
    }

    /**
     * The methods of {@code Connection} the handle passes on: all but close
     * and isClosed, which are its own, and JDBC 4.3's defaults
     * (beginRequest, the sharding keys), which it inherits as the JDK wrote
     * them.
     */
    private static List<Method> passedOn() {
        List<Method> methods = new ArrayList<>();
        for (Method method : Connection.class.getMethods()) {
            if (!method.isDefault() && !method.getName().equals("close")
                    && !method.getName().equals("isClosed")) {
                methods.add(method);
            }
        }
        return methods;
    }

    private static Object[] argumentsFor(Method method) {
        Class<?>[] types = method.getParameterTypes();
        Object[] arguments = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            arguments[i] = argument(types[i], i);
        }
        return arguments;
    }

    private static final XAResource RESOURCE = (XAResource) opaque(XAResource.class);

    @Test
    void theHandleAndTheResourceAreForTheSameSession() throws SQLException {
        Session session = new Session();
        Connection own = session.connection();
        DriverXaConnection xa = new DriverXaConnection(own, RESOURCE);
        assertSame(RESOURCE, xa.getXAResource());
        Connection handle = xa.getConnection();
        assertNotSame(own, handle, "the driver's own connection was handed out");
        assertFalse(handle.isClosed());
        handle.commit();
        assertEquals("commit", session.calls.get(0).method().getName());
    }

    /**
     * Every method of {@code Connection} reaches the session with the
     * arguments as given, and what the session answered comes back as it is -
     * found by reflection, so a method JDBC adds later is held to the same.
     */
    @Test
    void everyCallReachesTheSessionAsItWasMade() throws Exception {
        int asked = 0;
        for (Method method : passedOn()) {
            Session session = new Session();
            Connection handle = new DriverXaConnection(session.connection(), RESOURCE)
                    .getConnection();
            Object[] arguments = argumentsFor(method);
            Object result;
            try {
                result = method.invoke(handle, arguments);
            } catch (InvocationTargetException e) {
                throw new AssertionError(method + " failed", e.getCause());
            }
            assertEquals(1, session.calls.size(), method + " reached the session "
                    + session.calls.size() + " times");
            Call reached = session.calls.get(0);
            assertEquals(method.getName(), reached.method().getName());
            assertArrayEquals(method.getParameterTypes(), reached.method().getParameterTypes(),
                    method + " reached another overload");
            assertArrayEquals(arguments, reached.arguments(), method.toString());
            if (method.getReturnType() != void.class) {
                assertEquals(reached.result(), result, method + " answered something else");
            }
            asked++;
        }
        assertTrue(asked > 50, "only " + asked + " methods of Connection");
    }

    /**
     * Closing the handle gives it back: the listeners hear connectionClosed
     * from the XA connection, once, and the session stays open for the next
     * handle - the transaction manager may still have to commit on it.
     */
    @Test
    void closingTheHandleTellsTheListenersAndKeepsTheSession() throws SQLException {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE);
        Listener listener = new Listener();
        xa.addConnectionEventListener(listener);
        Connection handle = xa.getConnection();
        handle.close();
        assertEquals(1, listener.closed.size());
        assertSame(xa, listener.closed.get(0).getSource());
        assertNull(listener.closed.get(0).getSQLException());
        assertEquals(0, session.closes, "the handle's close ended the session");
        assertTrue(handle.isClosed());

        handle.close();
        assertEquals(1, listener.closed.size(), "a second close told the listeners again");

        Connection next = xa.getConnection();
        assertFalse(next.isClosed());
        next.rollback();
        assertEquals("rollback", session.calls.get(0).method().getName());

        xa.removeConnectionEventListener(listener);
        next.close();
        assertEquals(1, listener.closed.size(), "a removed listener was told");
        assertTrue(listener.errors.isEmpty());
    }

    /**
     * A handle given back refuses every call with SQLSTATE 08003, and nothing
     * reaches the session - which by then may be another application's.
     */
    @Test
    void aHandleGivenBackRefusesEverything() throws Exception {
        int asked = 0;
        for (Method method : passedOn()) {
            Session session = new Session();
            Connection handle = new DriverXaConnection(session.connection(), RESOURCE)
                    .getConnection();
            handle.close();
            InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                    () -> method.invoke(handle, argumentsFor(method)), method.toString());
            SQLException refused = assertInstanceOf(SQLException.class, thrown.getCause(),
                    method.toString());
            assertEquals("08003", refused.getSQLState(), method.toString());
            assertEquals("this connection handle was given back already", refused.getMessage());
            if (method.getName().equals("setClientInfo")) {
                // It throws nothing broader than this, so its refusal is one too.
                assertInstanceOf(SQLClientInfoException.class, refused);
            }
            assertTrue(session.calls.isEmpty(), method + " reached the session");
            asked++;
        }
        assertTrue(asked > 50, "only " + asked + " methods of Connection");
    }

    /**
     * Asking for a new handle retires the one before it: the old one refuses
     * from then on and says it is closed. Its own close later says nothing -
     * the listeners would take it for the new handle coming back.
     */
    @Test
    void aNewHandleRetiresTheOldOne() throws SQLException {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE);
        Listener listener = new Listener();
        xa.addConnectionEventListener(listener);
        Connection first = xa.getConnection();
        Connection second = xa.getConnection();
        assertNotSame(first, second);
        assertTrue(first.isClosed());
        SQLException refused = assertThrows(SQLException.class, first::commit);
        assertEquals("08003", refused.getSQLState());
        first.close();
        assertTrue(listener.closed.isEmpty(), "a retired handle's close was announced");
        second.commit();
        assertEquals(1, session.calls.size());
    }

    /** An open handle is as closed as the session behind it. */
    @Test
    void anOpenHandleIsClosedWhenItsSessionIs() throws SQLException {
        Session session = new Session();
        Connection handle = new DriverXaConnection(session.connection(), RESOURCE)
                .getConnection();
        assertFalse(handle.isClosed());
        session.closed = true;
        assertTrue(handle.isClosed());
    }

    /**
     * A broken line - SQLSTATE class 08 - is reported to the listeners as
     * fatal, so the container drops this connection; the exception still
     * reaches the caller, the same one.
     */
    @Test
    void aBrokenLineIsReportedAndThrown() {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE);
        Listener listener = new Listener();
        xa.addConnectionEventListener(listener);
        session.failure = new SQLException("the line went down", "08006");
        SQLException thrown = assertThrows(SQLException.class,
                () -> xa.getConnection().prepareStatement("select 1"));
        assertSame(session.failure, thrown);
        assertEquals(1, listener.errors.size());
        assertSame(xa, listener.errors.get(0).getSource());
        assertSame(session.failure, listener.errors.get(0).getSQLException());
        assertTrue(listener.closed.isEmpty());
    }

    /**
     * A rejected statement is the application's error, not the connection's:
     * thrown, and not reported - reporting it would make the container throw
     * away a healthy connection for every typo.
     */
    @Test
    void aRejectedStatementIsThrownButNotReported() throws SQLException {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE);
        Listener listener = new Listener();
        xa.addConnectionEventListener(listener);
        Connection handle = xa.getConnection();
        for (SQLException failure : new SQLException[] {
                new SQLException("no such table", "42P01"),
                new SQLException("no state at all"),
                new SQLException("a deadlock", "40001")}) {
            session.failure = failure;
            assertSame(failure, assertThrows(SQLException.class, handle::commit));
            assertSame(failure, assertThrows(SQLException.class, handle::createStatement));
        }
        assertTrue(listener.errors.isEmpty(), "a rejected statement was reported as fatal");
        assertFalse(handle.isClosed(), "the handle was given up over a rejected statement");
    }

    /**
     * Statements name the handle while it is out and the session itself once
     * it is back - see {@link Fronted}.
     */
    @Test
    void theSessionIsFrontedByTheHandleThatIsOut() throws SQLException {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.fronted(), RESOURCE);
        Connection first = xa.getConnection();
        Connection second = xa.getConnection();
        second.close();
        assertEquals(Arrays.asList(first, second, null), session.fronts);
    }

    /**
     * Closing the XA connection ends the session and what goes with it, once;
     * a handle asked for afterwards is refused.
     */
    @Test
    void closingTheXaConnectionEndsTheSessionAndWhatGoesWithIt() throws SQLException {
        Session session = new Session();
        int[] extraCloses = {0};
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE,
                () -> extraCloses[0]++);
        xa.close();
        xa.close();
        assertEquals(1, session.closes);
        assertEquals(1, extraCloses[0]);
        SQLException refused = assertThrows(SQLException.class, xa::getConnection);
        assertEquals("08003", refused.getSQLState());
        assertEquals("this XA connection is closed", refused.getMessage());

        Session alone = new Session();
        DriverXaConnection withoutExtra = new DriverXaConnection(alone.connection(), RESOURCE);
        withoutExtra.close();
        assertEquals(1, alone.closes);
    }

    /** The second connection goes even when the session would not close. */
    @Test
    void theSecondConnectionClosesEvenWhenTheSessionFailsTo() {
        Session session = new Session();
        session.closeFailure = new SQLException("the session did not close", "08006");
        int[] extraCloses = {0};
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE,
                () -> extraCloses[0]++);
        assertSame(session.closeFailure, assertThrows(SQLException.class, xa::close));
        assertEquals(1, extraCloses[0], "the second connection outlived the first");
    }

    /**
     * The second connection's own failure comes out as an SQLException: as
     * it is when it is one, wrapped with its cause when it is not.
     */
    @Test
    void theSecondConnectionsFailureIsAnSqlException() {
        SQLException own = new SQLException("the second connection said no", "08006");
        DriverXaConnection failsWithSql = new DriverXaConnection(new Session().connection(),
                RESOURCE, () -> {
                    throw own;
                });
        assertSame(own, assertThrows(SQLException.class, failsWithSql::close));

        java.io.IOException io = new java.io.IOException("socket");
        DriverXaConnection failsOtherwise = new DriverXaConnection(new Session().connection(),
                RESOURCE, () -> {
                    throw io;
                });
        SQLException wrapped = assertThrows(SQLException.class, failsOtherwise::close);
        assertEquals("the second connection of this XA connection did not close",
                wrapped.getMessage());
        assertSame(io, wrapped.getCause());
    }

    /**
     * Statement listeners are taken and never called: these drivers do not
     * pool statements, so there is nothing to tell them.
     */
    @Test
    void statementListenersAreTakenAndNeverCalled() throws SQLException {
        Session session = new Session();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), RESOURCE);
        StatementEventListener listener = new StatementEventListener() {
            @Override
            public void statementClosed(StatementEvent event) {
                throw new AssertionError("told of a closed statement");
            }

            @Override
            public void statementErrorOccurred(StatementEvent event) {
                throw new AssertionError("told of a statement error");
            }
        };
        xa.addStatementEventListener(listener);
        Connection handle = xa.getConnection();
        handle.prepareStatement("select 1");
        handle.close();
        xa.removeStatementEventListener(listener);
        xa.close();
    }

    /**
     * Inside a branch the handle refuses to end the transaction itself - commit,
     * rollback, autocommit back on, a savepoint - and none of it reaches the session:
     * the transaction manager ends a branch, on the resource. Before the branch and
     * after its prepare, all of it goes through as before.
     */
    @Test
    void insideABranchTheHandleLeavesTheTransactionToTheManager() throws Exception {
        Session own = new Session();
        Branches resource = new Branches(own.connection());
        DriverXaConnection xa = new DriverXaConnection(own.connection(), resource);
        Connection handle = xa.getConnection();
        javax.transaction.xa.Xid xid = new javax.transaction.xa.Xid() {
            @Override
            public int getFormatId() {
                return 1;
            }

            @Override
            public byte[] getGlobalTransactionId() {
                return new byte[] {1};
            }

            @Override
            public byte[] getBranchQualifier() {
                return new byte[] {2};
            }
        };
        handle.commit();                                  // no branch: as always
        int before = own.calls.size();
        resource.start(xid, XAResource.TMNOFLAGS);
        for (org.junit.jupiter.api.function.Executable refused : List.<org.junit.jupiter.api.function.Executable>of(
                handle::commit, handle::rollback, () -> handle.setAutoCommit(true),
                handle::setSavepoint, () -> handle.setSavepoint("s"))) {
            SQLException failure = assertThrows(SQLException.class, refused);
            assertEquals("2D000", failure.getSQLState(), failure.getMessage());
        }
        assertEquals(before, own.calls.size(), "a refused call reached the session");
        handle.setAutoCommit(false);                      // that one changes nothing
        resource.end(xid, XAResource.TMSUCCESS);
        assertThrows(SQLException.class, handle::commit, "ended, not prepared: still the branch's");
        resource.prepare(xid);
        handle.commit();                                  // prepared: the branch has left
        xa.close();
    }

    /** A resource whose steps do nothing on a server - only the bookkeeping counts here. */
    private static final class Branches extends AbstractXaResource {
        Branches(Connection connection) {
            super(connection);
        }

        @Override
        protected void begin(javax.transaction.xa.Xid xid) {
        }

        @Override
        protected void finish(javax.transaction.xa.Xid xid) {
        }

        @Override
        protected void prepareBranch(javax.transaction.xa.Xid xid) {
        }

        @Override
        protected void commitPrepared(javax.transaction.xa.Xid xid) {
        }

        @Override
        protected void commitOnePhase(javax.transaction.xa.Xid xid) {
        }

        @Override
        protected void rollbackBranch(javax.transaction.xa.Xid xid, boolean open) {
        }

        @Override
        protected javax.transaction.xa.Xid[] scan() {
            return new javax.transaction.xa.Xid[0];
        }
    }

    /** Statements are the session's own and tell nobody: a container kept the dead connection. */
    @Test
    void aLineThatBrokeUnderAStatementIsReportedWhenTheHandleComesBack() throws SQLException {
        Session session = new Session();
        Listener listener = new Listener();
        DriverXaConnection xa = new DriverXaConnection(session.connection(), null);
        xa.addConnectionEventListener(listener);
        xa.getConnection().close();
        assertEquals(0, listener.errors.size(), "nothing is wrong with it");
        Connection handle = xa.getConnection();
        session.closed = true;                               // what the driver says of a dead one
        handle.close();
        assertEquals(1, listener.errors.size());
        assertEquals("08006", listener.errors.get(0).getSQLException().getSQLState());
        assertEquals(2, listener.closed.size());

        Session seen = new Session();
        Listener once = new Listener();
        DriverXaConnection reported = new DriverXaConnection(seen.connection(), null);
        reported.addConnectionEventListener(once);
        Connection broken = reported.getConnection();
        seen.failure = new SQLException("gone", "08006");
        assertThrows(SQLException.class, broken::getCatalog);
        seen.closed = true;
        broken.close();
        assertEquals(1, once.errors.size(), "told already");

        Session ended = new Session();
        Listener quiet = new Listener();
        DriverXaConnection closed = new DriverXaConnection(ended.connection(), null);
        closed.addConnectionEventListener(quiet);
        Connection left = closed.getConnection();
        closed.close();
        left.close();
        assertEquals(0, quiet.errors.size(), "the container closed it itself");
    }
}
