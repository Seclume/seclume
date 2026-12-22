package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.Fronted;

/**
 * A detached connection is the caller's: its statements name it, not the
 * pool's handle, which is closed and through which nothing works any more.
 */
class DetachedFrontTest {

    /** A driver connection that records which handle it was told to name. */
    private static final class Source implements DataSource {
        final List<Object> fronts = new CopyOnWriteArrayList<>();

        @Override
        public Connection getConnection() {
            AtomicBoolean closed = new AtomicBoolean();
            return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {Connection.class, Fronted.class}, (self, method, args) ->
                            switch (method.getName()) {
                                case "front" -> {
                                    fronts.add(args[0] == null ? "none" : args[0]);
                                    yield null;
                                }
                                case "isClosed" -> closed.get();
                                case "close" -> {
                                    closed.set(true);
                                    yield null;
                                }
                                case "isValid", "getAutoCommit" -> !closed.get();
                                case "hashCode" -> System.identityHashCode(self);
                                case "equals" -> self == args[0];
                                default -> method.getReturnType() == boolean.class ? false
                                        : method.getReturnType() == int.class ? 0 : null;
                            });
        }

        @Override
        public Connection getConnection(String user, String password) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {
        }

        @Override
        public void setLoginTimeout(int seconds) {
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
        public <T> T unwrap(Class<T> type) {
            return null;
        }

        @Override
        public boolean isWrapperFor(Class<?> type) {
            return false;
        }
    }

    @Test
    void aDetachedConnectionNamesItselfNotTheClosedHandle() throws Exception {
        Source source = new Source();
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            Connection handle = pool.getConnection();
            assertSame(handle, source.fronts.get(source.fronts.size() - 1), "lent: the handle");
            Connection physical = pool.detach(handle);
            assertTrue(handle.isClosed());
            assertEquals("none", source.fronts.get(source.fronts.size() - 1),
                    "detached, and its statements still name the closed handle");
            physical.close();
        }
    }
}
