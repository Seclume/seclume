package space.seclume.pool;

import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;

import space.seclume.Flight;
import space.seclume.OpenStatements;
import space.seclume.Pipelined;
import space.seclume.RoundTrips;
import space.seclume.Secured;
import space.seclume.ServerCapacity;
import space.seclume.ServerIdleLimit;
import space.seclume.SessionContext;
import space.seclume.SessionReset;

/**
 * Each view exposes only the extension the caller asked for. Keep these concrete so
 * native images need no proxy registration, even when the caller picks the type at runtime.
 */
final class BorrowViews {
    private BorrowViews() {
    }

    private static void open(PooledConnection handle) throws SQLException {
        if (handle.isClosed()) {
            throw new SQLException("this connection was already returned to the pool", "08003");
        }
    }

    private static void active(PooledConnection handle) {
        if (handle.isClosed()) {
            throw new IllegalStateException("this connection was already returned to the pool");
        }
    }

    /** Null means an unknown extension whose lifetime the pool cannot enforce. */
    static Object view(PooledConnection handle, Class<?> type, Object target) {
        if (type == SessionContext.class) {
            SessionContext driver = (SessionContext) target;
            return new SessionContext() {
                @Override
                public void setSessionContext(String name, String value) throws SQLException {
                    open(handle);
                    driver.setSessionContext(name, value);
                }
            };
        }
        if (type == RoundTrips.class) {
            RoundTrips driver = (RoundTrips) target;
            return new RoundTrips() {
                @Override
                public long roundTrips() {
                    active(handle);
                    return driver.roundTrips();
                }
            };
        }
        if (type == ServerCapacity.class) {
            ServerCapacity driver = (ServerCapacity) target;
            return new ServerCapacity() {
                @Override
                public Capacity capacity() throws SQLException {
                    open(handle);
                    return driver.capacity();
                }
            };
        }
        if (type == ServerIdleLimit.class) {
            ServerIdleLimit driver = (ServerIdleLimit) target;
            return new ServerIdleLimit() {
                @Override
                public Duration idleLimit() throws SQLException {
                    open(handle);
                    return driver.idleLimit();
                }
            };
        }
        if (type == Pipelined.class) {
            Pipelined driver = (Pipelined) target;
            return new Pipelined() {
                @Override
                public void beginPipeline() throws SQLException {
                    open(handle);
                    driver.beginPipeline();
                }

                @Override
                public long[] endPipeline() throws SQLException {
                    open(handle);
                    return driver.endPipeline();
                }

                @Override
                public boolean isPipelining() {
                    active(handle);
                    return driver.isPipelining();
                }

                @Override
                public void flushPipeline() throws SQLException {
                    open(handle);
                    driver.flushPipeline();
                }
            };
        }
        if (type == Flight.class) {
            Flight driver = (Flight) target;
            return new Flight() {
                @Override
                public List<Message> recent() {
                    active(handle);
                    return driver.recent();
                }

                @Override
                public long messages() {
                    active(handle);
                    return driver.messages();
                }
            };
        }
        if (type == Secured.class) {
            Secured driver = (Secured) target;
            return new Secured() {
                @Override
                public String authenticationMethod() {
                    active(handle);
                    return driver.authenticationMethod();
                }

                @Override
                public String tlsDescription() {
                    active(handle);
                    return driver.tlsDescription();
                }

                @Override
                public X509Certificate serverCertificate() {
                    active(handle);
                    return driver.serverCertificate();
                }

                @Override
                public Boolean serverAuthenticated() {
                    active(handle);
                    return driver.serverAuthenticated();
                }
            };
        }
        if (type == OpenStatements.class) {
            OpenStatements driver = (OpenStatements) target;
            return new OpenStatements() {
                @Override
                public List<Opened> openStatements() {
                    active(handle);
                    return driver.openStatements();
                }

                @Override
                public void traceStatements(boolean on) {
                    active(handle);
                    driver.traceStatements(on);
                }
            };
        }
        if (type == SessionReset.class) {
            SessionReset driver = (SessionReset) target;
            return new SessionReset() {
                @Override
                public boolean sessionStateChanged() {
                    active(handle);
                    return driver.sessionStateChanged();
                }

                @Override
                public boolean resetSessionState() throws SQLException {
                    open(handle);
                    return driver.resetSessionState();
                }

                @Override
                public boolean resetOwed() {
                    active(handle);
                    return driver.resetOwed();
                }

                @Override
                public void settleReset() throws SQLException {
                    open(handle);
                    driver.settleReset();
                }

                @Override
                public boolean resetAnswered() {
                    active(handle);
                    return driver.resetAnswered();
                }
            };
        }
        return null;
    }
}
