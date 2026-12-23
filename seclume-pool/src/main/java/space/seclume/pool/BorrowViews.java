package space.seclume.pool;

import java.security.cert.X509Certificate;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;

import space.seclume.Bulk;
import space.seclume.Flight;
import space.seclume.OpenStatements;
import space.seclume.Pipeline;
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

    /**
     * The driver's statement behind one of this borrow's own handles: the driver only
     * buffers a statement it knows. Unwrapped by the driver, the handle would count as
     * having given out a driver object, and the connection would be closed at its return.
     * Any other statement goes on as it is, and the driver decides.
     */
    private static PreparedStatement driverStatement(PooledConnection handle,
            PreparedStatement statement) throws SQLException {
        if (statement instanceof HandedPreparedStatement handed && handed.getConnection() == handle) {
            return handed.delegate();
        }
        if (statement instanceof CachedPreparedStatement cached && cached.getConnection() == handle) {
            return cached.delegate();
        }
        return statement;
    }

    /**
     * A deferred result as the borrower gets it: refused once the connection is back in the
     * pool - it would send the next borrower's block - and its rows name the statement the
     * borrower was handed, as those of {@code executeQuery()} do.
     */
    private static Pipeline.Deferred deferred(PooledConnection handle, Pipeline.Deferred driver,
            PreparedStatement statement) {
        return new Pipeline.Deferred() {
            private HandedResultSet last;

            @Override
            public ResultSet get() throws SQLException {
                open(handle);
                // The statement handed out may be closed while the driver's own
                // stays open in the statement cache: the one the caller holds counts.
                if (statement.isClosed()) {
                    throw new SQLException("the statement of this query is closed, and its "
                            + "result with it", "HY010");
                }
                last = HandedResultSet.of(driver.get(), last, statement, handle);
                return last;
            }
        };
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

                @Override
                public Pipeline.Deferred deferQuery(PreparedStatement statement) throws SQLException {
                    open(handle);
                    return deferred(handle, driver.deferQuery(driverStatement(handle, statement)),
                            statement);
                }
            };
        }
        if (type == Bulk.Loading.class) {
            Bulk.Loading driver = (Bulk.Loading) target;
            return new Bulk.Loading() {
                @Override
                public Bulk.Loaded bulkLoad(String table, String[] columns,
                        java.util.Iterator<Object[]> rows) throws SQLException {
                    open(handle);
                    handle.worked();
                    return driver.bulkLoad(table, columns, rows);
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
