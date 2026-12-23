package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import space.seclume.tck.TestHosts;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import space.seclume.postgresql.jdbc.SeclumeDataSource;
import space.seclume.secret.FileSecretProvider;

/**
 * The pool with a real driver against a real database.
 *
 * <p>The mechanics live in {@code PoolTest} and run without a server. This is
 * about the assumptions one can only check on the living object: that a reused
 * connection really is the same session, that the reset state actually reaches
 * the server, and that under many virtual threads the pool opens no more
 * sessions than allowed.
 *
 * <p>The password arrives through the {@link FileSecretProvider} - the pool
 * itself never sees it.
 */
class PoolWithPostgresTest {

    private static Path passwordFile;

    @BeforeAll
    static void findTheServer() {
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                passwordFile = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(passwordFile != null, TestHosts.postgresPasswordFile() + " is not there");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(TestHosts.postgres(), TestHosts.postgresPort()), 1000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on "
                    + TestHosts.postgres() + ":" + TestHosts.postgresPort());
        }
    }

    private static SeclumeDataSource dataSource() throws java.sql.SQLException {
        SeclumeDataSource source = new SeclumeDataSource();
        source.setHost(TestHosts.postgres());
        source.setTls("prefer");
        source.setPort(TestHosts.postgresPort());
        source.setDatabase("seclume_test");
        source.setUser("seclume_test");
        source.setSecretProvider(new FileSecretProvider(passwordFile, 256));
        return source;
    }

    private static PoolSettings settings(int max) {
        PoolSettings settings = new PoolSettings();
        settings.setName("pg-test");
        settings.setMaximumPoolSize(max);
        settings.setConnectionTimeout(Duration.ofSeconds(10));
        return settings;
    }

    /** The same connection means the same session, and the server knows it. */
    @Test
    void reuseMeansTheSameServerSession() throws Exception {
        try (SeclumePool pool = new SeclumePool(dataSource(), settings(1))) {
            long first = backendPid(pool);
            long second = backendPid(pool);
            assertEquals(first, second, "the pool opened a second session");
            assertEquals(1, pool.statistics().created());
            assertEquals(2, pool.statistics().borrowed());
        }
    }

    /**
     * Pipelined reads through the pool: the group costs one round trip, as on the driver's
     * own connection, and the connection is lent again afterwards. With the statement cache
     * and without it - the two hand out different statements.
     */
    @Test
    void pipelinedQueriesThroughThePoolAreOneRoundTrip() throws Exception {
        for (int cached : new int[] {0, 8}) {
            PoolSettings settings = settings(1);
            settings.setStatementCacheSize(cached);
            try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
                space.seclume.Pipeline.Deferred kept = null;
                for (int borrow = 0; borrow < 3; borrow++) {
                    try (Connection connection = pool.getConnection()) {
                        connection.setAutoCommit(false);
                        try (PreparedStatement query = connection.prepareStatement("select ?::int + 1")) {
                            query.setInt(1, 0);
                            query.executeQuery().close();            // described from here on
                            long before = space.seclume.RoundTrips.of(connection);
                            space.seclume.Pipeline.Deferred one;
                            space.seclume.Pipeline.Deferred two;
                            try (space.seclume.Pipeline unit = space.seclume.Pipeline.open(connection)) {
                                query.setInt(1, 10);
                                one = unit.query(query);
                                query.setInt(1, 20);
                                two = unit.query(query);
                                assertEquals(0, space.seclume.RoundTrips.of(connection) - before,
                                        "a query went out alone, cache " + cached);
                            }
                            assertEquals(1, space.seclume.RoundTrips.of(connection) - before,
                                    "cache " + cached);
                            try (ResultSet first = one.get(); ResultSet second = two.get()) {
                                assertTrue(first.next() && second.next());
                                assertEquals(11, first.getInt(1));
                                assertEquals(21, second.getInt(1));
                                assertSame(query, first.getStatement());
                            }
                            kept = two;
                        }
                        assertThrows(SQLException.class, kept::get, "its statement is closed");
                        connection.commit();
                    }
                    assertEquals("08003", assertThrows(SQLException.class, kept::get).getSQLState());
                }
                assertEquals(1, pool.statistics().created(), "the connection was not lent again");
            }
        }
    }

    /** A bulk load through the pool goes by COPY, and the connection is lent again after it. */
    @Test
    void aBulkLoadThroughThePoolKeepsTheConnection() throws Exception {
        try (SeclumePool pool = new SeclumePool(dataSource(), settings(1))) {
            for (int i = 0; i < 3; i++) {
                try (Connection connection = pool.getConnection();
                     Statement statement = connection.createStatement()) {
                    connection.setAutoCommit(false);
                    statement.execute("create temp table pool_bulk (id int) on commit drop");
                    assertEquals(new space.seclume.Bulk.Loaded(2, "COPY"), space.seclume.Bulk.insert(
                            connection, "pool_bulk", new String[] {"id"},
                            List.of(new Object[] {1}, new Object[] {2})));
                    connection.commit();
                }
            }
            assertEquals(1, pool.statistics().created(), "a bulk load cost the connection");
        }
    }

    /** A statement closed before its group is sent: the query runs, nobody gets its rows. */
    @Test
    void aStatementClosedInsideTheBlockTakesItsQueryAlong() throws Exception {
        for (int cached : new int[] {0, 8}) {
            PoolSettings settings = settings(1);
            settings.setStatementCacheSize(cached);
            try (SeclumePool pool = new SeclumePool(dataSource(), settings);
                 Connection connection = pool.getConnection()) {
                connection.setAutoCommit(false);
                space.seclume.Pipeline.Deferred gone;
                space.seclume.Pipeline.Deferred stays;
                try (PreparedStatement other = connection.prepareStatement("select 2")) {
                    try (space.seclume.Pipeline unit = space.seclume.Pipeline.open(connection)) {
                        try (PreparedStatement query = connection.prepareStatement("select 1")) {
                            gone = unit.query(query);
                        }
                        stays = unit.query(other);
                    }
                    assertThrows(SQLException.class, gone::get);
                    try (ResultSet rows = stays.get()) {
                        assertTrue(rows.next());
                        assertEquals(2, rows.getInt(1));
                    }
                }
                connection.commit();
            }
        }
    }

    /**
     * The server kills the session while it lies in the pool - and the
     * application sees nothing of it.
     *
     * <p>This is what stage 1 of the resilience notes is worth in
     * practice: after a restart or a rolling update the connections in the
     * pool are dead, and the first user afterwards did nothing wrong. The pool
     * asks a connection that has been lying around whether it is still there,
     * and quietly opens a new one when it is not.
     *
     * <p>The validation window is set to zero here on purpose. In normal
     * operation a connection that came back microseconds ago is not asked -
     * that round trip is the difference between a pool that costs a fraction
     * of a microsecond and one that costs sixty.
     */
    @Test
    void aSessionKilledWhileIdleIsReplacedWithoutTheApplicationNoticing() throws Exception {
        PoolSettings settings = settings(1);
        settings.setValidationBypassWindow(Duration.ZERO);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
            long first = backendPid(pool);
            killEverySessionExceptMine(first);

            long second = backendPid(pool);
            assertTrue(second != first, "the dead session was handed out again");
            assertEquals(2, pool.statistics().created(),
                    "the pool should have opened exactly one replacement");
        }
    }

    /**
     * Three logins side by side, then one more for a session the server
     * killed: the password is on the heap neither while the pool holds its
     * connections nor once it is closed.
     */
    @Test
    void thePasswordIsNotOnTheHeapOfAPoolThatLoggedInAgain() throws Exception {
        PoolSettings settings = settings(3);
        settings.setValidationBypassWindow(Duration.ZERO);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
            useAllThree(pool);
            assertEquals(3, pool.statistics().created());
            space.seclume.tck.NoSecretInHeap.assertAbsent(passwordFile);

            long killed = backendPid(pool);
            killEverySessionExceptMine(killed);
            awaitGone(killed);
            useAllThree(pool);      // whichever of them was killed is among the three
            assertEquals(4, pool.statistics().created(), "the killed session was not replaced");
            space.seclume.tck.NoSecretInHeap.assertAbsent(passwordFile);
        }
        space.seclume.tck.NoSecretInHeap.assertAbsent(passwordFile);
    }

    /** pg_terminate_backend only asks; waits until the session is really gone. */
    private static void awaitGone(long pid) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        try (Connection connection = dataSource().getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "select count(*) from pg_stat_activity where pid = ?")) {
            statement.setLong(1, pid);
            while (true) {
                try (ResultSet result = statement.executeQuery()) {
                    assertTrue(result.next());
                    if (result.getLong(1) == 0) {
                        return;
                    }
                }
                assertTrue(System.nanoTime() < deadline, "session " + pid + " did not end");
                Thread.sleep(50);
            }
        }
    }

    private static void useAllThree(SeclumePool pool) throws Exception {
        try (Connection a = pool.getConnection(); Connection b = pool.getConnection();
             Connection c = pool.getConnection()) {
            for (Connection each : List.of(a, b, c)) {
                try (Statement statement = each.createStatement()) {
                    statement.execute("select 1");
                }
            }
        }
    }

    /** Ends the pooled session from a connection of its own. */
    private static void killEverySessionExceptMine(long pid) throws Exception {
        try (Connection connection = dataSource().getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("select pg_terminate_backend(" + pid + ")");
        }
    }

    /** Cached statements work during a borrow; DISCARD ALL clears them on return. */
    @Test
    void cachedStatementsAreRepreparedAfterTheBorrowBoundary() throws Exception {
        PoolSettings settings = settings(1);
        settings.setStatementCacheSize(8);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
            String sql = "select 1 where 1 = ?";
            for (int borrow = 0; borrow < 2; borrow++) {
                try (Connection connection = pool.getConnection()) {
                    assertEquals(0, preparedOnServer(connection),
                            "a previous borrow's plans survived the reset");
                    for (int use = 0; use < 2; use++) {
                        try (PreparedStatement query = connection.prepareStatement(sql)) {
                            query.setInt(1, 1);
                            try (ResultSet rows = query.executeQuery()) {
                                assertTrue(rows.next());
                                assertEquals(1, rows.getInt(1));
                            }
                        }
                        assertEquals(1, preparedOnServer(connection),
                                "the plan should be reused within the same borrow");
                    }
                }
            }
        }
    }

    /** The driver's plan cache must also be invalidated when the pool cache is off. */
    @Test
    void driverPlansAreAlsoRepreparedAfterTheBorrowBoundary() throws Exception {
        PoolSettings off = settings(1);
        off.setStatementCacheSize(0);
        try (SeclumePool pool = new SeclumePool(dataSource(), off)) {
            String sql = "select 2 where 2 = ?";
            for (int borrow = 0; borrow < 2; borrow++) {
                try (Connection connection = pool.getConnection()) {
                    assertEquals(0, preparedOnServer(connection),
                            "the driver's cached plan survived the reset");
                    for (int use = 0; use < 2; use++) {
                        try (PreparedStatement query = connection.prepareStatement(sql)) {
                            query.setInt(1, 2);
                            try (ResultSet rows = query.executeQuery()) {
                                assertTrue(rows.next());
                                assertEquals(2, rows.getInt(1));
                            }
                        }
                        assertEquals(1, preparedOnServer(connection),
                                "the driver should reuse its plan within the same borrow");
                    }
                }
            }
        }
    }

    /** With both switched off, a closed statement takes its plan with it. */
    @Test
    void withNeitherCacheNothingStaysPrepared() throws Exception {
        PoolSettings off = settings(1);
        off.setStatementCacheSize(0);
        SeclumeDataSource source = dataSource();
        source.setStatementCacheSize(0);
        try (SeclumePool pool = new SeclumePool(source, off)) {
            runOnce(pool, "select 2 where 2 = ?");
            try (Connection connection = pool.getConnection()) {
                assertEquals(0, preparedOnServer(connection),
                        "a closed statement should have taken its plan with it");
            }
        }
    }

    /** Borrows a connection, runs the statement once, gives everything back. */
    private static void runOnce(SeclumePool pool, String sql) throws Exception {
        try (Connection connection = pool.getConnection();
             PreparedStatement query = connection.prepareStatement(sql)) {
            query.setInt(1, 2);
            try (ResultSet rows = query.executeQuery()) {
                assertTrue(rows.next());
            }
        }
    }

    /** The same text twice at once has to give two statements, as JDBC says. */
    @Test
    void theSameTextTwiceAtOnceGivesTwoStatements() throws Exception {
        PoolSettings settings = settings(1);
        settings.setStatementCacheSize(8);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings);
             Connection connection = pool.getConnection()) {
            String sql = "select 3 where 3 = ?";
            try (PreparedStatement first = connection.prepareStatement(sql);
                 PreparedStatement second = connection.prepareStatement(sql)) {
                assertNotSame(first, second, "one object handed out twice");
                first.setInt(1, 3);
                second.setInt(1, 4);
                try (ResultSet rows = first.executeQuery()) {
                    assertTrue(rows.next(), "the first statement lost its value");
                }
                try (ResultSet rows = second.executeQuery()) {
                    assertFalse(rows.next(), "the second statement lost its value");
                }
            }
        }
    }

    /** A handle that was given back behaves as closed, whatever the cache does. */
    @Test
    void aClosedHandleRefusesToWork() throws Exception {
        PoolSettings settings = settings(1);
        settings.setStatementCacheSize(8);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings);
             Connection connection = pool.getConnection()) {
            PreparedStatement query = connection.prepareStatement("select 4 where 4 = ?");
            query.close();
            assertTrue(query.isClosed());
            assertThrows(SQLException.class, query::executeQuery);
        }
    }

    /**
     * closeOnCompletion cannot be taken back, so a statement told it must not
     * reach the next borrower: its result closing would close the statement
     * under somebody who never asked for that.
     */
    @Test
    void aStatementToldToCloseOnCompletionIsNotCached() throws Exception {
        PoolSettings settings = settings(1);
        settings.setStatementCacheSize(8);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings);
             Connection connection = pool.getConnection()) {
            String sql = "select 5 where 5 = ?";
            try (PreparedStatement told = connection.prepareStatement(sql)) {
                told.closeOnCompletion();
                told.setInt(1, 5);
                // Not closed by the application: the handle goes back with the
                // flag set, and the result is left for the handle's close.
                told.executeQuery();
            }
            PreparedStatement next = connection.prepareStatement(sql);
            assertFalse(next.isCloseOnCompletion(), "the flag came along to the next borrower");
            next.setInt(1, 5);
            try (ResultSet rows = next.executeQuery()) {
                assertTrue(rows.next());
            }
            assertFalse(next.isClosed(), "closed under a borrower who did not ask for it");
            next.close();
        }
    }

    /**
     * A statement prepared again comes back as JDBC promises a new one: with
     * the driver's defaults. Across borrowers the cache starts afresh anyway;
     * inside one borrow the same text prepared twice is the cached object,
     * and a setMaxRows(1) left on it gave the second use one row of three,
     * silently, and a query timeout cut it short.
     */
    @Test
    void aStatementPreparedAgainHasItsDefaults() throws Exception {
        PoolSettings settings = settings(1);
        settings.setStatementCacheSize(8);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings);
             Connection connection = pool.getConnection()) {
            String sql = "select generate_series(1, ?)";
            PreparedStatement limited = connection.prepareStatement(sql);
            limited.setMaxRows(1);
            limited.setQueryTimeout(1);
            limited.setFetchSize(1);
            limited.setInt(1, 3);
            try (ResultSet rows = limited.executeQuery()) {
                assertTrue(rows.next());
                assertFalse(rows.next(), "setMaxRows(1) did not hold for its own use");
            }
            limited.close();
            try (PreparedStatement next = connection.prepareStatement(sql)) {
                assertEquals(0, next.getMaxRows(), "the use before's maxRows");
                assertEquals(0, next.getQueryTimeout(), "the use before's query timeout");
                assertEquals(0, next.getFetchSize(), "the use before's fetch size");
                next.setInt(1, 3);
                int count = 0;
                try (ResultSet rows = next.executeQuery()) {
                    while (rows.next()) {
                        count++;
                    }
                }
                assertEquals(3, count, "got the rows the use before allowed");
            }
        }
    }

    /** A network timeout one borrower set does not reach the next one. */
    @Test
    void aNetworkTimeoutEndsWithTheBorrow() throws Exception {
        try (SeclumePool pool = new SeclumePool(dataSource(), settings(1))) {
            try (Connection connection = pool.getConnection()) {
                assertEquals(0, connection.getNetworkTimeout());
                connection.setNetworkTimeout(Runnable::run, 700);
                assertEquals(700, connection.getNetworkTimeout());
            }
            try (Connection connection = pool.getConnection();
                 Statement statement = connection.createStatement()) {
                assertEquals(0, connection.getNetworkTimeout(), "the timeout came along");
                // And it really is gone underneath: a second is longer than 700 ms.
                statement.execute("select pg_sleep(1)");
            }
        }
    }

    /** What this session has prepared, as the server sees it. */
    private static int preparedOnServer(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "select count(*) from pg_prepared_statements")) {
            rows.next();
            return rows.getInt(1);
        }
    }

    private static long backendPid(SeclumePool pool) throws Exception {
        try (Connection connection = pool.getConnection();
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("select pg_backend_pid()")) {
            assertTrue(result.next());
            return result.getLong(1);
        }
    }

    /** The reset state has to reach the server, not just the wrapper. */
    @Test
    void theServerSeesTheResetState() throws Exception {
        try (SeclumePool pool = new SeclumePool(dataSource(), settings(1))) {
            try (Connection connection = pool.getConnection()) {
                connection.setAutoCommit(false);
                try (Statement statement = connection.createStatement()) {
                    statement.execute("create temporary table seclume_pool_probe (n int)");
                    statement.execute("insert into seclume_pool_probe values (1)");
                }
                // No commit - returning it has to roll back.
            }
            try (Connection connection = pool.getConnection()) {
                assertTrue(connection.getAutoCommit(), "autoCommit was not restored");
                assertFalse(connection.isReadOnly());
                try (Statement statement = connection.createStatement();
                     ResultSet result = statement.executeQuery(
                             "select count(*) from pg_class where relname = 'seclume_pool_probe'")) {
                    assertTrue(result.next());
                    assertEquals(0, result.getInt(1),
                            "the rolled-back temporary table is still there");
                }
            }
        }
    }

    /** A pool of eight connections may never open more than eight sessions. */
    @Test
    void manyVirtualThreadsShareEightSessions() throws Exception {
        PoolSettings settings = settings(8);
        settings.setConnectionTimeout(Duration.ofSeconds(30));
        try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
            int threads = 200;
            Set<Long> sessions = ConcurrentHashMap.newKeySet();
            CountDownLatch finished = new CountDownLatch(threads);
            AtomicInteger failures = new AtomicInteger();

            for (int i = 0; i < threads; i++) {
                Thread.ofVirtual().start(() -> {
                    try (Connection connection = pool.getConnection();
                         Statement statement = connection.createStatement();
                         ResultSet result = statement.executeQuery(
                                 "select pg_backend_pid()")) {
                        if (result.next()) {
                            sessions.add(result.getLong(1));
                        }
                    } catch (Exception e) {
                        failures.incrementAndGet();
                    } finally {
                        finished.countDown();
                    }
                });
            }
            assertTrue(finished.await(60, TimeUnit.SECONDS), "the threads did not finish");
            assertEquals(0, failures.get(), "some threads failed");
            assertTrue(sessions.size() <= 8,
                    "the pool used " + sessions.size() + " server sessions for a maximum of 8");
            assertEquals(0, pool.activeCount(), "connections were lost");
            assertEquals(200, pool.statistics().borrowed());
        }
    }

    @Test
    void warmupOpensTheSessionsUpFront() throws Exception {
        PoolSettings settings = settings(4);
        settings.setMinimumIdle(2);
        try (SeclumePool pool = new SeclumePool(dataSource(), settings)) {
            pool.warmup();
            assertEquals(2, pool.idleCount());
            assertEquals(2, pool.statistics().created());
            try (Connection connection = pool.getConnection()) {
                assertTrue(connection.isValid(2));
            }
            // No third session was opened.
            assertEquals(2, pool.statistics().created());
        }
    }

    /** After closing the pool the sessions are gone at the server. */
    @Test
    void closingThePoolEndsTheSessions() throws Exception {
        long pid;
        SeclumePool pool = new SeclumePool(dataSource(), settings(2));
        try {
            pid = backendPid(pool);
        } finally {
            pool.close();
        }

        // A second connection of its own asks the server about the old session.
        try (Connection connection = dataSource().getConnection();
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(
                     "select count(*) from pg_stat_activity where pid = " + pid)) {
            assertTrue(result.next());
            assertEquals(0, result.getInt(1), "the session outlived the pool");
        }
    }

    /** The wrapper is a real connection - JDBC code notices no difference. */
    @Test
    void behavesLikeAPlainConnection() throws Exception {
        try (SeclumePool pool = new SeclumePool(dataSource(), settings(2));
             Connection connection = pool.getConnection()) {
            assertSame(connection, connection.unwrap(Connection.class));
            assertEquals("PostgreSQL", connection.getMetaData().getDatabaseProductName());
            assertTrue(connection.isValid(2));
            assertFalse(connection.isClosed());
        }
    }
}
