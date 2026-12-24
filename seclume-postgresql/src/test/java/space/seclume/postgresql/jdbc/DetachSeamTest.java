package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.postgresql.PgSession;
import space.seclume.tck.TestHosts;

/**
 * The seam a JDBC connection is taken apart at: {@code detach()} under it,
 * {@link PgConnection#facts()} beside it, {@link PgConnection#resume} on the
 * other side. What is built on the seam is not this library's; that the seam
 * holds is.
 */
class DetachSeamTest {

    private static String url;

    @BeforeAll
    static void server() {
        String host = TestHosts.postgres();
        int port = TestHosts.postgresPort();
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no PostgreSQL password file");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no PostgreSQL on " + host + ":" + port);
        }
        url = "jdbc:seclume:postgresql://" + host + ":" + port + "/seclume_test"
                + "?user=seclume_test&tls=off&provider=file&path="
                + password.toString().replace(java.io.File.separatorChar, '/');
    }

    /** The connection whose session was handed over says it is closed, in JDBC's words. */
    @Test
    void aConnectionWhoseSessionWasHandedOverIsClosed() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
        try {
            assertTrue(connection.isClosed());
            SQLException refused = assertThrows(SQLException.class,
                    connection::createStatement);
            assertEquals("08003", refused.getSQLState());
        } finally {
            detached.stream().close();
        }
    }

    /**
     * {@code setAutoCommit(false)} and nothing after it: the BEGIN waits for
     * the next statement. {@code detach()} sends it rather than leaving it
     * behind - the server already has the transaction open when the stream is
     * handed over, and says so to anybody who asks.
     */
    @Test
    void aWaitingBeginReachesTheServerBeforeTheHandOver() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        String backend = ask(connection, "select pg_backend_pid()");
        connection.setAutoCommit(false);
        PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
        try (Connection other = DriverManager.getConnection(url)) {
            assertEquals("idle in transaction", ask(other,
                    "select state from pg_stat_activity where pid = " + backend),
                    "the BEGIN was left behind in the object that gave the session up");
        } finally {
            detached.stream().close();
        }
    }

    /**
     * What the connection was configured with lives in the connection object,
     * not in the server session - proxyMode=transaction above all, which keeps
     * session state from reaching the next client of a pooler.
     */
    @Test
    void aResumedConnectionKeepsItsClientSideOptions() throws Exception {
        Connection connection = DriverManager.getConnection(url
                + "&proxyMode=transaction&rewriteBatchedInserts=true&statementCacheSize=7");
        ConnectionFacts facts = connection.unwrap(PgConnection.class).facts();
        PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
        try (Connection resumed = PgConnection.resume(PgSession.resume(detached.stream(),
                detached.parameters(), detached.backendProcessId(),
                detached.backendSecretKey()), facts)) {
            PgConnection taken = resumed.unwrap(PgConnection.class);
            assertEquals(facts, taken.facts());
            assertTrue(taken.transactionPooler());
            assertTrue(taken.rewriteBatchedInserts());
            assertEquals("7", taken.facts().option("statementCacheSize"));
        }
    }

    /**
     * A session handed over twenty times keeps no more plans on its backend
     * than one that was never handed over: the giver's idle plans go by name in
     * the facts and are closed with the taker's first statement. Each
     * hand-over used to leave the whole plan cache behind for the life of
     * the session (found with MySQL under load, 05.12.2026). Counted by
     * the backend itself - {@code pg_prepared_statements} is the session's
     * own and needs no privilege.
     */
    @Test
    void aSessionHandedOverManyTimesLeavesNoPlansBehind() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        try {
            for (int round = 0; round < 20; round++) {
                for (int i = 0; i < 6; i++) {
                    try (java.sql.PreparedStatement ps = connection.prepareStatement(
                            "select ?::int + " + i)) {
                        ps.setInt(1, round);
                        try (java.sql.ResultSet rs = ps.executeQuery()) {
                            assertTrue(rs.next());
                            assertEquals(round + i, rs.getInt(1));
                        }
                    }
                }
                ConnectionFacts facts = connection.unwrap(PgConnection.class).facts();
                assertEquals(6, facts.option("idlePlans").split(",").length,
                        "the facts name the idle plans: " + facts.option("idlePlans"));
                PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
                connection = PgConnection.resume(PgSession.resume(detached.stream(),
                        detached.parameters(), detached.backendProcessId(),
                        detached.backendSecretKey()), facts);
            }
            long held;
            try (java.sql.Statement s = connection.createStatement();
                 java.sql.ResultSet rs = s.executeQuery(
                         "select count(*) from pg_prepared_statements")) {
                assertTrue(rs.next());
                held = rs.getLong(1);
            }
            assertTrue(held <= 6, held + " plans on the backend after 20 hand-overs - at most "
                    + "the last 6");
        } finally {
            connection.close();
        }
    }

    /** A name that is not one of this driver's plans is refused, not sent as a Close. */
    @Test
    void anInheritedPlanThatIsNotOursIsRefused() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            PgSession session = connection.unwrap(PgSession.class);
            for (String name : new String[] {"S_1", "seclume_", "seclume_1;x", "", "seclume_12345678901234567890"}) {
                org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                        () -> session.releaseInheritedPlans(List.of(name)), name);
            }
            assertFalse(session.hasPending(), "nothing was queued");
        }
    }

    /** What the connection knew about itself goes into facts() and back out of resume(). */
    @Test
    void factsCarryWhatTheConnectionKnew() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
        connection.setReadOnly(true);
        connection.setAutoCommit(false);
        // Left open: closed, its plan would be among the facts, for the taker to close.
        assertTrue(connection.prepareStatement("select 1").execute());
        ConnectionFacts facts = connection.unwrap(PgConnection.class).facts();
        assertFalse(facts.autoCommit());
        assertTrue(facts.readOnly());
        assertEquals(Connection.TRANSACTION_REPEATABLE_READ, facts.isolation());
        assertTrue(facts.statements() > 0, "the statement counter was not counted");

        PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
        try (Connection resumed = PgConnection.resume(PgSession.resume(detached.stream(),
                detached.parameters(), detached.backendProcessId(),
                detached.backendSecretKey()), facts)) {
            assertFalse(resumed.getAutoCommit());
            assertTrue(resumed.isReadOnly());
            assertEquals(Connection.TRANSACTION_REPEATABLE_READ,
                    resumed.getTransactionIsolation());
            assertEquals(facts, resumed.unwrap(PgConnection.class).facts());
            resumed.rollback();
        }
    }

    @Test
    void pendingWritesAndSessionStateSurviveDetachAndResume() throws Exception {
        try (Connection original = DriverManager.getConnection(url)) {
            String backend = ask(original, "select pg_backend_pid()");
            ask(original, "select set_config('app.tenant_id', 'stream-tenant', false)");
            try (Statement statement = original.createStatement()) {
                statement.execute("create temporary table stream_pending (n int) on commit preserve rows");
            }
            original.setAutoCommit(false);
            try (Statement statement = original.createStatement()) {
                statement.executeUpdate("insert into stream_pending values (73)");
            }
            String transaction = ask(original, "select txid_current()");
            ConnectionFacts facts = original.unwrap(PgConnection.class).facts();
            PgSession.Detached detached = original.unwrap(PgSession.class).detach();
            try (var stream = detached.stream();
                 Connection resumed = PgConnection.resume(PgSession.resume(stream,
                         detached.parameters(), detached.backendProcessId(),
                         detached.backendSecretKey()), facts)) {
                assertTrue(original.isClosed());
                assertFalse(resumed.getAutoCommit());
                assertEquals(backend, ask(resumed, "select pg_backend_pid()"));
                assertEquals(transaction, ask(resumed, "select txid_current()"));
                assertEquals("stream-tenant", ask(resumed, "select current_setting('app.tenant_id')"));
                assertEquals("73", ask(resumed, "select n from stream_pending"));
                resumed.commit();
                assertEquals("73", ask(resumed, "select n from stream_pending"));
            }
        }
    }

    private static String ask(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }

    private static Connection handedOver(Connection connection) throws Exception {
        ConnectionFacts facts = connection.unwrap(PgConnection.class).facts();
        PgSession.Detached detached = connection.unwrap(PgSession.class).detach();
        return PgConnection.resume(PgSession.resume(detached.stream(), detached.parameters(),
                detached.backendProcessId(), detached.backendSecretKey(), detached.tls(),
                detached.answerOwed()), facts);
    }

    /**
     * Handed over in the middle of a transaction, a connection thought it was in none:
     * autosave set no savepoint, and one failed statement took the transaction with it.
     */
    @Test
    void autosaveGoesOnInTheTransactionThatCameAlong() throws Exception {
        Connection connection = DriverManager.getConnection(url + "&autosave=always");
        try (Statement statement = connection.createStatement()) {
            statement.execute("create temporary table seam_autosave (n int primary key)");
        }
        connection.setAutoCommit(false);
        try (Statement statement = connection.createStatement()) {
            statement.execute("insert into seam_autosave values (1)");
        }
        try (Connection resumed = handedOver(connection);
             Statement statement = resumed.createStatement()) {
            assertFalse(resumed.getAutoCommit());
            assertEquals("23505", assertThrows(SQLException.class, () -> statement.execute(
                    "insert into seam_autosave values (1)")).getSQLState());
            statement.execute("insert into seam_autosave values (2)");
            resumed.commit();
            assertEquals("2", ask(resumed, "select count(*) from seam_autosave"));
        }
    }

    /** A context set in the transaction before the hand-over ends with it, and its limit does not. */
    @Test
    void theContextAndTheResultLimitComeAlong() throws Exception {
        Connection connection = DriverManager.getConnection(url + "&maxResultBytes=20000");
        space.seclume.SessionContext context = (space.seclume.SessionContext) connection;
        context.setSessionContext("app.tenant", "before");
        connection.setAutoCommit(false);
        ask(connection, "select 1");
        context.setSessionContext("app.tenant", "within");
        try (Connection resumed = handedOver(connection)) {
            assertEquals("within", ask(resumed, "select current_setting('app.tenant')"));
            resumed.rollback();
            // The rollback took it off the server; the next statement has it again.
            assertEquals("within", ask(resumed, "select current_setting('app.tenant')"));
            resumed.rollback();
            SQLException tooMuch = assertThrows(SQLException.class, () -> ask(resumed,
                    "select repeat('x', 100000)"));
            assertTrue(tooMuch.getMessage().contains("maxResultBytes")
                    || tooMuch.getMessage().contains("20"), tooMuch.getMessage());
        }
    }
}
