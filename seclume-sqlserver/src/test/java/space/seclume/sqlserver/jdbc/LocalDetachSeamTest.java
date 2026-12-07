package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
import space.seclume.sqlserver.tds.TdsSession;

/**
 * The seam a JDBC connection is taken apart at: {@code detach()} under it,
 * {@code facts()} beside it, {@code resume} on the other side. What is built
 * on the seam is not this library's; that the seam holds is.
 */
class LocalDetachSeamTest {

    private static String url;

    @BeforeAll
    static void server() {
        String host = System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.mssql8.port", 1435);
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mssql-password"), Path.of("..", ".local-mssql-password"))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mssql-password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        String path = password.toString().replace(java.io.File.separatorChar, '/');
        url = "jdbc:seclume:sqlserver://" + host + ":" + port + "/master"
                + "?user=sa&tds=8.0&tlsStack=seclume&trustServerCertificate=true"
                + "&provider=file&path=" + path;
    }

    /** The connection whose session was handed over says it is closed, in JDBC's words. */
    @Test
    void aConnectionWhoseSessionWasHandedOverIsClosed() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        try {
            assertTrue(connection.isClosed());
            SQLException refused = assertThrows(SQLException.class,
                    connection::createStatement);
            assertEquals("08003", refused.getSQLState());
        } finally {
            detached.stream().close();
        }
    }

    /** sendTimeAsDatetime and varcharParameters live in the connection object, not the session. */
    @Test
    void aResumedConnectionKeepsItsClientSideOptions() throws Exception {
        Connection connection = DriverManager.getConnection(url
                + "&sendTimeAsDatetime=false&varcharParameters=off");
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached.stream(),
                detached.packetSize(), detached.database(), detached.serverName(),
                detached.serverVersion(), detached.tls()), facts)) {
            TdsConnection taken = resumed.unwrap(TdsConnection.class);
            assertEquals(facts, taken.facts());
            assertEquals(false, taken.sendTimeAsDatetime());
            assertEquals(false, taken.varcharParameters());
        }
    }

    /** What the connection knew about itself goes into facts() and back out of resume(). */
    @Test
    void factsCarryWhatTheConnectionKnew() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        assertEquals(Connection.TRANSACTION_REPEATABLE_READ, facts.isolation());
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached.stream(),
                detached.packetSize(), detached.database(), detached.serverName(),
                detached.serverVersion(), detached.tls()), facts)) {
            assertEquals(Connection.TRANSACTION_REPEATABLE_READ,
                    resumed.getTransactionIsolation());
            assertEquals(facts, resumed.unwrap(TdsConnection.class).facts());
            assertEquals("3", ask(resumed, "select transaction_isolation_level "
                    + "from sys.dm_exec_sessions where session_id = @@spid"));
        }
    }

    /**
     * A batch whose results were only half walked when the session left: its
     * counts and rows were read off the wire whole before execute returned,
     * so the session goes over clean - its temporary table with it - and the
     * next statement on the other side gets its own answer, not the rest of
     * this one.
     */
    @Test
    void halfWalkedResultsLeaveTheWireClean() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        Statement statement = connection.createStatement();
        statement.execute("create table #zl_seam (n int)");
        assertTrue(!statement.execute("insert into #zl_seam values (1), (2); "
                + "select n from #zl_seam; update #zl_seam set n = n + 1; select 'tail'"));
        assertEquals(2, statement.getUpdateCount());
        assertTrue(statement.getMoreResults());        // the rows - not read, and the rest not walked
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached.stream(),
                detached.packetSize(), detached.database(), detached.serverName(),
                detached.serverVersion(), detached.tls()), facts)) {
            assertEquals("5", ask(resumed, "select sum(n) from #zl_seam"));
        }
    }

    /**
     * An open transaction goes with the session: the same server session, the
     * same transaction, its uncommitted row visible, and the receiving side
     * can roll it back and commit the next one. Its descriptor is what makes
     * that possible - every request inside the transaction quotes it.
     */
    @Test
    void anOpenTransactionGoesWithTheSession() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            statement.execute("create table #zl_open (n int)");
        }
        connection.setAutoCommit(false);
        String spid = ask(connection, "select @@spid");
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("insert into #zl_open values (73)");
        }
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        assertTrue(detached.transactionDescriptor() != 0, "no descriptor went along");
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached), facts)) {
            assertEquals(spid, ask(resumed, "select @@spid"));
            assertEquals("1", ask(resumed, "select @@trancount"));
            assertEquals("73", ask(resumed, "select n from #zl_open"));
            resumed.rollback();
            assertEquals("0", ask(resumed, "select count(*) from #zl_open"));
            try (Statement statement = resumed.createStatement()) {
                statement.executeUpdate("insert into #zl_open values (74)");
            }
            resumed.commit();
            resumed.setAutoCommit(true);
            assertEquals("0", ask(resumed, "select @@trancount"));
            assertEquals("74", ask(resumed, "select n from #zl_open"));
        }
    }

    /**
     * The description a copy is made from names the transaction as well, and
     * the session it describes goes on in it untouched.
     */
    @Test
    void aSnapshotNamesTheOpenTransaction() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            connection.setAutoCommit(false);
            ask(connection, "select count(*) from sys.objects with (tablock, holdlock)");
            TdsSession session = connection.unwrap(TdsSession.class);
            TdsSession.Detached described = session.snapshot();
            assertEquals(session.transactionDescriptor(), described.transactionDescriptor());
            assertTrue(described.transactionDescriptor() != 0, "no transaction was open");
            assertEquals("1", ask(connection, "select @@trancount"));
            connection.rollback();
        }
    }

    /**
     * A server-side cursor left open - a result set a request did not close -
     * no longer keeps the session where it is: it goes along by handle, inside
     * its transaction, and the receiving side closes it before its first
     * request, so nothing lingers on the server. The result set left behind
     * ends with the session it was read on; closing it there afterwards does
     * not reach into the stream that is somebody else's now. Counted by the
     * server ({@code sys.dm_exec_cursors}).
     */
    @Test
    void aCursorLeftOpenGoesAlongAndIsClosedOnTheOtherSide() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            statement.execute("create table #zl_cursor (n int)");
            statement.execute("insert into #zl_cursor select top 500 row_number() over"
                    + " (order by (select null)) from sys.all_objects");
        }
        connection.setAutoCommit(false);
        String spid = ask(connection, "select @@spid");
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("insert into #zl_cursor values (-1)");
        }
        java.sql.PreparedStatement query = connection.prepareStatement(
                "select n from #zl_cursor order by n");
        query.setFetchSize(50);
        java.sql.ResultSet rows = query.executeQuery();
        assertTrue(rows.next());                 // and left open
        TdsSession session = connection.unwrap(TdsSession.class);
        assertEquals(1, session.cursorsOpen());
        assertEquals(1, session.snapshot().cursors().length, "a copy would leave it out");
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = session.detach();
        assertEquals(1, detached.cursors().length, "the cursor did not go along");
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached), facts)) {
            assertEquals(spid, ask(resumed, "select @@spid"));
            assertEquals("1", ask(resumed, "select @@trancount"), "the transaction stayed behind");
            assertEquals("0", ask(resumed, "select count(*) from sys.dm_exec_cursors(@@spid)"),
                    "the cursor was left open on the server");
            assertEquals(0, resumed.unwrap(TdsSession.class).cursorsOpen());
            // Behind: closed with the session it was read on, and must not touch the
            // stream. Closing it there says so, in JDBC's words, or says nothing.
            try {
                rows.close();
            } catch (java.sql.SQLException closed) {
                assertTrue(String.valueOf(closed.getMessage()).contains("closed"), closed.toString());
            }
            query.close();
            connection.close();
            assertEquals("501", ask(resumed, "select count(*) from #zl_cursor"));
            resumed.rollback();
            assertEquals("0", ask(resumed, "select @@trancount"));
        }
    }

    /**
     * Without the descriptor the server refuses the request (error 3989)
     * rather than running it outside the transaction - which is why it has to
     * go along, and why leaving it out cannot write anything by accident.
     */
    @Test
    void withoutItsDescriptorTheServerRefusesTheNextRequest() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            statement.execute("create table #zl_none (n int)");
        }
        connection.setAutoCommit(false);
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("insert into #zl_none values (1)");
        }
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached.stream(),
                detached.packetSize(), detached.database(), detached.serverName(),
                detached.serverVersion(), detached.tls()), facts)) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> ask(resumed, "select count(*) from #zl_none"));
            assertTrue(refused.getMessage().contains("3989"), refused.getMessage());
        }
    }

    private static String ask(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }
}
