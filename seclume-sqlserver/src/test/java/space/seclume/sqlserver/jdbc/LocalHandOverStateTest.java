package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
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
 * What a session owes or holds when it changes hands, and the settings that
 * ride along with the next statement - against a real server. TDS 7.4 on
 * seclume's own TLS stack, the route a session can be handed over on with
 * any SQL Server version.
 */
class LocalHandOverStateTest {

    private static String url;

    @BeforeAll
    static void server() {
        String host = System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.mssql.port", 1433);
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
                + "?user=sa&tlsStack=seclume&trustServerCertificate=true"
                + "&provider=file&path=" + path;
    }

    /**
     * The reset a borrow ended with is owed to the next one. Handed over before
     * that one's first request, the session still gets it there: the previous
     * borrower's temporary table and session context are gone, the server
     * session is the same.
     */
    @Test
    void aResetOwedIsPaidAfterTheHandOver() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        String spid = ask(connection, "select @@spid");
        try (Statement statement = connection.createStatement()) {
            statement.execute("create table #zl_previous (n int)");
            statement.execute("exec sp_set_session_context N'tenant', N'previous'");
        }
        assertTrue(connection.unwrap(TdsConnection.class).resetSessionState());   // end of the borrow
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = connection.unwrap(TdsSession.class).detach();
        assertTrue(detached.resetOwed(), "the reset was left behind");
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached), facts)) {
            assertEquals(spid, ask(resumed, "select @@spid"));
            assertNull(ask(resumed, "select object_id('tempdb..#zl_previous')"),
                    "the previous borrower's temporary table is still there");
            assertNull(ask(resumed, "select cast(session_context(N'tenant') as nvarchar(20))"),
                    "the previous borrower's session context is still there");
        }
    }

    /**
     * A cursor brought along that the server already let go of - closed by a
     * statement of the session's own here - does not fail the first request on
     * the receiving side, the one behind it is closed all the same, and nothing
     * stays counted as open.
     */
    @Test
    void aCursorTheServerAlreadyClosedDoesNotFailTheFirstRequest() throws Exception {
        Connection connection = DriverManager.getConnection(url);
        try (Statement statement = connection.createStatement()) {
            statement.execute("create table #zl_closed (n int)");
            statement.execute("insert into #zl_closed select top 300 row_number() over"
                    + " (order by (select null)) from sys.all_objects");
        }
        connection.setAutoCommit(false);
        PreparedStatement first = connection.prepareStatement("select n from #zl_closed order by n");
        first.setFetchSize(50);
        ResultSet rowsA = first.executeQuery();
        assertTrue(rowsA.next());                        // left open
        PreparedStatement second = connection.prepareStatement("select n from #zl_closed order by n desc");
        second.setFetchSize(50);
        ResultSet rowsB = second.executeQuery();
        assertTrue(rowsB.next());                        // left open as well
        try {
            handOverWithAStaleCursor(connection, first, second);
        } finally {
            // Closed only now, whatever became of them: the session went over to
            // another connection with their handles.
            closeQuietly(rowsA);
            closeQuietly(rowsB);
            closeQuietly(first);
            closeQuietly(second);
        }
    }

    private static void closeQuietly(AutoCloseable open) {
        try {
            open.close();
        } catch (Exception detached) {
            // the session they belonged to is another connection's now
        }
    }

    private void handOverWithAStaleCursor(Connection connection, PreparedStatement first,
                                          PreparedStatement second) throws Exception {
        TdsSession session = connection.unwrap(TdsSession.class);
        assertEquals(2, session.cursorsOpen());
        int gone = session.snapshot().cursors()[0];
        try (Statement statement = connection.createStatement()) {
            statement.execute("exec sp_cursorclose " + gone);   // behind the driver's back
        }
        assertEquals("1", ask(connection, "select count(*) from sys.dm_exec_cursors(@@spid)"));
        ConnectionFacts facts = connection.unwrap(TdsConnection.class).facts();
        TdsSession.Detached detached = session.detach();
        assertEquals(2, detached.cursors().length, "the scenario needs the handles to go along");
        try (Connection resumed = TdsConnection.resume(TdsSession.resume(detached), facts)) {
            assertEquals("300", ask(resumed, "select count(*) from #zl_closed"));
            assertEquals(0, resumed.unwrap(TdsSession.class).cursorsOpen());
            assertEquals("0", ask(resumed, "select count(*) from sys.dm_exec_cursors(@@spid)"),
                    "the cursor behind the stale one was left open on the server");
            resumed.rollback();
        }
    }

    /** A setting waiting to ride along does not stand in front of a statement that opens its batch. */
    @Test
    void createProcedureRightAfterAutoCommitOff() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.execute("create procedure #zl_first as select 1");
                statement.execute("create view zl_first_view as select 1 as x");
            }
            assertEquals("1", ask(connection, "select @@trancount"),
                    "the transaction the setting opens did not start");
            connection.rollback();
            assertNull(ask(connection, "select object_id('zl_first_view')"),
                    "the view was created outside the transaction");
        }
    }

    /** The same after a pool reset of a connection with an isolation of its own. */
    @Test
    void createViewAsTheFirstStatementAfterAReset() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            connection.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
            assertTrue(connection.unwrap(TdsConnection.class).resetSessionState());
            try (Statement statement = connection.createStatement()) {
                statement.execute("create or alter view zl_after_reset as select 1 as x");
                statement.execute("drop view zl_after_reset");
            }
            assertEquals("4", ask(connection, "select transaction_isolation_level "
                    + "from sys.dm_exec_sessions where session_id = @@spid"));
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
