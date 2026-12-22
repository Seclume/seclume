package space.seclume.oracle.jdbc;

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
import java.sql.SQLTransactionRollbackException;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.TransactionResolutionUnknownException;
import space.seclume.tck.BreakableRelay;

/**
 * A COMMIT whose answer is lost, against a Transaction Guard service: the
 * driver asks the server what became of it.
 *
 * <p>Needs a service created with {@code COMMIT_OUTCOME = TRUE} - named by
 * {@code seclume.oracle.tgService} - and {@code EXECUTE} on
 * {@code DBMS_APP_CONT} for the test user; without the service the tests
 * skip themselves. The grant is not assumed: one test checks what happens
 * without it, by asking under a user that has it not, if one is named.
 */
@Timeout(120)
class LocalCommitOutcomeTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String SERVICE = System.getProperty("seclume.oracle.tgService");

    private static Path password;
    private static String table;

    @BeforeAll
    static void findTheServer() throws SQLException {
        Assumptions.assumeTrue(SERVICE != null, "no seclume.oracle.tgService");
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        table = "zl_co_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url(HOST, PORT, ""));
             Statement s = c.createStatement()) {
            s.execute("create table " + table + " (id number primary key)");
        }
    }

    @AfterAll
    static void dropTheTable() throws SQLException {
        if (table != null) {
            try (Connection c = DriverManager.getConnection(url(HOST, PORT, ""));
                 Statement s = c.createStatement()) {
                s.execute("drop table " + table + " purge");
            }
        }
    }

    private static String url(String host, int port, String more) {
        return "jdbc:seclume:oracle://" + host + ":" + port + "/" + SERVICE
                + "?tls=off&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/') + more;
    }

    /** The session's first transaction: its id came with the login. */
    @Test
    void theFirstTransactionOfASessionThatWasAppliedReturns() throws Exception {
        assumeTheGrant();
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            connection.setAutoCommit(false);
            insert(connection, 1);
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
            assertEquals(2, relay.connections(), "a second session asked the server");
        }
        assertEquals(1, count("id = 1"), "the row is there - the commit did apply");
    }

    /** A later transaction: its id came with the commit before it. */
    @Test
    void aLaterTransactionThatWasAppliedReturns() throws Exception {
        assumeTheGrant();
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            connection.setAutoCommit(false);
            insert(connection, 2);
            connection.commit();
            insert(connection, 3);
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
        }
        assertEquals(1, count("id = 3"));
    }

    /** The COMMIT never arrived: the server says so, and the work can run again. */
    @Test
    void aCommitThatNeverArrivedIsARollback() throws Exception {
        assumeTheGrant();
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            connection.setAutoCommit(false);
            insert(connection, 4);
            relay.dropRequestsOfOpenConnections();
            SQLTransactionRollbackException rolledBack = assertThrows(
                    SQLTransactionRollbackException.class, connection::commit);
            assertEquals("40000", rolledBack.getSQLState());
        }
        assertEquals(0, count("id = 4"), "nothing of it was applied");
        try (Connection again = DriverManager.getConnection(url(HOST, PORT, ""))) {
            again.setAutoCommit(false);
            insert(again, 4);
            again.commit();
        }
        assertEquals(1, count("id = 4"), "and running it again did it once");
    }

    /**
     * A pooled connection is given a new session on the same connection
     * (log off, log in again): the new session's first id comes with that
     * login, not with the first one.
     */
    @Test
    void aSessionLoggedInAgainHasItsOwnFirstId() throws Exception {
        assumeTheGrant();
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            insert(connection, 8);                      // auto-commit: the first id is used
            Assumptions.assumeTrue(((space.seclume.SessionReset) connection).resetSessionState(),
                    "this login cannot be repeated");
            connection.setAutoCommit(false);
            insert(connection, 9);
            relay.swallowAnswersOfOpenConnections();
            connection.commit();
        }
        assertEquals(1, count("id = 9"));
    }

    /** With commitOutcome=off the lost answer is only reported, as before. */
    @Test
    void offReportsItAsUnknown() throws Exception {
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(
                    url("127.0.0.1", relay.port(), "&commitOutcome=off"));
            connection.setAutoCommit(false);
            insert(connection, 5);
            relay.swallowAnswersOfOpenConnections();
            assertThrows(TransactionResolutionUnknownException.class, connection::commit);
            assertEquals(1, relay.connections(), "nothing asked");
        }
    }

    /** No second session to be had: still unknown, and it says why. */
    @Test
    void withoutASecondSessionItStaysUnknown() throws Exception {
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            connection.setAutoCommit(false);
            insert(connection, 6);
            relay.swallowAnswers();                     // the second session's too
            TransactionResolutionUnknownException unknown = assertThrows(
                    TransactionResolutionUnknownException.class, connection::commit);
            assertTrue(unknown.getMessage().contains("asked afterwards"), unknown.getMessage());
        }
    }

    /**
     * Without {@code EXECUTE} on {@code DBMS_APP_CONT} nothing changes for the
     * worse: the lost answer is reported as before, and the message says what
     * would have let the driver find out. Run with
     * {@code -Dseclume.oracle.tgGranted=false} against a user without it.
     */
    @Test
    void withoutTheGrantItStaysUnknownAndSaysWhatWouldHelp() throws Exception {
        Assumptions.assumeTrue("false".equals(System.getProperty("seclume.oracle.tgGranted")),
                "the test user has the grant");
        try (BreakableRelay relay = BreakableRelay.to(HOST, PORT)) {
            Connection connection = DriverManager.getConnection(url("127.0.0.1", relay.port(), ""));
            connection.setAutoCommit(false);
            insert(connection, 7);
            relay.swallowAnswersOfOpenConnections();
            TransactionResolutionUnknownException unknown = assertThrows(
                    TransactionResolutionUnknownException.class, connection::commit);
            assertTrue(unknown.getMessage().contains("GRANT EXECUTE ON DBMS_APP_CONT"),
                    unknown.getMessage());
        }
        assertEquals(1, count("id = 7"), "it did apply - which is what nobody could tell");
    }

    /**
     * The answer that hands out the next id carries more behind it - a DDL's
     * outcome, here. The walk used to stop at the id and never read it.
     */
    @Test
    void anAnswerWithAnIdInFrontIsReadToTheEnd() throws Exception {
        try (Connection connection = DriverManager.getConnection(url(HOST, PORT, ""));
             Statement s = connection.createStatement()) {
            String other = table + "_x";
            s.execute("create table " + other + " (id number)");
            try {
                assertEquals(3, s.executeUpdate("insert into " + other
                        + " select level from dual connect by level <= 3"));
            } finally {
                s.execute("drop table " + other + " purge");
            }
        }
    }

    private static void assumeTheGrant() {
        Assumptions.assumeFalse("false".equals(System.getProperty("seclume.oracle.tgGranted")),
                "the test user has no EXECUTE on DBMS_APP_CONT");
    }

    private static void insert(Connection connection, int id) throws SQLException {
        try (Statement s = connection.createStatement()) {
            s.execute("insert into " + table + " values (" + id + ")");
        }
    }

    private static int count(String where) throws SQLException {
        try (Connection c = DriverManager.getConnection(url(HOST, PORT, ""));
             Statement s = c.createStatement();
             ResultSet rows = s.executeQuery("select count(*) from " + table + " where " + where)) {
            rows.next();
            return rows.getInt(1);
        }
    }
}
