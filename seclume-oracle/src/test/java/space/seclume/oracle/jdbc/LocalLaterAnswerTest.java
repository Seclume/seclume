package space.seclume.oracle.jdbc;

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
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.oracle.OracleSession;

/**
 * A statement whose answer is read later: sent, the session handed to another session object
 * while it runs, and its answer read there - the transaction it ran in carried on.
 */
@Timeout(120)
class LocalLaterAnswerTest {

    private static String url;

    @BeforeAll
    static void server() {
        String host = System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.oracle.port", 1521);
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"), Path.of("..", ".local-oracle-password"))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        String path = password.toString().replace(java.io.File.separatorChar, '/');
        url = "jdbc:seclume:oracle://" + host + ":" + port + "/"
                + System.getProperty("seclume.oracle.service", "FREEPDB1")
                + "?tls=off&user=seclume_test&provider=file&path=" + path;
    }

    /**
     * Sent and not waited for: nothing has arrived at first, the session takes no other
     * statement meanwhile, and the answer read when it is there says what the statement did.
     */
    @Test
    void theAnswerIsReadWhenItIsThere() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            OracleSession session = connection.unwrap(OracleSession.class);
            session.sendForLater("begin dbms_session.sleep(1.5); end;");
            assertTrue(session.answerOwed());
            assertFalse(session.answerArrived(), "an answer before the statement could end");
            assertEquals("55000", assertThrows(SQLException.class,
                    () -> session.query("select 1 from dual", null)).getSQLState());
            waitFor(session);
            session.readLaterAnswer();
            assertFalse(session.answerOwed());
            assertEquals("2", ask(connection, "select 2 from dual"));
        }
    }

    /**
     * Handed over while the statement runs: the other session object reads the answer, and
     * the transaction - a row written before, the statement's own change - goes on there.
     */
    @Test
    void theAnswerIsReadWhereTheSessionWent() throws Exception {
        String table = "zl_later_" + Long.toHexString(System.nanoTime() & 0xffffffL);
        try (Connection setup = DriverManager.getConnection(url)) {
            execute(setup, "create table " + table + " (n int)");
        }
        try {
            Connection connection = DriverManager.getConnection(url);
            String backend = ask(connection, "select sys_context('USERENV', 'SID') from dual");
            connection.setAutoCommit(false);
            execute(connection, "insert into " + table + " values (1)");
            ConnectionFacts facts = connection.unwrap(OraConnection.class).facts();
            OracleSession giver = connection.unwrap(OracleSession.class);
            giver.sendForLater("begin dbms_session.sleep(1.5); insert into " + table + " values (2); end;");
            OracleSession.Detached detached = giver.detach();
            assertTrue(detached.answerOwed());
            try (Connection taken = OraConnection.resume(OracleSession.resume(detached.stream(),
                    detached.protocolVersion(), detached.sequence(), detached.inTransaction(),
                    detached.tls(), detached.ttcFieldVersion(), true), facts)) {
                OracleSession taker = taken.unwrap(OracleSession.class);
                assertTrue(taker.answerOwed());
                waitFor(taker);
                taker.readLaterAnswer();
                assertEquals(backend, ask(taken, "select sys_context('USERENV', 'SID') from dual"));
                assertEquals("2", ask(taken, "select count(*) from " + table),
                        "the transaction did not go on in the session that took it");
                taken.commit();
            }
            try (Connection outside = DriverManager.getConnection(url)) {
                assertEquals("2", ask(outside, "select count(*) from " + table));
            }
        } finally {
            try (Connection cleanup = DriverManager.getConnection(url)) {
                execute(cleanup, "drop table " + table);
            }
        }
    }

    /** A statement that fails: its error comes out of the read, and the session goes on. */
    @Test
    void theStatementsErrorComesWithItsAnswer() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            OracleSession session = connection.unwrap(OracleSession.class);
            session.sendForLater("insert into zl_no_such_table values (1)");
            waitFor(session);
            assertEquals(942, assertThrows(SQLException.class, session::readLaterAnswer)
                    .getErrorCode(), "not the missing table");
            assertFalse(session.answerOwed());
            assertEquals("3", ask(connection, "select 3 from dual"));
        }
    }

    private static void waitFor(OracleSession session) throws Exception {
        long until = System.nanoTime() + 30_000_000_000L;
        while (!session.answerArrived()) {
            assertTrue(System.nanoTime() < until, "no answer within 30 s");
            Thread.sleep(20);
        }
    }

    private static String ask(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }
}
