package space.seclume.mysql.jdbc;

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
import space.seclume.mysql.MySession;

/**
 * A statement whose answer is read later: sent, the session handed to another session object
 * while it runs, and its answer read there - the transaction it ran in carried on.
 */
@Timeout(120)
class LocalLaterAnswerTest {

    private static String url;

    @BeforeAll
    static void server() {
        String host = System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.mysql.port", 3307);
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mysql-password"), Path.of("..", ".local-mysql-password"))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mysql-password");
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("nothing on " + host + ":" + port);
        }
        String path = password.toString().replace(java.io.File.separatorChar, '/');
        url = "jdbc:seclume:mysql://" + host + ":" + port + "/seclume_test"
                + "?user=seclume_test&allowPublicKeyRetrieval=true&tls=off&allowLegacyHashOverUnverifiedTls=true"
                + "&provider=file&path=" + path;
    }

    /**
     * Sent and not waited for: nothing has arrived at first, the session takes no other
     * statement meanwhile, and the answer read when it is there says what the statement did.
     */
    @Test
    void theAnswerIsReadWhenItIsThere() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            MySession session = connection.unwrap(MySession.class);
            session.sendForLater("select sleep(1.5)");
            assertTrue(session.answerOwed());
            assertFalse(session.answerArrived(), "an answer before the statement could end");
            assertEquals("55000", assertThrows(SQLException.class,
                    () -> session.execute("select 1")).getSQLState());
            waitFor(session);
            assertEquals(-1, session.readLaterAnswer());
            assertFalse(session.answerOwed());
            assertEquals("2", ask(connection, "select 2"));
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
            execute(setup, "create table " + table + " (n int) engine=InnoDB");
        }
        try {
            Connection connection = DriverManager.getConnection(url);
            String backend = ask(connection, "select connection_id()");
            connection.setAutoCommit(false);
            execute(connection, "insert into " + table + " values (1)");
            ConnectionFacts facts = connection.unwrap(MyConnection.class).facts();
            MySession giver = connection.unwrap(MySession.class);
            giver.sendForLater("insert into " + table + " select 2 from (select sleep(1.5)) wait");
            MySession.Detached detached = giver.detach();
            assertTrue(detached.answerOwed());
            try (Connection taken = MyConnection.resume(MySession.resume(detached.stream(),
                    detached.capabilities(), detached.connectionId(), detached.tls(),
                    detached.plans(), true), facts)) {
                MySession taker = taken.unwrap(MySession.class);
                assertTrue(taker.answerOwed());
                waitFor(taker);
                assertEquals(1, taker.readLaterAnswer());
                assertEquals(backend, ask(taken, "select connection_id()"));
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
            MySession session = connection.unwrap(MySession.class);
            session.sendForLater("select * from no_such_table_here");
            waitFor(session);
            assertEquals("42S02", assertThrows(SQLException.class, session::readLaterAnswer)
                    .getSQLState());
            assertFalse(session.answerOwed());
            assertEquals("3", ask(connection, "select 3"));
        }
    }

    private static void waitFor(MySession session) throws Exception {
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
