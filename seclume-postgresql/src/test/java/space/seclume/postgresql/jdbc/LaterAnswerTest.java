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
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.jdbc.ConnectionFacts;
import space.seclume.postgresql.PgSession;
import space.seclume.tck.TestHosts;

/**
 * A statement whose answer is read later: sent, the session handed to another session object
 * while it runs, and its answer read there - the transaction it ran in carried on.
 */
@Timeout(120)
class LaterAnswerTest {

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

    /**
     * Sent and not waited for: nothing has arrived at first, the session takes no other
     * statement meanwhile, and the answer read when it is there says what the statement did.
     */
    @Test
    void theAnswerIsReadWhenItIsThere() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            PgSession session = connection.unwrap(PgSession.class);
            session.sendForLater("select pg_sleep(1.5)");
            assertTrue(session.answerOwed());
            assertFalse(session.answerArrived(), "an answer before the statement could end");
            assertEquals("55000", assertThrows(SQLException.class,
                    () -> session.execute("select 1")).getSQLState());
            waitFor(session);
            assertEquals(1, session.readLaterAnswer());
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
            execute(setup, "create table " + table + " (n int)");
        }
        try {
            Connection connection = DriverManager.getConnection(url);
            String backend = ask(connection, "select pg_backend_pid()");
            connection.setAutoCommit(false);
            execute(connection, "insert into " + table + " values (1)");
            ConnectionFacts facts = connection.unwrap(PgConnection.class).facts();
            PgSession giver = connection.unwrap(PgSession.class);
            giver.sendForLater("insert into " + table + " select 2 from pg_sleep(1.5)");
            PgSession.Detached detached = giver.detach();
            assertTrue(detached.answerOwed());
            try (Connection taken = PgConnection.resume(PgSession.resume(detached.stream(),
                    detached.parameters(), detached.backendProcessId(),
                    detached.backendSecretKey(), detached.tls(), true), facts)) {
                PgSession taker = taken.unwrap(PgSession.class);
                assertTrue(taker.answerOwed());
                waitFor(taker);
                assertEquals(1, taker.readLaterAnswer());
                assertEquals(backend, ask(taken, "select pg_backend_pid()"));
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

    /**
     * Notices the statement sends while it runs are read and set aside: the answer is still
     * owed after them, and the session can still be handed over.
     */
    @Test
    void noticesWhileItRunsAreSetAside() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            PgSession session = connection.unwrap(PgSession.class);
            session.sendForLater("do $$ begin raise notice 'a quarter done'; "
                    + "perform pg_sleep(2); end $$");
            long until = System.nanoTime() + 1_500_000_000L;
            while (session.asidesRead() == 0 && System.nanoTime() < until) {
                assertFalse(session.answerArrived(), "the notice was taken for the answer");
                Thread.sleep(20);
            }
            assertEquals(1, session.asidesRead(), "the notice was not read");
            assertFalse(session.answerArrived());
            PgSession.Detached detached = session.detach();
            assertTrue(detached.answerOwed());
            PgSession taker = PgSession.resume(detached.stream(), detached.parameters(),
                    detached.backendProcessId(), detached.backendSecretKey(), detached.tls(),
                    true);
            try {
                waitFor(taker);
                assertEquals(-1, taker.readLaterAnswer());
            } finally {
                taker.close();
            }
        }
    }

    /** A statement that fails: its error comes out of the read, and the session goes on. */
    @Test
    void theStatementsErrorComesWithItsAnswer() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            PgSession session = connection.unwrap(PgSession.class);
            session.sendForLater("select 1 / 0");
            waitFor(session);
            assertEquals("22012", assertThrows(SQLException.class, session::readLaterAnswer)
                    .getSQLState());
            assertFalse(session.answerOwed());
            assertEquals("3", ask(connection, "select 3"));
        }
    }

    /** The count at the end of a command tag, and none where the tag carries none. */
    @Test
    void theCountComesFromTheTag() {
        assertEquals(5, PgSession.countOf("UPDATE 5"));
        assertEquals(7, PgSession.countOf("INSERT 0 7"));
        assertEquals(-1, PgSession.countOf("CALL"));
        assertEquals(-1, PgSession.countOf("CREATE TABLE"));
        assertEquals(-1, PgSession.countOf(""));
    }

    private static void waitFor(PgSession session) throws Exception {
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
