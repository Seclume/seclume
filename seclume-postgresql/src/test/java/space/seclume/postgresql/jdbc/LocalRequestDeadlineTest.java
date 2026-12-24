package space.seclume.postgresql.jdbc;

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
import java.sql.SQLTimeoutException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.RequestDeadline;
import space.seclume.tck.TestHosts;

/** A request's deadline cancels the statement through the protocol, and the connection lives on. */
@Timeout(60)
class LocalRequestDeadlineTest {

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no " + TestHosts.postgresPasswordFile());
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(
                    TestHosts.postgres(), TestHosts.postgresPort()), 2000);
        } catch (IOException e) {
            Assumptions.abort("no PostgreSQL on " + TestHosts.postgres()
                    + ":" + TestHosts.postgresPort());
        }
        url = "jdbc:seclume:postgresql://" + TestHosts.postgres()
                + ":" + TestHosts.postgresPort() + "/seclume_test"
                + "?tls=prefer&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void theStatementEndsWithTheRequest() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(30);
            long started = System.nanoTime();
            SQLTimeoutException timeout = RequestDeadline.call(Duration.ofMillis(400),
                    () -> assertThrows(SQLTimeoutException.class,
                            () -> statement.execute("select pg_sleep(10)")));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took < 5000, "took " + took + " ms");
            assertTrue(timeout.getMessage().contains("request's deadline"), timeout.getMessage());
            try (ResultSet row = statement.executeQuery("select 1")) {
                row.next();
                assertEquals(1, row.getInt(1));
            }
        }
    }

    private static List<Integer> rows(Connection c) throws java.sql.SQLException {
        List<Integer> ids = new java.util.ArrayList<>();
        try (Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select id from zl_deadline_batch order by id")) {
            while (r.next()) {
                ids.add(r.getInt(1));
            }
        }
        return ids;
    }

    private static void freshTable() throws java.sql.SQLException {
        try (Connection c = DriverManager.getConnection(url);
             Statement s = c.createStatement()) {
            s.execute("drop table if exists zl_deadline_batch");
            s.execute("create table zl_deadline_batch (id int)");
        }
    }

    /** A request past its deadline sends no batch - neither form of it. */
    @Test
    void aBatchPastTheDeadlineIsNotSent() throws Exception {
        for (boolean rewrite : new boolean[] {false, true}) {
            freshTable();
            try (Connection c = DriverManager.getConnection(url + "&rewriteBatchedInserts=" + rewrite);
                 Connection other = DriverManager.getConnection(url);
                 java.sql.PreparedStatement insert = c.prepareStatement(
                         "insert into zl_deadline_batch values (?)")) {
                RequestDeadline.call(Duration.ZERO, () -> {
                    insert.setInt(1, 11);
                    insert.addBatch();
                    insert.setInt(1, 12);
                    insert.addBatch();
                    SQLTimeoutException refused = assertThrows(SQLTimeoutException.class,
                            insert::executeBatch);
                    assertEquals("HYT00", refused.getSQLState());
                    return null;
                });
                assertEquals(List.of(), rows(c), "rewrite=" + rewrite);
                assertEquals(List.of(), rows(other), "rewrite=" + rewrite);
            }
        }
    }

    /**
     * A batch still running when the time is up is cancelled, as a single statement is. It runs
     * long enough for a cancellation that takes a while to open its connection.
     */
    @Test
    void aBatchRunningPastTheTimeoutIsCancelled() throws Exception {
        freshTable();
        try (Connection c = DriverManager.getConnection(url);
             java.sql.PreparedStatement insert = c.prepareStatement(
                     "insert into zl_deadline_batch select ? from pg_sleep(8)")) {
            insert.setQueryTimeout(1);
            insert.setInt(1, 1);
            insert.addBatch();
            assertThrows(SQLTimeoutException.class, insert::executeBatch);
            assertEquals(List.of(), rows(c));
        }
    }

    /** Nothing is queued into a pipeline once the deadline has passed. */
    @Test
    void aPipelinePastTheDeadlineQueuesNothing() throws Exception {
        freshTable();
        try (Connection c = DriverManager.getConnection(url);
             java.sql.PreparedStatement insert = c.prepareStatement(
                     "insert into zl_deadline_batch values (?)");
             java.sql.PreparedStatement query = c.prepareStatement("select 1")) {
            c.setAutoCommit(false);
            RequestDeadline.call(Duration.ZERO, () -> {
                try (space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c)) {
                    insert.setInt(1, 11);
                    assertThrows(SQLTimeoutException.class, insert::executeUpdate);
                    assertThrows(SQLTimeoutException.class, () -> pipeline.query(query));
                }
                return null;
            });
            assertEquals(List.of(), rows(c));
            c.rollback();
        }
    }

    /** Work queued in time but sent after the deadline is not left to be committed. */
    @Test
    void aBlockEndingPastTheDeadlineRollsBack() throws Exception {
        freshTable();
        try (Connection c = DriverManager.getConnection(url);
             Connection other = DriverManager.getConnection(url);
             java.sql.PreparedStatement insert = c.prepareStatement(
                     "insert into zl_deadline_batch values (?)")) {
            c.setAutoCommit(false);
            RequestDeadline.call(Duration.ofMillis(150), () -> {
                space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c);
                insert.setInt(1, 11);
                insert.executeUpdate();
                Thread.sleep(300);
                SQLTimeoutException late = assertThrows(SQLTimeoutException.class, pipeline::close);
                assertEquals("HYT00", late.getSQLState());
                return null;
            });
            assertTrue(!c.unwrap(PgConnection.class).isPipelining(), "the block is over");
            c.commit();
            assertEquals(List.of(), rows(c));
            assertEquals(List.of(), rows(other));
        }
    }

    /** A deferred query that runs past the deadline is cancelled, not waited for. */
    @Test
    void aPipelineQueryRunningPastTheDeadlineIsCancelled() throws Exception {
        try (Connection c = DriverManager.getConnection(url);
             java.sql.PreparedStatement slow = c.prepareStatement("select 1 from pg_sleep(2)")) {
            c.setAutoCommit(false);
            long started = System.nanoTime();
            RequestDeadline.call(Duration.ofMillis(300), () -> {
                try (space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c)) {
                    space.seclume.Pipeline.Deferred later = pipeline.query(slow);
                    assertThrows(SQLTimeoutException.class, later::get);
                } catch (java.sql.SQLException closing) {
                    // the block's close reports the same cancellation
                }
                return null;
            });
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(took < 1800, "took " + took + " ms");
            c.rollback();
        }
    }

    /** A queued query keeps the row limit its statement had when it was queued. */
    @Test
    void aDeferredQueryKeepsItsMaxRows() throws Exception {
        try (Connection c = DriverManager.getConnection(url);
             java.sql.PreparedStatement two = c.prepareStatement(
                     "select n from generate_series(1, 5) as n");
             java.sql.PreparedStatement all = c.prepareStatement(
                     "select n, n * 10 from generate_series(1, 4) as n")) {
            c.setAutoCommit(false);
            two.setMaxRows(2);
            space.seclume.Pipeline.Deferred first;
            space.seclume.Pipeline.Deferred second;
            try (space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c)) {
                first = pipeline.query(two);
                second = pipeline.query(all);
                two.setMaxRows(0);                  // changed after queueing: not this query's
            }
            assertEquals(List.of(1, 2), ids(first.get()));
            ResultSet rest = second.get();
            int n = 0;
            while (rest.next()) {
                n++;
                assertEquals(n * 10, rest.getInt(2), "the second query keeps its own columns");
            }
            assertEquals(4, n);
            c.rollback();
        }
    }

    private static List<Integer> ids(ResultSet rows) throws java.sql.SQLException {
        List<Integer> ids = new java.util.ArrayList<>();
        while (rows.next()) {
            ids.add(rows.getInt(1));
        }
        return ids;
    }

    /**
     * A pipelined query's result frees its rows when it is closed, not when
     * its statement is: a statement run in many blocks held every one.
     */
    @Test
    void aClosedPipelinedResultLetsGoOfItsRows() throws Exception {
        try (Connection c = DriverManager.getConnection(url);
             java.sql.PreparedStatement one = c.prepareStatement("select ?::int")) {
            c.setAutoCommit(false);
            PgStatement held = one.unwrap(PgPreparedStatement.class);
            for (int i = 0; i < 64; i++) {
                try (space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c)) {
                    one.setInt(1, i);
                    try (ResultSet rows = pipeline.query(one).get()) {
                        rows.next();
                        assertEquals(i, rows.getInt(1));
                    }
                }
            }
            assertEquals(0, held.deferredHeld(), "closed results hold nothing");

            ResultSet kept;
            try (space.seclume.Pipeline pipeline = space.seclume.Pipeline.open(c)) {
                one.setInt(1, 1);
                space.seclume.Pipeline.Deferred first = pipeline.query(one);
                one.setInt(1, 2);
                space.seclume.Pipeline.Deferred second = pipeline.query(one);
                first.get().close();
                kept = second.get();
            }
            assertEquals(1, held.deferredHeld(), "the open one is still held");
            assertTrue(kept.next(), "another query's open result stays readable");
            assertEquals(2, kept.getInt(1));
            kept.close();
            assertEquals(0, held.deferredHeld());
            c.rollback();
        }
    }
}
