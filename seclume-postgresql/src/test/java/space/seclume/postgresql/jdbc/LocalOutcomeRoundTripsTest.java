package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.Pipeline;
import space.seclume.postgresql.PgSession;
import space.seclume.tck.TestHosts;

/**
 * What {@code commitOutcome=ask} costs: the question for the transaction's number goes out
 * in the write of the first statement that writes, so no way of writing takes a round trip
 * more than with {@code off} - and a failure is still the statement's own.
 */
@Timeout(60)
class LocalOutcomeRoundTripsTest {

    private static final String TABLE = "seclume_outcome_trips";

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

    @BeforeEach
    void table() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists " + TABLE);
            statement.execute("create table " + TABLE + " (id int primary key)");
        }
    }

    @AfterEach
    void drop() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists " + TABLE);
        }
    }

    private interface Write {
        void in(Connection connection) throws SQLException;
    }

    /** Round trips of one transaction, its COMMIT included, asked and not asked. */
    private static void sameTrips(String more, Write write) throws SQLException {
        long[] trips = new long[2];
        String[] modes = {"off", "ask"};
        for (int i = 0; i < 2; i++) {
            try (Connection connection = DriverManager.getConnection(
                    url + more + "&commitOutcome=" + modes[i])) {
                connection.setAutoCommit(false);
                PgSession session = connection.unwrap(PgConnection.class).session();
                assertEquals(i == 1, session.asksForTransactionIds());
                long before = session.roundTrips();
                write.in(connection);
                if (i == 1) {
                    long written = session.roundTrips();
                    assertNotNull(session.transactionId(), "the number came along");
                    assertEquals(written, session.roundTrips(), "and was not asked for again");
                }
                connection.commit();
                trips[i] = session.roundTrips() - before;
                try (Statement clean = connection.createStatement()) {
                    clean.execute("delete from " + TABLE);
                }
                connection.commit();
            }
        }
        assertEquals(trips[0], trips[1]);
    }

    private static void batch(Connection connection, int rows) throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into " + TABLE + " (id) values (?)")) {
            for (int id = 1; id <= rows; id++) {
                insert.setInt(1, id);
                insert.addBatch();
            }
            assertEquals(rows, insert.executeBatch().length);
        }
    }

    @Test
    void aSingleStatement() throws SQLException {
        sameTrips("", connection -> {
            try (Statement insert = connection.createStatement()) {
                insert.execute("insert into " + TABLE + " values (1)");
            }
        });
    }

    @Test
    void aBatch() throws SQLException {
        sameTrips("", connection -> batch(connection, 100));
    }

    @Test
    void aRewrittenBatch() throws SQLException {
        sameTrips("&reWriteBatchedInserts=true", connection -> batch(connection, 500));
    }

    @Test
    void aPipeline() throws SQLException {
        sameTrips("", connection -> {
            try (Pipeline pipeline = Pipeline.open(connection);
                 PreparedStatement insert = connection.prepareStatement(
                         "insert into " + TABLE + " values (?)")) {
                for (int id = 1; id <= 5; id++) {
                    insert.setInt(1, id);
                    insert.executeUpdate();
                }
                pipeline.flush();
            }
        });
    }

    /** The row that failed is named, not the question the server then refused. */
    @Test
    void aFailedBatchSaysWhatFailed() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url + "&commitOutcome=ask");
             PreparedStatement insert = connection.prepareStatement(
                     "insert into " + TABLE + " values (?)")) {
            connection.setAutoCommit(false);
            for (int id : new int[] {1, 2, 2}) {
                insert.setInt(1, id);
                insert.addBatch();
            }
            SQLException failed = assertThrows(SQLException.class, insert::executeBatch);
            assertEquals("23505", failed.getSQLState());
            connection.rollback();
            batch(connection, 3);
            connection.commit();
        }
    }

    /** The server ends the session within the batch: its reason, and nothing hangs. */
    @Test
    void aBatchThatEndsTheSessionSaysWhy() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url + "&commitOutcome=ask");
             PreparedStatement end = connection.prepareStatement("insert into " + TABLE
                     + " select ?::int where pg_terminate_backend(pg_backend_pid())")) {
            connection.setAutoCommit(false);
            end.setInt(1, 1);
            end.addBatch();
            SQLException failed = assertThrows(SQLException.class, end::executeBatch);
            assertEquals("57P01", failed.getSQLState());
        }
    }
}
