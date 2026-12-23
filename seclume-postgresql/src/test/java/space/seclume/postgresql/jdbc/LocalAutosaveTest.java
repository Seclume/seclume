package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.postgresql.PgSession;
import space.seclume.tck.TestHosts;

/**
 * pgjdbc's {@code autosave}: a savepoint before each statement in a
 * transaction, sent in the same write as the statement, and taken back to
 * when the statement fails - {@code always} for every failure,
 * {@code conservative} only for a plan the server no longer runs, which then
 * runs again.
 */
@Timeout(60)
class LocalAutosaveTest {

    private static final String TABLE = "seclume_autosave_test";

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
    void dropTable() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists " + TABLE);
        }
    }

    private static int rows() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("select count(*) from " + TABLE)) {
            row.next();
            return row.getInt(1);
        }
    }

    @Test
    void withoutItAFailureAbortsTheTransaction() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url);
             PreparedStatement insert = connection.prepareStatement(
                     "insert into " + TABLE + " values (?)")) {
            connection.setAutoCommit(false);
            insert.setInt(1, 1);
            insert.executeUpdate();
            assertThrows(SQLException.class, insert::executeUpdate);
            insert.setInt(1, 2);
            assertEquals("25P02", assertThrows(SQLException.class, insert::executeUpdate)
                    .getSQLState());
            connection.rollback();
        }
    }

    /** Prepared, plain and batched: the failed one alone is taken back. */
    @Test
    void alwaysTakesTheFailedStatementAloneBack() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url + "&autosave=always");
             PreparedStatement insert = connection.prepareStatement(
                     "insert into " + TABLE + " values (?)");
             Statement plain = connection.createStatement()) {
            connection.setAutoCommit(false);
            insert.setInt(1, 1);
            insert.executeUpdate();
            assertEquals("23505", assertThrows(SQLException.class, insert::executeUpdate)
                    .getSQLState());
            insert.setInt(1, 2);
            insert.executeUpdate();
            assertThrows(SQLException.class,
                    () -> plain.execute("insert into " + TABLE + " values (2)"));
            plain.execute("insert into " + TABLE + " values (3)");
            insert.setInt(1, 4);
            insert.addBatch();
            insert.setInt(1, 1);
            insert.addBatch();
            assertThrows(SQLException.class, insert::executeBatch);
            assertThrows(SQLException.class, () -> plain.executeQuery("select 1/0"));
            connection.commit();
        }
        assertEquals(3, rows());
    }

    /** The savepoint goes with the statement: no round trip of its own. */
    @Test
    void itCostsNoRoundTrip() throws SQLException {
        long[] trips = new long[2];
        String[] urls = {url, url + "&autosave=always"};
        for (int i = 0; i < 2; i++) {
            try (Connection connection = DriverManager.getConnection(urls[i]);
                 PreparedStatement insert = connection.prepareStatement(
                         "insert into " + TABLE + " values (?)")) {
                connection.setAutoCommit(false);
                PgSession session = connection.unwrap(PgConnection.class).session();
                long before = session.roundTrips();
                for (int id = 1; id <= 5; id++) {
                    insert.setInt(1, id);
                    insert.executeUpdate();
                }
                try (Statement plain = connection.createStatement()) {
                    plain.execute("insert into " + TABLE + " values (6)");
                }
                trips[i] = session.roundTrips() - before;
                connection.rollback();
            }
        }
        assertEquals(trips[0], trips[1]);
    }

    /** A plan the table changed under is parsed and run again; any other failure aborts. */
    @Test
    void conservativeHealsAChangedPlanOnly() throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                url + "&autosave=conservative");
             Statement plain = connection.createStatement()) {
            PreparedStatement select = connection.prepareStatement("select * from " + TABLE);
            select.executeQuery().close();
            select.executeQuery().close();
            // Changed before the transaction: inside it, its own lock on the
            // table would hold the ALTER up.
            try (Connection other = DriverManager.getConnection(url);
                 Statement alter = other.createStatement()) {
                alter.execute("alter table " + TABLE + " add column note text");
            }
            connection.setAutoCommit(false);
            plain.execute("insert into " + TABLE + " values (1)");
            try (ResultSet rows = select.executeQuery()) {
                assertEquals(2, rows.getMetaData().getColumnCount());
            }
            assertThrows(SQLException.class, () -> plain.executeQuery("select 1/0"));
            assertEquals("25P02", assertThrows(SQLException.class,
                    () -> plain.executeQuery("select 1")).getSQLState());
            connection.rollback();
            select.close();
        }
    }

    /** The healed transaction keeps what ran before the changed plan. */
    @Test
    void conservativeKeepsWhatRanBefore() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url + "&autosave=conservative");
             Statement plain = connection.createStatement();
             PreparedStatement select = connection.prepareStatement("select * from " + TABLE)) {
            select.executeQuery().close();
            select.executeQuery().close();
            try (Connection other = DriverManager.getConnection(url);
                 Statement alter = other.createStatement()) {
                alter.execute("alter table " + TABLE + " add column note text");
            }
            connection.setAutoCommit(false);
            plain.execute("insert into " + TABLE + " values (1)");
            select.executeQuery().close();
            plain.execute("insert into " + TABLE + " values (2)");
            connection.commit();
        }
        assertEquals(2, rows());
    }

    @Test
    void anUnknownModeIsRefusedBeforeConnecting() {
        assertEquals("08001", assertThrows(SQLException.class,
                () -> DriverManager.getConnection(url + "&autosave=sometimes")).getSQLState());
    }
}
