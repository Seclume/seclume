package space.seclume.mysql.jdbc;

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
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Dependent commands must wait for a successful SET, even on a warm plan. */
@Timeout(60)
class LocalCarriedSettingFailureTest {

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mysql-password"),
                Path.of("..", ".local-mysql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mysql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no MySQL on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:mysql://" + HOST + ":" + PORT + "/seclume_test"
                + "?tls=prefer&user=seclume_test&allowPublicKeyRetrieval=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void aPlainStatementWaitsForTheSetting() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            ((MyConnection) connection).session().runLater("session no_such_variable", "1");
            SQLException failed = assertThrows(SQLException.class,
                    () -> statement.executeQuery("select 1"));
            assertTrue(failed.getMessage().contains("no_such_variable"), failed.getMessage());
            assertEquals(2, one(statement, "select 2"), "the answer of the one before");
            assertEquals(3, one(statement, "select 3"));
        }
    }

    @Test
    void aPreparedStatementWaitsForTheSetting() throws Exception {
        try (Connection connection = DriverManager.getConnection(url)) {
            ((MyConnection) connection).session().runLater("session no_such_variable", "1");
            assertThrows(SQLException.class, () -> {
                try (PreparedStatement first = connection.prepareStatement("select ? * 2")) {
                    first.setInt(1, 1);
                    first.executeQuery().close();
                }
            });
            try (PreparedStatement select = connection.prepareStatement("select ? + 1")) {
                select.setInt(1, 4);
                try (ResultSet row = select.executeQuery()) {
                    row.next();
                    assertEquals(5, row.getInt(1));
                }
            }
            try (Statement statement = connection.createStatement()) {
                assertEquals(6, one(statement, "select 6"));
            }
        }
    }

    @Test
    void anExecutionWaitsForTheSetting() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             PreparedStatement select = connection.prepareStatement("select ? + 1")) {
            select.setInt(1, 1);
            select.executeQuery().close();
            ((MyConnection) connection).session().runLater("session no_such_variable", "1");
            select.setInt(1, 10);
            assertThrows(SQLException.class, select::executeQuery);
            select.setInt(1, 20);
            try (ResultSet row = select.executeQuery()) {
                row.next();
                assertEquals(21, row.getInt(1));
            }
        }
    }

    @Test
    void aRejectedAssignmentDoesNotLoseTheSwitchToManualCommit() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table pending_modes (id int)");
            connection.setAutoCommit(false);
            ((MyConnection) connection).session().runLater("session no_such_variable", "1");
            assertThrows(SQLException.class, () -> plain.executeUpdate("insert into pending_modes values (1)"));
            plain.executeUpdate("insert into pending_modes values (2)");
            connection.unwrap(space.seclume.SessionContext.class).setSessionContext("app.tenant", "x");
            connection.rollback();
            assertEquals(0, one(plain, "select count(*) from pending_modes"));
        }
    }

    @Test
    void aSettingBetweenPipelinedWritesAppliesBeforeTheSecond() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table pending_pipeline (n int)");
            connection.setAutoCommit(false);
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into pending_pipeline values (?)")) {
                insert.setInt(1, 0);
                insert.executeUpdate();
                connection.commit();
                var unit = space.seclume.Pipeline.open(connection);
                try (unit) {
                    insert.setInt(1, 1);
                    assertEquals(Statement.SUCCESS_NO_INFO, insert.executeUpdate());
                    ((MyConnection) connection).session().runLater("session no_such_variable", "1");
                    insert.setInt(1, 2);
                    assertThrows(SQLException.class, insert::executeUpdate);
                }
                assertEquals(1, unit.counts().length);
                assertEquals(1, unit.counts()[0]);
                connection.commit();
                try (ResultSet rows = plain.executeQuery("select count(*) from pending_pipeline")) {
                    assertTrue(rows.next());
                    assertEquals(2, rows.getInt(1));
                }
            }
        }
    }

    @Test
    void aFailedSettingStopsTheEntireBatch() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table zl_carried_failure (id int primary key)");
            try (PreparedStatement insert = connection.prepareStatement(
                    "insert into zl_carried_failure values (?)")) {
                insert.setInt(1, 0);
                insert.executeUpdate();
                for (int i = 1; i <= 300; i++) {
                    insert.setInt(1, i);
                    insert.addBatch();
                }
                ((MyConnection) connection).session().runLater("session no_such_variable", "1");
                assertThrows(SQLException.class, insert::executeBatch);
            }
            assertEquals(1, one(plain, "select count(*) from zl_carried_failure"));
            assertEquals(7, one(plain, "select 7"));
        }
    }

    @Test
    void aRejectedSettingPreventsPlainAndPreparedWrites() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement plain = connection.createStatement()) {
            plain.execute("create temporary table pending_context (n int)");
            var session = ((MyConnection) connection).session();
            session.runLater("session no_such_variable", "1");
            assertThrows(SQLException.class, () -> plain.executeUpdate("insert into pending_context values (1)"));
            try (PreparedStatement insert = connection.prepareStatement("insert into pending_context values (?)")) {
                insert.setInt(1, 2);
                insert.executeUpdate();
                session.runLater("session no_such_variable", "1");
                insert.setInt(1, 3);
                assertThrows(SQLException.class, insert::executeUpdate);
            }
            assertEquals(2, one(plain, "select sum(n) from pending_context"));
        }
    }

    private static int one(Statement statement, String sql) throws SQLException {
        try (ResultSet row = statement.executeQuery(sql)) {
            assertTrue(row.next());
            return row.getInt(1);
        }
    }
}
