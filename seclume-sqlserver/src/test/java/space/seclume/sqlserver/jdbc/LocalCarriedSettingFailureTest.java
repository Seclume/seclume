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
import org.junit.jupiter.api.Timeout;

/**
 * A setting that rides in front of a statement, in the same batch, and fails there. Most
 * errors end only their own statement, not the batch: without a guard the statement behind
 * it ran all the same - without its setting. It must not run at all.
 */
@Timeout(60)
class LocalCarriedSettingFailureTest {

    private static final String HOST =
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mssql.port", 1433);

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-mssql-password"),
                Path.of("..", ".local-mssql-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-mssql-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no SQL Server on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:sqlserver://" + HOST + ":" + PORT + "/seclume_test"
                + "?user=sa&trustServerCertificate=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void theStatementBehindAFailedSettingDoesNotRun() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            statement.execute("drop table if exists zl_carried_failure");
            statement.execute("create table zl_carried_failure (id int)");
            ((TdsConnection) connection).session().runLater(
                    "raiserror('the setting failed', 16, 1)");
            SQLException failed = assertThrows(SQLException.class,
                    () -> statement.executeUpdate("insert into zl_carried_failure values (1)"));
            assertTrue(failed.getMessage().contains("the setting failed"), failed.getMessage());
            assertEquals(0, one(statement, "select count(*) from zl_carried_failure"),
                    "the statement ran without the setting it rode behind");
            assertEquals(2, one(statement, "select 2"));
            statement.execute("drop table zl_carried_failure");
        }
    }

    @Test
    void aSecondSettingBehindAFailedOneIsNotApplied() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            TdsConnection tds = (TdsConnection) connection;
            tds.session().runLater("raiserror('the first setting failed', 16, 1)");
            tds.session().runLater("set lock_timeout 1234");
            assertThrows(SQLException.class, () -> statement.executeQuery("select 1").close());
            assertEquals(-1, one(statement, "select @@lock_timeout"));
        }
    }

    @Test
    void settingsThatWentThroughStillRideAlong() throws Exception {
        try (Connection connection = DriverManager.getConnection(url);
             Statement statement = connection.createStatement()) {
            TdsConnection tds = (TdsConnection) connection;
            tds.session().runLater("set lock_timeout 1234");
            tds.session().runLater("set nocount on");
            assertEquals(1234, one(statement, "select @@lock_timeout"));
        }
    }

    private static int one(Statement statement, String sql) throws SQLException {
        try (ResultSet row = statement.executeQuery(sql)) {
            assertTrue(row.next());
            return row.getInt(1);
        }
    }
}
