package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.math.BigDecimal;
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

/**
 * A batch whose row is refused here, in the driver, after packets of the same
 * message have gone out: the message is ended behind the last whole row, and
 * the connection is as good as before.
 */
@Timeout(60)
class LocalRefusedBatchRowTest {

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
        url = "jdbc:seclume:sqlserver://" + HOST + ":" + PORT + "/master"
                + "?user=sa&trustServerCertificate=true&allowCleartextOverUnverifiedTls=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    private static BigDecimal tooLong() {
        return new BigDecimal("9".repeat(39));       // SQL Server takes 38 digits
    }

    private static int rows(Connection c) throws SQLException {
        try (Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select count(*) from #refused")) {
            r.next();
            return r.getInt(1);
        }
    }

    private static void fill(PreparedStatement insert, int rows, int refused) throws SQLException {
        for (int i = 0; i < rows; i++) {
            insert.setInt(1, i);
            insert.setString(2, "x".repeat(400));
            insert.setBigDecimal(3, i == refused ? tooLong() : BigDecimal.ONE);
            insert.addBatch();
        }
    }

    /** Row 60 of 100: some 48 KB of the message are at the server by then. */
    @Test
    void theConnectionGoesOnAfterARefusedRow() throws Exception {
        try (Connection c = DriverManager.getConnection(url)) {
            try (Statement s = c.createStatement()) {
                s.execute("create table #refused (id int, t nvarchar(400), n decimal(38,0))");
            }
            c.setAutoCommit(false);
            try (PreparedStatement insert =
                         c.prepareStatement("insert into #refused values (?, ?, ?)")) {
                fill(insert, 100, 60);
                SQLException refused = assertThrows(SQLException.class, insert::executeBatch);
                assertEquals("22003", refused.getSQLState(), refused.getMessage());
                assertEquals(60, rows(c));           // the rows before it, and nothing else
                c.rollback();
                assertEquals(0, rows(c));
                fill(insert, 100, -1);               // the same statement again
                assertEquals(100, insert.executeBatch().length);
                assertEquals(100, rows(c));
            }
            c.commit();
        }
    }

    /** The first row of a message refused: nothing is at the server yet. */
    @Test
    void theFirstRowRefusedSendsNothing() throws Exception {
        try (Connection c = DriverManager.getConnection(url)) {
            try (Statement s = c.createStatement()) {
                s.execute("create table #refused (id int, t nvarchar(400), n decimal(38,0))");
            }
            try (PreparedStatement insert =
                         c.prepareStatement("insert into #refused values (?, ?, ?)")) {
                fill(insert, 3, 1);
                assertThrows(SQLException.class, insert::executeBatch);
                assertEquals(1, rows(c));
            }
        }
    }
}
