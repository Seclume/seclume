package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import java.sql.Types;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.RoundTrips;

/** {@code rewriteBatchedInserts=true} against a real SQL Server. */
@Timeout(120)
class LocalRewrittenBatchTest {

    private static final String HOST =
            System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mssql.port", 1433);

    private static String url;
    private Connection connection;
    private String table;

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
                + "?user=sa&trustServerCertificate=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @BeforeEach
    void table() throws SQLException {
        connection = DriverManager.getConnection(url + "&rewriteBatchedInserts=true");
        table = "rw_" + UUID.randomUUID().toString().substring(0, 8);
        execute(connection, "create table " + table + " (id int primary key, label nvarchar(60), "
                + "code varchar(20), amount decimal(12,2))");
    }

    @AfterEach
    void drop() throws SQLException {
        try {
            execute(connection, "drop table " + table);
        } finally {
            connection.close();
        }
    }

    /**
     * 2500 rows of four parameters: blocks of 512 (2098 / 4 is 524), then
     * 256, 128, 64, 32, 16 and 4 - in a handful of requests instead of 2500
     * statements, every value where it belongs, nulls and changing types
     * included.
     */
    @Test
    void aLargeBatchArrivesWholeInAFewRequests() throws SQLException {
        int rows = 2500;
        long before;
        int[] counts;
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into " + table + " (id, label, code, amount) values (?, ?, ?, ?)")) {
            for (int i = 1; i <= rows; i++) {
                insert.setInt(1, i);
                if (i % 3 == 0) {
                    insert.setNull(2, Types.NVARCHAR);
                } else {
                    insert.setString(2, "Zeile " + i + " \u00e4");
                }
                insert.setString(3, "c" + i);
                if (i % 7 == 0) {
                    insert.setNull(4, Types.DECIMAL);
                } else {
                    insert.setBigDecimal(4, new BigDecimal(i).movePointLeft(2));
                }
                insert.addBatch();
            }
            before = RoundTrips.of(connection);
            counts = insert.executeBatch();
        }
        long trips = RoundTrips.of(connection) - before;
        assertEquals(rows, counts.length);
        for (int count : counts) {
            assertEquals(1, count, "every row reports its own count");
        }
        // The varchar question once, and the blocks in requests of up to 60 KiB.
        assertTrue(trips <= 6, "took " + trips + " round trips");
        assertEquals(rows, scalar("select count(*) from " + table));
        assertEquals(rows / 3, scalar("select count(*) from " + table + " where label is null"));
        assertEquals(rows / 7, scalar("select count(*) from " + table + " where amount is null"));
        try (Statement s = connection.createStatement();
             ResultSet row = s.executeQuery("select label, code, amount from " + table
                     + " where id = 2498")) {
            assertTrue(row.next());
            assertEquals("Zeile 2498 \u00e4", row.getString(1));
            assertEquals("c2498", row.getString(2));
            assertEquals(new BigDecimal("24.98"), row.getBigDecimal(3));
        }
    }

    /**
     * A block is one statement: in auto-commit mode the blocks before a
     * failing one are committed, the failing one is not there at all.
     */
    @Test
    void aFailingBlockFailsAsAWhole() throws SQLException {
        execute(connection, "insert into " + table + " (id) values (600)");
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into " + table + " (id, code) values (?, ?)")) {
            for (int i = 1; i <= 768; i++) {             // 512 + 256
                insert.setInt(1, i);
                insert.setString(2, "x");
                insert.addBatch();
            }
            assertThrows(SQLException.class, insert::executeBatch);
        }
        assertEquals(512 + 1, scalar("select count(*) from " + table));
    }

    /** Asked for keys, the statement runs row by row, as before. */
    @Test
    void generatedKeysKeepTheRowByRowPath() throws SQLException {
        execute(connection, "drop table " + table);
        execute(connection, "create table " + table
                + " (id int identity primary key, code varchar(20))");
        try (PreparedStatement insert = connection.prepareStatement(
                "insert into " + table + " (code) values (?)", Statement.RETURN_GENERATED_KEYS)) {
            for (int i = 0; i < 3; i++) {
                insert.setString(1, "k" + i);
                insert.addBatch();
            }
            int[] counts = insert.executeBatch();
            assertEquals(3, counts.length);
        }
        assertEquals(3, scalar("select count(*) from " + table));
    }

    /** Without the option a batch goes row by row - one count per statement. */
    @Test
    void offByDefault() throws SQLException {
        try (Connection plain = DriverManager.getConnection(url);
             PreparedStatement insert = plain.prepareStatement(
                     "insert into " + table + " (id) values (?)")) {
            for (int i = 1; i <= 3; i++) {
                insert.setInt(1, i);
                insert.addBatch();
            }
            assertEquals(3, insert.executeBatch().length);
            // Row by row compiles once (sp_prepexec), then sends the rest.
            assertTrue(((TdsConnection) plain).session() != null);
        }
        assertEquals(3, scalar("select count(*) from " + table));
    }

    private int scalar(String sql) throws SQLException {
        try (Statement s = connection.createStatement(); ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getInt(1);
        }
    }

    private static void execute(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
        }
    }
}
