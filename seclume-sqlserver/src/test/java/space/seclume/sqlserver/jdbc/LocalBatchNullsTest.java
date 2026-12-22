package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.RoundTrips;

/**
 * A batch whose rows mix nulls and values, row by row: a null fits the
 * statement compiled for a value, so the statement is not compiled again at
 * every change - and a value that does not fit still is.
 */
@Timeout(120)
class LocalBatchNullsTest {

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
                + "?user=sa&trustServerCertificate=true&provider=file&path="
                + password.toString().replace('\\', '/');
    }

    @Test
    void nullsBetweenValuesDoNotCompileTheStatementAgain() throws SQLException {
        String table = "bn_" + UUID.randomUUID().toString().substring(0, 8);
        LocalDateTime at = LocalDateTime.of(2026, 12, 21, 8, 30, 15, 123_456_700);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (id int primary key, amount decimal(12,2), "
                    + "at datetime2, blob varbinary(20), label nvarchar(20))");
            try {
                int rows = 1000;
                long trips;
                try (PreparedStatement insert = c.prepareStatement("insert into " + table
                        + " (id, amount, at, blob, label) values (?, ?, ?, ?, ?)")) {
                    for (int i = 1; i <= rows; i++) {
                        boolean gap = i % 2 == 0;
                        insert.setInt(1, i);
                        if (gap) {
                            insert.setNull(2, Types.DECIMAL);
                            insert.setNull(3, Types.TIMESTAMP);
                            insert.setNull(4, Types.VARBINARY);
                            insert.setNull(5, Types.NVARCHAR);
                        } else {
                            insert.setBigDecimal(2, new BigDecimal("12.34"));
                            insert.setTimestamp(3, Timestamp.valueOf(at));
                            insert.setBytes(4, new byte[] {1, 2, 3});
                            insert.setString(5, "DORMANT");
                        }
                        insert.addBatch();
                    }
                    long before = RoundTrips.of(c);
                    int[] counts = insert.executeBatch();
                    trips = RoundTrips.of(c) - before;
                    assertEquals(rows, counts.length);
                }
                // Compiled once with the first row, then the rest in requests of 60 KiB.
                assertTrue(trips <= 4, "took " + trips + " round trips");
                try (Statement s = c.createStatement();
                     ResultSet r = s.executeQuery("select count(*), count(amount), count(at), "
                             + "count(blob), count(label) from " + table)) {
                    r.next();
                    assertEquals(rows, r.getInt(1));
                    for (int column = 2; column <= 5; column++) {
                        assertEquals(rows / 2, r.getInt(column), "column " + column);
                    }
                }
                try (Statement s = c.createStatement();
                     ResultSet r = s.executeQuery("select amount, at, blob, label from " + table
                             + " where id in (999, 1000) order by id")) {
                    r.next();
                    assertEquals(new BigDecimal("12.34"), r.getBigDecimal(1));
                    assertEquals(at, r.getTimestamp(2).toLocalDateTime());
                    assertArrayEquals(new byte[] {1, 2, 3}, r.getBytes(3));
                    assertEquals("DORMANT", r.getString(4));
                    r.next();
                    assertNull(r.getBigDecimal(1));
                    assertNull(r.getBytes(3));
                }
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    /** A first row of nulls compiles for nulls; a value after it compiles again and arrives whole. */
    @Test
    void aValueAfterANullStillGetsItsOwnDeclaration() throws SQLException {
        String table = "bn_" + UUID.randomUUID().toString().substring(0, 8);
        try (Connection c = DriverManager.getConnection(url)) {
            execute(c, "create table " + table + " (id int primary key, label nvarchar(20), "
                    + "blob varbinary(20))");
            try {
                try (PreparedStatement insert = c.prepareStatement(
                        "insert into " + table + " (id, label, blob) values (?, ?, ?)")) {
                    insert.setInt(1, 1);
                    insert.setNull(2, Types.NVARCHAR);
                    insert.setNull(3, Types.VARBINARY);
                    insert.addBatch();
                    insert.setInt(1, 2);
                    insert.setString(2, "DORMANT");
                    insert.setBytes(3, new byte[] {9});
                    insert.addBatch();
                    insert.setInt(1, 3);
                    insert.setNull(2, Types.NVARCHAR);
                    insert.setNull(3, Types.VARBINARY);
                    insert.addBatch();
                    insert.executeBatch();
                }
                try (Statement s = c.createStatement();
                     ResultSet r = s.executeQuery("select label, blob from " + table
                             + " where id = 2")) {
                    r.next();
                    assertEquals("DORMANT", r.getString(1));
                    assertArrayEquals(new byte[] {9}, r.getBytes(2));
                }
            } finally {
                execute(c, "drop table " + table);
            }
        }
    }

    private static void execute(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
        }
    }
}
