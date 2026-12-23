package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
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
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.tck.TestHosts;

/**
 * What a batch row holds, and what the statement holds after the batch.
 *
 * <p>A row is what the parameters were at {@code addBatch}, not what the
 * caller's objects became later; and after {@code executeBatch} the
 * statement's parameters are what the application set last, not the batch's
 * last row. Read back from the table: the batch's counts were right in every
 * case, whatever went in.
 */
class LocalBatchBindingTest {

    private static String url;

    @BeforeAll
    static void findTheServer() throws Exception {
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
        try (Connection c = DriverManager.getConnection(url);
             Statement s = c.createStatement()) {
            s.execute("drop table if exists zl_batch_binding");
            s.execute("create table zl_batch_binding (id int, b bytea, d date, t timestamp)");
        }
    }

    @AfterAll
    static void tidyUp() throws Exception {
        if (url == null) {
            return;
        }
        try (Connection c = DriverManager.getConnection(url);
             Statement s = c.createStatement()) {
            s.execute("drop table if exists zl_batch_binding");
        }
    }

    private static Connection connect(boolean rewrite) throws SQLException {
        Connection c = DriverManager.getConnection(url + "&rewriteBatchedInserts=" + rewrite);
        try (Statement s = c.createStatement()) {
            s.execute("delete from zl_batch_binding");
        }
        return c;
    }

    private static List<Integer> ids(Connection c) throws SQLException {
        List<Integer> ids = new ArrayList<>();
        try (Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select id from zl_batch_binding order by id")) {
            while (r.next()) {
                ids.add(r.getInt(1));
            }
        }
        return ids;
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theNextExecuteSendsWhatWasSetAfterTheBatch(boolean rewrite) throws SQLException {
        try (Connection c = connect(rewrite);
             PreparedStatement insert = c.prepareStatement(
                     "insert into zl_batch_binding (id) values (?)")) {
            insert.setInt(1, 11);
            insert.addBatch();
            insert.setInt(1, 12);
            insert.addBatch();
            insert.setInt(1, 99);
            assertArrayEquals(new int[] {1, 1}, insert.executeBatch());
            insert.executeUpdate();
            assertEquals(List.of(11, 12, 99), ids(c));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void clearedParametersStayClearedAfterTheBatch(boolean rewrite) throws SQLException {
        try (Connection c = connect(rewrite);
             PreparedStatement insert = c.prepareStatement(
                     "insert into zl_batch_binding (id) values (?)")) {
            insert.setInt(1, 11);
            insert.addBatch();
            insert.setInt(1, 12);
            insert.addBatch();
            insert.clearParameters();
            assertArrayEquals(new int[] {1, 1}, insert.executeBatch());
            assertThrows(SQLException.class, insert::executeUpdate,
                    "a parameter cleared before the batch was sent again from its last row");
            assertEquals(List.of(11, 12), ids(c));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRowKeepsTheValuesItWasAddedWith(boolean rewrite) throws SQLException {
        try (Connection c = connect(rewrite);
             PreparedStatement insert = c.prepareStatement(
                     "insert into zl_batch_binding values (?, ?, ?, ?)")) {
            // One of each, reused for every row - as a loop over a buffer does.
            byte[] bytes = {1};
            java.sql.Date date = java.sql.Date.valueOf("2026-12-01");
            java.sql.Timestamp at = java.sql.Timestamp.valueOf("2026-12-01 10:00:00.123456");
            for (int id = 1; id <= 2; id++) {
                bytes[0] = (byte) id;
                date.setTime(java.sql.Date.valueOf("2026-12-0" + id).getTime());
                at.setTime(java.sql.Timestamp.valueOf("2026-12-0" + id + " 10:00:00").getTime());
                at.setNanos(123_456_000 * id);
                insert.setInt(1, id);
                insert.setBytes(2, bytes);
                insert.setDate(3, date);
                insert.setTimestamp(4, at);
                insert.addBatch();
            }
            assertArrayEquals(new int[] {1, 1}, insert.executeBatch());
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select id, b, d, t from zl_batch_binding order by id")) {
                for (int id = 1; id <= 2; id++) {
                    r.next();
                    assertEquals(id, r.getInt(1));
                    assertArrayEquals(new byte[] {(byte) id}, r.getBytes(2), "row " + id);
                    assertEquals(java.sql.Date.valueOf("2026-12-0" + id), r.getDate(3), "row " + id);
                    assertEquals(123_456_000 * id, r.getTimestamp(4).getNanos(), "row " + id);
                }
            }
        }
    }
}
