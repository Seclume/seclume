package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.Bulk;

/** Bulk.insert on Oracle: array DML in batches, every awkward value back as it went in. */
@Timeout(120)
class LocalBulkTest {

    static final String AWKWARD = "a \"quoted\", comma\nnew line \\x41 \\N 'single' ü";
    static final String[] COLUMNS = {"id", "name", "amount", "flag", "at", "day", "note", "bytes"};

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);

    private static String url;

    @BeforeAll
    static void findTheServer() {
        Path password = null;
        for (Path candidate : List.of(Path.of(".local-oracle-password"),
                Path.of("..", ".local-oracle-password"))) {
            if (Files.exists(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no .local-oracle-password");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no Oracle listener on " + HOST + ":" + PORT);
        }
        url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/"
                + System.getProperty("seclume.oracle.service", "FREEPDB1")
                + "?tls=off&user=seclume_test&provider=file&path="
                + password.toString().replace('\\', '/');
        // The table has a BOOLEAN column and is dropped with IF EXISTS: both
        // came with 23ai, and 19c refuses the statement (ORA-00933).
        try (Connection c = DriverManager.getConnection(url)) {
            Assumptions.assumeTrue(c.getMetaData().getDatabaseMajorVersion() >= 23,
                    "BOOLEAN columns came with Oracle 23ai");
        } catch (SQLException e) {
            Assumptions.abort("cannot ask the server's version: " + e.getMessage());
        }
    }

    @BeforeEach
    void freshTable() throws SQLException {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("drop table if exists bulk_t");
            s.execute("create table bulk_t (id number(10) primary key, name varchar2(80), "
                    + "amount number(10,2), flag boolean, at timestamp, day date, "
                    + "note varchar2(20), bytes raw(4))");
        }
    }

    static List<Object[]> rows(int count) {
        List<Object[]> rows = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            rows.add(new Object[] {i, i == 7 ? AWKWARD : i == 8 ? "" : "row " + i,
                new BigDecimal(i + ".25"), i % 2 == 0, LocalDateTime.of(2026, 12, 22, 10, 0),
                LocalDate.of(2026, 1, 1 + i % 28), i == 8 ? null : "n", new byte[] {1, (byte) i}});
        }
        return rows;
    }

    @Test
    void theRowsGoInBatchedAsTheyWere() throws SQLException {
        try (Connection c = DriverManager.getConnection(url)) {
            Bulk.Loaded loaded = Bulk.insert(c, "bulk_t", COLUMNS, rows(2500));
            assertEquals(new Bulk.Loaded(2500, "batched insert"), loaded);
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select id, name, amount, flag, at, day, note, bytes "
                         + "from bulk_t where id in (7, 8) order by id")) {
                r.next();
                assertEquals(AWKWARD, r.getString(2));
                assertEquals(new BigDecimal("7.25"), r.getBigDecimal(3));
                assertEquals(false, r.getBoolean(4));
                assertEquals(LocalDateTime.of(2026, 12, 22, 10, 0),
                        r.getObject(5, LocalDateTime.class));
                assertEquals("n", r.getString(7));
                r.next();
                assertNull(r.getString(2), "Oracle's empty string is NULL");
                assertNull(r.getString(7));
                assertEquals(8, r.getBytes(8)[1]);
            }
        }
    }

    @Test
    void aValueTheDriverCannotCarryKeepsNothing() throws SQLException {
        List<Object[]> rows = rows(10);
        rows.get(5)[6] = new Object();
        try (Connection c = DriverManager.getConnection(url)) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("HY004", refused.getSQLState(), refused.getMessage());
            assertEquals(0, count(c), "nothing of the load was kept");
        }
    }

    @Test
    void aDuplicateKeyKeepsNothing() throws SQLException {
        List<Object[]> rows = rows(10);
        rows.get(9)[0] = 1;
        try (Connection c = DriverManager.getConnection(url)) {
            c.setAutoCommit(false);               // batches commit one by one otherwise
            SQLException duplicate = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertTrue(duplicate.getMessage().contains("ORA-00001"), duplicate.getMessage());
            c.rollback();
            assertEquals(0, count(c));
        }
    }

    @Test
    void aNameThatIsNoIdentifierIsRefused() throws SQLException {
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t (id) values (1); drop table bulk_t; --", COLUMNS, rows(1)))
                    .getSQLState());
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t", new String[] {"id", "name) values (1"}, rows(1))).getSQLState());
            assertEquals(1, Bulk.insert(c, "\"BULK_T\"", new String[] {"\"ID\""},
                    List.<Object[]>of(new Object[] {5})).rows(), "a quoted name is one");
        }
    }

    static long count(Connection c) throws SQLException {
        try (Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select count(*) from bulk_t")) {
            r.next();
            return r.getLong(1);
        }
    }
}
