package space.seclume.postgresql.jdbc;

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
import space.seclume.tck.TestHosts;

/** Bulk.insert on PostgreSQL: COPY in CSV, every awkward value back as it went in. */
@Timeout(120)
class LocalBulkTest {

    static final String AWKWARD = "a \"quoted\", comma\nnew line \\x41 \\N 'single' ü";
    static final String[] COLUMNS = {"id", "name", "amount", "flag", "at", "day", "note", "bytes"};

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
    void freshTable() throws SQLException {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("drop table if exists bulk_t");
            s.execute("create table bulk_t (id int primary key, name varchar(80), "
                    + "amount numeric(10,2), flag boolean, at timestamp, day date, "
                    + "note varchar(20), bytes bytea)");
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
    void theRowsGoInByCopyAsTheyWere() throws SQLException {
        try (Connection c = DriverManager.getConnection(url)) {
            Bulk.Loaded loaded = Bulk.insert(c, "bulk_t", COLUMNS, rows(2500));
            assertEquals(new Bulk.Loaded(2500, "COPY"), loaded);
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
                assertEquals("", r.getString(2), "an empty string is not NULL");
                assertNull(r.getString(7));
                assertEquals(8, r.getBytes(8)[1]);
            }
        }
    }

    @Test
    void aValueCopyCannotCarryKeepsNothing() throws SQLException {
        List<Object[]> rows = rows(10);
        rows.get(5)[6] = new Object();
        try (Connection c = DriverManager.getConnection(url)) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("22005", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("column 7"), refused.getMessage());
            assertEquals(0, count(c), "nothing of the load was kept");
        }
    }

    /**
     * Rows that break off half way: the load is dropped, the caller gets its own exception,
     * and the connection goes on.
     */
    @Test
    void rowsThatBreakOffKeepNothing() throws SQLException {
        IllegalStateException broke = new IllegalStateException("the source is gone");
        java.util.Iterator<Object[]> good = rows(5).iterator();
        Iterable<Object[]> rows = () -> new java.util.Iterator<>() {
            @Override
            public boolean hasNext() {
                return true;
            }

            @Override
            public Object[] next() {
                if (good.hasNext()) {
                    return good.next();
                }
                throw broke;
            }
        };
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals(broke, assertThrows(IllegalStateException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows)));
            assertEquals(0, count(c), "nothing of the load was kept");
            assertEquals(3, Bulk.insert(c, "bulk_t", COLUMNS, rows(3)).rows());
        }
    }

    @Test
    void aDuplicateKeyKeepsNothing() throws SQLException {
        List<Object[]> rows = rows(10);
        rows.get(9)[0] = 1;
        try (Connection c = DriverManager.getConnection(url)) {
            SQLException duplicate = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("23505", duplicate.getSQLState());
            assertEquals(0, count(c));
        }
    }

    @Test
    void aNameThatIsNoIdentifierIsRefused() throws SQLException {
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t (id) from stdin; drop table bulk_t; --", COLUMNS, rows(1)))
                    .getSQLState());
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t", new String[] {"id", "name) values (1"}, rows(1))).getSQLState());
            assertEquals(1, Bulk.insert(c, "\"bulk_t\"", new String[] {"\"id\""},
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
