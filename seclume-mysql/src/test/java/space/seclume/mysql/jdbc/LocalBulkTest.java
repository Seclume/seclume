package space.seclume.mysql.jdbc;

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

/**
 * Bulk.insert on MySQL: LOAD DATA LOCAL from the rows with loadDataLocal=true,
 * batched inserts without - and what LOCAL would have let through refused.
 */
@Timeout(120)
class LocalBulkTest {

    static final String AWKWARD = "a \"quoted\", comma\nnew line \\x41 \\N 'single' ü";
    static final String[] COLUMNS = {"id", "name", "amount", "flag", "at", "day", "note", "bytes"};

    private static final String HOST =
            System.getProperty("seclume.mysql.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);

    private static String plain;
    private static String url;

    @BeforeAll
    static void findTheServer() throws SQLException {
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
        plain = "jdbc:seclume:mysql://" + HOST + ":" + PORT + "/seclume_test"
                + "?tls=prefer&user=seclume_test&allowPublicKeyRetrieval=true&provider=file&path="
                + password.toString().replace('\\', '/');
        url = plain + "&loadDataLocal=true";
        try (Connection c = DriverManager.getConnection(plain); Statement s = c.createStatement();
             ResultSet r = s.executeQuery("select @@global.local_infile")) {
            r.next();
            localInfile = r.getInt(1) == 1;
        }
    }

    /**
     * Whether the server takes LOAD DATA LOCAL. Only the tests of that path
     * need it: the batch the load falls back to, and the refusals before
     * anything is sent, run on any server.
     */
    private static boolean localInfile;

    private static void needsLoadData() {
        Assumptions.assumeTrue(localInfile, "local_infile is OFF on this server");
    }

    @BeforeEach
    void freshTable() throws SQLException {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("drop table if exists bulk_t");
            s.execute("create table bulk_t (id int primary key, name varchar(80), "
                    + "amount numeric(10,2), flag boolean, at timestamp, day date, "
                    + "note varchar(20), bytes varbinary(4))");
        }
    }

    static List<Object[]> rows(int count) {
        List<Object[]> rows = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            rows.add(new Object[] {i, i == 7 ? AWKWARD : i == 8 ? "" : "row " + i,
                new BigDecimal(i + ".25"), i % 2 == 0, LocalDateTime.of(2026, 12, 22, 10, 0),
                LocalDate.of(2026, 1, 1 + i % 28), i == 8 ? null : "n", null});
        }
        return rows;
    }

    @Test
    void theRowsGoInByLoadDataAsTheyWere() throws SQLException {
        needsLoadData();
        try (Connection c = DriverManager.getConnection(url)) {
            Bulk.Loaded loaded = Bulk.insert(c, "bulk_t", COLUMNS, rows(2500));
            assertEquals(new Bulk.Loaded(2500, "LOAD DATA LOCAL"), loaded);
            assertTrue(c.getAutoCommit(), "auto-commit is as it was");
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
            }
        }
    }

    @Test
    void aValueLoadDataCannotCarryKeepsNothing() throws SQLException {
        needsLoadData();
        List<Object[]> rows = rows(10);
        rows.get(5)[6] = java.time.Instant.EPOCH;
        try (Connection c = DriverManager.getConnection(url)) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("22005", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("column 7"), refused.getMessage());
            // The server cannot be told to drop a LOCAL stream half way: the
            // connection is closed, and with it the transaction the load ran in.
            assertTrue(c.isClosed());
        }
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals(0, count(c), "nothing of the load was kept");
        }
    }

    /** Rows that break off half way: the load is dropped, the caller gets its own exception. */
    @Test
    void rowsThatBreakOffKeepNothing() throws SQLException {
        needsLoadData();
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
            assertTrue(c.isClosed(), "as for a value that cannot be carried");
        }
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals(0, count(c), "nothing of the load was kept");
        }
    }

    @Test
    void aDuplicateKeyKeepsNothing() throws SQLException {
        needsLoadData();
        List<Object[]> rows = rows(10);
        rows.get(9)[0] = 1;
        try (Connection c = DriverManager.getConnection(url)) {
            SQLException duplicate = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("23000", duplicate.getSQLState(), duplicate.getMessage());
            assertEquals(0, count(c));
        }
    }

    /** LOCAL would truncate the value with a warning; an insert refuses it, and so does this. */
    @Test
    void aValueThatDoesNotFitKeepsNothingInTheTransaction() throws SQLException {
        needsLoadData();
        List<Object[]> rows = rows(10);
        rows.get(3)[6] = "far longer than twenty characters";
        try (Connection c = DriverManager.getConnection(url)) {
            c.setAutoCommit(false);
            Bulk.insert(c, "bulk_t", COLUMNS, List.<Object[]>of(rows(20).get(19)));
            SQLException truncated = assertThrows(SQLException.class,
                    () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
            assertEquals("22000", truncated.getSQLState(), truncated.getMessage());
            assertEquals(1, count(c), "the transaction keeps what came before the load");
            c.commit();
        }
    }

    /**
     * The application's savepoint outlives a load, kept or refused - even one
     * with the name the load once used for its own: MySQL replaces a
     * savepoint of the same name.
     */
    @Test
    void theApplicationsSavepointOutlivesTheLoad() throws SQLException {
        needsLoadData();
        for (boolean refused : new boolean[] {false, true}) {
            try (Connection c = DriverManager.getConnection(url);
                 Statement s = c.createStatement()) {
                s.execute("delete from bulk_t");
                c.setAutoCommit(false);
                java.sql.Savepoint mine = c.setSavepoint("seclume_bulk");
                Bulk.insert(c, "bulk_t", COLUMNS, List.<Object[]>of(rows(20).get(19)));
                List<Object[]> rows = rows(10);
                if (refused) {
                    rows.get(3)[6] = "far longer than twenty characters";
                    assertThrows(SQLException.class, () -> Bulk.insert(c, "bulk_t", COLUMNS, rows));
                } else {
                    Bulk.insert(c, "bulk_t", COLUMNS, rows);
                }
                c.rollback(mine);
                assertEquals(0, count(c), "rolled back to the application's savepoint"
                        + (refused ? " after a refused load" : " after a kept load"));
                c.commit();
            }
        }
    }

    @Test
    void withoutLoadDataLocalTheRowsAreBatched() throws SQLException {
        try (Connection c = DriverManager.getConnection(plain)) {
            Bulk.Loaded loaded = Bulk.insert(c, "bulk_t", COLUMNS, rows(2500));
            assertEquals(new Bulk.Loaded(2500, "batched insert"), loaded);
            try (Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("select name from bulk_t where id = 7")) {
                r.next();
                assertEquals(AWKWARD, r.getString(1));
            }
        }
    }

    @Test
    void aNameThatIsNoIdentifierIsRefused() throws SQLException {
        needsLoadData();                 // its last insert loads
        try (Connection c = DriverManager.getConnection(url)) {
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t (id) from stdin; drop table bulk_t; --", COLUMNS, rows(1)))
                    .getSQLState());
            assertEquals("42602", assertThrows(SQLException.class, () -> Bulk.insert(c,
                    "bulk_t", new String[] {"id", "name) values (1"}, rows(1))).getSQLState());
            assertEquals(1, Bulk.insert(c, "`bulk_t`", new String[] {"`id`"},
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
