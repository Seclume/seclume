package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import javax.sql.XAConnection;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.XidText;

/**
 * Distributed transactions against a real MySQL.
 *
 * <p>MySQL needs no server setting for this - unlike PostgreSQL, two-phase
 * commit is always there. What has to be proven instead is the order the
 * server insists on, and that {@code XA RECOVER} gives the id back byte for
 * byte: a branch that comes back mangled cannot be finished by anybody.
 */
class LocalMyXaTest {

    private static final String HOST = System.getProperty("seclume.mysql.host",
            space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.mysql.port", 3307);
    private static final String DATABASE = "seclume_test";
    private static final String USER = "seclume_test";

    private static Path password;

    @BeforeAll
    static void findTheServer() {
        password = locatePasswordFile();
        Assumptions.assumeTrue(password != null, "no .local-mysql-password - skipping");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(HOST, PORT), 2000);
        } catch (IOException e) {
            Assumptions.abort("no MySQL on " + HOST + ":" + PORT);
        }
    }

    private static MyXaDataSource source() throws java.sql.SQLException {
        MyXaDataSource source = new MyXaDataSource();
        MyDataSource settings = source.settings();
        settings.setHost(HOST);
        settings.setTls("prefer");
        settings.setPort(PORT);
        settings.setDatabase(DATABASE);
        settings.setUser(USER);
        settings.setAllowPublicKeyRetrieval(true);
        settings.setProperty("provider", "file");
        settings.setProperty("path", password.toString().replace('\\', '/'));
        return source;
    }

    /** One run's own ids - a left-over branch must not block the next run. */
    private static final String RUN = Long.toHexString(System.nanoTime());

    /** Bytes that are not text - exactly what a transaction manager sends. */
    private static Xid xid(String suffix) {
        byte[] global = ("zl-" + RUN + "-" + suffix).getBytes(StandardCharsets.US_ASCII);
        return new XidText.Recovered(0x7a10, global, new byte[] {0, 1, (byte) 0xff, 0x2a});
    }

    @Test
    void onePhaseCommitWritesTheRow() throws Exception {
        String table = "xa_one_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            create(connection, table);
            Xid xid = xid("one");
            resource.start(xid, XAResource.TMNOFLAGS);
            insert(connection, table, 1);
            resource.end(xid, XAResource.TMSUCCESS);
            resource.commit(xid, true);
            assertEquals(1, count(connection, table));
            drop(connection, table);
        } finally {
            xa.close();
        }
    }

    @Test
    void aRollbackLeavesNothingBehind() throws Exception {
        String table = "xa_back_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            create(connection, table);
            Xid xid = xid("back");
            resource.start(xid, XAResource.TMNOFLAGS);
            insert(connection, table, 7);
            resource.end(xid, XAResource.TMSUCCESS);
            resource.rollback(xid);
            assertEquals(0, count(connection, table));
            drop(connection, table);
        } finally {
            xa.close();
        }
    }

    /**
     * The real thing: prepare on one connection, commit on another - and the
     * id has to survive the trip through {@code XA RECOVER} unchanged.
     */
    @Test
    void aPreparedTransactionIsFinishedByAnotherConnection() throws Exception {
        String table = "xa_two_" + System.nanoTime();
        Xid xid = xid("two");
        XAConnection first = source().getXAConnection();
        try {
            XAResource resource = first.getXAResource();
            Connection connection = first.getConnection();
            create(connection, table);
            resource.start(xid, XAResource.TMNOFLAGS);
            insert(connection, table, 42);
            resource.end(xid, XAResource.TMSUCCESS);
            resource.prepare(xid);
        } finally {
            first.close();
        }
        XAConnection second = source().getXAConnection();
        try {
            XAResource resource = second.getXAResource();
            Connection connection = second.getConnection();
            assertEquals(0, count(connection, table), "not visible before the commit");
            assertTrue(contains(resource.recover(XAResource.TMSTARTRSCAN), xid),
                    "recover has to find what was prepared, byte for byte");
            resource.commit(xid, false);
            assertFalse(contains(resource.recover(XAResource.TMSTARTRSCAN), xid),
                    "and not find it any more afterwards");
            assertEquals(1, count(connection, table));
            drop(connection, table);
        } finally {
            second.close();
        }
    }

    /** The handle is given back, the session stays - that is the JTA contract. */
    @Test
    void closingTheHandleDoesNotCloseTheSession() throws Exception {
        XAConnection xa = source().getXAConnection();
        try {
            Connection handle = xa.getConnection();
            handle.close();
            assertTrue(handle.isClosed());
            try (Connection again = xa.getConnection();
                 Statement statement = again.createStatement();
                 ResultSet rows = statement.executeQuery("select 1")) {
                assertTrue(rows.next());
            }
        } finally {
            xa.close();
        }
    }

    private static boolean contains(Xid[] found, Xid wanted) {
        for (Xid one : found) {
            if (XidText.of(one).equals(XidText.of(wanted))) {
                return true;
            }
        }
        return false;
    }

    private static void create(Connection connection, String table) throws SQLException {
        run(connection, "create table " + table + " (n int) engine=innodb");
    }

    private static void drop(Connection connection, String table) throws SQLException {
        run(connection, "drop table if exists " + table);
    }

    private static void insert(Connection connection, String table, int value) throws SQLException {
        run(connection, "insert into " + table + " values (" + value + ")");
    }

    private static void run(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static int count(Connection connection, String table) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select count(*) from " + table)) {
            rows.next();
            return rows.getInt(1);
        }
    }

    private static Path locatePasswordFile() {
        for (Path candidate : List.of(Path.of(".local-mysql-password"),
                Path.of("..", ".local-mysql-password"))) {
            if (Files.exists(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private static int refusal(org.junit.jupiter.api.function.Executable call) {
        return org.junit.jupiter.api.Assertions.assertThrows(
                javax.transaction.xa.XAException.class, call).errorCode;
    }

    /** What the server says about a branch reaches the manager as its XA code. */
    @Test
    void theServersCodesArePassedOn() throws Exception {
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            assertEquals(javax.transaction.xa.XAException.XAER_NOTA,
                    refusal(() -> resource.commit(xid("unknown"), false)));
            assertEquals(javax.transaction.xa.XAException.XAER_NOTA,
                    refusal(() -> resource.rollback(xid("unknown"))));
            Xid xid = xid("ended");
            resource.start(xid, XAResource.TMNOFLAGS);
            resource.end(xid, XAResource.TMSUCCESS);
            assertEquals(javax.transaction.xa.XAException.XAER_INVAL,
                    refusal(() -> resource.start(xid, XAResource.TMJOIN)));
            resource.rollback(xid);
            String table = "xa_outside_" + System.nanoTime();
            create(connection, table);
            connection.setAutoCommit(false);
            insert(connection, table, 1);
            assertEquals(javax.transaction.xa.XAException.XAER_OUTSIDE,
                    refusal(() -> resource.start(xid("outside"), XAResource.TMNOFLAGS)));
            connection.rollback();
            connection.setAutoCommit(true);
            drop(connection, table);
        } finally {
            xa.close();
        }
    }

    /**
     * In a deadlock the server rolls the branch back and refuses {@code XA END}. Sent again
     * with every rollback, that kept {@code XA ROLLBACK} from going out, and the connection
     * was refused every branch from then on. And a manager told that it is rolled back does
     * not say so to the server any more, which keeps the branch until somebody does.
     */
    @Test
    void aBranchLostInADeadlockCanBeRolledBack() throws Exception {
        String table = "xa_dead_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        XAConnection plain = source().getXAConnection();
        try (Connection other = plain.getConnection()) {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            run(connection, "create table " + table + " (id int primary key, n int)");
            run(connection, "insert into " + table + " with recursive t(id) as (select 1 "
                    + "union all select id + 1 from t where id < 300) select id, 0 from t");
            // MariaDB 11.4 reads the whole table for id > 1, and at the level both servers begin
            // with it keeps every row it has read: the first one too, which is the branch's.
            other.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            other.setAutoCommit(false);
            for (String how : new String[] {"end", "prepare", "one phase", "rollback"}) {
                Xid xid = xid("deadlock " + how);
                resource.start(xid, XAResource.TMNOFLAGS);
                assertEquals(1213, loseInADeadlock(connection, other, table).getErrorCode());
                switch (how) {
                    case "end" -> {
                        assertGivenUp(refusal(() -> resource.end(xid, XAResource.TMFAIL)));
                        resource.rollback(xid);
                    }
                    case "prepare" -> assertGivenUp(refusal(() -> resource.prepare(xid)));
                    case "one phase" -> assertGivenUp(refusal(() -> resource.commit(xid, true)));
                    default -> resource.rollback(xid);
                }
                Xid next = xid("next");
                resource.start(next, XAResource.TMNOFLAGS);
                run(connection, "update " + table + " set n = 7 where id = 1");
                resource.end(next, XAResource.TMSUCCESS);
                resource.commit(next, true);
            }
            drop(connection, table);
        } finally {
            plain.close();
            xa.close();
        }
    }

    /** MySQL names the deadlock, MariaDB says only that nothing but a rollback is left. */
    private static void assertGivenUp(int code) {
        assertTrue(code == javax.transaction.xa.XAException.XA_RBDEADLOCK
                || code == javax.transaction.xa.XAException.XA_RBROLLBACK, "XA code " + code);
    }

    /** Both wait for a row of the other's; the server gives up the one that wrote less. */
    private static SQLException loseInADeadlock(Connection branch, Connection other, String table)
            throws Exception {
        run(other, "update " + table + " set n = 1 where id > 1");
        run(branch, "update " + table + " set n = 1 where id = 1");
        Thread crossing = Thread.ofVirtual().start(() -> {
            try {
                run(other, "update " + table + " set n = 2 where id = 1");
            } catch (SQLException refused) {
                // the other way round: the branch is not the victim, and the test says so
            }
        });
        try {
            Thread.sleep(300);
            return org.junit.jupiter.api.Assertions.assertThrows(SQLException.class,
                    () -> run(branch, "update " + table + " set n = 2 where id = 2"));
        } finally {
            crossing.join();
            other.rollback();
        }
    }
}
