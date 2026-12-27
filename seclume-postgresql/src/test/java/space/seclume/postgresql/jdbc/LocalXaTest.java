package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import space.seclume.tck.TestHosts;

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
import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.XidText;

/**
 * Distributed transactions against the real server.
 *
 * <p>One-phase always works. The two-phase part needs
 * {@code max_prepared_transactions} greater than zero on the server, and that
 * is not this test's business to change - it is a setting with a cost, and
 * turning it on means a restart. So when the server refuses, the two-phase
 * test says why it is skipped instead of failing.
 */
@org.junit.jupiter.api.parallel.Isolated
class LocalXaTest {

    private static final String DATABASE = "seclume_test";
    private static final String USER = "seclume_test";

    private static Path password;

    @BeforeAll
    static void findTheServer() {
        password = locatePasswordFile();
        Assumptions.assumeTrue(password != null,
                "no " + TestHosts.postgresPasswordFile() + " - skipping the tests "
                        + "against a real server");
        Assumptions.assumeTrue(reachable(), "no PostgreSQL on "
                + TestHosts.postgres() + ":" + TestHosts.postgresPort());
    }

    private static SeclumeXaDataSource source() throws java.sql.SQLException {
        SeclumeXaDataSource source = new SeclumeXaDataSource();
        SeclumeDataSource settings = source.settings();
        settings.setHost(TestHosts.postgres());
        settings.setTls("prefer");
        settings.setPort(TestHosts.postgresPort());
        settings.setDatabase(DATABASE);
        settings.setUser(USER);
        settings.setProperty("provider", "file");
        settings.setProperty("path", password.toString().replace('\\', '/'));
        return source;
    }

    /** Format id, one global id, one branch - what a manager would hand out. */
    private static Xid xid(String suffix) {
        return new XidText.Recovered(0x7a10,
                ("seclume-" + suffix).getBytes(StandardCharsets.US_ASCII),
                new byte[] {1, 2, 3});
    }

    @Test
    void autoCommitSurvivesBranchHandover() throws Exception {
        space.seclume.tck.XaBranchContract.check(source().settings(), SeclumeXaDataSource::resource);
    }

    @Test
    void aNameTooLongToPrepareIsRefusedBeforeStarting() throws Exception {
        try (Connection session = source().settings().getConnection()) {
            var resource = SeclumeXaDataSource.resource(session);
            for (Xid tooLong : List.of(new XidText.Recovered(10, new byte[64], new byte[34]),
                    new XidText.Recovered(1, new byte[64], new byte[64]))) {
                assertEquals(XAException.XAER_INVAL, refusal(() -> resource.start(tooLong, 0)));
                assertFalse(resource.inBranch());
                assertTrue(session.getAutoCommit());
            }
            Xid fits = new XidText.Recovered(1, new byte[64], new byte[34]);
            assertEquals(199, XidText.of(fits).length());
            resource.start(fits, 0);
            resource.end(fits, XAResource.TMSUCCESS);
            resource.rollback(fits);
            assertTrue(session.getAutoCommit());
        }
    }

    @Test
    void manualModeLeavesRoomForRecoveryBeforeTheNextLocalTransaction() throws Exception {
        checkManualRecovery(true);
        checkManualRecovery(false);
    }

    private static void checkManualRecovery(boolean defer) throws Exception {
        String table = "xa_manual_" + System.nanoTime();
        SeclumeDataSource settings = source().settings();
        settings.setDeferSessionState(defer);
        try (Connection other = settings.getConnection()) {
            create(other, table);
            try (Connection session = settings.getConnection()) {
                session.setAutoCommit(false);
                var resource = SeclumeXaDataSource.resource(session);
                for (boolean commit : new boolean[] {false, true}) {
                    Xid xid = xid(table + commit);
                    resource.start(xid, XAResource.TMNOFLAGS);
                    insert(session, table, 1);
                    resource.end(xid, XAResource.TMSUCCESS);
                    assumePreparedTransactions(resource, xid);
                    try {
                        assertTrue(contains(resource.recover(XAResource.TMSTARTRSCAN), xid));
                        if (commit) {
                            resource.commit(xid, false);
                        } else {
                            resource.rollback(xid);
                        }
                    } catch (Exception | AssertionError failure) {
                        SeclumeXaDataSource.resource(other).rollback(xid);
                        throw failure;
                    }
                    insert(session, table, 2);
                    session.rollback();
                    assertEquals(commit ? 1 : 0, count(other, table));
                }
            } finally {
                drop(other, table);
            }
        }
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

    /**
     * The branch is the session's own transaction here, so a commit on the
     * connection would commit it outside two-phase commit. The driver's
     * connection itself refuses - not only the handle - and nothing is committed;
     * the manager's rollback still ends the branch.
     */
    @Test
    void theConnectionItselfLeavesTheBranchToTheManager() throws Exception {
        String table = "xa_own_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            create(connection, table);
            Xid xid = xid("own");
            resource.start(xid, XAResource.TMNOFLAGS);
            insert(connection, table, 9);
            Connection own = connection.unwrap(PgConnection.class);
            for (org.junit.jupiter.api.function.Executable refused
                    : java.util.List.<org.junit.jupiter.api.function.Executable>of(own::commit,
                            own::rollback, () -> own.setAutoCommit(true), own::setSavepoint)) {
                java.sql.SQLException failure = org.junit.jupiter.api.Assertions.assertThrows(
                        java.sql.SQLException.class, refused);
                assertEquals("2D000", failure.getSQLState(), failure.getMessage());
            }
            resource.end(xid, XAResource.TMSUCCESS);
            resource.rollback(xid);
            assertEquals(0, count(connection, table), "a refused commit committed");
            own.setAutoCommit(false);           // the branch is over: as always
            own.commit();
            own.setAutoCommit(true);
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
     * The real thing: prepare on one connection, commit on another. That is
     * what survives a crash of the application, and nothing less counts.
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
            assumePreparedTransactions(resource, xid);
            assertEquals(0, count(connection, table), "not visible before the commit");
        } finally {
            first.close();
        }
        XAConnection second = source().getXAConnection();
        try {
            XAResource resource = second.getXAResource();
            Connection connection = second.getConnection();
            assertTrue(contains(resource.recover(XAResource.TMSTARTRSCAN), xid),
                    "recover has to find what was prepared");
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

    private static void assumePreparedTransactions(XAResource resource, Xid xid) throws Exception {
        try {
            resource.prepare(xid);
        } catch (XAException e) {
            String message = e.getMessage() == null ? "" : e.getMessage();
            Assumptions.assumeFalse(message.contains("max_prepared_transactions"),
                    "max_prepared_transactions is 0 on this server - no two-phase commit");
            throw e;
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
        run(connection, "create table " + table + " (n int)");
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
        for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
            if (Files.exists(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private static boolean reachable() {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(
                    TestHosts.postgres(), TestHosts.postgresPort()), 1000);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private static int refusal(org.junit.jupiter.api.function.Executable call) {
        return org.junit.jupiter.api.Assertions.assertThrows(XAException.class, call).errorCode;
    }

    /**
     * PostgreSQL answers {@code PREPARE TRANSACTION} and {@code COMMIT} in a failed
     * transaction with {@code ROLLBACK} and no error. It was taken for done: the other
     * databases' branches were committed, and this one was gone.
     */
    @Test
    void aBranchWithAFailedStatementIsRolledBackAndSaysSo() throws Exception {
        String table = "xa_failed_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            run(connection, "create table " + table + " (n int, constraint " + table
                    + "_k unique (n) deferrable initially deferred)");
            for (boolean onePhase : new boolean[] {true, false}) {
                for (boolean atTheEnd : new boolean[] {true, false}) {
                    Xid xid = xid("failed-" + onePhase + atTheEnd);
                    resource.start(xid, XAResource.TMNOFLAGS);
                    insert(connection, table, 1);
                    if (atTheEnd) {
                        insert(connection, table, 1);             // found out by the commit
                    } else {
                        org.junit.jupiter.api.Assertions.assertThrows(SQLException.class,
                                () -> run(connection, "select 1 / 0"));
                    }
                    resource.end(xid, XAResource.TMSUCCESS);
                    assertEquals(atTheEnd ? XAException.XA_RBINTEGRITY : XAException.XA_RBROLLBACK,
                            refusal(() -> {
                                if (onePhase) {
                                    resource.commit(xid, true);
                                } else {
                                    resource.prepare(xid);
                                }
                            }));
                    assertTrue(connection.getAutoCommit());
                    assertEquals(0, count(connection, table));
                }
            }
            drop(connection, table);
        } finally {
            xa.close();
        }
    }

    @Test
    void anUnknownBranchIsUnknownAndASettingComesBack() throws Exception {
        String table = "xa_set_" + System.nanoTime();
        XAConnection xa = source().getXAConnection();
        try {
            XAResource resource = xa.getXAResource();
            Connection connection = xa.getConnection();
            create(connection, table);
            assertEquals(XAException.XAER_NOTA, refusal(() -> resource.commit(xid("no"), false)));
            assertEquals(XAException.XAER_NOTA, refusal(() -> resource.rollback(xid("no"))));
            connection.setAutoCommit(false);
            Xid xid = xid("joined");
            resource.start(xid, XAResource.TMNOFLAGS);
            insert(connection, table, 1);
            resource.end(xid, XAResource.TMSUSPEND);
            resource.start(xid, XAResource.TMRESUME);
            insert(connection, table, 2);
            resource.end(xid, XAResource.TMSUCCESS);
            resource.commit(xid, true);
            assertFalse(connection.getAutoCommit(), "as it was set before the branch");
            assertEquals(2, count(connection, table));
            connection.commit();
            connection.setAutoCommit(true);
            drop(connection, table);
        } finally {
            xa.close();
        }
    }
}
