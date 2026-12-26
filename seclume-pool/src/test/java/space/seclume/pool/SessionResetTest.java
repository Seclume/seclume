package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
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
import java.time.Duration;
import java.util.List;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import space.seclume.tck.TestHosts;

/**
 * The tenant leak: a borrower sets session state with a statement - the way
 * row-level security is usually wired, {@code SET app.tenant_id} - and
 * returns the connection. The next borrower of the same connection must not
 * see it. One connection in the pool, so the second borrow is the same
 * session, on all four.
 */
@Timeout(120)
class SessionResetTest {

    /** One database: how to set a "tenant", and how to read it back. */
    record Db(String name, String url, String passwordFile, String identity, String set,
              String read, String unset) {

        @Override
        public String toString() {
            return name;
        }
    }

    static List<Db> databases() {
        String host = TestHosts.database();
        return List.of(
                new Db("PostgreSQL", "jdbc:seclume:postgresql://" + TestHosts.postgres() + ":"
                        + TestHosts.postgresPort() + "/seclume_test?user=seclume_test&tls=off",
                        TestHosts.postgresPasswordFile(), "select pg_backend_pid()",
                        "set app.tenant_id = '42'",
                        "select current_setting('app.tenant_id', true)", null),
                new Db("MySQL", "jdbc:seclume:mysql://" + host + ":"
                        + Integer.getInteger("seclume.mysql.port", 3307) + "/seclume_test"
                        + "?user=seclume_test&tls=off&allowPublicKeyRetrieval=true",
                        ".local-mysql-password", "select connection_id()",
                        "set @tenant_id = '42'", "select @tenant_id", null),
                new Db("SQL Server", "jdbc:seclume:sqlserver://" + host
                        + ":1433/master?user=sa&trustServerCertificate=true"
                        + "&allowCleartextOverUnverifiedTls=true",
                        ".local-mssql-password", "select @@spid",
                        "exec sp_set_session_context 'tenant_id', '42'",
                        "select cast(session_context(N'tenant_id') as varchar(10))", null),
                new Db("Oracle", "jdbc:seclume:oracle://" + host + ":1521/FREEPDB1"
                        + "?tls=off&user=seclume_test", ".local-oracle-password",
                        "select sys_context('USERENV', 'SESSIONID') from dual",
                        "begin dbms_session.set_identifier('42'); end;",
                        "select sys_context('USERENV', 'CLIENT_IDENTIFIER') from dual", null));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theNextBorrowerDoesNotInheritTheTenant(Db db) throws Exception {
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            String session;
            try (Connection c = pool.getConnection()) {
                session = ask(c, db.identity());
                assertEquals(null, blank(ask(c, db.read())), "a tenant before anyone set one");
                // A prepared statement the pool caches, to show it survives the reset.
                try (PreparedStatement p = c.prepareStatement(db.identity())) {
                    p.executeQuery().close();
                }
                execute(c, db.set());
                assertEquals("42", ask(c, db.read()));
            }
            try (Connection c = pool.getConnection()) {
                assertSessionIdentity(db, session, ask(c, db.identity()));
                assertEquals(null, blank(ask(c, db.read())),
                        "the next borrower inherited the tenant");
                try (PreparedStatement p = c.prepareStatement(db.identity())) {
                    try (ResultSet rows = p.executeQuery()) {
                        assertTrue(rows.next(), "the cached statement broke with the reset");
                    }
                }
            }
        }
    }

    /**
     * A connection that set nothing goes back the ordinary way - the same
     * session, the isolation the pool had, nothing reset.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aConnectionThatSetNothingGoesBackAsItWas(Db db) throws Exception {
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            String session;
            try (Connection c = pool.getConnection()) {
                session = ask(c, db.identity());
                c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
                ask(c, db.identity());
            }
            try (Connection c = pool.getConnection()) {
                assertSessionIdentity(db, session, ask(c, db.identity()));
                assertEquals(Connection.TRANSACTION_READ_COMMITTED == pooledDefault(db)
                                ? Connection.TRANSACTION_READ_COMMITTED
                                : pooledDefault(db), c.getTransactionIsolation(),
                        "the isolation was not put back");
            }
        }
    }

    /**
     * A statement the borrower left open is closed on return and counted; a
     * cached prepared statement closed the ordinary way is not a leak.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void statementsLeftOpenAreClosedOnReturnAndCounted(Db db) throws Exception {
        PoolSettings settings = settings();
        settings.setLeakDetectionThreshold(Duration.ofMinutes(5));
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings)) {
            Statement forgotten;
            try (Connection c = pool.getConnection()) {
                try (PreparedStatement cached = c.prepareStatement(db.identity())) {
                    cached.executeQuery().close();
                }
                forgotten = c.createStatement();
                forgotten.executeQuery(db.identity());           // and never closed
            }
            assertEquals(1, pool.statementLeaks(), "the forgotten statement was not noticed");
            assertTrue(forgotten.isClosed(), "the forgotten statement is still open");
            try (Connection c = pool.getConnection()) {
                try (PreparedStatement cached = c.prepareStatement(db.identity())) {
                    try (ResultSet rows = cached.executeQuery()) {
                        assertTrue(rows.next(), "the cached statement was closed as a leak");
                    }
                }
            }
            assertEquals(1, pool.statementLeaks(), "a cached statement was counted as a leak");
        }
    }

    /** Oracle cannot undo an ALTER SESSION: the next borrower gets a new session. */
    @Test
    void anAlteredOracleSessionIsReplacedNotLent() throws Exception {
        Db db = databases().get(3);
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            // Not the SID: Oracle hands a freed one to the next session at once.
            String unique = "select sys_context('USERENV', 'SESSIONID') from dual";
            String session;
            try (Connection c = pool.getConnection()) {
                session = ask(c, unique);
                execute(c, "alter session set nls_date_format = 'YYYY'");
            }
            try (Connection c = pool.getConnection()) {
                assertNotEquals(session, ask(c, unique),
                        "the altered session was lent again");
                assertNotEquals("2026", ask(c, "select to_char(sysdate) from dual"));
            }
        }
    }

    /**
     * A transaction left open on return is rolled back, on every database: the
     * next borrower neither sees the row nor runs inside the transaction.
     * SQL Server's reset (RESETCONNECTION) is the case the review asked about.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void anOpenTransactionIsRolledBackOnReturn(Db db) throws Exception {
        String table = db.name().equals("SQL Server") ? "dbo.seclume_open_tx" : "seclume_open_tx";
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            try (Connection c = pool.getConnection()) {
                try {
                    execute(c, "drop table " + table);
                } catch (SQLException absent) {
                    // not there yet
                }
                execute(c, "create table " + table + " (id int)");
            }
            try (Connection c = pool.getConnection()) {
                c.setAutoCommit(false);
                execute(c, "insert into " + table + " values (1)");
                // returned without commit or rollback
            }
            try (Connection c = pool.getConnection()) {
                assertTrue(c.getAutoCommit(), "the next borrower got auto-commit off");
                assertEquals("0", ask(c, "select count(*) from " + table),
                        "the uncommitted row survived the return");
                if (db.name().equals("SQL Server")) {
                    assertEquals("0", ask(c, "select @@trancount"),
                            "the next borrower runs inside the open transaction");
                }
                execute(c, "drop table " + table);
            }
        }
    }

    /**
     * A transaction begun by a statement with auto-commit on - the driver does
     * not know of it - is not lent on, and the next borrower is not the one
     * who finds out: their first statement works, the row is not there, and
     * they are not inside a transaction.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aTransactionBegunBehindTheDriversBackIsNotLentOn(Db db) throws Exception {
        String begin = switch (db.name()) {
            case "PostgreSQL" -> "begin";
            case "MySQL" -> "start transaction";
            case "SQL Server" -> "begin transaction";
            default -> null;                          // Oracle has no BEGIN statement
        };
        org.junit.jupiter.api.Assumptions.assumeTrue(begin != null, "no explicit BEGIN");
        String table = db.name().equals("SQL Server") ? "dbo.seclume_begun_tx" : "seclume_begun_tx";
        PoolSettings settings = settings();
        settings.setMaximumPoolSize(1);
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings)) {
            try (Connection c = pool.getConnection()) {
                try {
                    execute(c, "drop table " + table);
                } catch (SQLException absent) {
                    // not there yet
                }
                execute(c, "create table " + table + " (id int)");
            }
            long refusedBefore = pool.resetsRefused();
            try (Connection c = pool.getConnection()) {
                assertTrue(c.getAutoCommit());
                execute(c, begin);
                execute(c, "insert into " + table + " values (1)");
            }
            try (Connection c = pool.getConnection()) {
                assertEquals("0", ask(c, "select count(*) from " + table),
                        "the row of the begun transaction reached the next borrower");
                if (db.name().equals("SQL Server")) {
                    assertEquals("0", ask(c, "select @@trancount"));
                }
                execute(c, "drop table " + table);
            }
            if (db.name().equals("PostgreSQL")) {
                // DISCARD ALL cannot run in a transaction block: the reset is
                // refused and the session replaced, not lent with the block open.
                assertEquals(1, pool.resetsRefused() - refusedBefore);
            }
        }
    }

    /**
     * SQL Server: EXECUTE AS without REVERT must not hand the next borrower
     * the impersonated user, and an application role set without a cookie -
     * which no reset can undo - must not either.
     */
    @Test
    void sqlServerImpersonationDoesNotReachTheNextBorrower() throws Exception {
        Db db = databases().get(2);
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            String self;
            try (Connection c = pool.getConnection()) {
                self = ask(c, "select user_name()");
                execute(c, "execute as user = 'guest'");
                assertEquals("guest", ask(c, "select user_name()"));
            }
            try (Connection c = pool.getConnection()) {
                assertEquals(self, ask(c, "select user_name()"),
                        "the next borrower runs as the impersonated user");
            }
        }
    }

    /**
     * MySQL: what COM_RESET_CONNECTION is relied on to put back - the active
     * roles, sql_mode and the connection's character set - is put back for
     * the next borrower. A role is set only where the test user has one to
     * set; the rest everywhere.
     */
    /**
     * The level a pool goes back to is what the server gives a session. Where the pool had no
     * connection of its own yet and nobody had asked, the driver's guess was taken: behind an
     * adoption every borrower was on REPEATABLE READ, on a server told to use READ COMMITTED.
     */
    @Test
    void anAdoptedConnectionGoesBackToTheServersLevel() throws Exception {
        Db db = databases().get(1);
        String url = url(db);
        String variable;
        try (Connection c = DriverManager.getConnection(url)) {
            // Which of the two names there are: MariaDB has MySQL's from 11.1 on.
            try (Statement s = c.createStatement(); ResultSet names = s.executeQuery(
                    "show variables like 'transaction_isolation'")) {
                variable = names.next() ? "transaction_isolation" : "tx_isolation";
            }
            assertEquals(ask(c, "select @@global." + variable).replace('-', '_'),
                    levelName(c.getMetaData().getDefaultTransactionIsolation()));
        }
        url += "&sessionVariables=" + variable + "%3D'READ-COMMITTED'";
        for (int level : new int[] {0, Connection.TRANSACTION_SERIALIZABLE}) {
            try (SeclumePool pool = new SeclumePool(new UrlSource(url), settings())) {
                Connection given = DriverManager.getConnection(url);
                if (level != 0) {
                    given.getTransactionIsolation();
                    given.setTransactionIsolation(level);
                }
                try (Connection taken = pool.adopt(given)) {
                    assertEquals(level != 0 ? "SERIALIZABLE" : "READ-COMMITTED",
                            ask(taken, "select @@" + variable));
                }
                for (int i = 0; i < 2; i++) {
                    try (Connection next = pool.getConnection()) {
                        assertEquals("READ-COMMITTED", ask(next, "select @@" + variable));
                        assertEquals(Connection.TRANSACTION_READ_COMMITTED,
                                next.getTransactionIsolation());
                    }
                }
            }
        }
        // Set before anybody asked: what the server gives a new session is all there is to know.
        try (Connection c = DriverManager.getConnection(url(db))) {
            c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
            assertEquals(ask(c, "select @@global." + variable).replace('-', '_'),
                    levelName(c.getMetaData().getDefaultTransactionIsolation()));
            assertEquals(Connection.TRANSACTION_SERIALIZABLE, c.getTransactionIsolation());
        }
    }

    private static String levelName(int level) {
        return switch (level) {
            case Connection.TRANSACTION_READ_UNCOMMITTED -> "READ_UNCOMMITTED";
            case Connection.TRANSACTION_READ_COMMITTED -> "READ_COMMITTED";
            case Connection.TRANSACTION_SERIALIZABLE -> "SERIALIZABLE";
            default -> "REPEATABLE_READ";
        };
    }

    @Test
    void mysqlRolesModeAndCharsetDoNotReachTheNextBorrower() throws Exception {
        Db db = databases().get(1);
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            String role;
            String mode;
            String charset;
            boolean roleSet;
            try (Connection c = pool.getConnection()) {
                role = ask(c, "select current_role()");
                mode = ask(c, "select @@session.sql_mode");
                charset = ask(c, "select @@session.character_set_client");
                // Without STRICT_TRANS_TABLES MySQL truncates silently, and with
                // ANSI_QUOTES "x" is a name: what one borrower sets changes the
                // meaning of the next one's SQL.
                execute(c, "set @@session.sql_mode = 'ANSI_QUOTES'");
                execute(c, "set names latin1");
                try {
                    execute(c, "create role if not exists seclume_reset_role");
                    execute(c, "grant select on seclume_test.* to seclume_reset_role");
                    execute(c, "grant seclume_reset_role to current_user()");
                } catch (SQLException noPrivilege) {
                    // the test user may not make roles: one it has already, or none
                }
                roleSet = !ask(c, "select count(*) from information_schema.applicable_roles "
                        + "where role_name = 'seclume_reset_role'").equals("0");
                if (roleSet) {
                    // By name: MariaDB knows no SET ROLE ALL.
                    execute(c, "set role seclume_reset_role");
                    assertTrue(!java.util.Objects.equals(role, ask(c, "select current_role()")),
                            "set role all changed nothing - the role check would prove nothing");
                }
                System.out.println("MYSQL ROLE PATH " + roleSet);
                assertEquals("ANSI_QUOTES", ask(c, "select @@session.sql_mode"));
                assertEquals("latin1", ask(c, "select @@session.character_set_client"));
            }
            try (Connection c = pool.getConnection()) {
                assertEquals(mode, ask(c, "select @@session.sql_mode"),
                        "the next borrower got the last one's sql_mode");
                assertEquals(charset, ask(c, "select @@session.character_set_client"),
                        "the next borrower got the last one's character set");
                assertEquals(role, ask(c, "select current_role()"),
                        "the next borrower got the last one's roles");
            }
        }
    }

    @Test
    void sqlServerApplicationRoleDoesNotReachTheNextBorrower() throws Exception {
        Db db = databases().get(2);
        // A throwaway role in a throwaway database: its password is no secret.
        String role = "seclume_approle";
        String secret = "Ap9-" + java.util.UUID.randomUUID();
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            String self;
            try (Connection c = pool.getConnection()) {
                execute(c, "if database_principal_id('" + role + "') is not null "
                        + "drop application role " + role);
                execute(c, "create application role " + role + " with password = '" + secret + "'");
            }
            try (Connection c = pool.getConnection()) {
                self = ask(c, "select user_name()");
                execute(c, "exec sp_setapprole '" + role + "', '" + secret + "'");
                assertEquals(role, ask(c, "select user_name()"));
            }
            try (Connection c = pool.getConnection()) {
                assertEquals(self, ask(c, "select user_name()"),
                        "the next borrower runs as the application role");
                execute(c, "drop application role " + role);
            }
        }
    }

    /** Whether {@code sql} runs - a table that is there - or fails because it is not. */
    private static boolean runs(Connection c, String sql) {
        try {
            ask(c, sql);
            return true;
        } catch (SQLException missing) {
            return false;
        }
    }

    /**
     * A temporary table a borrower made - a session's own, where it may have
     * put the last tenant's rows - is gone for the next borrower of the same
     * connection.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aTemporaryTableDoesNotReachTheNextBorrower(Db db) throws Exception {
        String[] table = switch (db.name()) {
            case "PostgreSQL" -> new String[] {"create temp table seclume_tmp (x int)",
                "select count(*) from seclume_tmp"};
            case "MySQL" -> new String[] {"create temporary table seclume_tmp (x int)",
                "select count(*) from seclume_tmp"};
            case "SQL Server" -> new String[] {"create table #seclume_tmp (x int)",
                "select count(*) from #seclume_tmp"};
            default -> new String[] {"create private temporary table ora$ptt_seclume (x number) "
                + "on commit preserve definition", "select count(*) from ora$ptt_seclume"};
        };
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings())) {
            try (Connection c = pool.getConnection()) {
                execute(c, table[0]);
                assertTrue(runs(c, table[1]), "the borrower cannot see its own table");
            }
            try (Connection c = pool.getConnection()) {
                assertFalse(runs(c, table[1]), "the next borrower sees the temporary table");
            }
        }
    }

    /**
     * An advisory lock a borrower took is the session's, not the
     * transaction's: kept, the next borrower held it without knowing, and
     * everyone else waited for it. After the return another session gets it.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void anAdvisoryLockIsReleasedOnReturn(Db db) throws Exception {
        String[] lock = switch (db.name()) {
            case "PostgreSQL" -> new String[] {"select pg_advisory_lock(4711)",
                "select pg_try_advisory_lock(4711)", "select pg_advisory_unlock(4711)"};
            case "MySQL" -> new String[] {"select get_lock('seclume_lock', 0)",
                "select get_lock('seclume_lock', 0)", "select release_lock('seclume_lock')"};
            case "SQL Server" -> new String[] {"declare @r int; exec @r = sp_getapplock "
                + "@Resource = 'seclume_lock', @LockMode = 'Exclusive', @LockOwner = 'Session', "
                + "@LockTimeout = 0; select @r",
                "declare @r int; exec @r = sp_getapplock @Resource = 'seclume_lock', "
                + "@LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0; "
                + "select case when @r >= 0 then 1 else 0 end",
                "exec sp_releaseapplock @Resource = 'seclume_lock', @LockOwner = 'Session'"};
            default -> null;
        };
        Assumptions.assumeTrue(lock != null, "Oracle's DBMS_LOCK needs a grant the test user "
                + "does not have; its sessions are replaced on return anyway");
        try (SeclumePool pool = new SeclumePool(new UrlSource(url(db)), settings());
             SeclumePool other = new SeclumePool(new UrlSource(url(db)), settings())) {
            try (Connection c = pool.getConnection()) {
                ask(c, lock[0]);
                // The control: while it is held, another session does not get it.
                try (Connection elsewhere = other.getConnection()) {
                    String got = ask(elsewhere, lock[1]);
                    assertTrue("0".equals(got) || "f".equals(got) || "false".equalsIgnoreCase(got),
                            "the lock was not taken - the test would prove nothing: " + got);
                }
            }
            try (Connection c = pool.getConnection()) {
                ask(c, "select 1" + (db.name().equals("Oracle") ? " from dual" : ""));
            }
            try (Connection elsewhere = other.getConnection()) {
                String got = ask(elsewhere, lock[1]);
                assertTrue("1".equals(got) || "t".equals(got) || "true".equalsIgnoreCase(got),
                        "another session cannot take the lock the returned borrower held: " + got);
                execute(elsewhere, lock[2]);
            }
        }
    }

    private static int pooledDefault(Db db) {
        return db.name().equals("MySQL") ? Connection.TRANSACTION_REPEATABLE_READ
                : Connection.TRANSACTION_READ_COMMITTED;
    }

    private static void assertSessionIdentity(Db db, String before, String after) {
        if (db.name().equals("Oracle")) {
            assertNotEquals(before, after, "Oracle must give the next borrower a new session");
        } else {
            assertEquals(before, after, "the reset must allow the same physical session to be reused");
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void hiddenProcedureStateDoesNotReachTheNextBorrower(Db db) throws Exception {
        String create = switch (db.name()) {
            case "PostgreSQL" -> "create or replace function audit_hidden_tenant() returns void "
                    + "language plpgsql as $$ begin perform set_config('app.tenant_id', '42', false); end $$";
            case "MySQL" -> "create procedure audit_hidden_tenant() set @tenant_id = '42'";
            case "SQL Server" -> "create procedure audit_hidden_tenant as "
                    + "exec sys.sp_set_session_context @key=N'tenant_id', @value=N'42'";
            case "Oracle" -> "create or replace procedure audit_hidden_tenant as begin "
                    + "dbms_session.set_identifier('42'); end;";
            default -> throw new AssertionError(db.name());
        };
        String call = switch (db.name()) {
            case "PostgreSQL" -> "select audit_hidden_tenant()";
            case "MySQL" -> "call audit_hidden_tenant()";
            case "SQL Server" -> "exec audit_hidden_tenant";
            case "Oracle" -> "begin audit_hidden_tenant; end;";
            default -> throw new AssertionError(db.name());
        };
        String drop = db.name().equals("PostgreSQL")
                ? "drop function audit_hidden_tenant()" : "drop procedure audit_hidden_tenant";
        String url = url(db);
        try (Connection setup = DriverManager.getConnection(url)) {
            execute(setup, create);
            try (SeclumePool pool = new SeclumePool(new UrlSource(url), settings())) {
                String identity;
                try (Connection first = pool.getConnection()) {
                    identity = ask(first, db.identity());
                    execute(first, call);
                    assertEquals("42", ask(first, db.read()));
                    assertEquals(false, first.unwrap(space.seclume.SessionReset.class)
                            .sessionStateChanged(), "the regression must bypass the SQL heuristic");
                }
                try (Connection next = pool.getConnection()) {
                    assertSessionIdentity(db, identity, ask(next, db.identity()));
                    assertEquals(null, blank(ask(next, db.read())), "hidden tenant survived return");
                }
            } finally {
                execute(setup, drop);
            }
        }
    }

    private static PoolSettings settings() {
        PoolSettings settings = new PoolSettings();
        settings.setName("reset");
        settings.setMaximumPoolSize(1);
        settings.setConnectionTimeout(Duration.ofSeconds(10));
        return settings;
    }

    static String url(Db db) {
        Path password = null;
        for (Path candidate : List.of(Path.of(db.passwordFile()), Path.of("..",
                db.passwordFile()))) {
            if (Files.isReadable(candidate)) {
                password = candidate.toAbsolutePath().normalize();
            }
        }
        Assumptions.assumeTrue(password != null, "no " + db.passwordFile());
        String address = db.url().substring(db.url().indexOf("//") + 2);
        String host = address.substring(0, address.indexOf(':'));
        int port = Integer.parseInt(address.substring(address.indexOf(':') + 1,
                address.indexOf('/')));
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(host, port), 2000);
        } catch (IOException unreachable) {
            Assumptions.abort("no " + db.name() + " on " + host + ":" + port);
        }
        return db.url() + "&provider=file&path="
                + password.toString().replace(java.io.File.separatorChar, '/');
    }

    private static String blank(String value) {
        return value == null || value.isEmpty() ? null : value;
    }

    private static String ask(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet rows = s.executeQuery(sql)) {
            return rows.next() ? rows.getString(1) : null;
        }
    }

    private static void execute(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
        }
    }

    /** A pool wants a {@code DataSource}; a driver wants a URL. */
    record UrlSource(String url) implements DataSource {

        @Override
        public Connection getConnection() throws SQLException {
            return DriverManager.getConnection(url);
        }

        @Override
        public Connection getConnection(String user, String password) throws SQLException {
            return getConnection();
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {
        }

        @Override
        public void setLoginTimeout(int seconds) {
        }

        @Override
        public int getLoginTimeout() {
            return 0;
        }

        @Override
        public Logger getParentLogger() {
            return Logger.getLogger("seclume.test");
        }

        @Override
        public <T> T unwrap(Class<T> type) throws SQLException {
            throw new SQLException("not a wrapper for " + type);
        }

        @Override
        public boolean isWrapperFor(Class<?> type) {
            return false;
        }
    }
}
