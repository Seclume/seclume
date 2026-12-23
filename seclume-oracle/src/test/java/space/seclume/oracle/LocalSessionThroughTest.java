package space.seclume.oracle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.SessionReset;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * {@code sessionUser}: the connection logs in as {@code seclume_test}, and
 * every session on it runs as {@code seclume_through}, opened through that
 * login (Oracle's proxy authentication). A reset ends the session and opens
 * the next the same way - a new session, as after a login, without the
 * password.
 *
 * <p>Needs, as SYSDBA in the pluggable database:
 * <pre>
 * create user seclume_through no authentication;
 * grant create session to seclume_through;
 * alter user seclume_through grant connect through seclume_test;
 * </pre>
 * and, for the application context, {@code grant create any context to
 * seclume_test} as for LocalLogInAgainTest.
 */
@Timeout(120)
class LocalSessionThroughTest {

    private static final String HOST =
            System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
    private static final int PORT = Integer.getInteger("seclume.oracle.port", 1521);
    private static final String SERVICE = System.getProperty("seclume.oracle.service", "FREEPDB1");
    private static final String THROUGH = "seclume_through";

    private static Path password;

    @BeforeAll
    static void findTheServer() throws Exception {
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
        try (OracleSession setup = OracleSession.open(settings(secret()))) {
            run(setup, "begin execute immediate 'create global temporary table zl_through_gtt "
                    + "(n number) on commit preserve rows'; exception when others then null; end;");
            run(setup, "begin execute immediate 'create table zl_through_rows (n number)'; "
                    + "exception when others then null; end;");
            run(setup, "create or replace package zl_through_pkg as n number := 0; "
                    + "function get_n return number; procedure set_n(v number); "
                    + "procedure set_ctx(v varchar2); end;");
            run(setup, "create or replace package body zl_through_pkg as "
                    + "function get_n return number is begin return n; end; "
                    + "procedure set_n(v number) is begin n := v; end; "
                    + "procedure set_ctx(v varchar2) is begin "
                    + "dbms_session.set_context('zl_through_ctx', 'k', v); end; end;");
            try {
                run(setup, "create or replace context zl_through_ctx using zl_through_pkg");
            } catch (SQLException e) {
                Assumptions.abort("seclume_test may not create a context "
                        + "(grant create any context): " + e.getMessage());
            }
            try {
                run(setup, "grant execute on zl_through_pkg to " + THROUGH);
                run(setup, "grant select, insert, delete on zl_through_gtt to " + THROUGH);
                run(setup, "grant select, insert, delete on zl_through_rows to " + THROUGH);
            } catch (SQLException e) {
                Assumptions.abort("no user " + THROUGH + " - see the class comment: "
                        + e.getMessage());
            }
        }
    }

    private static SecretProvider secret() {
        return SecretProviders.of(Map.of("provider", "file", "path", password.toString()));
    }

    private static OracleSession.Settings settings(SecretProvider secret) {
        return new OracleSession.Settings(HOST, PORT, SERVICE, "seclume_test", secret,
                5_000, HostList.of(HOST, PORT), ResultLimit.NONE, TlsMode.OFF);
    }

    private static OracleSession openThrough(SecretProvider secret) throws Exception {
        // The listener counts the sessions the tests before this one closed until the database
        // tells it otherwise, and refuses meanwhile: waited out, as a pool does.
        long until = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(30);
        while (true) {
            try {
                return OracleSession.open(settings(secret).withSessionUser(THROUGH));
            } catch (java.sql.SQLTransientException full) {
                if (System.nanoTime() - until > 0) {
                    throw full;
                }
                Thread.sleep(500);
            }
        }
    }

    private static void run(OracleSession session, String sql) throws SQLException {
        space.seclume.oracle.net.TtcResult result = session.query(sql, row -> { });
        if (result.isFailure()) {
            throw new SQLException(result.errorText(), "HY000", result.errorNumber());
        }
    }

    private static String state(OracleSession session) throws Exception {
        return String.join(" | ",
                session.askOneValue("select nvl(sys_context('userenv','client_identifier'),'-') "
                        + "from dual"),
                session.askOneValue("select nvl(sys_context('zl_through_ctx','k'),'-') from dual"),
                session.askOneValue("select to_char(seclume_test.zl_through_pkg.get_n) from dual"),
                session.askOneValue("select value from nls_session_parameters "
                        + "where parameter = 'NLS_DATE_FORMAT'"),
                session.askOneValue("select sys_context('userenv','current_schema') from dual"),
                session.askOneValue("select to_char(count(*)) from seclume_test.zl_through_gtt"));
    }

    private static String sessionId(OracleSession session) throws Exception {
        return session.askOneValue("select sys_context('userenv','sessionid') from dual");
    }

    /** A password source that counts how often the password is read. */
    private static final class Counting implements SecretProvider {
        private final SecretProvider inner = secret();
        final AtomicInteger reads = new AtomicInteger();

        @Override
        public int writeSecret(MemorySegment target) {
            reads.incrementAndGet();
            return inner.writeSecret(target);
        }

        @Override
        public int maxSecretLength() {
            return inner.maxSecretLength();
        }

        @Override
        public void close() {
            inner.close();
        }
    }

    @Test
    void theSessionsRunAsTheSessionUserThroughTheLogin() throws Exception {
        try (OracleSession session = openThrough(secret())) {
            assertEquals("SECLUME_THROUGH", session.askOneValue(
                    "select sys_context('userenv','session_user') from dual"));
            assertEquals("SECLUME_TEST", session.askOneValue(
                    "select sys_context('userenv','proxy_user') from dual"));
            session.logInAgain();
            assertEquals("SECLUME_THROUGH", session.askOneValue(
                    "select sys_context('userenv','session_user') from dual"));
        }
    }

    @Test
    void theNewSessionCarriesNothingOfTheOld() throws Exception {
        try (OracleSession session = openThrough(secret())) {
            String fresh = state(session);
            String before = sessionId(session);

            run(session, "begin dbms_session.set_identifier('tenant-A'); end;");
            run(session, "begin seclume_test.zl_through_pkg.set_ctx('tenant-A'); end;");
            run(session, "begin seclume_test.zl_through_pkg.set_n(42); end;");
            run(session, "insert into seclume_test.zl_through_gtt values (1)");
            run(session, "alter session set nls_date_format = 'YYYY'");
            run(session, "alter session set current_schema = seclume_test");
            assertEquals("tenant-A | tenant-A | 42 | YYYY | SECLUME_TEST | 1", state(session),
                    "the state was not set - the test would prove nothing");

            session.logInAgain();

            assertEquals(fresh, state(session), "the new session inherited state");
            assertNotEquals(before, sessionId(session), "no new session was made");
        }
    }

    @Test
    void anOpenTransactionIsRolledBackNotCommitted() throws Exception {
        try (OracleSession session = openThrough(secret())) {
            run(session, "delete from seclume_test.zl_through_rows");
            session.setAutoCommit(false);
            run(session, "insert into seclume_test.zl_through_rows values (7)");
            session.logInAgain();
            assertEquals("0", session.askOneValue(
                    "select to_char(count(*)) from seclume_test.zl_through_rows"),
                    "the logoff committed the open transaction");
        }
    }

    /** The point of it: the password is read for the login, and never again. */
    @Test
    void aResetDoesNotReadThePassword() throws Exception {
        Counting counting = new Counting();
        try (OracleSession session = openThrough(counting)) {
            int atLogin = counting.reads.get();
            assertTrue(atLogin >= 1, "the login read no password - the test would prove nothing");
            String last = sessionId(session);
            for (int i = 0; i < 20; i++) {
                session.logInAgain();
                String now = sessionId(session);
                assertNotEquals(last, now, "reset " + i + " made no new session");
                last = now;
            }
            assertEquals(atLogin, counting.reads.get(), "a reset read the password");
        }
    }

    @Test
    void aUserTheLoginMayNotConnectThroughToIsRefused() {
        SQLException refused = assertThrows(SQLException.class,
                () -> OracleSession.open(settings(secret()).withSessionUser("SYSTEM")).close());
        assertEquals("28000", refused.getSQLState(), refused.getMessage());
    }

    @Test
    void aNameThatIsNotAPlainOracleNameIsRefusedBeforeConnecting() {
        assertThrows(IllegalArgumentException.class,
                () -> settings(secret()).withSessionUser("x\" or 1=1"));
        assertThrows(IllegalArgumentException.class,
                () -> settings(secret()).withSessionUser("1abc"));
    }

    @Test
    void thePoolsResetOpensTheNextSessionThroughTheLogin() throws Exception {
        String url = "jdbc:seclume:oracle://" + HOST + ":" + PORT + "/" + SERVICE
                + "?tls=off&user=seclume_test&sessionUser=" + THROUGH
                + "&provider=file&path="
                + password.toString().replace(java.io.File.separatorChar, '/');
        try (Connection c = java.sql.DriverManager.getConnection(url)) {
            assertEquals("SECLUME_THROUGH", c.getMetaData().getUserName());
            SessionReset reset = c.unwrap(SessionReset.class);
            String before = ask(c, "select sys_context('userenv','sessionid') from dual");
            try (Statement s = c.createStatement()) {
                s.execute("begin dbms_session.set_identifier('tenant-A'); end;");
            }
            assertTrue(reset.resetSessionState());
            reset.settleReset();
            assertNotEquals(before, ask(c, "select sys_context('userenv','sessionid') from dual"));
            assertEquals("-", ask(c, "select nvl(sys_context('userenv','client_identifier'),'-') "
                    + "from dual"));
            assertEquals("SECLUME_THROUGH", ask(c,
                    "select sys_context('userenv','session_user') from dual"));
        }
    }

    private static String ask(Connection c, String sql) throws Exception {
        try (Statement s = c.createStatement(); ResultSet rows = s.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }
}
