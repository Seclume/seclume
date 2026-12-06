package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.SecretProvider;

/**
 * A server that checks the login answer elsewhere - LDAP, PAM, RDS IAM - and
 * takes longer than the connect timeout, well within the login's budget of
 * three times it. The wait for its verdict was bounded like any silence, and
 * the login reported a timeout where the server would have answered: a cold
 * RDS IAM login, 06.12.2026.
 */
@Timeout(60)
class SlowVerdictTest {

    private static final String USER = "app";
    private static final String PASSWORD = "slow-verdict-password";

    @Test
    void aSlowVerdictIsWaitedForWithinTheLoginsBudget() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.checkingFor(1_600).rejectLogin().start();
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server, 1_000)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("Access denied"), refused.getMessage());
            server.awaitDone();
            server.rethrowFailure();
        }
    }

    /** The budget still bounds it: a verdict later than that is a login past its budget. */
    @Test
    void aVerdictPastTheBudgetIsNotWaitedFor() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.checkingFor(6_000).rejectLogin().start();
            long started = System.nanoTime();
            SQLException late = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server, 1_000)).close());
            long millis = (System.nanoTime() - started) / 1_000_000;
            assertTrue(late.getMessage().contains("budget"), late.getMessage());
            assertTrue(millis < 5_000, "waited " + millis + " ms");
        }
    }

    private static MySession.Settings settings(FakeMySqlServer server, int connectTimeoutMillis) {
        // The stand-in logs in with mysql_native_password, without TLS.
        MySession.Settings base = new MySession.Settings("127.0.0.1", server.port(), "testdb",
                USER, secret()).withTls(space.seclume.internal.jdbc.TlsMode.PREFER)
                .allowingLegacyHash();
        return new MySession.Settings(base.host(), base.port(), base.database(), base.user(),
                base.secret(), base.applicationName(), connectTimeoutMillis,
                base.allowPublicKeyRetrieval(), base.hosts(), base.resultLimit(), base.tls(),
                base.tlsStack(), base.identity(), base.tinyInt1isBit(),
                base.disabledAuthenticationPlugins(), base.allowCleartextOverUnverifiedTls(),
                base.allowLegacyHashOverUnverifiedTls(), base.useAffectedRows());
    }

    private static SecretProvider secret() {
        return new CallbackSecretProvider(64, target -> {
            byte[] bytes = PASSWORD.getBytes(StandardCharsets.US_ASCII);
            for (int i = 0; i < bytes.length; i++) {
                target.set(ValueLayout.JAVA_BYTE, i, bytes[i]);
            }
            return bytes.length;
        });
    }
}
