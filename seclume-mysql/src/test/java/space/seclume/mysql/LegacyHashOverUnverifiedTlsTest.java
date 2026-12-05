package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
 * Under tls=prefer the certificate is not checked, and without TLS there is
 * nothing to check: a server in the middle can ask for mysql_native_password
 * and gets SHA1(password) XOR SHA1(its scramble, SHA1(SHA1(password))) - a
 * fast hash per guess, for a scramble of its choosing. caching_sha2_password's
 * answer is no better - three SHA-256 - and neither is client_ed25519's, one
 * SHA-512. None of them is answered to a server that has not proved who it is,
 * unless allowLegacyHashOverUnverifiedTls says otherwise. The first answer is
 * then an empty one under a plugin no server has, so that the server names
 * the account's own: a fast hash is refused there, nothing of it sent; parsec
 * (PBKDF2, salted), mysql_clear_password (its own check) and an empty
 * password go on.
 */
@Timeout(30)
// The refusal is the default; a job that opts its whole JVM out (MariaDB 11.4
// in CI) must not turn this test's refusal into a login. Isolated, because the
// opt-out is taken away for its duration.
@org.junit.jupiter.api.parallel.Isolated
class LegacyHashOverUnverifiedTlsTest {

    private static final String USER = "seclume_test";
    private static final String PASSWORD = "ein Testpasswort";

    private static SecretProvider secret() {
        byte[] bytes = PASSWORD.getBytes(StandardCharsets.UTF_8);
        return new CallbackSecretProvider(256, target -> {
            for (int i = 0; i < bytes.length; i++) {
                target.set(ValueLayout.JAVA_BYTE, i, bytes[i]);
            }
            return bytes.length;
        });
    }

    private static MySession.Settings settings(FakeMySqlServer server) {
        return new MySession.Settings("127.0.0.1", server.port(), "testdb", USER, secret()).withTls(space.seclume.internal.jdbc.TlsMode.PREFER);
    }

    @Test
    void aSwitchToNativeOverAnUnverifiedLineIsRefusedAndNothingIsSent() throws Exception {
        String optedOut = System.clearProperty(MySession.Settings.LEGACY_HASH_PROPERTY);
        try {
            refusedAndNothingSent();
        } finally {
            if (optedOut != null) {
                System.setProperty(MySession.Settings.LEGACY_HASH_PROPERTY, optedOut);
            }
        }
    }

    private static void refusedAndNothingSent() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD).switchBackToNative()
                .start()) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("allowLegacyHashOverUnverifiedTls"),
                    refused.getMessage());
            assertTrue(refused.getMessage().contains("mysql_native_password"),
                    refused.getMessage());
            server.awaitDone();
            assertEquals(MySession.NO_FAST_HASH, server.firstAnswerPlugin(),
                    "caching_sha2_password's answer is a fast hash too");
            assertEquals(0, server.firstAnswerLength(), "the first answer carried something");
            assertNull(server.answerToSwitchBack(), "a native answer went out");
        }
    }

    /**
     * An account whose plugin is no fast hash is not refused for the first
     * answer's sake: here mysql_clear_password, which is then judged by its
     * own rule - on this unencrypted line, refused as clear text.
     */
    @Test
    void theAccountsOwnPluginIsJudgedOnItsOwn() throws Exception {
        String optedOut = System.clearProperty(MySession.Settings.LEGACY_HASH_PROPERTY);
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)
                .switchTo("mysql_clear_password").start()) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server)).close());
            assertTrue(refused.getMessage().contains("mysql_clear_password"), refused.getMessage());
            assertTrue(!refused.getMessage().contains("allowLegacyHashOverUnverifiedTls"),
                    refused.getMessage());
            server.awaitDone();
            assertEquals(MySession.NO_FAST_HASH, server.firstAnswerPlugin());
            assertNull(server.answerToSwitchBack(), "the password went out in the clear");
        } finally {
            if (optedOut != null) {
                System.setProperty(MySession.Settings.LEGACY_HASH_PROPERTY, optedOut);
            }
        }
    }

    /** Which answers are refused, and to whom. */
    @Test
    void theFastHashesAreRefusedAndTheSaltedOneIsNot() throws Exception {
        String optedOut = System.clearProperty(MySession.Settings.LEGACY_HASH_PROPERTY);
        try {
            MySession.Settings unchecked = new MySession.Settings("127.0.0.1", 3306, "testdb",
                    USER, secret()).withTls(space.seclume.internal.jdbc.TlsMode.REQUIRE);
            for (String plugin : new String[] {"mysql_native_password", "caching_sha2_password",
                "client_ed25519"}) {
                SQLException refused = assertThrows(SQLException.class,
                        () -> MySession.refuseFastHash(unchecked, false, plugin), plugin);
                assertTrue(refused.getMessage().contains("tls=require"), refused.getMessage());
                MySession.refuseFastHash(unchecked, true, plugin);          // a checked server
                MySession.refuseFastHash(unchecked.allowingLegacyHash(), false, plugin);
            }
            MySession.refuseFastHash(unchecked, false, "parsec");
            MySession.refuseFastHash(unchecked, false, "auth_gssapi_client");
        } finally {
            if (optedOut != null) {
                System.setProperty(MySession.Settings.LEGACY_HASH_PROPERTY, optedOut);
            }
        }
    }

    @Test
    void withTheOptOutTheNativeAnswerGoesOut() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD).switchBackToNative()
                .start()) {
            assertThrows(SQLException.class,                 // the stand-in stops after the answer
                    () -> MySession.open(settings(server).allowingLegacyHash()).close());
            server.awaitDone();
            assertEquals("mysql_native_password", server.firstAnswerPlugin());
            assertNotNull(server.answerToSwitchBack(), "the opt-out sent nothing");
        }
    }
}
