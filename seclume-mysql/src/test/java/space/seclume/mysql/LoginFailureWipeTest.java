package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;

import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.NoSecretProvider;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * A refused MySQL login leaves no password behind either.
 *
 * <p>The same question as {@code ConnectFailureWipeTest} in the PostgreSQL
 * module, asked of the second handshake. It is worth asking twice: the two
 * logins share nothing but {@link SecretScope}. PostgreSQL reads the password
 * once and may use it in several rounds of SASL; MySQL hashes it into the very
 * first packet it sends and finds out afterwards whether the server agreed. A
 * missing wipe in one says nothing about the other.
 *
 * <p>The fake server checks the hash before it refuses, so a driver that sent
 * nonsense could not pass this by being told "access denied" for the wrong
 * reason.
 */
class LoginFailureWipeTest {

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
        return settings(server, secret());
    }

    private static MySession.Settings settings(FakeMySqlServer server, SecretProvider secret) {
        // The stand-in logs in with mysql_native_password, without TLS.
        return new MySession.Settings("127.0.0.1", server.port(), "testdb", USER, secret).withTls(space.seclume.internal.jdbc.TlsMode.PREFER)
                .allowingLegacyHash();
    }

    @Test
    void aRefusedLoginWipesThePassword() throws Exception {
        long open = SecretScope.open();
        long read = SecretScope.allocations();

        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.rejectLogin().start();

            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server)).close());
            assertTrue(refused.getMessage().contains("Access denied"), refused.getMessage());
            server.awaitDone();
            server.rethrowFailure();
        }

        assertTrue(SecretScope.allocations() > read,
                "the login never read the secret - then this test proves nothing");
        assertEquals(open, SecretScope.open());
    }

    /**
     * MariaDB's switch to Kerberos, with no ticket to answer it - or, on a
     * machine without the GSSAPI library, no Kerberos at all: a refusal that
     * says so, as a login failure, and nothing left open.
     */
    @Test
    void aSwitchToKerberosWithoutATicketIsRefusedAsALoginFailure() throws Exception {
        long open = SecretScope.open();
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.switchToKerberos("mariadb/127.0.0.1@TEST.REALM").start();
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server, NoSecretProvider.INSTANCE)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("Kerberos"), refused.getMessage());
            assertFalse(refused.getMessage().contains("has a password"), refused.getMessage());
            server.awaitDone();
        }
        assertEquals(open, SecretScope.open());
    }

    /** The ticket would be for another host's service: the server could pass it on to that one. */
    @Test
    void aServerDoesNotNameAnotherHostsService() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.switchToKerberos("HTTP/intranet.example@TEST.REALM").start();
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server, NoSecretProvider.INSTANCE)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("HTTP/intranet.example"), refused.getMessage());
            server.awaitDone();
            assertFalse(server.kerberosAnswered(), "a ticket went out");
        }
    }

    /**
     * The same switch where a password is configured: the server names the service the ticket
     * would be for, and a connection that was to log in with a password fetches none.
     */
    @Test
    void aServerDoesNotTurnAPasswordLoginIntoKerberos() throws Exception {
        long open = SecretScope.open();
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.switchToKerberos().start();
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("this connection has a password"),
                    refused.getMessage());
            server.awaitDone();
            assertFalse(server.kerberosAnswered(), "something was sent after the switch");
        }
        assertEquals(open, SecretScope.open());
    }

    /** "The password itself" is caching_sha2_password's question: asked of another plugin it is none. */
    @Test
    void anotherPluginsLoginIsNotAskedForThePasswordItself() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer(USER, PASSWORD)) {
            server.offerPublicKeyUnasked(new byte[] {0x04}).start();     // "full authentication"
            SQLException refused = assertThrows(SQLException.class,
                    () -> MySession.open(settings(server)).close());
            assertEquals("28000", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("did not ask for"), refused.getMessage());
            server.awaitDone();
            assertEquals(null, server.answerToUnaskedKey(), "something was sent after it");
        }
    }

    /** A greeting comes in the clear and from anybody: announced as 2 MiB it is not waited for. */
    @Test
    void aGreetingOfTwoMebibytesIsRefusedFromItsHeader() throws Exception {
        try (java.net.ServerSocket listener = new java.net.ServerSocket(0, 1,
                java.net.InetAddress.getLoopbackAddress())) {
            Thread.ofPlatform().daemon().start(() -> {
                try (java.net.Socket socket = listener.accept()) {
                    socket.getOutputStream().write(new byte[] {0, 0, 0x20, 0});
                    socket.getInputStream().read();
                } catch (java.io.IOException gone) {
                    // the client gave up
                }
            });
            long begun = System.nanoTime();
            SQLException refused = assertThrows(SQLException.class, () -> MySession.open(
                    new MySession.Settings("127.0.0.1", listener.getLocalPort(), "testdb", USER,
                            secret())).close());
            assertTrue(System.nanoTime() - begun < 5_000_000_000L, "it was waited for");
            assertTrue(String.valueOf(refused.getCause()).contains("before the login is done"),
                    refused + " / " + refused.getCause());
        }
    }

    /**
     * A server that cannot be reached is never worth a secret.
     *
     * <p>The stronger statement of the two, and the cheaper one: the login
     * failed before there was anyone to log in to, so the secret source must
     * not have been touched at all. It matters beyond tidiness because of
     * failover - a host list of four dead servers must not mean four reads
     * from a Vault, four smartcard prompts or four audit entries.
     */
    @Test
    void anUnreachableServerNeverAsksForTheSecret() throws Exception {
        int port;
        try (java.net.ServerSocket probe = new java.net.ServerSocket(
                0, 1, java.net.InetAddress.getLoopbackAddress())) {
            port = probe.getLocalPort();
        }
        // The socket is closed again, so nothing is listening on that port.

        long open = SecretScope.open();
        long read = SecretScope.allocations();

        assertThrows(SQLException.class, () -> MySession.open(
                new MySession.Settings("127.0.0.1", port, "testdb", USER, secret()).withTls(space.seclume.internal.jdbc.TlsMode.PREFER)).close());

        assertEquals(read, SecretScope.allocations(),
                "the secret was read although no connection was ever made");
        assertEquals(open, SecretScope.open());
    }
}
