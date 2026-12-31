package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.sql.SQLInvalidAuthorizationSpecException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.internal.TrustChoice;
import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.inventory.CryptoInventory;
import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.SecretProvider;

/**
 * PostgreSQL's {@code password} method - and {@code ldap}, {@code pam},
 * {@code radius}, which ask the same way - wants the password itself. It goes
 * only to a server whose certificate was checked: over TLS that checked
 * nothing, a server in the middle that terminated it asked and was answered.
 */
@Timeout(120)
class CleartextPasswordTest {

    private static final String PASSWORD = "hunter2-hunter2";

    @TempDir
    static Path directory;
    private static SSLContext serverContext;
    private static String serverPin;

    @BeforeAll
    static void aSelfMadeCertificate() throws Exception {
        Path store = directory.resolve("server.p12");
        Process keytool = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=fake-postgres", "-ext", "san=ip:127.0.0.1", "-validity", "2",
                "-storetype", "PKCS12", "-keystore", store.toString(),
                "-storepass", "fake-postgres", "-keypass", "fake-postgres")
                .redirectErrorStream(true).start();
        keytool.getInputStream().readAllBytes();
        assertTrue(keytool.waitFor(60, TimeUnit.SECONDS) && keytool.exitValue() == 0,
                "keytool failed");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, "fake-postgres".toCharArray());
        }
        serverPin = TrustChoice.pinOf((X509Certificate) keys.getCertificate("server"));
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(keys, "fake-postgres".toCharArray());
        serverContext = SSLContext.getInstance("TLSv1.3");
        serverContext.init(factory.getKeyManagers(), null, null);
    }

    /**
     * A PostgreSQL that says yes to the SSLRequest with its own certificate,
     * reads the startup message inside TLS, asks for the password itself and
     * returns what comes back - the PasswordMessage's body, or null for nothing.
     */
    private static CompletableFuture<byte[]> serve(ServerSocket listener) {
        return serve(listener, false);
    }

    /** The same; with {@code echo}, its refusal repeats the password it was given. */
    private static CompletableFuture<byte[]> serve(ServerSocket listener, boolean echo) {
        return serve(listener, echo, 0);
    }

    /** The same; the verdict comes {@code checkingMillis} after the password. */
    private static CompletableFuture<byte[]> serve(ServerSocket listener, boolean echo,
                                                   long checkingMillis) {
        return CompletableFuture.supplyAsync(() -> {
            try (Socket plain = listener.accept()) {
                plain.setSoTimeout(30_000);
                InputStream request = plain.getInputStream();
                request.readNBytes(readInt(request) - 4);           // SSLRequest
                plain.getOutputStream().write('S');
                plain.getOutputStream().flush();
                SSLSocket tls = (SSLSocket) serverContext.getSocketFactory()
                        .createSocket(plain, "127.0.0.1", plain.getPort(), true);
                tls.setUseClientMode(false);
                tls.startHandshake();
                InputStream in = tls.getInputStream();
                OutputStream out = tls.getOutputStream();
                in.readNBytes(readInt(in) - 4);                      // startup message
                out.write('R');
                writeInt(out, 8);
                writeInt(out, 3);                                    // the password itself
                out.flush();
                int tag;
                try {
                    tag = in.read();
                } catch (IOException closed) {
                    return null;
                }
                if (tag != 'p') {
                    return null;
                }
                byte[] body = in.readNBytes(readInt(in) - 4);
                Thread.sleep(checkingMillis);                        // checked elsewhere
                byte[] error = (echo
                        ? "SFATAL\0C28P01\0Mpassword authentication failed for \""
                                + new String(body, 0, body.length - 1, StandardCharsets.US_ASCII)
                                + "\"\0\0"
                        : "SFATAL\0C28P01\0Mno\0\0").getBytes(StandardCharsets.US_ASCII);
                out.write('E');
                writeInt(out, 4 + error.length);
                out.write(error);
                out.flush();
                return body;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    /**
     * The same server, letting the client in without a password - trust - and
     * then holding the session open until the client goes.
     */
    private static CompletableFuture<Void> serveTrusted(ServerSocket listener) {
        return CompletableFuture.runAsync(() -> {
            try (Socket plain = listener.accept()) {
                SSLSocket tls = encrypted(plain);
                letIn(tls);
                while (tls.getInputStream().read() >= 0) {
                    // until the client goes
                }
            } catch (IOException e) {
                // the client went
            }
        });
    }

    /** Says yes to the SSLRequest, with the server's own certificate. */
    private static SSLSocket encrypted(Socket plain) throws IOException {
        plain.setSoTimeout(30_000);
        InputStream request = plain.getInputStream();
        request.readNBytes(readInt(request) - 4);                    // SSLRequest
        plain.getOutputStream().write('S');
        plain.getOutputStream().flush();
        SSLSocket tls = (SSLSocket) serverContext.getSocketFactory()
                .createSocket(plain, "127.0.0.1", plain.getPort(), true);
        tls.setUseClientMode(false);
        tls.startHandshake();
        return tls;
    }

    /** Takes the startup message and asks for nothing: process 7, key 9. */
    private static void letIn(SSLSocket tls) throws IOException {
        InputStream in = tls.getInputStream();
        OutputStream out = tls.getOutputStream();
        in.readNBytes(readInt(in) - 4);                              // startup message
        out.write('R');
        writeInt(out, 8);
        writeInt(out, 0);                                            // AuthenticationOk
        for (String[] parameter : new String[][] {{"server_version", "18.0"},
            {"client_encoding", "UTF8"}, {"integer_datetimes", "on"},
            {"DateStyle", "ISO, MDY"}, {"TimeZone", "UTC"}}) {
            byte[] body = (parameter[0] + "\0" + parameter[1] + "\0")
                    .getBytes(StandardCharsets.US_ASCII);
            out.write('S');
            writeInt(out, 4 + body.length);
            out.write(body);
        }
        out.write('K');
        writeInt(out, 12);
        writeInt(out, 7);
        writeInt(out, 9);
        out.write('Z');
        writeInt(out, 5);
        out.write('I');
        out.flush();
    }

    /**
     * serverAuthenticated() through a real session: false where TLS checked
     * nothing (tls=require), true where the server's key was checked (a pin).
     */
    @Test
    void theSessionSaysWhetherTheServerWasAuthenticated() throws Exception {
        try (ServerSocket listener = listener()) {
            CompletableFuture<Void> served = serveTrusted(listener);
            try (PgSession session = PgSession.open(settings(listener.getLocalPort(),
                    TlsMode.REQUIRE))) {
                assertEquals(Boolean.FALSE, session.serverAuthenticated(), "tls=require checked nothing");
            }
            served.get(30, TimeUnit.SECONDS);
        }
        try (ServerSocket listener = listener()) {
            CompletableFuture<Void> served = serveTrusted(listener);
            TrustChoice.Choice pin = TrustChoice.of("jdbc:x://h/db?tlsPin=" + serverPin, null);
            String peer = "127.0.0.1:" + listener.getLocalPort();
            long before = clearLogins(peer);
            try (PgSession session = TrustChoice.using(pin,
                    () -> PgSession.open(settings(listener.getLocalPort(), TlsMode.VERIFY_FULL)))) {
                assertEquals(Boolean.TRUE, session.serverAuthenticated(), "the pinned key was checked");
                assertEquals(before, clearLogins(peer), "the encrypted login was also recorded in the clear");
            }
            served.get(30, TimeUnit.SECONDS);
        }
    }

    /**
     * A cancellation opens a second connection, from a thread that knows nothing of this
     * session's CA or pin. It checks the server as the session did: against the JVM's trust
     * store the server was refused, and nothing was cancelled.
     */
    @Test
    void theCancellationTrustsWhomTheSessionTrusts() throws Exception {
        try (ServerSocket listener = listener()) {
            CompletableFuture<byte[]> cancelled = CompletableFuture.supplyAsync(() -> {
                try (Socket session = listener.accept()) {
                    SSLSocket tls = encrypted(session);
                    letIn(tls);
                    readInt(skipped(tls.getInputStream(), 1));       // the statement
                    byte[] request;
                    try (Socket aside = listener.accept()) {
                        InputStream in = encrypted(aside).getInputStream();
                        request = in.readNBytes(readInt(in) - 4);
                    }
                    byte[] error = "SERROR\0C57014\0Mcanceled\0\0".getBytes(StandardCharsets.US_ASCII);
                    OutputStream out = tls.getOutputStream();
                    out.write('E');
                    writeInt(out, 4 + error.length);
                    out.write(error);
                    out.write('Z');
                    writeInt(out, 5);
                    out.write('I');
                    out.flush();
                    return request;
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            TrustChoice.Choice pin = TrustChoice.of("jdbc:x://h/db?tlsPin=" + serverPin, null);
            try (PgSession session = TrustChoice.using(pin,
                    () -> PgSession.open(settings(listener.getLocalPort(), TlsMode.VERIFY_FULL)))) {
                CompletableFuture<SQLException> statement = CompletableFuture.supplyAsync(() ->
                        assertThrows(SQLException.class, () -> session.execute("select pg_sleep(30)")),
                        task -> Thread.ofPlatform().daemon().start(task));
                Thread.sleep(300);                                   // it is on its way
                session.cancel();
                assertEquals("57014", statement.get(30, TimeUnit.SECONDS).getSQLState());
            }
            byte[] request = cancelled.get(30, TimeUnit.SECONDS);
            assertArrayEquals(new byte[] {4, (byte) 210, 22, 46, 0, 0, 0, 7, 0, 0, 0, 9}, request);
        }
    }

    private static InputStream skipped(InputStream in, int count) throws IOException {
        in.readNBytes(count);
        return in;
    }

    private static int readInt(InputStream in) throws IOException {
        byte[] four = in.readNBytes(4);
        if (four.length < 4) {
            throw new IOException("the client hung up");
        }
        return (four[0] & 0xff) << 24 | (four[1] & 0xff) << 16 | (four[2] & 0xff) << 8
                | (four[3] & 0xff);
    }

    private static void writeInt(OutputStream out, int value) throws IOException {
        out.write(value >>> 24);
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }

    private static SecretProvider password() {
        return new CallbackSecretProvider(64, target -> {
            byte[] bytes = PASSWORD.getBytes(StandardCharsets.US_ASCII);
            MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
            return bytes.length;
        });
    }

    private static long clearLogins(String peer) {
        return CryptoInventory.snapshot().stream()
                .filter(asset -> peer.equals(asset.facts().get("peer")))
                .filter(asset -> "postgresql".equals(asset.facts().get("protocol")))
                .filter(asset -> "false".equals(asset.facts().get("encrypted")))
                .mapToLong(CryptoInventory.Asset::uses).sum();
    }

    private static PgSession.Settings settings(int port, TlsMode tls) {
        return settings(port, tls, 10_000);
    }

    private static PgSession.Settings settings(int port, TlsMode tls, int connectTimeoutMillis) {
        return new PgSession.Settings("127.0.0.1", port, "app", "app", password(),
                "seclume-test", connectTimeoutMillis, HostList.of("127.0.0.1", port),
                ResultLimit.NONE, tls, TlsStack.SECLUME);
    }

    private static ServerSocket listener() throws IOException {
        return new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
    }

    @Test
    void notOverTlsThatCheckedNothing() throws Exception {
        for (TlsMode mode : new TlsMode[] {TlsMode.PREFER, TlsMode.REQUIRE}) {
            try (ServerSocket listener = listener()) {
                CompletableFuture<byte[]> received = serve(listener);
                SQLInvalidAuthorizationSpecException refused = assertThrows(
                        SQLInvalidAuthorizationSpecException.class,
                        () -> PgSession.open(settings(listener.getLocalPort(), mode)).close());
                assertEquals("28000", refused.getSQLState());
                assertTrue(refused.getMessage().contains("password authentication"),
                        refused.getMessage());
                assertTrue(refused.getMessage().contains("does not check it"),
                        refused.getMessage());
                assertNull(received.get(30, TimeUnit.SECONDS), "the password went out");
            }
        }
    }

    /**
     * A server - or one in the middle that was given the password - repeats it
     * in its refusal: "password authentication failed for "hunter2"". The
     * driver made a String of that message, the exception carried it, and
     * every log of the exception. It is masked before it is text.
     */
    @Test
    void anEchoedPasswordNeverBecomesText() throws Exception {
        try (ServerSocket listener = listener()) {
            CompletableFuture<byte[]> received = serve(listener, true);
            TrustChoice.Choice pin = TrustChoice.of("jdbc:x://h/db?tlsPin=" + serverPin, null);
            SQLException failed = assertThrows(SQLException.class, () -> TrustChoice.using(pin,
                    () -> PgSession.open(settings(listener.getLocalPort(), TlsMode.REQUIRE)))
                    .close());
            received.get(30, TimeUnit.SECONDS);
            java.io.StringWriter all = new java.io.StringWriter();
            failed.printStackTrace(new java.io.PrintWriter(all));
            assertTrue(!all.toString().contains(PASSWORD) && !all.toString().contains("hunter2"),
                    "the echoed password is in the exception: " + failed.getMessage());
            assertEquals("28P01", failed.getSQLState());
        }
    }

    @Test
    void toThePinnedKey() throws Exception {
        try (ServerSocket listener = listener()) {
            CompletableFuture<byte[]> received = serve(listener);
            TrustChoice.Choice pin = TrustChoice.of("jdbc:x://h/db?tlsPin=" + serverPin, null);
            SQLException failed = assertThrows(SQLException.class, () -> TrustChoice.using(pin,
                    () -> PgSession.open(settings(listener.getLocalPort(), TlsMode.REQUIRE)))
                    .close());
            assertEquals("28P01", failed.getSQLState(), failed.getMessage());
            assertArrayEquals((PASSWORD + "\0").getBytes(StandardCharsets.US_ASCII),
                    received.get(30, TimeUnit.SECONDS));
        }
    }

    /**
     * A server that checks the password elsewhere - LDAP, PAM, RDS IAM - and
     * takes longer than the connect timeout, well within the login's budget
     * of three times it. The wait for its verdict was bounded like any
     * silence, and the login reported a timeout where the server would have
     * answered: a cold RDS IAM login, 06.12.2026.
     */
    @Test
    void aSlowVerdictIsWaitedForWithinTheLoginsBudget() throws Exception {
        try (ServerSocket listener = listener()) {
            CompletableFuture<byte[]> received = serve(listener, false, 1_600);
            TrustChoice.Choice pin = TrustChoice.of("jdbc:x://h/db?tlsPin=" + serverPin, null);
            SQLException failed = assertThrows(SQLException.class, () -> TrustChoice.using(pin,
                    () -> PgSession.open(settings(listener.getLocalPort(), TlsMode.REQUIRE,
                            1_000))).close());
            assertEquals("28P01", failed.getSQLState(), failed.getMessage());
            received.get(30, TimeUnit.SECONDS);
        }
    }
}
