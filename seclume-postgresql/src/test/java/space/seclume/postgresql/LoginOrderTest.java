package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.secret.CallbackSecretProvider;

/**
 * The steps of a login come once and in their order, and nothing of a session comes before the
 * server has let anybody in. libpq refuses the same: ahead of the login it takes an
 * authentication request, an error and NegotiateProtocolVersion.
 */
@Timeout(60)
class LoginOrderTest {

    private static final int CLEARTEXT = 3;
    private static final int MD5 = 5;
    private static final int SASL = 10;
    private static final int SASL_CONTINUE = 11;
    private static final int SASL_FINAL = 12;

    @Test
    void nothingOfASessionComesBeforeTheLogin() throws Exception {
        byte[][] early = {
            message('S', text("application_name", "x")),                        // ParameterStatus
            message('K', new byte[8]),                                          // BackendKeyData
            message('A', join(new byte[4], text("channel", "payload"))),        // a notification
            message('T', new byte[2]),                                          // no login's at all
        };
        for (byte[] message : early) {
            SQLException refused = against(message);
            assertEquals("08P01", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("before AuthenticationOk"), refused.getMessage());
        }
    }

    /** A notice says something and changes nothing; the login goes on behind it. */
    @Test
    void aNoticeIsNoReasonToStop() throws Exception {
        SQLException refused = against(join(message('N', text("SNOTICE", "Mhello", "")),
                message('v', new byte[8]), request(CLEARTEXT, new byte[0])));
        assertEquals("28000", refused.getSQLState(), refused.getMessage());
        assertTrue(refused.getMessage().contains("password authentication"), refused.getMessage());
    }

    @Test
    void aServerAsksForOneLogin() throws Exception {
        for (byte[] second : new byte[][] {request(MD5, new byte[] {5, 6, 7, 8}),
                request(CLEARTEXT, new byte[0]), request(SASL, text("SCRAM-SHA-256", ""))}) {
            SQLException refused = against(join(request(MD5, new byte[] {1, 2, 3, 4}), second));
            assertEquals("08P01", refused.getSQLState(), refused.getMessage());
            assertTrue(refused.getMessage().contains("asked for a login twice"), refused.getMessage());
        }
    }

    /** It ended in a NullPointerException: there was no signature to compare the message with. */
    @Test
    void scramsLastMessageDoesNotComeFirst() throws Exception {
        SQLException refused = against(join(request(SASL, text("SCRAM-SHA-256", "")),
                request(SASL_FINAL, "v=AAAA".getBytes(StandardCharsets.US_ASCII))));
        assertEquals("08P01", refused.getSQLState(), refused.getMessage());
        assertTrue(refused.getMessage().contains("before its challenge"), refused.getMessage());
    }

    @Test
    void scramsChallengeNeedsABeginning() throws Exception {
        for (int step : new int[] {SASL_CONTINUE, SASL_FINAL}) {
            SQLException refused = against(request(step, new byte[] {'r'}));
            assertEquals("08P01", refused.getSQLState(), refused.getMessage());
        }
    }

    /** What the client says to a server that answers the startup message with {@code script}. */
    private static SQLException against(byte[] script) throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> served = CompletableFuture.runAsync(() -> {
                try (Socket socket = listener.accept();
                     DataInputStream in = new DataInputStream(socket.getInputStream())) {
                    in.readNBytes(in.readInt() - 4);                 // the startup message
                    socket.getOutputStream().write(script);
                    socket.getOutputStream().flush();
                    in.readAllBytes();                               // until the client goes
                } catch (IOException gone) {
                    // the client hung up - what it should do
                }
            });
            SQLException refused = assertThrows(SQLException.class,
                    () -> PgSession.open(settings(listener.getLocalPort())).close());
            served.get(10, TimeUnit.SECONDS);
            return refused;
        }
    }

    private static byte[] request(int code, byte[] body) {
        return message('R', join(ByteBuffer.allocate(4).putInt(code).array(), body));
    }

    private static byte[] message(char tag, byte[] body) {
        return ByteBuffer.allocate(5 + body.length).put((byte) tag).putInt(4 + body.length).put(body)
                .array();
    }

    private static byte[] text(String... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String value : values) {
            out.writeBytes(value.getBytes(StandardCharsets.UTF_8));
            out.write(0);
        }
        return out.toByteArray();
    }

    private static byte[] join(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static PgSession.Settings settings(int port) {
        return new PgSession.Settings("127.0.0.1", port, "app", "app",
                new CallbackSecretProvider(64, target -> {
                    byte[] bytes = "hunter2-hunter2".getBytes(StandardCharsets.US_ASCII); // seclume-allow: a test password
                    MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
                    return bytes.length;
                }),
                "seclume-test", 5_000, HostList.of("127.0.0.1", port), ResultLimit.NONE,
                TlsMode.OFF, TlsStack.AUTO, null, false, RequireAuth.ANY,
                true);                                               // md5 without TLS, to get past it
    }
}
