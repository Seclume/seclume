package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.secret.CallbackSecretProvider;

/**
 * Whoever is on the path can write into the connection until TLS is up. What stands behind the
 * PRELOGIN answer in the clear is refused before the handshake: it was kept in the read buffer
 * and taken for the server's answer to the login.
 */
@Timeout(60)
class BytesBeforeTlsTest {

    @Test
    void aLoginAnswerInTheClearIsRefusedBeforeTheHandshake() throws Exception {
        for (TlsStack stack : new TlsStack[] {TlsStack.SECLUME, TlsStack.JSSE}) {
            Seen seen = against(stack, routingTo("elsewhere.example", 1433));
            assertTrue(seen.refused.getMessage().contains("in the clear behind its PRELOGIN answer"),
                    stack + ": " + seen.refused.getMessage());
            assertEquals("08001", seen.refused.getSQLState());
            assertEquals(0, seen.afterAnswer, stack + " began the handshake");
        }
    }

    /** The answer goes on for as long as its packets say so: 64 KiB of it are taken, and no more. */
    @Test
    void aPreLoginAnswerThatNeverEndsIsRefused() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Long> sent = CompletableFuture.supplyAsync(() -> {
                long bytes = 0;
                try (Socket socket = listener.accept();
                        DataInputStream in = new DataInputStream(socket.getInputStream())) {
                    readPacket(in);
                    byte[] more = new byte[4096];
                    more[0] = 4;                                        // not the last: status 0
                    more[2] = 16;
                    while (bytes < 64L << 20) {
                        socket.getOutputStream().write(more);
                        bytes += more.length;
                    }
                } catch (IOException gone) {
                    // the client gave up
                }
                return bytes;
            });
            SQLException refused = assertThrows(SQLException.class, () -> TdsSession.open(
                    settings(listener.getLocalPort(), TlsStack.SECLUME)).close());
            assertTrue(refused.getMessage().contains("before the login is done"),
                    refused.getMessage());
            assertTrue(sent.get(30, TimeUnit.SECONDS) < 64L << 20, "all of it was taken");
        }
    }

    /** One byte, not yet a packet, is as much not the server's. */
    @Test
    void aSingleByteIsRefusedToo() throws Exception {
        Seen seen = against(TlsStack.SECLUME, new byte[] {4});
        assertTrue(seen.refused.getMessage().contains("1 bytes in the clear"),
                seen.refused.getMessage());
        assertEquals(0, seen.afterAnswer);
    }

    /** The control: without them the same server gets as far as the ClientHello. */
    @Test
    void anAnswerWithNothingBehindItGoesOnToTls() throws Exception {
        Seen seen = against(TlsStack.SECLUME, new byte[0]);
        assertTrue(seen.afterAnswer > 0, "no ClientHello came: " + seen.refused.getMessage());
    }

    private record Seen(SQLException refused, int afterAnswer) {
    }

    private static Seen against(TlsStack stack, byte[] behind) throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Integer> after = CompletableFuture.supplyAsync(() -> {
                try (Socket socket = listener.accept();
                     DataInputStream in = new DataInputStream(socket.getInputStream())) {
                    readPacket(in);
                    ByteArrayOutputStream answer = new ByteArrayOutputStream();
                    // Version, encryption: on; terminator; the two values.
                    packet(answer, new byte[] {0, 0, 11, 0, 6, 1, 0, 17, 0, 1, (byte) 0xff,
                        16, 0, 0, 0, 0, 0, 1});
                    answer.writeBytes(behind);
                    socket.getOutputStream().write(answer.toByteArray());   // in one segment
                    socket.getOutputStream().flush();
                    return in.read() < 0 ? 0 : 1;
                } catch (IOException gone) {
                    return 0;
                }
            });
            SQLException refused = assertThrows(SQLException.class, () -> TdsSession.open(
                    settings(listener.getLocalPort(), stack)).close());
            return new Seen(refused, after.get(30, TimeUnit.SECONDS));
        }
    }

    /** An ENVCHANGE of type 20 in a TABULAR_RESULT packet: the login goes to another server. */
    private static byte[] routingTo(String host, int port) {
        byte[] name = host.getBytes(StandardCharsets.UTF_16LE);
        ByteArrayOutputStream token = new ByteArrayOutputStream();
        int value = 1 + 2 + 2 + name.length;                    // protocol, port, name
        int length = 1 + 2 + value + 2;                         // type, new value, no old one
        token.write(0xe3);
        shortLe(token, length);
        token.write(20);
        shortLe(token, value);
        token.write(0);
        shortLe(token, port);
        shortLe(token, host.length());
        token.writeBytes(name);
        shortLe(token, 0);
        ByteArrayOutputStream packet = new ByteArrayOutputStream();
        packet(packet, token.toByteArray());
        return packet.toByteArray();
    }

    private static void shortLe(ByteArrayOutputStream out, int value) {
        out.write(value);
        out.write(value >>> 8);
    }

    private static void packet(ByteArrayOutputStream out, byte[] payload) {
        int length = payload.length + 8;
        out.writeBytes(new byte[] {4, 1, (byte) (length >>> 8), (byte) length, 0, 0, 1, 0});
        out.writeBytes(payload);
    }

    private static void readPacket(DataInputStream in) throws IOException {
        in.readUnsignedShort();                                 // type, status
        in.readNBytes(in.readUnsignedShort() - 4);
    }

    private static TdsSession.Settings settings(int port, TlsStack stack) {
        return new TdsSession.Settings("127.0.0.1", port, "master", "app",
                new CallbackSecretProvider(16, target -> {
                    throw new AssertionError("the password was read");
                }), "seclume-test", 5_000, false, HostList.of("127.0.0.1", port),
                ResultLimit.NONE, TdsVersion.TDS_7_4, stack, null, false);
    }
}
