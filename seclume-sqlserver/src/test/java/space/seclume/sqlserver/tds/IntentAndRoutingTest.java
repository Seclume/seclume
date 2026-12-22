package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import space.seclume.tck.StaticSecretProvider;
import space.seclume.tck.fuzz.HostileTransport;

/**
 * mssql-jdbc's {@code applicationIntent=ReadOnly} and
 * {@code multiSubnetFailover}, and the login routing an availability group's
 * listener answers a read-only login with.
 */
class IntentAndRoutingTest {

    private static TdsSession.Settings settings() {
        return new TdsSession.Settings("listener.example", 1433, "master", "alice",
                new StaticSecretProvider("not-a-real-password"));
    }

    /** fReadOnlyIntent, TypeFlags bit 5, at byte 26 of LOGIN7. */
    @Test
    void aReadOnlyLoginSaysSoInItsTypeFlags() throws Exception {
        assertEquals(Login7.READ_ONLY_INTENT, capture(true)[26] & 0xff);
        assertEquals(0, capture(false)[26] & 0xff);
    }

    /** Always Encrypted is asked for in the feature list when it is on, and only then. */
    @Test
    void alwaysEncryptedIsAskedForOnlyWhenOn() throws Exception {
        // the feature, its one byte of data, the version - and the end of the list
        String asked = "04" + "01000000" + "01" + "ff";
        assertTrue(java.util.HexFormat.of().formatHex(capture(false, true)).contains(asked));
        assertTrue(!java.util.HexFormat.of().formatHex(capture(false, false)).contains(asked));
    }

    @Test
    void aRoutingEnvChangeNamesTheServer() throws Exception {
        LoginResponse response = answer(routing(0, 14330, "replica-2.example"));
        assertEquals(new LoginResponse.Routing("replica-2.example", 14330), response.routing());
        assertNull(answer(new byte[0]).routing());
    }

    /** Not TCP, or a server name longer than its value: refused, not guessed at. */
    @Test
    void aRoutingThatDoesNotFitIsRefused() {
        assertThrows(RuntimeException.class, () -> answer(routing(1, 14330, "replica")));
        byte[] cut = routing(0, 14330, "replica");
        cut[9] = 8;                                 // AlternateServer longer than the value
        assertThrows(RuntimeException.class, () -> answer(cut));
        byte[] past = routing(0, 14330, "replica");
        past[4] += 10;                              // the value longer than its token
        assertThrows(RuntimeException.class, () -> answer(past));
        byte[] exact = java.util.Arrays.copyOf(cut, cut.length - 2);
        exact[1] -= 2;                              // no old value: the value ends the token
        exact[9] = 7;
        assertDoesNotThrow(() -> assertEquals("replica", answer(exact).routing().host()));
    }

    /** Followed once, with every setting but the server; a second routing is refused. */
    @Test
    void aRoutingIsFollowedOnceAndNoFurther() throws SQLException {
        List<String> dialled = new ArrayList<>();
        TdsSession.Settings original = settings().withIntent(
                new TdsSession.Settings.Intent(true, false));
        SQLException refused = assertThrows(SQLException.class,
                () -> TdsSession.followingRouting(original, at -> {
                    dialled.add(at.host() + ":" + at.port() + " readOnly=" + at.intent().readOnly());
                    throw new TdsSession.Routed(new LoginResponse.Routing(
                            "replica-" + dialled.size() + ".example", 14330 + dialled.size()));
                }));
        assertEquals(List.of("listener.example:1433 readOnly=true",
                "replica-1.example:14331 readOnly=true"), dialled);
        assertEquals("08001", refused.getSQLState());
        assertTrue(refused.getMessage().contains("followed once"), refused.getMessage());
    }

    /** Only the address that answers is taken; the host name stays for TLS. */
    @Test
    void everyAddressIsDialledAndTheOneThatAnswersIsTaken() throws Exception {
        InetAddress[] all = InetAddress.getAllByName("localhost");
        Assumptions.assumeTrue(all.length > 1, "localhost has one address here");
        InetAddress live = all[all.length - 1];
        try (ServerSocket server = new ServerSocket(0, 1, live)) {
            CompletableFuture<Void> accepted = CompletableFuture.runAsync(() -> {
                try (Socket socket = server.accept()) {
                    socket.getInputStream().read();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (TdsChannel channel = MultiSubnet.connect("localhost", server.getLocalPort(),
                    5000)) {
                assertTrue(channel.isOpen(), "the one that won is the one that stays");
            }
            accepted.join();
        }
    }

    @Test
    void noAddressAnsweringIsOneFailure() throws Exception {
        InetAddress[] all = InetAddress.getAllByName("localhost");
        Assumptions.assumeTrue(all.length > 1, "localhost has one address here");
        int port;
        try (ServerSocket closed = new ServerSocket(0)) {
            port = closed.getLocalPort();
        }
        int free = port;
        IOException none = assertThrows(IOException.class,
                () -> MultiSubnet.connect("localhost", free, 2000).close());
        assertTrue(none.getMessage().startsWith("none of the " + all.length), none.getMessage());
        assertEquals(all.length, none.getSuppressed().length);
    }

    // ---- helpers ---------------------------------------------------------------

    private static byte[] capture(boolean readOnly) throws Exception {
        return capture(readOnly, false);
    }

    private static byte[] capture(boolean readOnly, boolean encryption) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<byte[]> received = CompletableFuture.supplyAsync(() -> {
                try (Socket s = server.accept(); InputStream in = s.getInputStream()) {
                    byte[] header = in.readNBytes(8);
                    int length = ((header[2] & 0xff) << 8) | (header[3] & 0xff);
                    return in.readNBytes(length - 8);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            try (TdsChannel channel = TdsChannel.connect("127.0.0.1", server.getLocalPort(),
                    5000)) {
                Login7.send(channel, new Login7.Settings("db.example", "master", "alice",
                        new StaticSecretProvider("not-a-real-password"), "seclume", "seclume", null, readOnly,
                        encryption), null, null);
            }
            return received.get();
        }
    }

    /** ENVCHANGE type 20, as MS-TDS 2.2.7.9 lays it out. */
    private static byte[] routing(int protocol, int port, String server) {
        byte[] name = server.getBytes(StandardCharsets.UTF_16LE);
        int value = 1 + 2 + 2 + name.length;
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(20);
        body.write(value & 0xff);
        body.write(value >> 8);
        body.write(protocol);
        body.write(port & 0xff);
        body.write(port >> 8);
        body.write(server.length() & 0xff);
        body.write(server.length() >> 8);
        body.writeBytes(name);
        body.write(0);                               // old value: none
        body.write(0);
        ByteArrayOutputStream token = new ByteArrayOutputStream();
        token.write(Tds.TOKEN_ENVCHANGE);
        token.write(body.size() & 0xff);
        token.write(body.size() >> 8);
        token.writeBytes(body.toByteArray());
        return token.toByteArray();
    }

    private static LoginResponse answer(byte[] tokens) throws IOException {
        ByteArrayOutputStream packet = new ByteArrayOutputStream();
        int length = 8 + tokens.length;
        packet.write(Tds.TYPE_TABULAR_RESULT);
        packet.write(1);                             // end of message
        packet.write(length >> 8);
        packet.write(length & 0xff);
        packet.writeBytes(new byte[4]);
        packet.writeBytes(tokens);
        LoginResponse response = new LoginResponse();
        try (TdsChannel channel = TdsChannel.over(HostileTransport.of(packet.toByteArray()))) {
            response.read(channel);
        }
        return response;
    }
}
