package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.internal.SocketTransport;

/**
 * The in-band notice that a session is to end - what Oracle 23ai sent, in
 * the answer to the next call, to a session whose service was stopped: a
 * CONTROL packet in front of the DATA. The answer is read past it and the
 * session marked as ending; another control packet is still the caller's to
 * refuse, as before.
 */
@Timeout(60)
class InbandNotificationTest {

    /** Recorded from an Oracle 23ai RAC after DBMS_SERVICE.STOP_SERVICE: TNS-12572. */
    private static final byte[] SESSION_SHUTDOWN = HexFormat.of().parseHex(
            "000000160e200000" + "0008" + "00000016" + "0000311c" + "00000000");

    private static void send(SocketChannel server, byte[] bytes) throws IOException {
        ByteBuffer out = ByteBuffer.wrap(bytes);
        while (out.hasRemaining()) {
            server.write(out);
        }
    }

    private static byte[] data(String payload) {
        byte[] bytes = payload.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        int length = NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE + bytes.length;
        ByteBuffer out = ByteBuffer.allocate(length);
        out.putInt(length);
        out.put((byte) NsPacket.TYPE_DATA);
        out.put((byte) 0);
        out.putShort((short) 0);
        out.putShort((short) 0x2000);
        out.put(bytes);
        return out.array();
    }

    private interface Exchange {
        void run(NsChannel channel, SocketChannel server) throws Exception;
    }

    private static void over(Exchange exchange) throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            try (SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                    SocketChannel server = listener.accept()) {
                exchange.run(NsChannel.over(SocketTransport.wrap(client),
                        NsPacket.VERSION_DESIRED), server);
            }
        }
    }

    @Test
    void theAnswerIsReadPastTheNoticeAndTheSessionIsEnding() throws Exception {
        over((channel, server) -> {
            send(server, SESSION_SHUTDOWN);
            send(server, data("rows"));
            assertFalse(channel.sessionEnding());
            assertEquals(NsPacket.TYPE_DATA, channel.nextPacket());
            assertTrue(channel.sessionEnding());
            assertEquals('r', channel.packet().getByte());
        });
    }

    /** The notice ends with the error number at the least; a shorter packet is none. */
    @Test
    void theNoticeMayEndWithItsErrorAndNoSooner() throws Exception {
        byte[] exact = java.util.Arrays.copyOf(SESSION_SHUTDOWN, SESSION_SHUTDOWN.length - 4);
        exact[3] = (byte) exact.length;
        over((channel, server) -> {
            send(server, exact);
            send(server, data("rows"));
            assertEquals(NsPacket.TYPE_DATA, channel.nextPacket());
            assertTrue(channel.sessionEnding());
        });
        byte[] cut = java.util.Arrays.copyOf(SESSION_SHUTDOWN, SESSION_SHUTDOWN.length - 5);
        cut[3] = (byte) cut.length;
        over((channel, server) -> {
            send(server, cut);
            assertEquals(NsPacket.TYPE_CONTROL, channel.nextPacket());
            assertFalse(channel.sessionEnding());
        });
    }

    @Test
    void anotherControlPacketIsStillTheCallersToRefuse() throws Exception {
        byte[] other = SESSION_SHUTDOWN.clone();
        other[17] = 0x1e;                                 // TNS-12574, not a notice of the end
        over((channel, server) -> {
            send(server, other);
            assertEquals(NsPacket.TYPE_CONTROL, channel.nextPacket());
            assertFalse(channel.sessionEnding());
        });
        byte[] reset = SESSION_SHUTDOWN.clone();
        reset[9] = 9;                                     // another command
        over((channel, server) -> {
            send(server, reset);
            assertEquals(NsPacket.TYPE_CONTROL, channel.nextPacket());
            assertFalse(channel.sessionEnding());
        });
    }
}
