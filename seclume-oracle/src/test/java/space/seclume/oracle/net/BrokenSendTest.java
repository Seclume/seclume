package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;
import space.seclume.oracle.OracleSession;

/**
 * A send the transport breaks off. The message stayed in the send buffer, so
 * the channel said "a call in flight" for as long as it lived: a session
 * broken this way refused every hand-over as busy - transient, so asked again
 * and again - instead of saying it was closed (seclume review loop,
 * 06.12.2026, a load run against AWS).
 */
class BrokenSendTest {

    /** Takes a few bytes, then breaks - a connection lost in the middle of a write. */
    private static final class Breaking implements Transport {
        private boolean open = true;
        private int taken;

        @Override
        public int read(ByteBuffer into) throws IOException {
            throw new IOException("nothing to read");
        }

        @Override
        public int write(ByteBuffer from) throws IOException {
            if (taken >= 5) {
                throw new IOException("Connection or outbound has closed");
            }
            from.get();
            taken++;
            return 1;
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }

    @Test
    void aSendBrokenOffLeavesNothingInFlight() {
        NsChannel channel = NsChannel.over(new Breaking(), NsPacket.VERSION_DESIRED);
        space.seclume.internal.WireBuffer out = channel.beginData();
        for (int i = 0; i < 10; i++) {
            out.putByte((byte) i);
        }
        assertThrows(IOException.class, channel::sendData);
        assertTrue(channel.isIdle(), "the broken-off message is still taken for a call in flight");
        // And wiped, not only forgotten: a call's bind values were in it.
        for (int i = 0; i < NsPacket.HEADER_SIZE + NsPacket.DATA_FLAGS_SIZE + 10; i++) {
            assertEquals(0, out.segment().get(java.lang.foreign.ValueLayout.JAVA_BYTE, i),
                    "byte " + i + " of the unsent message is still there");
        }
    }

    /** Keeps what is written: the packets a channel sends. */
    private static final class Recording implements Transport {
        final java.io.ByteArrayOutputStream sent = new java.io.ByteArrayOutputStream();

        @Override
        public int read(ByteBuffer into) throws IOException {
            throw new IOException("nothing to read");
        }

        @Override
        public int write(ByteBuffer from) {
            int n = from.remaining();
            while (from.hasRemaining()) {
                sent.write(from.get());
            }
            return n;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    /** A message larger than the packet size goes out in packets no larger than it. */
    @Test
    void aLargeMessageGoesInPacketsOfThePacketSize() throws IOException {
        Recording wire = new Recording();
        NsChannel channel = NsChannel.over(wire, NsPacket.VERSION_DESIRED);
        space.seclume.internal.WireBuffer out = channel.beginData();
        int body = channel.negotiatedSdu() + 1000;
        for (int i = 0; i < body; i++) {
            out.putByte((byte) 1);
        }
        channel.sendData();
        byte[] all = wire.sent.toByteArray();
        boolean large = NsPacket.hasLargeLength(NsPacket.VERSION_DESIRED);
        int packets = 0;
        for (int at = 0; at < all.length; packets++) {
            int length = large
                    ? (all[at] & 0xff) << 24 | (all[at + 1] & 0xff) << 16
                            | (all[at + 2] & 0xff) << 8 | all[at + 3] & 0xff
                    : (all[at] & 0xff) << 8 | all[at + 1] & 0xff;
            assertTrue(length <= channel.negotiatedSdu(), "a packet of " + length + " bytes");
            at += length;
        }
        assertEquals(2, packets);
    }

    @Test
    void aClosedSessionSaysSoRatherThanBusy() {
        OracleSession session = OracleSession.resume(new Breaking(), NsPacket.VERSION_DESIRED, 1,
                false);
        session.close();
        SQLException detach = assertThrows(SQLException.class, session::detach);
        assertEquals("08003", detach.getSQLState(), detach.getMessage());
        SQLException snapshot = assertThrows(SQLException.class, session::snapshot);
        assertEquals("08003", snapshot.getSQLState(), snapshot.getMessage());
    }
}
