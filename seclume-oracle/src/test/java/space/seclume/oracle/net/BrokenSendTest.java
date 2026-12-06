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
