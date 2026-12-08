package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.END_OF_MESSAGE;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.done;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.join;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.packet;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/**
 * Server-side cursors a session had open where it was detached go along by
 * handle, and the session that continues closes them on the server - each with
 * sp_cursorclose, before the first request of its own, so nothing is left
 * holding the server's resources or a transaction's locks.
 */
class CursorsLeftTest {

    /** sp_cursorclose, as MS-TDS 2.2.6.6 numbers the well-known procedures. */
    private static final int SP_CURSORCLOSE = 9;

    /** Answers from a script and keeps every message the session sent, by its packets. */
    private static final class Recording implements Transport {
        private final byte[] script;
        private int at;
        private final ByteArrayOutputStream written = new ByteArrayOutputStream();

        Recording(byte[] script) {
            this.script = script;
        }

        @Override
        public int read(ByteBuffer into) {
            if (at >= script.length) {
                return -1;
            }
            int take = Math.min(into.remaining(), script.length - at);
            into.put(script, at, take);
            at += take;
            return take;
        }

        @Override
        public int write(ByteBuffer from) {
            int wrote = from.remaining();
            byte[] bytes = new byte[wrote];
            from.get(bytes);
            written.writeBytes(bytes);
            return wrote;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }

        /** The packets sent, header included, in order. */
        List<byte[]> packets() {
            byte[] all = written.toByteArray();
            List<byte[]> packets = new ArrayList<>();
            int i = 0;
            while (i + 8 <= all.length) {
                int length = ((all[i + 2] & 0xff) << 8) | (all[i + 3] & 0xff);
                packets.add(java.util.Arrays.copyOfRange(all, i, i + length));
                i += length;
            }
            assertEquals(all.length, i, "a packet was cut short");
            return packets;
        }

        int unread() {
            return script.length - at;
        }
    }

    private static int u16(byte[] bytes, int at) {
        return (bytes[at] & 0xff) | ((bytes[at + 1] & 0xff) << 8);
    }

    private static int u32(byte[] bytes, int at) {
        return u16(bytes, at) | (u16(bytes, at + 2) << 16);
    }

    /** The well-known procedure an RPC packet calls: after ALL_HEADERS, 0xffff and its number. */
    private static int procedure(byte[] packet) {
        int body = 8 + u32(packet, 8);
        assertEquals(0xffff, u16(packet, body), "not a call by number");
        return u16(packet, body + 2);
    }

    /** The cursor handle an sp_cursorclose call passes - its one parameter, an int4, last. */
    private static int handle(byte[] packet) {
        return u32(packet, packet.length - 4);
    }

    private static TdsSession.Detached detached(Transport stream, int... cursors) {
        return new TdsSession.Detached(stream, 4096, "master", "seclume", 16, null, 0L, cursors);
    }

    @Test
    void theCursorsBroughtAlongAreClosedBeforeTheFirstRequest() throws Exception {
        byte[] answer = packet(END_OF_MESSAGE, join(done(0)));
        Recording stream = new Recording(join(answer, answer, answer));
        TdsSession session = TdsSession.resume(detached(stream, 41, 42));
        assertEquals(2, session.cursorsOpen(), "the cursors brought along are the session's");

        session.execute("update t set x = 1");

        List<byte[]> sent = stream.packets();
        assertEquals(3, sent.size());
        for (int i = 0; i < 2; i++) {
            assertEquals(Tds.TYPE_RPC, sent.get(i)[0], "packet " + i);
            assertEquals(SP_CURSORCLOSE, procedure(sent.get(i)), "packet " + i);
        }
        assertArrayEquals(new int[] {41, 42}, new int[] {handle(sent.get(0)), handle(sent.get(1))});
        assertEquals(Tds.TYPE_SQL_BATCH, sent.get(2)[0],
                "the request came before the cursors closed");
        assertEquals(0, session.cursorsOpen());
        assertEquals(0, stream.unread(), "an answer was left unread");
    }

    @Test
    void theyAreClosedOnceAndNotAgainForTheNextRequest() throws Exception {
        byte[] answer = packet(END_OF_MESSAGE, join(done(0)));
        Recording stream = new Recording(join(answer, answer, answer));
        TdsSession session = TdsSession.resume(detached(stream, 7));

        session.execute("select 1");
        session.execute("select 2");

        List<byte[]> sent = stream.packets();
        assertEquals(3, sent.size());
        assertEquals(Tds.TYPE_RPC, sent.get(0)[0]);
        assertEquals(Tds.TYPE_SQL_BATCH, sent.get(1)[0]);
        assertEquals(Tds.TYPE_SQL_BATCH, sent.get(2)[0]);
    }

    @Test
    void withoutCursorsTheFirstRequestGoesFirst() throws Exception {
        Recording stream = new Recording(packet(END_OF_MESSAGE, join(done(0))));
        TdsSession session = TdsSession.resume(detached(stream));
        assertEquals(0, session.cursorsOpen());

        session.execute("select 1");

        List<byte[]> sent = stream.packets();
        assertEquals(1, sent.size());
        assertEquals(Tds.TYPE_SQL_BATCH, sent.get(0)[0]);
    }

    /** Detached again before its first request, a session takes the cursors still open along. */
    @Test
    void cursorsNotClosedYetGoAlongAgain() throws Exception {
        Recording stream = new Recording(new byte[0]);
        TdsSession session = TdsSession.resume(detached(stream, 5, 6));
        assertArrayEquals(new int[] {5, 6}, session.snapshot().cursors());
    }
}
