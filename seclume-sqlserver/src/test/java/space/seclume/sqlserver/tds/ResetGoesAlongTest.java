package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static space.seclume.sqlserver.tds.CursorsLeftTest.detached;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.END_OF_MESSAGE;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.done;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.join;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.packet;

import org.junit.jupiter.api.Test;

import space.seclume.sqlserver.tds.CursorsLeftTest.Recording;

/**
 * A RESETCONNECTION asked for at the end of a borrow and not sent yet is owed
 * to whoever uses the session next - wherever the session is by then. Handed
 * over before its next request, the session takes the debt along, and the
 * first request on the receiving side carries the bit; without it the next
 * borrower would run inside the previous one's temporary tables, SET options
 * and session context.
 */
class ResetGoesAlongTest {

    /** RESETCONNECTION in a packet header's status byte. */
    private static final int RESET = 0x08;

    private static byte[] answers(int count) {
        byte[] answer = packet(END_OF_MESSAGE, join(done(0)));
        byte[][] all = new byte[count][];
        java.util.Arrays.fill(all, answer);
        return join(all);
    }

    @Test
    void anOwedResetGoesAlongWithTheSession() throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession source = TdsSession.resume(detached(stream));
        source.resetBeforeNextRequest();

        TdsSession.Detached handedOver = source.detach();
        assertTrue(handedOver.resetOwed(), "the description leaves the reset out");
        TdsSession.resume(handedOver).execute("select 1");

        assertEquals(1, stream.packets().size());
        assertTrue((stream.packets().get(0)[1] & RESET) != 0,
                "the first request on the other side went out without RESETCONNECTION");
    }

    @Test
    void aSnapshotNamesTheOwedResetToo() throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession session = TdsSession.resume(detached(stream));
        session.resetBeforeNextRequest();

        TdsSession.Detached described = session.snapshot();
        assertTrue(described.resetOwed(), "a copy taken from it would skip the reset");
        assertEquals(0, stream.packets().size(), "taking the description sent something");

        // The copy taken up elsewhere - here over a stream of its own.
        Recording elsewhere = new Recording(answers(1));
        TdsSession.resume(new TdsSession.Detached(elsewhere, described.packetSize(),
                described.database(), described.serverName(), described.serverVersion(),
                described.tls(), described.transactionDescriptor(), described.cursors(),
                described.enlisted(), described.resetOwed())).execute("select 1");
        assertTrue((elsewhere.packets().get(0)[1] & RESET) != 0,
                "the session taken up from the copy did not reset");

        session.execute("select 2");                  // the live one still owes it as well
        assertTrue((stream.packets().get(0)[1] & RESET) != 0,
                "taking the description dropped the reset on the live session");
    }

    /** The bit rides once: the request after it runs in the session the reset left. */
    @Test
    void itIsPaidOnceOnTheOtherSide() throws Exception {
        Recording stream = new Recording(answers(2));
        TdsSession source = TdsSession.resume(detached(stream));
        source.resetBeforeNextRequest();
        TdsSession target = TdsSession.resume(source.detach());

        target.execute("select 1");
        target.execute("select 2");

        assertTrue((stream.packets().get(0)[1] & RESET) != 0);
        assertEquals(0, stream.packets().get(1)[1] & RESET);
        assertFalse(target.snapshot().resetOwed(), "a reset already paid is owed again");
    }

    /** Handed on a second time before anything ran, the debt is still there. */
    @Test
    void handedOnTwiceItIsStillOwed() throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession first = TdsSession.resume(detached(stream));
        first.resetBeforeNextRequest();
        TdsSession second = TdsSession.resume(first.detach());

        TdsSession.resume(second.detach()).execute("select 1");

        assertTrue((stream.packets().get(0)[1] & RESET) != 0);
    }

    /** Nothing owed, nothing sent: the open transaction and state go on untouched. */
    @Test
    void withoutADebtNoResetIsSent() throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession source = TdsSession.resume(detached(stream));
        TdsSession.Detached handedOver = source.detach();
        assertFalse(handedOver.resetOwed());

        TdsSession.resume(handedOver).execute("select 1");

        assertEquals(0, stream.packets().get(0)[1] & RESET);
    }

    /** A setting that waits for the next statement is sent before the session goes. */
    @Test
    void aWaitingSettingIsSentBeforeTheSessionGoes() throws Exception {
        Recording stream = new Recording(answers(2));
        TdsSession session = TdsSession.resume(detached(stream));
        session.runLater("set lock_timeout 5");
        session.snapshot();
        assertEquals(1, stream.packets().size(), "a copy would run without the setting");
        assertFalse(session.hasPending());

        session.runLater("set lock_timeout 6");
        assertFalse(session.detach().answerOwed());
        assertEquals(2, stream.packets().size(), "the setting stayed behind");
    }

    /** The collation stays the one the server named last, whatever later answers leave out. */
    @Test
    void theCollationIsTheLastOneTheServerNamed() throws Exception {
        byte[] named = java.util.HexFormat.of().parseHex("e3080007050904d0003400");
        Recording stream = new Recording(join(
                packet(END_OF_MESSAGE, join(named, done(0))), answers(1)));
        TdsSession session = TdsSession.resume(detached(stream));
        session.execute("use other");
        assertEquals("0904d00034", java.util.HexFormat.of().formatHex(session.collation()));
        session.execute("select 1");
        assertEquals("0904d00034", java.util.HexFormat.of().formatHex(session.collation()));
    }
}
