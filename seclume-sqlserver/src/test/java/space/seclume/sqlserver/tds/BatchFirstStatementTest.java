package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static space.seclume.sqlserver.tds.CursorsLeftTest.detached;
import static space.seclume.sqlserver.tds.CursorsLeftTest.u32;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.END_OF_MESSAGE;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.done;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.join;
import static space.seclume.sqlserver.tds.TdsDecoderFuzzTest.packet;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.sqlserver.tds.CursorsLeftTest.Recording;

/**
 * T-SQL wants some statements to be the first of their batch - {@code CREATE
 * VIEW}, {@code PROCEDURE}, {@code FUNCTION}, {@code TRIGGER}, {@code SCHEMA}
 * and a few more (error 111). A setting waiting to ride along with the next
 * statement would put itself in front of one of those, so for them it goes in
 * a batch of its own first; every other statement still takes it along for
 * free.
 */
class BatchFirstStatementTest {

    private static byte[] answers(int count) {
        byte[] answer = packet(END_OF_MESSAGE, join(done(0)));
        byte[][] all = new byte[count][];
        java.util.Arrays.fill(all, answer);
        return join(all);
    }

    /** The text of an SQL_BATCH packet: what follows ALL_HEADERS. */
    private static String text(byte[] packet) {
        assertEquals(Tds.TYPE_SQL_BATCH, packet[0], "not a batch");
        int at = 8 + u32(packet, 8);
        return new String(packet, at, packet.length - at, StandardCharsets.UTF_16LE);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "create view v as select 1 as x",
        "CREATE PROCEDURE p AS SELECT 1",
        "create proc p as select 1",
        "create or alter function f() returns int as begin return 1 end",
        "alter view v as select 2 as x",
        "alter procedure p as select 2",
        "create trigger t on x after insert as select 1",
        "create schema s",
        "create default d as 0",
        "create rule r as @v > 0",
        "  \r\n\t-- a schema change\n/* a /* nested */ comment */ create view v as select 1 as x",
        "create\nor\talter view v as select 1 as x",
    })
    void aPendingSettingGoesFirstInABatchOfItsOwn(String statement) throws Exception {
        Recording stream = new Recording(answers(2));
        TdsSession session = TdsSession.resume(detached(stream));
        session.runLater("set implicit_transactions on");

        session.execute(statement);

        List<byte[]> sent = stream.packets();
        assertEquals(2, sent.size());
        assertEquals("set implicit_transactions on", text(sent.get(0)));
        assertEquals(statement, text(sent.get(1)), "the statement does not open its batch");
        assertFalse(session.hasPending());
        assertEquals(0, stream.unread());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "select 1",
        "create table t (n int)",
        "insert into t values (1)",
        "alter table t add m int",
        "create viewer_table x",
        "update procedures set n = 1",
        "-- create view v\nselect 1",
    })
    void otherStatementsStillTakeItAlong(String statement) throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession session = TdsSession.resume(detached(stream));
        session.runLater("set implicit_transactions on");

        session.execute(statement);

        List<byte[]> sent = stream.packets();
        assertEquals(1, sent.size(), "a round trip of its own for a statement that needs none");
        String text = text(sent.get(0));
        assertTrue(text.startsWith("set implicit_transactions on; "), text);
        assertTrue(text.endsWith(statement), text);
    }

    /** Nothing pending: a statement that opens its batch costs nothing extra. */
    @Test
    void withNothingPendingItIsOneBatch() throws Exception {
        Recording stream = new Recording(answers(1));
        TdsSession session = TdsSession.resume(detached(stream));

        session.execute("create view v as select 1 as x");

        assertEquals(1, stream.packets().size());
    }

    /** A reset owed rides on the first of the two, so the statement runs in the reset session. */
    @Test
    void anOwedResetRidesOnTheSettings() throws Exception {
        Recording stream = new Recording(answers(2));
        TdsSession session = TdsSession.resume(detached(stream));
        session.resetBeforeNextRequest();
        session.runLater("set transaction isolation level serializable");

        session.execute("create procedure p as select 1");

        List<byte[]> sent = stream.packets();
        assertTrue((sent.get(0)[1] & 0x08) != 0, "the settings went out without the reset");
        assertEquals(0, sent.get(1)[1] & 0x08, "reset twice");
    }
}
