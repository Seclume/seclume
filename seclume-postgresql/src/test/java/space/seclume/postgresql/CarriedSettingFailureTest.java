package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.internal.Transport;

/** A rejected setting must leave the statement unsent and the session in sync. */
class CarriedSettingFailureTest {

    @Test
    void aFailedSettingKeepsTheStatementOffTheWire() throws Exception {
        Recording wire = new Recording(answer(error("22023", "invalid value"),
                complete("UPDATE 7")));
        try (PgSession session = session(wire)) {
            session.runLater("set statement_timeout = 'never'");
            SQLException failed = assertThrows(SQLException.class,
                    () -> session.execute("select 'first'"));
            assertEquals("22023", failed.getSQLState());
            assertEquals(0, failed.getSuppressed().length);
            assertFalse(wire.sent().contains("select 'first'"));
            session.execute("update ledger set n = n");
            assertEquals("UPDATE 7", session.lastCommandTag(),
                    "the second statement got the answer of the first");
            assertTrue(session.isOpen());
        }
    }

    @Test
    void twoRejectedSettingsAreBothReportedBeforeTheNextStatement() throws Exception {
        Recording wire = new Recording(answer(error("22023", "invalid value"),
                error("42P01", "relation does not exist"), complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            session.runLater("set statement_timeout = 'never'");
            session.runLater("lock table missing");
            SQLException failed = assertThrows(SQLException.class,
                    () -> session.execute("select * from missing"));
            assertFalse(wire.sent().contains("select * from missing"));
            assertEquals("22023", failed.getSQLState());
            assertEquals(1, failed.getSuppressed().length);
            assertEquals("42P01", ((SQLException) failed.getSuppressed()[0]).getSQLState());
            session.execute("select 1");
            assertEquals("SELECT 1", session.lastCommandTag());
        }
    }

    @Test
    void settingsThatAllWentThroughLeaveTheStatementsAnswerToIt() throws Exception {
        Recording wire = new Recording(answer(complete("SET"), complete("SET"),
                complete("UPDATE 3")));
        try (PgSession session = session(wire)) {
            session.runLater("set a.b = 1");
            session.runLater("set a.c = 2");
            session.execute("update ledger set n = n");
            assertEquals("UPDATE 3", session.lastCommandTag());
        }
    }

    @Test
    void aSettingFlushedAloneThatFailsIsThrown() throws Exception {
        Recording wire = new Recording(answer(error("22023", "invalid value"),
                complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            session.runLater("set statement_timeout = 'never'");
            SQLException failed = assertThrows(SQLException.class, session::flushPending);
            assertEquals("22023", failed.getSQLState());
            session.execute("select 1");
            assertEquals("SELECT 1", session.lastCommandTag());
        }
    }

    /**
     * The reset's answer is checked for being the reset's: another statement's, read in
     * its place, means the session is out of step - closed rather than lent.
     */
    @Test
    void anAnswerThatIsNotTheResetsClosesTheConnection() throws Exception {
        Recording wire = new Recording(answer(complete("SELECT 1"), complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            session.discardAllLater();
            SQLException refused = assertThrows(SQLException.class,
                    () -> session.execute("select 'next borrower'"));
            assertEquals("08006", refused.getSQLState());
            assertTrue(String.valueOf(refused.getCause()).contains("SELECT 1"), String.valueOf(refused.getCause()));
            assertFalse(wire.sent().contains("next borrower"));
            assertFalse(session.isOpen());
        }
    }

    @Test
    void theResetsOwnAnswerLetsTheNextStatementThrough() throws Exception {
        Recording wire = new Recording(answer(complete("DISCARD ALL"), complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            session.discardAllLater();
            session.execute("select 'next borrower'");
            assertTrue(session.isOpen());
            assertEquals("SELECT 1", session.lastCommandTag());
        }
    }

    /**
     * A setting that rode along with the reset and failed: the reset's answer still comes
     * after it, and is still read as the reset's.
     */
    @Test
    void aSettingThatFailedInFrontOfTheResetLeavesTheResetsAnswerToIt() throws Exception {
        Recording wire = new Recording(answer(error("22023", "invalid value"),
                complete("DISCARD ALL"), complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            session.runLater("set statement_timeout = 'never'");
            assertThrows(SQLException.class, session::discardAllLater);
            session.execute("select 'next borrower'");
            assertTrue(session.isOpen());
            assertEquals("SELECT 1", session.lastCommandTag());
        }
    }

    /** A COPY nobody asked for waits for data nobody sends: the connection is closed. */
    @Test
    void aCopyThatWasNotAskedForClosesTheConnection() throws Exception {
        byte[] copyIn = ByteBuffer.allocate(8).put((byte) 'G').putInt(7).put((byte) 0)
                .putShort((short) 0).array();
        Recording wire = new Recording(copyIn);
        try (PgSession session = session(wire)) {
            SQLException closed = assertThrows(SQLException.class,
                    () -> session.execute("copy ledger from stdin"));
            assertEquals("08006", closed.getSQLState());
            assertFalse(session.isOpen());
        }
    }

    /**
     * copyIn given a COPY ... TO: the rows the server streams are read and dropped, the
     * misuse is thrown, and the next statement gets its own answer (F10).
     */
    @Test
    void copyInGivenACopyToReadsTheRowsAwayAndStaysInStep() throws Exception {
        Recording wire = new Recording(answer(copyResponse('H'), copyData("1\tsecret\n"),
                copyData("2\tsecret\n"), message('c'), complete("COPY 2"),
                complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            SQLException misuse = assertThrows(SQLException.class,
                    () -> session.copyIn("copy ledger to stdout",
                            new java.io.ByteArrayInputStream(new byte[0])));
            assertEquals("42601", misuse.getSQLState());
            assertTrue(session.isOpen());
            session.execute("select 1");
            assertEquals("SELECT 1", session.lastCommandTag());
        }
    }

    /** CopyBoth is replication: neither copyIn nor copyOut speaks it - closed. */
    @Test
    void aCopyBothClosesTheConnectionInCopyIn() throws Exception {
        Recording wire = new Recording(answer(copyResponse('W'), complete("COPY 0")));
        try (PgSession session = session(wire)) {
            SQLException closed = assertThrows(SQLException.class,
                    () -> session.copyIn("start_replication",
                            new java.io.ByteArrayInputStream(new byte[0])));
            assertEquals("08006", closed.getSQLState());
            assertFalse(session.isOpen());
        }
    }

    @Test
    void aCopyBothClosesTheConnectionInCopyOut() throws Exception {
        // what follows would let a session that skipped the CopyBoth end normally
        Recording wire = new Recording(answer(copyResponse('W'), complete("COPY 0")));
        try (PgSession session = session(wire)) {
            SQLException closed = assertThrows(SQLException.class,
                    () -> session.copyOut("start_replication",
                            new java.io.ByteArrayOutputStream()));
            assertEquals("08006", closed.getSQLState());
            assertFalse(session.isOpen());
        }
    }

    /** A server parameter as context is set at once: a refused one stops everything. */
    @Test
    void aServerParameterAsContextIsSetAtOnce() throws Exception {
        Recording wire = new Recording(answer(error("22023", "role \"nobody\" does not exist")));
        try (PgSession session = session(wire)) {
            java.sql.Connection connection = space.seclume.postgresql.jdbc.PgConnection.resume(
                    session, false);
            SQLException refused = assertThrows(SQLException.class,
                    () -> ((space.seclume.SessionContext) connection).setSessionContext("role",
                            "nobody"));
            assertEquals("22023", refused.getSQLState());
            assertTrue(wire.sent().contains("set_config('role'"), wire.sent());
        }
    }

    /** An application setting waits until needed. */
    @Test
    void anApplicationSettingIsDeferredUntilNeeded() throws Exception {
        Recording wire = new Recording(answer(complete("SELECT 1"), complete("SELECT 1")));
        try (PgSession session = session(wire)) {
            java.sql.Connection connection = space.seclume.postgresql.jdbc.PgConnection.resume(
                    session, false);
            ((space.seclume.SessionContext) connection).setSessionContext("app.tenant", "a");
            assertFalse(wire.sent().contains("set_config"), "sent before any statement");
            session.execute("select 'statement'");
            String sent = wire.sent();
            assertTrue(sent.indexOf("set_config('app.tenant'") >= 0
                    && sent.indexOf("set_config('app.tenant'") < sent.indexOf("statement'"), sent);
        }
    }

    /** A message with no body: CopyDone. */
    private static byte[] message(char tag) {
        return ByteBuffer.allocate(5).put((byte) tag).putInt(4).array();
    }

    /** CopyInResponse, CopyOutResponse or CopyBothResponse: text, no columns. */
    private static byte[] copyResponse(char tag) {
        return ByteBuffer.allocate(8).put((byte) tag).putInt(7).put((byte) 0)
                .putShort((short) 0).array();
    }

    private static byte[] copyData(String row) {
        byte[] bytes = row.getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(5 + bytes.length).put((byte) 'd').putInt(4 + bytes.length)
                .put(bytes).array();
    }

    private static PgSession session(Transport wire) {
        return PgSession.resume(wire,
                Map.of("client_encoding", "UTF8", "DateStyle", "ISO, MDY",
                        "integer_datetimes", "on", "TimeZone", "UTC", "server_version", "18.0"),
                1, 2);
    }

    private static byte[] answer(byte[]... parts) {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            all.writeBytes(part);
        }
        return all.toByteArray();
    }

    /** CommandComplete and ReadyForQuery. */
    private static byte[] complete(String tag) {
        byte[] text = tag.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer out = ByteBuffer.allocate(1 + 4 + text.length + 1 + 6);
        out.put((byte) 'C').putInt(4 + text.length + 1).put(text).put((byte) 0);
        out.put((byte) 'Z').putInt(5).put((byte) 'I');
        return out.array();
    }

    /** ErrorResponse and ReadyForQuery. */
    private static byte[] error(String state, String message) {
        byte[] code = state.getBytes(StandardCharsets.US_ASCII);
        byte[] text = message.getBytes(StandardCharsets.UTF_8);
        int body = 1 + 6 + 1 + code.length + 1 + 1 + text.length + 1 + 1;
        ByteBuffer out = ByteBuffer.allocate(1 + 4 + body + 6);
        out.put((byte) 'E').putInt(4 + body);
        out.put((byte) 'S').put("ERROR".getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        out.put((byte) 'C').put(code).put((byte) 0);
        out.put((byte) 'M').put(text).put((byte) 0);
        out.put((byte) 0);
        out.put((byte) 'Z').putInt(5).put((byte) 'I');
        return out.array();
    }

    /** Answers from a script and keeps what the driver sent. */
    private static final class Recording implements Transport {
        private final byte[] script;
        private final ByteArrayOutputStream sent = new ByteArrayOutputStream();
        private int at;
        private boolean closed;

        Recording(byte[] script) {
            this.script = script;
        }

        String sent() {
            return sent.toString(StandardCharsets.ISO_8859_1);
        }

        @Override
        public int read(ByteBuffer into) throws IOException {
            if (closed) {
                throw new IOException("closed");
            }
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
            sent.writeBytes(bytes);
            return wrote;
        }

        @Override
        public boolean isOpen() {
            return !closed;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
