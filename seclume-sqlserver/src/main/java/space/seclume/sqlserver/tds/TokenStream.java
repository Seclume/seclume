package space.seclume.sqlserver.tds;

import java.io.IOException;
import java.sql.SQLException;
import java.util.List;

import space.seclume.internal.WireBuffer;

/**
 * Walks the token stream that a server answer consists of.
 *
 * <p>TDS has no result structure - the answer is a flat run of tokens, and
 * their order carries the meaning: a {@code COLMETADATA} opens a result, the
 * rows that follow belong to it, a {@code DONE} closes it, and the next
 * {@code COLMETADATA} opens the one after. A batch of three statements
 * produces that sequence three times in a single message.
 *
 * <p>Two things follow from that, and they shape this class:
 *
 * <ul>
 *   <li>Every token has to be walked over, even the uninteresting ones - there
 *       is no skipping ahead to the next one that matters, because a length
 *       sits where its own token says it does and nowhere else.</li>
 *   <li>An error does not end the stream. The server sends {@code ERROR} and
 *       carries on to the {@code DONE}; the failure is kept and raised by the
 *       caller once the stream is through, because otherwise the connection
 *       would be left with unread bytes on it.</li>
 * </ul>
 *
 * <p>The class deliberately reads from a {@link WireBuffer} rather than from a
 * channel: that way it can be tested against a synthetic stream, byte for
 * byte, without a server behind it.
 */
public final class TokenStream {

    /** DONE status: another result follows. */
    public static final int DONE_MORE = 0x0001;
    /** DONE status: the statement failed. */
    public static final int DONE_ERROR = 0x0002;
    /** DONE status: the row count is meaningful. */
    public static final int DONE_COUNT = 0x0010;
    /**
     * The server acknowledging an ATTENTION: what it was doing, it stopped.
     *
     * <p>This is the only way a cancellation is visible. The server does not
     * send an error for it - it finishes the answer it was in the middle of,
     * which may already carry rows, and sets this bit in the closing DONE.
     * A driver that does not look at it reports a short result as a complete
     * one.
     */
    public static final int DONE_ATTENTION = 0x0020;

    /** The length of every DONE token: status, current command, row count. */
    private static final int DONE_SIZE = 12;



    /** Receives the rows - a window onto the buffer, valid until the next row. */
    @FunctionalInterface
    public interface RowHandler {
        void row(TdsRow row) throws SQLException;

        /**
         * A new result begins here - a {@code COLMETADATA} arrived.
         *
         * <p>Without this, a handler cannot tell where one result of a batch
         * ends and the next starts: rows carry their own columns, so two
         * results that happen to have the same shape look like one long one,
         * and a procedure that selects twice reads back as a single table.
         *
         * <p>It is also the only way an <b>empty</b> result announces itself.
         * A select that matched nothing sends its description and then a
         * {@code DONE} with no rows in between, and the difference between
         * "no rows" and "no result" is one an application acts on.
         *
         * <p>Default empty, so a handler that only ever runs one statement -
         * which is most of them - need not care.
         */
        default void nextResult(List<TdsColumn> columns) throws SQLException {
        }

        /**
         * A {@code DONE}, {@code DONE_PROC} or {@code DONE_IN_PROC} arrived:
         * one statement, procedure or call ended.
         *
         * <p>Every one of them is passed on, with the token, its status, the
         * kind of statement it closes ({@code curCmd}: an insert, a select, a
         * {@code create table}) and the row count. Which of them are update
         * counts of their own, and where among the results they stand, is not
         * the stream's to decide: that depends on how the statement was run -
         * {@code execute}, {@code executeUpdate}, a batch, a procedure call -
         * and is decided as mssql-jdbc decides it, in
         * {@code space.seclume.sqlserver.jdbc.ResultOrder}.
         *
         * <p>Default empty.
         */
        default void done(int token, int status, int command, long count) throws SQLException {
        }

        /**
         * Asked after every packet: whether the reading may stop here and go
         * on later, because the application can already work on what came.
         * Default no - most answers are read whole.
         */
        default boolean pause() {
            return false;
        }

        /**
         * The rest of a paused answer was read because something else needed the connection,
         * and it ended in this failure.
         *
         * @return whether it is this handler's to report, when its rows are read on - rather
         *         than the statement's that happened to come next
         */
        default boolean keepFailure(SQLException failure) {
            return false;
        }
    }

    private List<TdsColumn> columns = List.of();
    private TdsRow row;
    /** The session's Always Encrypted keys; null where it is off. */
    private ColumnEncryption.Session columnKeys;
    /** The current result's rows rebuilt in the clear; null when nothing in it is encrypted. */
    private DecryptedRows decrypted;

    /** Reads COLMETADATA as a session with Always Encrypted on sends it. */
    public void columnEncryption(ColumnEncryption.Session keys) {
        this.columnKeys = keys;
    }
    private long updateCount = -1;
    /** Whether the server said it stopped because it was asked to. */
    private boolean attention;
    /**
     * The count the <b>first</b> statement of a batch reported.
     *
     * <p>Needed by exactly one caller and worth the field: a prepared insert
     * that asks for its generated key is sent as the insert plus a
     * {@code select scope_identity()}, and the select's own count would
     * otherwise be what {@code executeUpdate} reports. For a one-row insert
     * both happen to be 1, which is exactly the kind of coincidence that
     * holds until somebody inserts two rows.
     */
    private long firstUpdateCount = -1;
    /** What a procedure wrote back, in order - see readReturnValue. */
    private final java.util.List<Integer> returned = new java.util.ArrayList<>(2);
    /** One count per call of a batch, in order; null when nobody asked. */
    private long[] counts;
    private int countIndex;
    private long totalRows;
    private int returnStatus;
    private String database = "";
    private long transactionDescriptor;
    private boolean transactionChanged;
    private SQLException failure;

    private boolean endsTheSession;

    /** The values the statement bound with setSensitive - see SensitiveEcho. */
    private java.util.List<space.seclume.internal.jdbc.NativeValue> sensitive = java.util.List.of();

    /** Masks these values in the server's messages before they are decoded. */
    void sensitive(java.util.List<space.seclume.internal.jdbc.NativeValue> values) {
        sensitive = values;
    }

    /** The stream is built empty and then walked once. */
    public TokenStream() {
    }

    /**
     * Reads the tokens from {@code at} up to {@code end}.
     *
     * @param handler receives every row; may be {@code null} for a statement
     *                whose rows are of no interest
     */
    public void read(WireBuffer in, int at, int end, RowHandler handler)
            throws IOException, SQLException {
        int p = at;
        while (p < end) {
            try {
                p = token(in, p, end, handler);
            } catch (Incomplete cut) {
                throw new IOException("the answer ends in the middle of a token at offset " + p);
            }
        }
        finish();
    }

    /**
     * Reads the tokens in {@code [at, end)} that are there completely, and
     * says where the first one starts that is not - the answer is arriving
     * packet by packet, and a token may be cut by the end of one.
     *
     * <p>That is what lets the rows be taken while the rest of the answer is
     * still on its way, instead of after all of it: the work of reading them
     * falls into the time the network needs anyway. A token cut short is read
     * again from its start once more has arrived; nothing it did the first
     * time sticks, because every token reads all of itself before it changes
     * anything - see {@link TdsRow} on the one that moves bytes.
     *
     * @return where reading has to go on
     */
    public int readComplete(WireBuffer in, int at, int end, RowHandler handler)
            throws IOException, SQLException {
        int p = at;
        while (p < end) {
            try {
                p = token(in, p, end, handler);
            } catch (WireBuffer.Truncated | Incomplete cut) {
                return p;
            }
        }
        return p;
    }

    /** Raises what a handler refused, once the whole answer has been read. */
    public void finish() throws SQLException {
        if (refused != null) {
            SQLException first = refused;
            refused = null;
            throw first;
        }
    }

    /** A token that goes on past what has arrived. */
    private static final class Incomplete extends RuntimeException {

        private static final long serialVersionUID = 1L;

        Incomplete() {
            super(null, null, false, false);
        }
    }

    private static final Incomplete INCOMPLETE = new Incomplete();

    /** What a handler refused - raised by {@link #finish}. */
    private SQLException refused;

    /** One token, from its type byte at {@code at}; returns where the next one starts. */
    private int token(WireBuffer in, int at, int end, RowHandler handler)
            throws IOException, SQLException {
        int p = at;
        {
            int token = in.getByte(p) & 0xff;
            p++;
            switch (token) {
                case Tds.TOKEN_COLMETADATA -> {
                    ColumnMetadata.Parsed parsed = ColumnMetadata.read(in, p, columnKeys != null);
                    columns = parsed.columns();
                    row = columns.isEmpty() ? null : new TdsRow(in, columns);
                    decrypted = null;
                    if (parsed.encrypted() != null) {
                        decrypted = new DecryptedRows(columns, parsed.encrypted(), columnKeys);
                        columns = decrypted.columns();
                    }
                    p = parsed.end();
                    if (handler != null && refused == null && !columns.isEmpty()) {
                        handler.nextResult(columns);
                    }
                }
                case Tds.TOKEN_ROW, Tds.TOKEN_NBCROW -> {
                    if (row == null) {
                        throw new IOException("a row arrived before its description");
                    }
                    p = row.read(p, token == Tds.TOKEN_NBCROW);
                    if (p > end) {
                        // The fixed-width cells are not read, only counted;
                        // a row that ends past what has arrived would be
                        // handed on with bytes that are not there yet.
                        throw INCOMPLETE;
                    }
                    totalRows++;
                    if (handler != null && refused == null) {
                        // A handler that refuses a row - a result limit, say -
                        // must not stop the walk: the rest of the answer still
                        // has to be read, or the next call would start in the
                        // middle of this one.
                        try {
                            handler.row(decrypted == null ? row : decrypted.decrypt(row));
                        } catch (SQLException e) {
                            refused = e;
                        }
                    }
                }
                case Tds.TOKEN_DONE, Tds.TOKEN_DONE_PROC, Tds.TOKEN_DONE_IN_PROC -> {
                    if (p + DONE_SIZE > end) {
                        // Cut by the end of a packet: read again whole once the
                        // rest is here. The handler hears of a DONE once, so it
                        // must not hear of half of one first.
                        throw INCOMPLETE;
                    }
                    int status = ushort(in, p);
                    if ((status & DONE_ATTENTION) != 0) {
                        attention = true;
                    }
                    long count = readLong(in, p + 4);
                    if (token != Tds.TOKEN_DONE_PROC) {
                        changedRows = (status & DONE_COUNT) != 0 && count > 0
                                && WRITES.contains(ushort(in, p + 2));
                    }
                    ended = (status & (DONE_MORE | DONE_ERROR)) == 0;
                    if (counts != null) {
                        // Measured against a real server: the count arrives in
                        // a DONE_IN_PROC (0xff) and the call is closed by a
                        // DONE_PROC (0xfe). So the count belongs to the call
                        // that has not been closed yet.
                        if (countIndex >= counts.length
                                || counts[countIndex] == java.sql.Statement.EXECUTE_FAILED) {
                            // Nothing to keep, or the call has failed already.
                        } else if ((status & DONE_ERROR) != 0) {
                            counts[countIndex] = java.sql.Statement.EXECUTE_FAILED;
                        } else if ((status & DONE_COUNT) != 0) {
                            counts[countIndex] = count;
                        }
                        if (token == Tds.TOKEN_DONE_PROC) {
                            countIndex++;
                        }
                    }
                    if ((status & DONE_COUNT) != 0) {
                        // Several statements in one batch each report their own
                        // count; the last one that reports anything wins. That
                        // is what a batch of prepared calls reads; what the
                        // application's statements hand out is the handler's.
                        updateCount = count;
                        if (firstUpdateCount < 0) {
                            firstUpdateCount = count;
                        }
                    }
                    if (handler != null && refused == null) {
                        try {
                            handler.done(token, status, ushort(in, p + 2), count);
                        } catch (SQLException e) {
                            refused = e;
                        }
                    }
                    p += DONE_SIZE;
                }
                case Tds.TOKEN_RETURN_VALUE -> p = readReturnValue(in, p);
                case Tds.TOKEN_ERROR -> p = readMessage(in, p, end, true);
                case Tds.TOKEN_INFO -> p = readMessage(in, p, end, false);
                case Tds.TOKEN_ENVCHANGE -> p = readEnvChange(in, p);
                // A cursor result names the table its columns came from and
                // says which of them make up the key. Neither is of any use
                // here, and both are length-prefixed, so they are stepped over.
                case Tds.TOKEN_ORDER, Tds.TOKEN_LOGIN_ACK, Tds.TOKEN_TABNAME,
                     Tds.TOKEN_COLINFO -> p += 2 + ushort(in, p);
                case Tds.TOKEN_RETURN_STATUS -> {
                    returnStatus = in.getIntLe(p);
                    p += 4;
                }
                case Tds.TOKEN_FEATURE_EXT_ACK -> p = skipFeatureExtAck(in, p);
                case Tds.TOKEN_SESSION_STATE -> p = readSessionState(in, p, end);
                default -> throw new IOException(
                        "unexpected token " + Tds.tokenName(token) + " at offset " + (p - 1));
            }
        }
        if (p <= at) {
            // Every token is at least its tag byte, so the next one starts
            // after this one. A length off the wire that walked the reader
            // back - a negative row value did, found by the nightly fuzz on
            // 06.10.2026 - would otherwise read the same bytes for ever.
            throw new IOException("a token at offset " + at + " ends before it starts, at "
                    + p + " - a length in it is negative or wrapped round");
        }
        if (p > end) {
            throw INCOMPLETE;              // a length that points past the answer
        }
        return p;
    }

    /** An error or a message from the server. */
    private int readMessage(WireBuffer in, int at, int available, boolean isError)
            throws Incomplete {
        int end = at + 2 + ushort(in, at);
        if (end > available) {
            // Not all of it yet. Recorded now, the error would be recorded
            // again when the token is read in full after the next packet - and
            // every long error would reach the caller twice (found in review,
            // 25.09.2026).
            throw INCOMPLETE;
        }
        int p = at + 2;
        int number = in.getIntLe(p);
        p += 4;
        int state = in.getByte(p) & 0xff;
        p++;
        int severity = in.getByte(p) & 0xff;
        p++;
        int messageChars = ushort(in, p);
        p += 2;
        if (!sensitive.isEmpty()) {
            // "The duplicate key value is (...)": masked before it is a String.
            space.seclume.internal.jdbc.SensitiveEcho.maskWide(in.segment(), p,
                    p + 2L * messageChars, sensitive);
        }
        String message = space.seclume.internal.ServerText.printable(utf16(in, p, messageChars));
        if (isError) {
            SQLException next = new SQLException(
                    message + " (error " + number + ", severity " + severity + ")",
                    sqlState(number, state), number);
            // From severity 20 on the server closes the connection behind the message. A KILL
            // (596) is one of those; a SHUTDOWN is announced with less.
            endsTheSession |= severity >= 20 || number == 6005 || number == 6006;
            if (failure == null) {
                failure = next;
            } else {
                // Several errors in one batch: the first one stays the cause,
                // the rest hang behind it so that nothing is lost.
                failure.setNextException(next);
            }
        }
        return end;
    }

    /**
     * SQL Server sends no SQLState, only its own error number and a state
     * byte that says where in the server the error was raised.
     *
     * <p>The numbers a caller branches on have a state of their own - a
     * constraint violation is 23000, a missing table S0002 as ODBC named it.
     * Everything else is {@code S} and the server's state byte in four digits,
     * which is what mssql-jdbc reports: a raiserror with state 1 is S0001, a
     * missing procedure (state 62) S0062. Measured against it by
     * {@code ErrorCatalogTest}.
     */
    private static String sqlState(int number, int state) {
        return switch (number) {
            case 2601, 2627, 547, 515 -> "23000";     // duplicate key, foreign key, not null
            case 208 -> "S0002";                      // no such table
            case 1205 -> "40001";                     // deadlock victim
            case 18456 -> "28000";                    // login failed
            default -> state < 10 ? "S000" + state
                    : state < 100 ? "S00" + state : "S0" + state;
        };
    }

    /**
     * A change to the session state. Two of them matter:
     *
     * <ul>
     *   <li>Kind 1, the database - for {@code getCatalog}.</li>
     *   <li>Kinds 8 to 11, the transaction. The server hands out a descriptor
     *       when a transaction begins, and <b>every</b> following request has
     *       to quote it in its header. Miss this and the next statement runs
     *       outside the transaction that was just opened - which no error
     *       reports, because from the server's point of view nothing is
     *       wrong.</li>
     * </ul>
     *
     * <p>Everything else is skipped by its length.
     */
    private int readEnvChange(WireBuffer in, int at) {
        int end = at + 2 + ushort(in, at);
        int p = at + 2;
        int kind = in.getByte(p) & 0xff;
        p++;
        switch (kind) {
            case 1 -> database = utf16(in, p + 1, in.getByte(p) & 0xff);
            case 8, 11 -> {                           // begin, enlist
                transactionDescriptor = varByteLong(in, p);
                transactionChanged = true;
            }
            case 9, 10 -> {                           // commit, rollback
                transactionDescriptor = 0;
                transactionChanged = true;
            }
            case 2 -> language = utf16(in, p + 1, in.getByte(p) & 0xff);
            case 7 -> {                               // a collation: a byte length, then bytes
                int length = in.getByte(p) & 0xff;
                collation = new byte[length]; // seclume-allow: a collation, five bytes of protocol
                for (int i = 0; i < length; i++) {
                    collation[i] = in.getByte(p + 1 + i);
                }
            }
            default -> {
                // Packet size and the rest - of no concern here.
            }
        }
        return end;
    }

    /**
     * The longest SESSIONSTATE token waited for: a session's options, database
     * and language are a few hundred bytes - one that announces more is refused
     * rather than buffered.
     */
    static final int MAX_SESSION_STATE = 1 << 20;

    /**
     * One SESSIONSTATE token (MS-TDS 2.2.7.21): length, sequence number,
     * status - whether the session is still recoverable - and the values.
     * See {@link RecoveryState}.
     */
    private int readSessionState(WireBuffer in, int at, int available) throws Incomplete,
            IOException {
        if (at + 4 > available) {
            throw INCOMPLETE;
        }
        int length = in.getIntLe(at);
        if (length < 5) {
            throw new IOException("a SESSIONSTATE token of " + length + " bytes");
        }
        // As a long: a length near 2^31 would wrap round to a negative end, pass,
        // and ask for a two-gigabyte array - again on every packet that follows.
        if ((long) at + 4 + length > available) {
            if (length > MAX_SESSION_STATE) {
                throw new IOException("a SESSIONSTATE token of " + length + " bytes");
            }
            throw INCOMPLETE;
        }
        int end = at + 4 + length;
        byte[] values = new byte[length - 5]; // seclume-allow: session state the server described, not a secret
        for (int i = 0; i < values.length; i++) {
            values[i] = in.getByte(at + 9 + i);
        }
        sessionStates.add(new SessionState(in.getIntLe(at + 4) & 0xffffffffL,
                (in.getByte(at + 8) & 0x01) != 0, values));
        return end;
    }

    /** A SESSIONSTATE token: sequence number, still recoverable, the values. */
    public record SessionState(long sequence, boolean recoverable, byte[] values) {
    }

    private final java.util.List<SessionState> sessionStates = new java.util.ArrayList<>();
    private String language;
    private byte[] collation;

    /** The SESSIONSTATE tokens of this answer, in order. */
    public java.util.List<SessionState> sessionStates() {
        return sessionStates;
    }

    /** The language this answer switched to, or null. */
    public String language() {
        return language;
    }

    /** The collation this answer switched to, or null. */
    public byte[] collation() {
        return collation;
    }

    /** A one-byte length, then that many bytes, least significant first. */
    private static long varByteLong(WireBuffer in, int at) {
        int length = in.getByte(at) & 0xff;
        long value = 0;
        for (int i = length - 1; i >= 0; i--) {
            value = (value << 8) | (in.getByte(at + 1 + i) & 0xffL);
        }
        return value;
    }

    private int skipFeatureExtAck(WireBuffer in, int at) {
        int p = at;
        while (true) {
            int feature = in.getByte(p) & 0xff;
            p++;
            if (feature == 0xff) {
                return p;
            }
            // A length off the wire: a negative one walked the pointer back
            // and looped for ever - found by the fuzzer, as a hang.
            // (Only the sign is checked here: the answer is read in pieces, and
            // running past the piece is what the buffer's own bounds report.)
            int length = in.getIntLe(p);
            if (length < 0) {
                throw space.seclume.internal.WireBuffer.malformed("a FEATUREEXTACK entry of "
                        + length + " bytes");
            }
            p += 4 + length;
        }
    }

    private static int ushort(WireBuffer in, int at) {
        return (in.getByte(at) & 0xff) | ((in.getByte(at + 1) & 0xff) << 8);
    }

    private static long readLong(WireBuffer in, int at) {
        long value = 0;
        for (int i = 7; i >= 0; i--) {
            value = (value << 8) | (in.getByte(at + i) & 0xffL);
        }
        return value;
    }

    /** UTF-16LE; {@code chars} counts characters, not bytes. */
    private static String utf16(WireBuffer in, int at, int chars) {
        char[] text = new char[chars]; // seclume-allow: server messages, protocol text and never a secret
        for (int i = 0; i < chars; i++) {
            text[i] = (char) ((in.getByte(at + i * 2) & 0xff)
                    | ((in.getByte(at + i * 2 + 1) & 0xff) << 8));
        }
        return new String(text); // seclume-allow: protocol text, never a secret
    }

    // ---- what the stream left behind -------------------------------------


    /**
     * A value the server wrote back - {@code RETURNVALUE}, token 0xac.
     *
     * <p>Only integers are read, and that is not laziness: the one place this
     * driver asks for an OUTPUT parameter is the handle of a server-side
     * cursor, and that is an {@code int}. Anything else would be a promise
     * that nothing keeps, so it says so instead.
     *
     * <p>Layout: ordinal, name, status, user type, flags, then the type and
     * the value - the same TYPE_INFO shape a column has.
     */
    private int readReturnValue(WireBuffer in, int at) throws IOException {
        int p = at + 2;                               // parameter ordinal
        p += 1 + 2 * (in.getByte(p) & 0xff);          // name, UTF-16
        p += 1;                                       // status
        p += 4;                                       // user type
        p += 2;                                       // flags
        int type = in.getByte(p) & 0xff;
        p++;
        if (type == Tds.TYPE_INTN) {
            p++;                                      // maximum width
            int length = in.getByte(p) & 0xff;
            p++;
            long value = 0;
            for (int i = length - 1; i >= 0; i--) {
                value = (value << 8) | (in.getByte(p + i) & 0xff);
            }
            returned.add(length == 0 ? null : (int) value);
            return p + length;
        }
        throw new IOException("this driver only reads an int back from a procedure, "
                + "and the server sent type 0x" + Integer.toHexString(type)
                + " - nothing here asks for anything else");
    }

    /**
     * The values the server wrote back, in the order of the parameters.
     *
     * <p>Order matters: {@code sp_cursorprepexec} answers with the handle of
     * the prepared statement <b>and</b> the handle of the cursor, and taking
     * the wrong one gives a number that looks fine and works for nothing.
     */
    public Integer returned(int index) {
        return index < returned.size() ? returned.get(index) : null;
    }

    /** The columns of the last result; empty for a statement without one. */
    public List<TdsColumn> columns() {
        return columns;
    }

    /** Keep the counts of a batch apart - one per call, in order. */
    void expectCounts(int expected) {
        this.counts = new long[expected]; // seclume-allow: update counts, not a secret
        this.countIndex = 0;
    }

    /** The counts of a batch; empty when nobody asked for them. */
    public long[] updateCounts() {
        return counts == null ? new long[0] : counts;
    }

    /** The last row count the server reported; -1 if it reported none. */
    public long updateCount() {
        return updateCount;
    }

    /** The count of the first statement in the batch; -1 if none reported one. */
    public long firstUpdateCount() {
        return firstUpdateCount;
    }

    /** How many rows went through the handler. */
    public long rowCount() {
        return totalRows;
    }

    /** The return value of a procedure. */
    public int returnStatus() {
        return returnStatus;
    }

    /** The database the session ended up in, if the server said so. */
    public String database() {
        return database;
    }

    /** Whether the server reported a transaction change in this answer. */
    public boolean transactionChanged() {
        return transactionChanged;
    }

    /** The descriptor the following requests have to quote; 0 outside one. */
    public long transactionDescriptor() {
        return transactionDescriptor;
    }

    /** Whether an error in this answer is one the server closes the connection behind. */
    boolean endsTheSession() {
        return endsTheSession;
    }

    /** The first error, with the rest chained behind it; {@code null} if none. */
    public SQLException failure() {
        return failure;
    }

    /** The commands of insert, delete, update and merge, as a DONE names them. */
    private static final java.util.Set<Integer> WRITES = java.util.Set.of(0xc3, 0xc4, 0xc5, 0x117);
    private boolean changedRows;
    private boolean ended;

    /**
     * Whether the last statement of the answer changed rows, and the answer came to its end:
     * it is done, whatever arrived at the server a moment later.
     */
    public boolean wroteToTheEnd() {
        return changedRows && ended;
    }

    /** Whether the server stopped because an ATTENTION told it to. */
    public boolean wasCancelled() {
        return attention;
    }
}
