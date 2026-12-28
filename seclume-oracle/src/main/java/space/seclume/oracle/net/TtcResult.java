package space.seclume.oracle.net;

import java.sql.SQLException;
import java.util.List;

import space.seclume.internal.WireBuffer;

/**
 * Walks the answer to a statement.
 *
 * <p>Oracle answers with a run of messages, each starting with a type byte:
 * the column description, then a header per row block, then the rows, and at
 * the end status information. One round trip carries all of it, as long as the
 * rows fit into the answer.
 *
 * <p><b>{@code ORA-01403: no data found} is not an error here</b> - it is how
 * the server says the result is exhausted. A driver that passes it on reports
 * a failure for every successful query.
 *
 * <p>What is deliberately <b>not</b> parsed yet: everything after the rows.
 * The status message carries the row count and the cursor number, and both
 * will be needed - for now the walk stops at the first message it does not
 * know, which is honest and keeps the rows correct.
 */
public final class TtcResult {

    /** The end of the result, not a failure. */
    public static final int ORA_NO_DATA_FOUND = 1403;

    /** Receives the rows - a window onto the buffer, valid until the next row. */
    @FunctionalInterface
    public interface RowHandler {
        void row(TtcRow row) throws SQLException;
    }

    private List<OracleColumn> columns;
    private int cursorId;
    private long rowCount;
    private boolean exhausted;
    private int stoppedAt;
    /** The next transaction's logical id, when the answer carried one - see TtcLtxid. */
    private String ltxid;

    /** The logical id the answer handed out for the next transaction, or {@code null}. */
    public String ltxid() {
        return ltxid;
    }
    private int errorNumber;
    private String errorText;
    /** How many output binds the answer carries, and what came back in them. */
    private int expectedReturned;
    private final java.util.List<byte[]> returned = new java.util.ArrayList<>(2);
    private long affectedRows;

    /** A fresh answer - the description is expected to come with it. */
    public TtcResult() {
        this(List.of());
    }

    /**
     * A description that arrives for a cursor with a define: the server
     * describes the columns as they are, and the define decides how their
     * values come - so what was asked inline stays inline.
     */
    private static List<OracleColumn> keepInline(List<OracleColumn> known,
                                                 List<OracleColumn> described) {
        if (known == null || known.size() != described.size()) {
            return described;
        }
        List<OracleColumn> merged = null;
        for (int i = 0; i < described.size(); i++) {
            if (known.get(i).inline() && described.get(i).type() == known.get(i).type()) {
                if (merged == null) {
                    merged = new java.util.ArrayList<>(described);
                }
                merged.set(i, described.get(i).withInline());
            }
        }
        return merged == null ? described : List.copyOf(merged);
    }

    /**
     * An answer to a fetch call.
     *
     * <p>A fetch answer carries no column description: the server assumes the
     * client still has the one from the statement. Whoever fetches has to pass
     * it in, or the rows cannot be read.
     */
    public TtcResult(List<OracleColumn> columns) {
        this.columns = columns;
    }

    /** The TTC field version of the connection the answer came on - see NsChannel. */
    private int fieldVersion = TtcDataTypes.FIELD_VERSION;
    /** Whether the walk reached the message that closes a call - see {@link #ended()}. */
    private boolean ended;

    /**
     * Whether the answer read so far is the whole of it: the walk reached the
     * call's closing status. A server before protocol 319 marks no packet as
     * the last of an answer, and this is how its end is told - as Oracle's
     * own thin client tells it.
     */
    public boolean ended() {
        return ended;
    }

    /** A walk that only looks - see {@link TtcRow#dry}. */
    private boolean trial;

    /** Makes this a trial walk: nothing in the answer is moved. */
    public TtcResult trial() {
        this.trial = true;
        return this;
    }

    private TtcRow shaped(TtcRow row) {
        row.chunksOf(fieldVersion);
        return trial ? row.dry() : row;
    }

    /** The values the call bound natively: masked in an error before it is decoded. */
    private List<space.seclume.internal.jdbc.NativeValue> sensitive = List.of();

    /** Sets the values to mask in an error - see {@link space.seclume.internal.jdbc.SensitiveEcho}. */
    public TtcResult sensitive(List<space.seclume.internal.jdbc.NativeValue> values) {
        this.sensitive = values;
        return this;
    }

    /** Sets the field version the answer is read with. */
    public TtcResult fieldVersion(int version) {
        this.fieldVersion = version;
        return this;
    }

    /**
     * The same, continuing a result that has already delivered rows.
     *
     * <p>The row object is handed on from the previous answer because the
     * server refers back to it: a value that has not changed is not sent
     * again, and the first row of a fetch may point at the last row of the
     * block before it. See {@link TtcRow#carryOver()}.
     */
    public TtcResult(List<OracleColumn> columns, TtcRow previous) {
        this.columns = columns;
        this.previous = previous;
    }

    private TtcRow previous;

    /** The row window this answer used, so the next one can continue it. */
    public TtcRow row() {
        return previous;
    }

    /** Reads the answer from {@code at} up to {@code end}. */
    public void read(WireBuffer in, int at, int end, RowHandler handler) throws SQLException {
        int p = at;
        TtcRow row = previous;
        if (row != null) {
            row.rebind(in);
        } else if (!columns.isEmpty()) {
            row = shaped(new TtcRow(in, columns));
        }
        previous = row;
        byte[] unchanged = null;
        // A handler that refuses a row - a result limit, say - must not stop
        // the walk: the rest of the answer still has to be read, or the next
        // call would start in the middle of this one.
        SQLException refused = null;
        int last = p - 1;
        while (p < end) {
            // Every message moves forward. A length off the wire that points
            // backwards would otherwise send the walk round the same bytes for
            // ever - found by Jazzer on 25.09.2026 as a session that never
            // returned, which in a pool is a connection nothing gives back.
            if (p <= last) {
                throw space.seclume.internal.WireBuffer.malformed("a message that ends before "
                        + "it starts, at " + p);
            }
            last = p;
            int type = in.getByte(p) & 0xff;
            p++;
            switch (type) {
                case TtcMessage.TYPE_DESCRIBE_INFO -> {
                    TtcDescribe.Parsed parsed = TtcDescribe.read(in, p, true, fieldVersion);
                    columns = keepInline(columns, parsed.columns());
                    // A description means a new result: whatever the previous
                    // one carried over says nothing about this one.
                    if (row != null) {
                        row.release();
                    }
                    row = columns.isEmpty() ? null : shaped(new TtcRow(in, columns));
                    previous = row;
                    p = parsed.end();
                }
                case TtcMessage.TYPE_ROW_HEADER -> {
                    Header header = readHeader(in, p);
                    unchanged = header.unchanged();
                    p = header.end();
                }
                case TtcMessage.TYPE_BIT_VECTOR -> {
                    // A number - the row this applies to - and then the
                    // vector itself, which carries no length: it is one bit
                    // per column, rounded up to whole bytes. Reading a length
                    // in front of it eats the first byte of the next row, and
                    // the walk then ends on a byte that is no message type.
                    p = skipNumber(in, p);             // row index
                    int width = (columns.size() + 7) / 8;
                    unchanged = new byte[width]; // seclume-allow: a bit vector of the protocol, not a secret
                    for (int i = 0; i < width; i++) {
                        unchanged[i] = in.getByte(p + i);
                    }
                    p += width;
                }
                case TtcMessage.TYPE_ROW_DATA -> {
                    if (expectedReturned > 0 && returned.isEmpty()) {
                        // A DML returning answers with its output binds first,
                        // and without a description - the shape comes from the
                        // binds that were sent.
                        p = readReturned(in, p);
                        continue;
                    }
                    if (row == null) {
                        throw new SQLException("a row arrived before its description");
                    }
                    p = row.read(p, unchanged);
                    // Of this row alone: the next one, all new, comes without a vector, and
                    // read by this one's it lost the values this one had left out.
                    unchanged = null;
                    if (p > end) {
                        // A row is not framed: its end is wherever its last
                        // length says. One that says more than the answer has
                        // reaches into what the buffer held after it, and the
                        // JDBC result takes rows over by copying their span
                        // from the raw segment - past any limit - so it would
                        // come back as the end of a value, not as an error.
                        throw space.seclume.internal.WireBuffer.malformed("a row that runs "
                                + (p - end) + " bytes past the end of the answer");
                    }
                    rowCount++;
                    if (handler != null && refused == null) {
                        try {
                            handler.row(row);
                        } catch (SQLException e) {
                            refused = e;
                        }
                    }
                }
                case TtcMessage.TYPE_SERVER_PIGGYBACK -> {
                    // A Transaction Guard service puts the next transaction's
                    // id in front of what a committing call answers. The walk
                    // stopped here before, and so never read the message
                    // behind it - a DDL's or an auto-committed DML's outcome.
                    TtcLtxid.Read id = TtcLtxid.at(in, p, end);
                    if (id == null) {
                        stoppedAt = type;              // another kind: as before
                        ended = true;
                        if (refused != null) {
                            throw refused;
                        }
                        return;
                    }
                    if (id.hex() != null) {
                        ltxid = id.hex();
                    }
                    p = id.end();
                }
                case TtcMessage.TYPE_IMPLICIT_RESULT -> p = readImplicitResults(in, p, end);
                case TtcMessage.TYPE_IO_VECTOR -> p = skipIoVector(in, p);
                case TtcMessage.TYPE_PARAMETER -> p = skipReturnParameters(in, p);
                case TtcMessage.TYPE_ERROR -> {
                    readError(in, p);
                    ended = true;
                    if (refused != null) {
                        throw refused;
                    }
                    return;
                }
                default -> {
                    // Status, warnings, end of response: not parsed yet. The
                    // type is kept so that a caller can say what stopped the
                    // walk instead of silently returning too few rows.
                    stoppedAt = type;
                    ended = true;
                    if (refused != null) {
                        throw refused;
                    }
                    return;
                }
            }
        }
        if (refused != null) {
            throw refused;
        }
    }

    /**
     * Steps over the in/out vector a PL/SQL call is answered with.
     *
     * <p>It says which binds the server wrote into, and the values follow it.
     * Before this was handled the walk stopped here - not with an error, which
     * would have been easy to find, but by returning what it had, so the
     * outputs came back empty and the call looked as if the procedure had
     * done nothing.
     *
     * <p>The shape: a byte, the number of binds, five numbers that are zero,
     * one and zeros, and then <b>one flag byte per bind</b> - {@code 0x20}
     * where the client sent a value and {@code 0x10} where the server writes
     * one. A call with three binds is what distinguishes that last part from
     * a fixed pair: {@code 20 10} becomes {@code 20 10 10}.
     */
    private int skipIoVector(WireBuffer in, int at) {
        int p = at + 1;                                // a byte nobody has decoded
        long binds = number(in, p);
        p = skipNumber(in, p);
        for (int i = 0; i < 5; i++) {
            p = skipNumber(in, p);                     // always constant
        }
        return p + (int) binds;                        // one flag byte per bind
    }

    /** The row header, with the bit vector of columns that stayed the same. */
    private record Header(byte[] unchanged, int end) {
    }

    private static Header readHeader(WireBuffer in, int at) {
        int p = at;
        p++;                                           // flags
        p = skipNumber(in, p);                         // number of requests
        p = skipNumber(in, p);                         // iteration number
        p = skipNumber(in, p);                         // number of iterations
        p = skipNumber(in, p);                         // buffer length
        int length = in.getByte(p) & 0xff;
        long bytes = 0;
        for (int i = 0; i < length; i++) {
            bytes = (bytes << 8) | (in.getByte(p + 1 + i) & 0xff);
        }
        p += 1 + length;
        byte[] unchanged = null;
        // Up to eight bytes of length off the wire: cast to int, a large one
        // became a negative array size - found by the fuzzer. It cannot be
        // longer than the buffer the answer is in. (Not its limit: an answer
        // collected from several packets is read up to a position of its own.)
        long room = in.segment().byteSize() - p;
        if (bytes < 0 || bytes > room) {
            throw space.seclume.internal.WireBuffer.malformed("a bit vector of " + bytes
                    + " bytes in an answer with room for " + room);
        }
        if (bytes > 0) {
            p++;                                       // the length once more
            unchanged = new byte[(int) bytes]; // seclume-allow: a bit vector of the protocol, not a secret
            for (int i = 0; i < unchanged.length; i++) {
                unchanged[i] = in.getByte(p + i);
            }
            p += (int) bytes;
        }
        int keyLength = in.getByte(p) & 0xff;          // rxhrid
        p += 1 + (keyLength == 0 ? 0 : keyLength);
        if (keyLength > 0) {
            // What rxhrid announces is the row's rowid, and it follows as a
            // block of its own - see TtcDescribe, where the same pair stands
            // after the description of the first row. Only a "for update"
            // answer carries it.
            p = skipBlock(in, p);
        }
        return new Header(unchanged, p);
    }

    /**
     * The return parameters of a call - nothing here is needed, but the
     * message has to be walked over: behind it sits the error message, and
     * with it the cursor number that a fetch call needs. Stopping here is what
     * made large results end silently after the first block.
     */
    private static int skipReturnParameters(WireBuffer in, int at) {
        int p = at;
        long count = number(in, p);
        p = skipNumber(in, p);
        for (long i = 0; i < count; i++) {
            p = skipNumber(in, p);
        }
        long bytes = number(in, p);
        p = skipNumber(in, p);
        p += (int) bytes;
        long pairs = number(in, p);
        p = skipNumber(in, p);
        // Key and value each as a length and, only when it is not zero, a
        // block - the length once as a number and once as the block's prefix.
        // An 11g server answers a plain select with one such pair (an
        // eleven-byte value); read as bare blocks it shifted the walk off the
        // error message behind it, and the call waited for an end it had read.
        for (long i = 0; i < pairs; i++) {
            for (int part = 0; part < 2; part++) {     // key, value
                long length = number(in, p);
                p = skipNumber(in, p);
                if (length > 0) {
                    p = skipBlock(in, p);
                }
            }
            p = skipNumber(in, p);                     // flags
        }
        long registration = number(in, p);
        p = skipNumber(in, p);
        return p + (int) registration;
    }

    /**
     * The error message - which is also how the server says "no more rows".
     *
     * <p>{@code ORA-01403} is the end of the result and not a failure. Every
     * other number is one, and it is raised by the caller.
     *
     * <p>The layout is long and mostly of no interest, but none of it can be
     * skipped by arithmetic: a rowid sits in the middle, then three lists for
     * batch errors, and only after them the error number. That is why this
     * walks every field.
     *
     * <p><b>And the walk can run out.</b> Not every call answers with the full
     * block: a LOB operation sends a shorter one that ends before the batch
     * lists, and the walk then asks for a byte the message has not got. Until
     * {@code WireBuffer} checked its bounds this read past the limit into the
     * wiped remainder of the buffer, got zeros, and arrived at "error number
     * 0" - the right answer by accident. It is the right answer on purpose
     * too: a block that ends before the error number carries no error. So the
     * walk stops where the message does and keeps what it had.
     */
    private void readError(WireBuffer in, int at) {
        try {
            walkError(in, at);
        } catch (WireBuffer.Truncated shorterThanAStatementsBlock) {
            // Nothing more to read, and nothing more to report: errorNumber
            // stays 0, which is what the caller acts on.
        }
    }

    /** In the call status: a transaction is open on the session. */
    private static final long TRANSACTION_OPEN = 0x2;
    private boolean transactionOpen;

    /** Whether the server says that a transaction is open behind this call. */
    public boolean transactionOpen() {
        return transactionOpen;
    }

    private void walkError(WireBuffer in, int at) {
        int p = at;
        transactionOpen = (number(in, p) & TRANSACTION_OPEN) != 0;
        p = skipNumber(in, p);                         // call status
        p = skipNumber(in, p);                         // end-to-end sequence
        long currentRow = number(in, p);
        p = skipNumber(in, p);                         // current row number
        long shortNumber = number(in, p);
        p = skipNumber(in, p);                         // error number, old and short
        p = skipNumber(in, p);                         // array element error
        p = skipNumber(in, p);                         // array element error
        cursorId = (int) number(in, p);
        p = skipNumber(in, p);                         // cursor number
        p = skipNumber(in, p);                         // error position
        // Six single bytes, not five and a number. The sixth is the flag byte,
        // and a zero byte reads the same either way - which is why a statement
        // that failed with a flag of zero went through and an insert, whose
        // flag is not zero, ran off the message.
        p += 6;                                        // sql type, fatal, flags,
                                                       // cursor options, UPI, flags
        // The rowid: two numbers, a single byte, two more numbers. The byte in
        // the middle is the same trap once more.
        p = skipNumber(in, p);                         // relative block address
        p = skipNumber(in, p);                         // partition
        p += 1;
        p = skipNumber(in, p);                         // block number
        p = skipNumber(in, p);                         // slot number
        p = skipNumber(in, p);                         // operating system error
        p += 2;                                        // statement and call number
        p = skipNumber(in, p);                         // padding
        p = skipNumber(in, p);                         // successful iterations
        // The logical rowid: a length, and only if it is not zero does a
        // block follow. A select leaves it empty, an insert does not - which
        // is why the walk was right for years' worth of queries and ran off
        // the message on the first insert.
        long rowidLength = number(in, p);
        p = skipNumber(in, p);
        if (rowidLength > 0) {
            p = skipBlock(in, p);
        }

        p = skipList(in, p);                           // batch error codes
        p = skipList(in, p);                           // batch error offsets
        p = skipList(in, p);                           // batch error messages

        if (fieldVersion < FIELD_VERSION_12_1) {
            // An 11g server has neither the wide error number nor the wide
            // row count: the short fields at the start are all there is, and
            // the text follows the batch lists directly.
            errorNumber = (int) shortNumber;
            affectedRows = currentRow;
            exhausted = errorNumber == ORA_NO_DATA_FOUND;
            errorText = readErrorText(in, p, 0);
            return;
        }
        errorNumber = (int) number(in, p);
        p = skipNumber(in, p);
        // And right behind the number the count of rows the statement touched -
        // the one thing an update has to report back.
        affectedRows = number(in, p);
        exhausted = errorNumber == ORA_NO_DATA_FOUND;
        errorText = readErrorText(in, skipNumber(in, p),
                fieldVersion >= FIELD_VERSION_20_1 ? 2 : 0);
    }

    /** The first field version with the wide error number and row count. */
    private static final int FIELD_VERSION_12_1 = 7;
    /** The first with the SQL type and checksum in front of the error text. */
    private static final int FIELD_VERSION_20_1 = 14;

    /**
     * The server's own wording, behind the number.
     *
     * <p>Worth the walk: {@code ORA-00942} alone leaves a developer guessing,
     * while "table or view does not exist" ends the question - and a PL/SQL
     * block reports what it raised only here, in the text.
     *
     * <p>Up to two fields sit between the row count and the text - the SQL
     * type and a checksum, from 20.1 on - and the text itself is a length and
     * its bytes. Anything unexpected gives up quietly
     * and leaves the number to speak: an error must never turn into a second
     * error while it is being read.
     */
    private String readErrorText(WireBuffer in, int at, int skipped) {
        try {
            int p = at;
            for (int i = 0; i < skipped; i++) {
                p = skipNumber(in, p);                 // SQL type, server checksum
            }
            int length = in.getByte(p) & 0xff;
            if (length == 0 || length > 0xfd || p + 1 + length > in.limit()) {
                return null;
            }
            if (!sensitive.isEmpty()) {
                // From 23ai on the text quotes the row: ORA-03301, with column values (K:'...').
                space.seclume.internal.jdbc.SensitiveEcho.mask(in.segment(), p + 1,
                        p + 1 + length, sensitive);
            }
            int keep = in.position();
            in.position(p + 1);
            String text = in.readString(length);
            in.position(keep);
            return text.strip();
        } catch (RuntimeException e) {
            return null;                               // the number still stands
        }
    }

    /**
     * One of the three batch lists: a count, and only if it is not zero does
     * anything follow. For a single statement all three are empty, which is
     * the case this driver has seen.
     */
    private static int skipList(WireBuffer in, int at) {
        long count = number(in, at);
        int p = skipNumber(in, at);
        if (count == 0) {
            return p;
        }
        // Handled like any answer the driver cannot read: the connection is
        // broken with a sentence, not an IllegalStateException nobody catches -
        // found by the fuzzer.
        throw space.seclume.internal.WireBuffer.malformed("the answer carries a list of batch "
                + "errors, which this driver does not read yet");
    }

    private static int skipBlock(WireBuffer in, int at) {
        int length = in.getByte(at) & 0xff;
        return at + 1 + (length == 0 ? 0 : length);
    }

    /**
     * A length-prefixed number. The top bit of the length byte is the sign:
     * {@code 81 01} is -1, which is what 21c answers a PL/SQL call's output
     * bind with as its return code. Read as a length of 129 it sent the walk
     * past the end of the answer, and the call waited for bytes that never
     * came (compatibility run, 07.10.2026).
     */
    private static long number(WireBuffer in, int at) {
        int head = in.getByte(at) & 0xff;
        int length = head & 0x7f;
        long value = 0;
        for (int i = 0; i < length; i++) {
            value = (value << 8) | (in.getByte(at + 1 + i) & 0xff);
        }
        return (head & 0x80) != 0 ? -value : value;
    }

    private static int skipNumber(WireBuffer in, int at) {
        return at + 1 + (in.getByte(at) & 0x7f);
    }


    /**
     * The values the server wrote back into the {@code into} binds.
     *
     * <p>A DML returning answers with a {@code ROW_DATA} message in front of
     * everything else, and it carries one entry per output bind: how many rows
     * it stands for, the value itself, and a return code. There is no column
     * description - the client knows the shape from the binds it sent, which
     * is why this has to be asked for rather than discovered.
     */
    public java.util.List<byte[]> returned() {
        return returned;
    }

    /** Says how many output binds the answer will carry. */
    public void expectReturned(int count) {
        expectReturned(count, false);
    }

    /**
     * The same, saying whether they come from a PL/SQL call.
     *
     * <p>The two shapes differ by one field and the difference is invisible
     * until the values come out empty. A DML {@code returning} writes, per
     * bind, <b>how many rows it stands for</b>, then the value, then a
     * return code - it has to, because one statement can return many rows. A
     * PL/SQL bind has exactly one value and no count: the answer to
     * {@code begin p(:1, :2); end;} is {@code 07 02 C1 2B 00}, which is the
     * row-data marker, the number 42 and a return code of zero. Read with the
     * count expected, the value itself is eaten as the count and what is left
     * is an empty value - not an error, just nothing.
     */
    public void expectReturned(int count, boolean fromCall) {
        expectReturned(count, fromCall, null);
    }

    /**
     * The same again, saying which of the output binds is a cursor.
     *
     * <p>A cursor does not come back as a value. What arrives in its slot is
     * the <b>description of the result</b> the procedure opened, followed by
     * the number of the cursor it left open - so the slot has to be read as a
     * describe and not as bytes, and a reader that does not know which bind
     * is which walks off the end of the message.
     *
     * @param cursors one flag per output bind, in the order they were
     *                registered, or {@code null} when none is a cursor
     */
    public void expectReturned(int count, boolean fromCall, boolean[] cursors) {
        this.expectedReturned = count;
        this.returnedFromCall = fromCall;
        this.cursorBinds = cursors;
    }

    /** The same, for a result built in one expression. */
    public TtcResult expectingReturned(int count, boolean fromCall, boolean[] cursors) {
        expectReturned(count, fromCall, cursors);
        return this;
    }

    private boolean returnedFromCall;
    private boolean[] cursorBinds;
    private final java.util.List<Cursor> cursors = new java.util.ArrayList<>(1);

    /** A cursor an output bind brought back: its number and what it returns. */
    public record Cursor(int id, List<OracleColumn> columns) {
    }

    /**
     * The cursors the output binds brought back, in the order of those binds.
     *
     * <p>Empty for every call that has none, which is almost all of them.
     */
    public java.util.List<Cursor> cursors() {
        return cursors;
    }

    private int readReturned(WireBuffer in, int at) {
        int p = at;
        for (int i = 0; i < expectedReturned; i++) {
            if (cursorBinds != null && i < cursorBinds.length && cursorBinds[i]) {
                p = readCursorBind(in, p);
                continue;
            }
            long rows = 1;
            if (!returnedFromCall) {
                rows = number(in, p);                  // rows this bind stands for
                p = skipNumber(in, p);
            }
            // One value and its return code per row the statement touched: none for none, and
            // of two only the first was read - the second was taken for the next bind.
            for (long row = 0; row < rows; row++) {
                java.io.ByteArrayOutputStream value =
                        new java.io.ByteArrayOutputStream(32); // seclume-allow: a returned key, payload
                p = returnedValue(in, p, value);
                p = skipNumber(in, p);                 // return code
                // An empty value is a NULL output and belongs in the list -
                // leaving it out would shift every output after it.
                returned.add(value.toByteArray()); // seclume-allow: a returned key, payload
            }
        }
        return p;
    }

    /** Beyond 252 bytes a value comes in chunks, each with its length, and an empty one last. */
    private static final int CHUNKED = 0xfe;

    /**
     * One output value, in one piece or in chunks. The chunked form was not known here: an
     * output of more than 252 bytes came back cut, its first bytes the lengths, and whatever
     * stood behind it was read from the wrong place.
     */
    private int returnedValue(WireBuffer in, int at,
                              java.io.ByteArrayOutputStream value) { // seclume-allow: a returned key, payload
        int length = in.getByte(at) & 0xff;
        int p = at + 1;
        if (length != CHUNKED) {
            return copyReturned(in, p, length == 0xff ? 0 : length, value);
        }
        boolean big = TtcParameters.bigChunks(fieldVersion);
        while (true) {
            int chunk = in.getByte(p) & 0xff;
            if (big) {
                int digits = chunk;
                if (digits > 4) {
                    throw WireBuffer.malformed("a chunk length of " + digits + " bytes");
                }
                chunk = (int) number(in, p);
                p += digits;
            }
            p++;
            if (chunk == 0) {
                return p;
            }
            p = copyReturned(in, p, chunk, value);
        }
    }

    static int copyReturned(WireBuffer in, int at, int length,
                                    java.io.ByteArrayOutputStream value) { // seclume-allow: a returned key, payload
        if (length < 0 || length > in.segment().byteSize() - at) {
            throw WireBuffer.malformed("an output value of " + length
                    + " bytes in an answer that has fewer left");
        }
        for (int i = 0; i < length; i++) {
            value.write(in.getByte(at + i));
        }
        return at + length;
    }

    /**
     * One output bind that is a cursor.
     *
     * <p>The shape: a byte nobody has had to read, then the whole
     * {@code DESCRIBE_INFO} of the result the procedure opened - the same
     * structure a query is answered with - and then the cursor's number. The
     * rows are not here: they are fetched from that cursor afterwards, which
     * is what makes a {@code REF CURSOR} a cursor rather than a value.
     *
     * <p>An empty cursor - one the procedure opened over nothing, or left
     * unopened - describes no columns, and then there is no number either.
     */
    private int readCursorBind(WireBuffer in, int at) {
        int p = at + 1;
        TtcDescribe.Parsed described = TtcDescribe.read(in, p, false, fieldVersion);
        p = described.end();
        int id = (int) number(in, p);
        p = skipNumber(in, p);
        p = skipNumber(in, p);                         // return code, as for every other bind
        cursors.add(new Cursor(id, described.columns()));
        // The slot still has to appear among the returned values, or every
        // output after it is read one place to the left.
        returned.add(new byte[0]); // seclume-allow: an empty placeholder, not a value
        return p;
    }

    private final java.util.List<Cursor> implicitResults = new java.util.ArrayList<>(0);

    /**
     * The cursors the block handed to {@code DBMS_SQL.RETURN_RESULT}, in the
     * order it handed them over.
     *
     * <p>Empty for every statement that returned none, which is almost all.
     */
    public java.util.List<Cursor> implicitResults() {
        return implicitResults;
    }

    /**
     * The {@code IMPLICIT_RESULT} message, measured against Oracle 23ai.
     *
     * <p>A count, and per cursor: a length byte with that many bytes behind
     * it (zero in every answer seen), the description of the cursor's result
     * - the same shape a cursor bind carries, without the leading block a
     * {@code DESCRIBE_INFO} message has - and the cursor's number. No rows: as
     * with a {@code REF CURSOR} they are fetched from that number afterwards,
     * and a cursor over nothing still describes its columns.
     *
     * <p>The count comes off the wire and is held against what the answer
     * can carry before anything is built from it - every cursor costs at
     * least three bytes - so a hostile count ends in a refusal and not in a
     * loop or an allocation the size of the number.
     */
    private int readImplicitResults(WireBuffer in, int at, int end) {
        int p = at;
        long count = number(in, p);
        p = skipNumber(in, p);
        if (count < 0 || count > Math.max(0, end - p) / 3) {
            throw space.seclume.internal.WireBuffer.malformed("an answer that announces "
                    + count + " implicit results in " + Math.max(0, end - p) + " bytes");
        }
        for (long i = 0; i < count; i++) {
            int skipped = in.getByte(p) & 0xff;        // a length, and bytes nobody needs
            p += 1 + skipped;
            TtcDescribe.Parsed described = TtcDescribe.read(in, p, false, fieldVersion);
            p = described.end();
            long id = number(in, p);
            p = skipNumber(in, p);
            if (p > end || id <= 0 || id > 0xffff) {
                // A cursor without a usable number cannot be fetched, and one
                // read past the answer is not one the server sent.
                throw space.seclume.internal.WireBuffer.malformed("an implicit result with "
                        + "cursor number " + id + (p > end ? " past the end of the answer" : ""));
            }
            implicitResults.add(new Cursor((int) id, described.columns()));
        }
        return p;
    }

    /** The columns of the result. */
    public List<OracleColumn> columns() {
        return columns;
    }

    /** How many rows went through the handler. */
    public long rowCount() {
        return rowCount;
    }

    /** Whether the server said the result is finished - {@code ORA-01403}. */
    public boolean isExhausted() {
        return exhausted;
    }

    /** The cursor the server opened - a fetch call has to name it. */
    public int cursorId() {
        return cursorId;
    }

    /** The message type the walk stopped at, 0 if it read to the end. */
    public int stoppedAt() {
        return stoppedAt;
    }

    /**
     * How many rows the statement changed.
     *
     * <p>The server sends it right behind the error number, and only there -
     * an update that reports nothing back is an update whose result nobody can
     * check.
     */
    public long affectedRows() {
        return affectedRows;
    }

    /** What the server wrote about the error, or {@code null}. */
    public String errorText() {
        return space.seclume.internal.ServerText.printable(errorText);
    }

    /** The number the server reported; 1403 means "no more rows". */
    public int errorNumber() {
        return errorNumber;
    }

    /**
     * Whether the statement really failed.
     *
     * <p>{@code ORA-01403} is not a failure: it is how the server ends a
     * result. Everything else with a number is one. Getting this distinction
     * wrong in either direction is expensive - a driver that reports 1403
     * fails every successful query, and one that swallows all numbers turns a
     * broken statement into an empty result.
     */
    public boolean isFailure() {
        return errorNumber != 0 && errorNumber != ORA_NO_DATA_FOUND;
    }
}
