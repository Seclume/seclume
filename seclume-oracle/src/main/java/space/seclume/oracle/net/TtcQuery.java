package space.seclume.oracle.net;

import java.io.IOException;

import space.seclume.internal.WireBuffer;

/**
 * A statement, as TTC function 94.
 *
 * <p>One round trip does everything: the client sends the text, and the answer
 * already carries the column description, the rows and the end of the result.
 * Oracle has no separate parse and no separate fetch as long as the rows fit
 * into the answer - which is the shape worth building, not the three-step one.
 *
 * <p>The field list is derived from {@code python-oracledb} 4.0.2, Oracle's
 * own thin driver, which Oracle publishes under UPL-1.0 or Apache-2.0 - see
 * {@code PROVENANCE.md}. It is checked field by field by the unit tests. Two
 * details in it are the kind nobody guesses:
 *
 * <ul>
 *   <li>From server version 23.1 on there is an <b>eight-byte token number</b>
 *       right after the sequence number. It shifts every field behind it.</li>
 *   <li>The <b>sequence number counts per connection</b>. After the combined
 *       opening and the login it stands at three.</li>
 * </ul>
 */
public final class TtcQuery {

    /** Execute and fetch in one call. */
    public static final int FUNCTION = 94;

    // The option bits, as the reference client sets them.
    private static final int OPTION_PARSE = 0x0001;
    private static final int OPTION_BIND = 0x0008;
    private static final int OPTION_EXECUTE = 0x0020;
    private static final int OPTION_FETCH = 0x0040;
    private static final int OPTION_NOT_PLSQL = 0x8000;
    /**
     * Commit as soon as the statement has run - Oracle's auto-commit.
     *
     * <p>One bit, not a second round trip: the difference between
     * {@code 0x8029} and {@code 0x8129} for the same insert once with and
     * once without {@code autocommit}.
     */
    private static final int OPTION_COMMIT = 0x0100;

    /** A query without bind variables: parse it, run it, and send rows back. */
    public static final int OPTIONS_QUERY =
            OPTION_NOT_PLSQL | OPTION_FETCH | OPTION_EXECUTE | OPTION_PARSE;

    /**
     * Anything that returns no rows - an insert, a create table.
     *
     * <p>Without the fetch bit, and that is not a detail: asking to fetch from
     * a statement that produced no cursor answers {@code ORA-01003, no
     * statement parsed}. The bit is what tells the server whether rows are
     * expected at all.
     */
    public static final int OPTIONS_UPDATE =
            OPTION_NOT_PLSQL | OPTION_EXECUTE | OPTION_PARSE;

    /**
     * A bit that belongs on a PL/SQL block and on nothing else. Not decoded
     * further.
     */
    private static final int OPTION_PLSQL_BLOCK = 0x0400;

    /**
     * An anonymous PL/SQL block - {@code begin p(:1); end;}.
     *
     * <p>The difference from {@link #OPTIONS_UPDATE} is not a detail: the
     * mask there carries {@code OPTION_NOT_PLSQL}, whose name says what it
     * means, and a block sent with it makes the server answer
     * {@code ORA-03146: invalid buffer length for TTC field}. The mask a
     * procedure call wants is {@code 0x0429}.
     *
     * <p>The bind bit is <b>not</b> in here, although that mask has
     * it: it is added below for every statement that actually has binds, and
     * a block that has none must not carry it. Putting it in the constant
     * made {@code begin dbms_xa...; end;} - which binds nothing - fail with
     * {@code ORA-01009: missing mandatory parameter}, because the server then
     * waits for a bind section that was never sent.
     */
    public static final int OPTIONS_CALL =
            OPTION_PLSQL_BLOCK | OPTION_EXECUTE | OPTION_PARSE;

    /** The largest {@code LONG} the client will accept. */
    private static final long MAX_LONG_LENGTH = 0x7fffffffL;
    /** The fixed length of the {@code al8i4} field. */
    private static final int AL8I4_LENGTH = 13;
    /** Zero bytes between the last pointer and the statement text. */
    private static final int TAIL_ZEROES = 15;

    /**
     * How many of those zeroes a server of {@code fieldVersion} reads: al8blv,
     * al8dnam with their lengths and the upper half of the registration id
     * always; the DML row count pointers from 12.1; SQL signature and SQL id
     * from 12.2; the chunk ids from 12.2 EXT1. One too many and an 11g
     * server answers ORA-03120, an integer overflow in its conversion.
     */
    static int tailZeroes(int fieldVersion) {
        return fieldVersion >= FIELD_VERSION_12_2_EXT1 ? TAIL_ZEROES
                : fieldVersion >= FIELD_VERSION_12_2 ? TAIL_ZEROES - 2
                : fieldVersion >= FIELD_VERSION_12_1 ? TAIL_ZEROES - 7
                : TAIL_ZEROES - 10;
    }

    static final int FIELD_VERSION_12_1 = 7;
    static final int FIELD_VERSION_12_2 = 8;
    static final int FIELD_VERSION_12_2_EXT1 = 9;
    /** Up to this length a byte string carries a single length byte. */
    private static final int SHORT_LENGTH = 252;

    /**
     * How many rows the server sends along when none are expected.
     *
     * <p>One, not zero - that is what the reference client sends for an insert
     * or a create table, and it is not a free choice.
     */
    private static final int NO_ROWS_EXPECTED = 1;

    /** Where the number of iterations sits in the {@code al8i4} vector. */
    private static final int AL8I4_ITERATIONS = 1;
    /** Where the flag sits that a query sets. */
    private static final int AL8I4_QUERY = 7;
    /** A fixed value in the vector, always the same. */
    private static final int AL8I4_CONSTANT = 9;
    /** And what it is. */
    private static final int AL8I4_CONSTANT_VALUE = 0x8000;

    private TtcQuery() {
    }

    /**
     * Writes the call for a statement without bind variables.
     *
     * @param sequence      the message counter of this connection
     * @param prefetchRows  how many rows the server may send along
     */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows) {
        put(out, sequence, sql, prefetchRows, true, null);
    }

    /** Writes the call for a statement without bind variables. */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query) {
        put(out, sequence, sql, prefetchRows, query, null);
    }

    /**
     * Writes the call.
     *
     * @param query whether rows are expected back
     */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query, TtcBinds binds) {
        put(out, sequence, sql, prefetchRows, query, binds, 0, 1, null);
    }

    /**
     * Writes the call, with everything the caller may want to decide.
     *
     * @param cursorId   the cursor the server already opened for this text, or
     *                   0 to have it parse the text anew
     * @param iterations how many sets of values follow - one for a normal
     *                   statement, one per row for a batch
     * @param rows       supplies the values for row {@code i}, or {@code null}
     */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query, TtcBinds binds, int cursorId, int iterations,
                           Rows rows) {
        put(out, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows, false);
    }

    /**
     * Writes the call, with everything the caller may want to decide.
     *
     * @param autoCommit whether the server should commit when it is done
     */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query, TtcBinds binds, int cursorId, int iterations,
                           Rows rows, boolean autoCommit) {
        put(out, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows,
                autoCommit, false);
    }

    /** The same, for a statement that may be an anonymous PL/SQL block. */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query, TtcBinds binds, int cursorId, int iterations,
                           Rows rows, boolean autoCommit, boolean plsql) {
        put(out, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows,
                autoCommit, plsql, TtcDataTypes.FIELD_VERSION);
    }

    /** The same for a server of {@code fieldVersion} - see {@link #tailZeroes}. */
    public static void put(WireBuffer out, int sequence, String sql, int prefetchRows,
                           boolean query, TtcBinds binds, int cursorId, int iterations,
                           Rows rows, boolean autoCommit, boolean plsql, int fieldVersion) {
        byte[] text = cursorId == 0
                ? sql.getBytes(java.nio.charset.StandardCharsets.UTF_8) // seclume-allow: statement text, never a secret
                : null;

        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) FUNCTION);
        out.putByte((byte) sequence);
        TtcParameters.putNumber(out, 0);                  // token number

        int count = binds == null ? 0 : binds.count();
        int options = plsql ? OPTIONS_CALL : query ? OPTIONS_QUERY : OPTIONS_UPDATE;
        if (cursorId != 0) {
            // The server already has this statement under that number, so it
            // must not parse it again - and the text is not sent at all. That
            // is not only cheaper: a parse opens a <b>new</b> cursor every
            // time, and a connection that keeps parsing the same statement
            // runs into ORA-01000, maximum open cursors, after a few hundred
            // executions.
            options &= ~OPTION_PARSE;
        }
        if (count > 0) {
            options |= OPTION_BIND;
        }
        if (autoCommit && !query) {
            // Auto-commit is a bit in this mask, not a second statement. A
            // driver that leaves it out and sends no commit of its own writes
            // data that is rolled back when the connection closes - which is
            // what this one did.
            options |= OPTION_COMMIT;
        }
        TtcParameters.putNumber(out, options);
        TtcParameters.putNumber(out, cursorId);
        out.putByte((byte) (cursorId == 0 ? 1 : 0));      // pointer: statement text
        TtcParameters.putNumber(out, text != null ? text.length : 0);
        out.putByte((byte) 1);                            // pointer: vector
        TtcParameters.putNumber(out, AL8I4_LENGTH);
        out.putByte((byte) 0);                            // pointer: al8o4
        out.putByte((byte) 0);                            // pointer: al8o4l
        TtcParameters.putNumber(out, 0);                  // prefetch buffer size
        TtcParameters.putNumber(out, query ? prefetchRows : NO_ROWS_EXPECTED);
        TtcParameters.putNumber(out, MAX_LONG_LENGTH);
        out.putByte((byte) (count > 0 ? 1 : 0));          // pointer: binds
        TtcParameters.putNumber(out, count);              // number of binds
        for (int i = 0; i < 5; i++) {
            out.putByte((byte) 0);                        // al8app, al8txn, al8txl, al8kv, al8kvl
        }
        out.putByte((byte) 0);                            // pointer: defines
        TtcParameters.putNumber(out, 0);                  // number of defines
        TtcParameters.putNumber(out, 0);                  // registration id, lower half
        out.putByte((byte) 0);                            // pointer: al8objlist
        out.putByte((byte) 1);                            // pointer: al8objlen
        // From here to the statement text everything is zero, and how many
        // zeroes there are depends on what the server can do: al8blv, al8dnam,
        // the upper half of the registration id, al8pidmlrc, and from 12.2 on
        // the SQL signature and the SQL id. Which of those the reference client
        // writes is decided by capability flags we do not evaluate - so the
        // count is fixed rather than derived. All of them
        // are zero for a query without bind variables, so the number is the
        // only thing that matters.
        out.putZeroes(tailZeroes(fieldVersion));

        if (cursorId == 0) {
            putBytes(out, text, TtcParameters.bigChunks(fieldVersion));
        }
        putAl8i4(out, query, cursorId, iterations, prefetchRows);
        if (count > 0) {
            try {
                long[] sizes = null;
                Object[] likes = null;
                if (rows != null) {
                    sizes = new long[count]; // seclume-allow: buffer sizes of a batch, not a secret
                    likes = new Object[count];
                    for (int row = 0; row < iterations; row++) {
                        rows.bind(row);
                        binds.measure(sizes, likes);
                    }
                }
                binds.putDescriptors(out, sizes, likes, fieldVersion);
                // Outputs only in a statement - "insert ... returning id into
                // :1" with no value of its own: then there is no row of
                // values to send, and an empty one is what the server refused
                // with ORA-03146. Not so for a PL/SQL call: its outputs have
                // slots in the row - a cursor's carries the number 0 - and a
                // call with nothing but a cursor out, sent without them, left
                // the server waiting for a row that never came.
                boolean values = plsql || binds.hasInput();
                for (int row = 0; row < iterations && values; row++) {
                    if (rows != null) {
                        rows.bind(row);
                    }
                    binds.putValues(out);
                }
            } catch (java.sql.SQLException e) {
                throw new IllegalArgumentException(e.getMessage(), e);
            }
        }
    }

    /** Supplies the values of one row of a batch. */
    @FunctionalInterface
    public interface Rows {
        void bind(int row) throws java.sql.SQLException;
    }

    /**
     * The thirteen numbers of the call.
     *
     * <p>Field 1 is the one that cost a round trip per prepared query for a
     * while. It is <b>how many rows the execute itself may bring back</b>, and
     * it was zero for every query. On the first execution that goes unnoticed:
     * the server answers with the prefetch anyway. On a <b>re-execution of an
     * existing cursor</b> it does not - it answers with no rows at all, and
     * every prepared query paid a fetch to get what should have come with the
     * execute. With the field at zero a second run costs two round trips;
     * with it at the prefetch count it costs one.
     *
     * <p>It stays zero on a <b>first</b> execution, which the byte-level unit
     * tests hold the driver to - there the server answers with rows
     * regardless.
     *
     * <p>Which of the thirteen are not zero depends on what the statement is,
     * and that is not a detail: a statement that returns no rows has to say
     * <b>one iteration</b> in the same field, and one that does sets a flag
     * further along instead. With the query shape sent for a
     * {@code create table} the server answers {@code ORA-01003, no statement
     * parsed} - it parsed the text and then ran it zero times.
     */
    private static void putAl8i4(WireBuffer out, boolean query, int cursorId,
                                 int iterations, int prefetchRows) {
        for (int i = 0; i < AL8I4_LENGTH; i++) {
            long value = switch (i) {
                // One where the text is parsed, zero where an existing cursor
                // is executed again.
                case 0 -> cursorId == 0 ? 1 : 0;
                // Zero on a first execution, which the byte-level unit tests
                // hold it to. On a re-execution the prefetch count goes in, which
                // is the whole point: see the javadoc above.
                case AL8I4_ITERATIONS -> query
                        ? (cursorId == 0 ? 0 : prefetchRows) : iterations;
                case AL8I4_QUERY -> query ? 1 : 0;
                case AL8I4_CONSTANT -> AL8I4_CONSTANT_VALUE;
                default -> 0;
            };
            TtcParameters.putNumber(out, value);
        }
    }

    /**
     * A byte string, in one piece or in chunks.
     *
     * <p>Up to 252 bytes a single length byte is enough. Beyond that the
     * length byte is {@code 0xfe} and the bytes follow in chunks, each with
     * its own length, closed by a zero. Metadata queries are longer than 252
     * bytes almost by definition, so this is not an exotic path.
     */
    private static void putBytes(WireBuffer out, byte[] text, boolean bigChunks) {
        if (text.length <= SHORT_LENGTH) {
            out.putByte((byte) text.length);
            out.putBytes(java.lang.foreign.MemorySegment.ofArray(text), 0, text.length);
            return;
        }
        TtcParameters.putChunked(out, java.lang.foreign.MemorySegment.ofArray(text), 0,
                text.length, bigChunks);
    }

    /** Sends the call on its own packet. */
    public static void send(NsChannel channel, int sequence, String sql, int prefetchRows,
                            boolean query) throws IOException {
        send(channel, sequence, sql, prefetchRows, query, null);
    }

    /** Sends the call on its own packet. */
    public static void send(NsChannel channel, int sequence, String sql, int prefetchRows,
                            boolean query, TtcBinds binds) throws IOException {
        send(channel, sequence, sql, prefetchRows, query, binds, 0, 1, null);
    }

    /** Sends the call on its own packet, with cursor and iterations. */
    public static void send(NsChannel channel, int sequence, String sql, int prefetchRows,
                            boolean query, TtcBinds binds, int cursorId, int iterations,
                            Rows rows) throws IOException {
        send(channel, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows,
                false);
    }

    /** Sends the call on its own packet, with the commit flag. */
    public static void send(NsChannel channel, int sequence, String sql, int prefetchRows,
                            boolean query, TtcBinds binds, int cursorId, int iterations,
                            Rows rows, boolean autoCommit) throws IOException {
        send(channel, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows,
                autoCommit, false);
    }

    // ---- defines --------------------------------------------------------

    /** Tells the server how to hand the columns back - nothing is run. */
    private static final int OPTION_DEFINE = 0x0010;
    /** In a define's continuation flags: send the LOB's value with it. */
    private static final long LOB_PREFETCH = 0x2000000L;
    /** How much of a JSON value may come in the row - its limit, 32 MB. */
    static final int JSON_INLINE = 32 * 1024 * 1024;
    /** And of a VECTOR - 1 MB, more than the largest one there is. */
    static final int VECTOR_INLINE = 1024 * 1024;

    /**
     * Gives an open cursor a define for every column: JSON and VECTOR asked
     * for in the row, everything else as it was described, so the rows keep
     * the shape they had. The server keeps the define with the cursor; every
     * later execution of it brings the values inline.
     */
    public static void sendDefine(NsChannel channel, int sequence, int cursorId,
                                  java.util.List<OracleColumn> columns) throws IOException {
        WireBuffer out = channel.beginData();
        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) FUNCTION);
        out.putByte((byte) sequence);
        TtcParameters.putNumber(out, 0);                  // token number
        TtcParameters.putNumber(out, OPTION_DEFINE);
        TtcParameters.putNumber(out, cursorId);
        out.putByte((byte) 0);                            // pointer: statement text
        TtcParameters.putNumber(out, 0);
        out.putByte((byte) 1);                            // pointer: vector
        TtcParameters.putNumber(out, AL8I4_LENGTH);
        out.putByte((byte) 0);                            // pointer: al8o4
        out.putByte((byte) 0);                            // pointer: al8o4l
        TtcParameters.putNumber(out, 0);                  // prefetch buffer size
        TtcParameters.putNumber(out, 0);                  // rows
        TtcParameters.putNumber(out, MAX_LONG_LENGTH);
        out.putByte((byte) 0);                            // pointer: binds
        TtcParameters.putNumber(out, 0);
        for (int i = 0; i < 5; i++) {
            out.putByte((byte) 0);                        // al8app, al8txn, al8txl, al8kv, al8kvl
        }
        out.putByte((byte) 1);                            // pointer: defines
        TtcParameters.putNumber(out, columns.size());
        TtcParameters.putNumber(out, 0);                  // registration id, lower half
        out.putByte((byte) 0);                            // pointer: al8objlist
        out.putByte((byte) 1);                            // pointer: al8objlen
        out.putZeroes(tailZeroes(channel.ttcFieldVersion()));
        putAl8i4(out, true, cursorId, 0, 0);
        for (OracleColumn column : columns) {
            boolean inline = column.needsDefine();
            int size = column.type() == OracleColumn.TYPE_JSON ? JSON_INLINE
                    : column.type() == OracleColumn.TYPE_VECTOR ? VECTOR_INLINE
                    : column.bufferSize();
            out.putByte((byte) column.type());
            out.putByte((byte) 1);                        // flags: indicators
            out.putByte((byte) 0);                        // precision
            out.putByte((byte) 0);                        // scale
            TtcParameters.putNumber(out, size);
            TtcParameters.putNumber(out, 0);              // largest number of array elements
            TtcParameters.putNumber(out, inline ? LOB_PREFETCH : 0);
            out.putByte((byte) 0);                        // object id
            TtcParameters.putNumber(out, 0);              // version
            TtcParameters.putNumber(out, column.charset());
            out.putByte((byte) (column.charset() == OracleColumn.AL16UTF16 ? 2
                    : column.charset() != 0 ? 1 : 0));    // character set form
            TtcParameters.putNumber(out, inline ? size : 0);  // how much may come inline
            if (channel.ttcFieldVersion() >= FIELD_VERSION_12_2) {
                TtcParameters.putNumber(out, 0);          // oaccolid
            }
        }
        channel.sendData();
    }

    /** Execute an open cursor again and bring the first rows - the short call. */
    public static final int FUNCTION_AGAIN_AND_FETCH = 78;

    /**
     * A query run again on the cursor it ran on before, with variables of the
     * same description: the cursor number, how many rows may come with the
     * answer, and the values.
     *
     * <p>The full call ({@link #put}) describes every variable again - type,
     * size, character set - and the server reads all of it again. This one
     * leaves that out, which is what the reference client sends for a
     * prepared query from its second execution on: 15 bytes instead of 87 for
     * a query with one number, and less work on the server. It is only right
     * where the server's description of the variables still holds, which the
     * caller decides - see OracleSession#sameShape.
     */
    public static void sendAgain(NsChannel channel, int sequence, int cursorId,
                                 int prefetchRows, TtcBinds binds) throws IOException {
        putAgain(channel.beginData(), sequence, cursorId, prefetchRows, binds);
        channel.sendData();
    }

    /** The short call into {@code out} - see {@link #sendAgain}. */
    public static void putAgain(WireBuffer out, int sequence, int cursorId, int prefetchRows,
                                TtcBinds binds) {
        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) FUNCTION_AGAIN_AND_FETCH);
        out.putByte((byte) sequence);
        TtcParameters.putNumber(out, 0);                  // token number
        TtcParameters.putNumber(out, cursorId);
        TtcParameters.putNumber(out, prefetchRows);
        TtcParameters.putNumber(out, OPTION_EXECUTE | OPTION_FETCH);
        TtcParameters.putNumber(out, 0);                  // the second options, none
        if (binds != null && binds.count() > 0) {
            try {
                binds.putValues(out);
            } catch (java.sql.SQLException e) {
                throw new IllegalArgumentException(e.getMessage(), e);
            }
        }
    }

    /** The same, saying whether the statement is an anonymous PL/SQL block. */
    public static void send(NsChannel channel, int sequence, String sql, int prefetchRows,
                            boolean query, TtcBinds binds, int cursorId, int iterations,
                            Rows rows, boolean autoCommit, boolean plsql) throws IOException {
        WireBuffer out = channel.beginData();
        put(out, sequence, sql, prefetchRows, query, binds, cursorId, iterations, rows,
                autoCommit, plsql, channel.ttcFieldVersion());
        channel.sendData();
    }
}
