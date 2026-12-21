package space.seclume.oracle.net;

import space.seclume.internal.WireBuffer;

/**
 * The logical transaction id a Transaction Guard service hands out - what lets
 * a client find out, after a lost COMMIT answer, whether that COMMIT applied.
 *
 * <p>It arrives as a <i>server piggyback</i> (message type 23) of kind 7: at
 * the login, at the end of the first stage's answer, and after every call
 * that committed. Each time it is the id of the <b>next</b> transaction, so
 * the one a COMMIT runs under is known before the COMMIT is sent - measured
 * against 23ai Free on 21.12.2026: asked afterwards, the id that came with
 * commit k said "committed" for commit k + 1 and "not committed" for the one
 * still to come. A service without {@code COMMIT_OUTCOME} sends none.
 *
 * <pre>
 *   17            server piggyback
 *   07            kind: logical transaction id
 *   01 38         its length, as a number (56)
 *   38 ...        the 56 bytes, with their own length byte
 * </pre>
 *
 * <p>The id is not a secret: a database id, an instance, a session's GUID and
 * a counter. Bytes 4 to 7 are the id of the (pluggable) database, little
 * endian, which is what lets the question go only to the same database.
 */
public final class TtcLtxid {

    /** The kind of server piggyback that carries it. */
    public static final int KIND = 7;
    /**
     * The kind in front of it at the login: the replay context of Application
     * Continuity, which this driver does not use - stepped over.
     */
    public static final int KIND_REPLAY_CONTEXT = 8;

    /** The longest id taken: 56 bytes today; anything far beyond is not one. */
    private static final int MOST_BYTES = 128;

    /** An id read, as hex, and where the message after it starts. */
    public record Read(String hex, int end) {
    }

    private TtcLtxid() {
    }

    /**
     * Steps over a replay context: a count and a byte, two numbers (flags and
     * an error code), a queue byte, and the context itself - a number giving
     * its length, then the bytes with their own length byte.
     *
     * <pre>
     *   01 01  15  00  00  01  01 e8  e8 ...232 bytes
     * </pre>
     */
    private static Read replayContext(WireBuffer in, int at, int end) {
        int p = at;
        p = number(in, p, end, null);                 // how many
        if (p < 0) {
            return null;
        }
        p++;                                           // a length byte
        p = number(in, p, end, null);                 // flags
        if (p < 0) {
            return null;
        }
        p = number(in, p, end, null);                 // error code
        if (p < 0) {
            return null;
        }
        p++;                                           // queue
        long[] length = new long[1];
        p = number(in, p, end, length);
        if (p < 0 || length[0] < 0) {
            return null;
        }
        if (length[0] == 0) {
            return new Read(null, p);
        }
        // One length byte that says the same: a chunked context (0xfe) or
        // one that disagrees is not read here.
        if (length[0] > 0xfc || (in.getByte(p) & 0xff) != length[0] || p + 1 + length[0] > end) {
            return null;
        }
        return new Read(null, p + 1 + (int) length[0]);
    }

    /** A length-prefixed number at {@code at}: where it ends, or -1. */
    private static int number(WireBuffer in, int at, int end, long[] value) {
        if (at >= end) {
            return -1;
        }
        int head = in.getByte(at) & 0xff;
        if ((head & 0x80) != 0 || head > 4 || at + 1 + head > end) {
            return -1;
        }
        long v = 0;
        for (int i = 0; i < head; i++) {
            v = (v << 8) | (in.getByte(at + 1 + i) & 0xff);
        }
        if (value != null) {
            value[0] = v;
        }
        return at + 1 + head;
    }

    /**
     * Reads the piggyback whose kind byte is at {@code at} - the position
     * just behind the type byte 23: an id, or a replay context stepped over
     * (then {@link Read#hex} is {@code null}). {@code null} when it is
     * neither, or does not read as one: the caller then treats the type as it
     * always has. Strict on purpose - an id read from the wrong bytes would be
     * asked about and could be reported as not committed when the real one
     * was.
     */
    public static Read at(WireBuffer in, int at, int end) {
        try {
            if (at + 2 >= end) {
                return null;
            }
            int kind = in.getByte(at) & 0xff;
            if (kind == KIND_REPLAY_CONTEXT) {
                return replayContext(in, at + 1, end);
            }
            if (kind != KIND) {
                return null;
            }
            int p = at + 1;
            int head = in.getByte(p) & 0xff;
            if ((head & 0x80) != 0 || head > 4) {
                return null;
            }
            long length = 0;
            for (int i = 0; i < head; i++) {
                length = (length << 8) | (in.getByte(p + 1 + i) & 0xff);
            }
            p += 1 + head;
            if (length == 0) {
                return new Read(null, p);
            }
            if (length > MOST_BYTES || (in.getByte(p) & 0xff) != length || p + 1 + length > end) {
                return null;
            }
            int bytes = (int) length;                    // at most MOST_BYTES, checked above
            StringBuilder hex = new StringBuilder(bytes * 2);
            for (int i = 0; i < bytes; i++) {
                int b = in.getByte(p + 1 + i) & 0xff;
                hex.append(Character.forDigit(b >> 4, 16)).append(Character.forDigit(b & 15, 16));
            }
            return new Read(hex.toString(), p + 1 + bytes);
        } catch (RuntimeException misread) {
            return null;
        }
    }
}
