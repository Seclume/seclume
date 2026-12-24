package space.seclume.oracle.jdbc;

import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.io.StringReader;
import java.io.Writer;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.NClob;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;

import space.seclume.internal.WireBuffer;
import space.seclume.oracle.OracleSession;
import space.seclume.oracle.net.TtcLob;

/**
 * A {@code CLOB} or {@code BLOB} that stays on the server until it is asked for.
 *
 * <p>The row carries a locator, not the value - 112 bytes for a persistent
 * LOB; a temporary one is 38, which is why the length travels in the message
 * rather than being assumed. This holds a copy of
 * that locator and fetches what a caller actually wants - which is the point of
 * {@code Clob} and {@code Blob} in the first place: a value that need not fit
 * in memory. {@code getSubString(1000, 4096)} costs one round trip and brings
 * 4096 characters, not the other 195 904.
 *
 * <p>Oracle counts from 1, and the offset and amount of a read are fields of
 * the call. A read
 * past the end yields nothing, which is how the streams below know they are
 * done - they never ask for a length. There is an operation for the length
 * (0x0001) and {@link #length} uses it, but a stream that asked first would pay
 * a round trip for a number it does not need.
 *
 * <p>The locator lives in native memory, like everything else here. It is not a
 * secret - it names a value, it does not carry one - but it also has no
 * business on the Java heap when nothing forces it there.
 */
final class OraLob implements AutoCloseable {

    /** How much one block of a stream fetches - characters or bytes. */
    private static final int BLOCK = 8000;

    private final OraConnection connection;
    /**
     * The borrow the LOB was read in. It went to the session itself, past every check of the
     * connection: a LOB kept after the borrow read on while the connection was back in its
     * pool, or another borrower's, on the same socket (review, 15.12.2026).
     */
    private final long borrow;
    private final WireBuffer locator;
    /**
     * How long the locator is, as the row said: 112 bytes from 23ai, but an
     * 11g server sends 148 for the same column - its locator lists more of
     * the LOB's blocks. Cut to 112, the list ended early, and a read beyond
     * the blocks it still named sent the server to an address that was not
     * there: ORA-00600 [25012].
     */
    private final int locatorLength;
    private boolean freed;
    /** Whether it is an NCLOB, whose characters are UTF-16 whatever the database's are. */
    private final boolean nationalCharacters;

    private OraLob(OraConnection connection, WireBuffer source, int at, int length,
                   boolean nationalCharacters) {
        this.nationalCharacters = nationalCharacters;
        this.connection = connection;
        this.borrow = connection.borrow();
        this.locatorLength = length > 0 ? length : TtcLob.LOCATOR_LENGTH;
        this.locator = new WireBuffer(locatorLength);
        this.locator.putBytes(source.segment(), at, locatorLength);
    }

    /** Takes its own copy of the locator: the row it came from moves on. */
    static Clob clob(OraConnection connection, WireBuffer source, int at, int length,
                     boolean nationalCharacters) {
        return new AsClob(new OraLob(connection, source, at, length, nationalCharacters));
    }

    static Blob blob(OraConnection connection, WireBuffer source, int at, int length) {
        return new AsBlob(new OraLob(connection, source, at, length, false));
    }

    /** The session, for this borrow only. */
    private OracleSession session() throws SQLException {
        connection.checkBorrow(borrow);
        return connection.session();
    }

    /**
     * Reads {@code amount} units from {@code offset}, counted from 1.
     *
     * <p>The caller owns the buffer that comes back and closes it.
     */
    private WireBuffer read(long offset, long amount) throws SQLException {
        if (freed) {
            throw new SQLException("this LOB has been freed", "HY000");
        }
        WireBuffer value = new WireBuffer(1024);
        try {
            session().readLob(locator, 0, locatorLength, offset, amount, value);
        } catch (SQLException | RuntimeException e) {
            value.close();                 // native memory - see NsChannel.writeBreak
            throw e;
        }
        return value;
    }

    /** A UTF-16 code unit as Oracle sends it: big-endian, wherever it starts. */
    static final java.lang.foreign.ValueLayout.OfChar CHAR_BIG_ENDIAN =
            java.lang.foreign.ValueLayout.JAVA_CHAR_UNALIGNED.withOrder(
                    java.nio.ByteOrder.BIG_ENDIAN);

    /** Chars moved per copy into the builder - see {@link #utf16Text}. */
    private static final int CHUNK = 4096;

    private String text(WireBuffer value) {
        return text(value, locator, 0, locatorLength, nationalCharacters);
    }

    /** The bit of a locator that says its database's characters vary in length. */
    private static final int VARYING_CHARSET = 0x80;
    /** Where that bit is: the third flag byte, the locator's own two length bytes left out. */
    private static final int CHARSET_FLAG_AT = 4;

    /**
     * Characters out of a LOB, in the form this locator's come in.
     *
     * <p>UTF-16 for a database whose character set varies in length, AL32UTF8 among them, and
     * for an NCLOB. A database with one byte to a character - WE8MSWIN1252, WE8ISO8859P15 -
     * sends a CLOB in the client's own set, and that is UTF-8 here: read as UTF-16, two
     * characters became a wrong one, for every CLOB of such a database. The locator says
     * which, and python-oracledb goes by the same bit.
     */
    static String text(WireBuffer value, WireBuffer locator, int at, int length,
                       boolean nationalCharacters) {
        if (nationalCharacters || length <= CHARSET_FLAG_AT
                || (locator.getByte(at + CHARSET_FLAG_AT) & VARYING_CHARSET) != 0) {
            return utf16Text(value);
        }
        // seclume-allow: user payload as text, not a secret
        return new String(bytesOf(value), java.nio.charset.StandardCharsets.UTF_8);
    }

    private static byte[] bytes(WireBuffer value) {
        return bytesOf(value);
    }

    /**
     * Oracle sends character data as UTF-16, big-endian: copied a chunk at a
     * time rather than a byte at a time, into a builder that keeps Latin-1
     * text at a byte a char. The same chars as before - a lone surrogate kept
     * as it came, which the JDK's UTF-16 decoder would replace.
     */
    static String utf16Text(WireBuffer value) {
        int chars = value.position() / 2;
        StringBuilder out = new StringBuilder(chars); // seclume-allow: user payload as text, not a secret
        char[] chunk = new char[Math.min(chars, CHUNK)]; // seclume-allow: user payload on its way to a String, not a secret
        java.lang.foreign.MemorySegment from = value.segment();
        for (int done = 0; done < chars; done += chunk.length) {
            int now = Math.min(chunk.length, chars - done);
            java.lang.foreign.MemorySegment.copy(from, CHAR_BIG_ENDIAN, 2L * done, chunk, 0, now);
            out.append(chunk, 0, now);
        }
        return out.toString();
    }

    /** The whole value as bytes, in one copy. */
    static byte[] bytesOf(WireBuffer value) {
        int length = value.position();
        byte[] out = new byte[length]; // seclume-allow: user payload as bytes, not a secret
        value.copyOut(0, out, length);
        return out;
    }

    String substring(long position, int length) throws SQLException {
        try (WireBuffer value = read(position, length)) {
            return text(value);
        }
    }

    byte[] slice(long position, int length) throws SQLException {
        try (WireBuffer value = read(position, length)) {
            return bytes(value);
        }
    }

    /**
     * How long the value is - one call, and the value stays on the server.
     *
     * <p>This used to read the whole thing and count, which was correct and
     * needlessly expensive. Oracle has an operation for it (0x0001); the
     * message is the one a read uses, with offset and amount at zero - every
     * byte of it covered by a unit test.
     */
    long length() throws SQLException {
        if (freed) {
            throw new SQLException("this LOB has been freed", "HY000");
        }
        return session().lobLength(locator, 0, locatorLength);
    }

    /** Reads in blocks, one round trip each, and stops when a block comes back empty. */
    Reader reader() {
        return new Reader() {
            private long next = 1;
            private String block = "";
            private int at;
            private boolean ended;

            @Override
            // seclume-allow: the caller's buffer for user payload - Reader.read has this shape
            public int read(char[] target, int offset, int length) throws java.io.IOException {
                if (at >= block.length()) {
                    if (ended) {
                        return -1;
                    }
                    try {
                        block = substring(next, BLOCK);
                    } catch (SQLException e) {
                        throw new java.io.IOException(e);
                    }
                    if (block.isEmpty()) {
                        ended = true;
                        return -1;
                    }
                    next += block.length();
                    ended = block.length() < BLOCK;
                    at = 0;
                }
                int count = Math.min(length, block.length() - at);
                block.getChars(at, at + count, target, offset);
                at += count;
                return count;
            }

            @Override
            public void close() {
                // The LOB itself is closed by whoever owns it.
            }
        };
    }

    InputStream stream() {
        return new InputStream() {
            private long next = 1;
            private byte[] block = new byte[0]; // seclume-allow: user payload, not a secret
            private int at;
            private boolean ended;

            @Override
            public int read() throws java.io.IOException {
                byte[] one = new byte[1]; // seclume-allow: user payload, not a secret
                int count = read(one, 0, 1);
                return count < 0 ? -1 : one[0] & 0xff;
            }

            @Override
            public int read(byte[] target, int offset, int length) throws java.io.IOException {
                if (at >= block.length) {
                    if (ended) {
                        return -1;
                    }
                    try {
                        block = slice(next, BLOCK);
                    } catch (SQLException e) {
                        throw new java.io.IOException(e);
                    }
                    if (block.length == 0) {
                        ended = true;
                        return -1;
                    }
                    next += block.length;
                    ended = block.length < BLOCK;
                    at = 0;
                }
                int count = Math.min(length, block.length - at);
                System.arraycopy(block, at, target, offset, count);
                at += count;
                return count;
            }
        };
    }

    @Override
    public void close() {
        if (!freed) {
            freed = true;
            locator.close();
        }
    }

    private static SQLFeatureNotSupportedException readOnly() {
        return new SQLFeatureNotSupportedException(
                "seclume reads LOBs but does not write through a locator - "
                + "set the value as a String or byte[] on the statement instead");
    }

    /** The {@code Clob} face of it. */
    private static final class AsClob implements NClob {

        private final OraLob lob;

        AsClob(OraLob lob) {
            this.lob = lob;
        }

        @Override
        public long length() throws SQLException {
            return lob.length();
        }

        @Override
        public String getSubString(long position, int length) throws SQLException {
            return lob.substring(position, length);
        }

        @Override
        public Reader getCharacterStream() {
            return lob.reader();
        }

        @Override
        public Reader getCharacterStream(long position, long length) throws SQLException {
            return new StringReader(lob.substring(position, (int) length));
        }

        @Override
        public InputStream getAsciiStream() {
            // The LOB's bytes went out as they came: UTF-16, a zero between two letters.
            Reader text = lob.reader();
            return new InputStream() {
                @Override
                public int read() throws java.io.IOException {
                    int c = text.read();
                    return c < 0x80 ? c : '?';
                }
            };
        }

        @Override
        public long position(String searched, long start) throws SQLException {
            throw readOnly();
        }

        @Override
        public long position(Clob searched, long start) throws SQLException {
            throw readOnly();
        }

        @Override
        public int setString(long position, String value) throws SQLException {
            throw readOnly();
        }

        @Override
        public int setString(long position, String value, int offset, int length)
                throws SQLException {
            throw readOnly();
        }

        @Override
        public OutputStream setAsciiStream(long position) throws SQLException {
            throw readOnly();
        }

        @Override
        public Writer setCharacterStream(long position) throws SQLException {
            throw readOnly();
        }

        @Override
        public void truncate(long length) throws SQLException {
            throw readOnly();
        }

        @Override
        public void free() {
            lob.close();
        }
    }

    /** The {@code Blob} face of it. */
    private static final class AsBlob implements Blob {

        private final OraLob lob;

        AsBlob(OraLob lob) {
            this.lob = lob;
        }

        @Override
        public long length() throws SQLException {
            return lob.length();
        }

        @Override
        public byte[] getBytes(long position, int length) throws SQLException {
            return lob.slice(position, length);
        }

        @Override
        public InputStream getBinaryStream() {
            return lob.stream();
        }

        @Override
        public InputStream getBinaryStream(long position, long length) throws SQLException {
            return new java.io.ByteArrayInputStream(lob.slice(position, (int) length));
        }

        @Override
        public long position(byte[] searched, long start) throws SQLException {
            throw readOnly();
        }

        @Override
        public long position(Blob searched, long start) throws SQLException {
            throw readOnly();
        }

        @Override
        public int setBytes(long position, byte[] value) throws SQLException {
            throw readOnly();
        }

        @Override
        public int setBytes(long position, byte[] value, int offset, int length)
                throws SQLException {
            throw readOnly();
        }

        @Override
        public OutputStream setBinaryStream(long position) throws SQLException {
            throw readOnly();
        }

        @Override
        public void truncate(long length) throws SQLException {
            throw readOnly();
        }

        @Override
        public void free() {
            lob.close();
        }
    }
}
