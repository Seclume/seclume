package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.OutputStream;
import java.io.Reader;
import java.io.Writer;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

class LobRangeTest {
    private static final long WRAPS_TO_ONE = (1L << 32) + 1;

    private static Blob blob() throws SQLException {
        Blob blob = WritableLobs.binary();
        blob.setBytes(1, new byte[] {1, 2, 3});
        return blob;
    }

    private static Clob clob() throws SQLException {
        Clob clob = WritableLobs.text();
        clob.setString(1, "abc");
        return clob;
    }

    @Test
    void largeReadsStopAtTheEndWithoutOverflow() throws Exception {
        for (Blob b : List.of(blob(), Lobs.binary(new byte[] {1, 2, 3}))) {
            assertArrayEquals(new byte[] {2, 3}, b.getBytes(2, Integer.MAX_VALUE));
            assertThrows(SQLException.class, () -> b.getBytes(1, -1));
        }
        for (Clob c : List.of(clob(), Lobs.text("abc"))) {
            assertEquals("bc", c.getSubString(2, Integer.MAX_VALUE));
            assertThrows(SQLException.class, () -> c.getSubString(1, -1));
        }
    }

    @Test
    void partialStreamsRequireTheWholeRangeToFit() throws Exception {
        for (Blob b : List.of(blob(), Lobs.binary(new byte[] {1, 2, 3}))) {
            assertArrayEquals(new byte[] {2, 3}, b.getBinaryStream(2, 2).readAllBytes());
            assertEquals(-1, b.getBinaryStream(3, 0).read());
            assertThrows(SQLException.class, () -> b.getBinaryStream(2, 3));
            assertThrows(SQLException.class, () -> b.getBinaryStream(1, WRAPS_TO_ONE));
            assertThrows(SQLException.class, () -> b.getBinaryStream(0, 1));
            assertThrows(SQLException.class, () -> b.getBinaryStream(Long.MAX_VALUE, 1));
            assertThrows(SQLException.class, () -> b.getBinaryStream(2, -1));
        }
        for (Clob c : List.of(clob(), Lobs.text("abc"))) {
            try (Reader r = c.getCharacterStream(2, 2)) {
                assertEquals('b', r.read());
                assertEquals('c', r.read());
                assertEquals(-1, r.read());
            }
            assertEquals(-1, c.getCharacterStream(3, 0).read());
            assertThrows(SQLException.class, () -> c.getCharacterStream(2, 3));
            assertThrows(SQLException.class, () -> c.getCharacterStream(1, WRAPS_TO_ONE));
            assertThrows(SQLException.class, () -> c.getCharacterStream(0, 1));
            assertThrows(SQLException.class, () -> c.getCharacterStream(Long.MAX_VALUE, 1));
            assertThrows(SQLException.class, () -> c.getCharacterStream(2, -1));
        }
    }

    @Test
    void invalidWritesLeaveTheValueIntact() throws Exception {
        Blob b = blob();
        Clob c = clob();
        for (long pos : new long[] {0, WRAPS_TO_ONE, Long.MAX_VALUE, Integer.MAX_VALUE}) {
            assertThrows(SQLException.class, () -> b.setBytes(pos, new byte[] {9, 8}));
            assertThrows(SQLException.class, () -> c.setString(pos, "xy"));
            assertThrows(SQLException.class, () -> b.setBinaryStream(pos));
            assertThrows(SQLException.class, () -> c.setAsciiStream(pos));
            assertThrows(SQLException.class, () -> c.setCharacterStream(pos));
        }
        assertThrows(SQLException.class, () -> b.setBytes(9, new byte[] {1}, 1, 1));
        assertThrows(SQLException.class, () -> c.setString(9, "a", 1, 1));
        assertThrows(SQLException.class, () -> b.truncate(-1));
        assertThrows(SQLException.class, () -> c.truncate(-1));
        assertArrayEquals(new byte[] {1, 2, 3}, b.getBytes(1, 10));
        assertEquals("abc", c.getSubString(1, 10));
    }

    @Test
    void aSearchPastTheEndCannotWrapBackToTheBeginning() throws Exception {
        Blob b = blob();
        Clob c = clob();
        assertEquals(-1, b.position(new byte[] {1}, WRAPS_TO_ONE));
        assertEquals(-1, c.position("a", WRAPS_TO_ONE));
        assertEquals(-1, b.position(Lobs.binary(new byte[] {3, 4}), 3));
        assertEquals(-1, c.position(Lobs.text("cd"), 3));
        assertEquals(2, b.position(Lobs.binary(new byte[] {2, 3}), 1));
        assertEquals(2, c.position(Lobs.text("bc"), 1));
        assertEquals(2, Lobs.binary(new byte[] {9, 1, 2, 3}).position(b, 1));
        assertEquals(2, Lobs.text("zabc").position(c, 1));
    }

    @Test
    void aSparseWriteAfterTruncationFillsTheGapLikeANewLob() throws Exception {
        Blob b = blob();
        Clob c = clob();
        b.truncate(1);
        c.truncate(1);
        b.setBytes(3, new byte[] {4});
        c.setString(3, "d");
        assertArrayEquals(new byte[] {1, 0, 4}, b.getBytes(1, 3));
        assertEquals("a d", c.getSubString(1, 3));
    }

    @Test
    void middleEditsKeepTheTailAndStreamsCanExtendIt() throws Exception {
        Blob b = blob();
        Clob c = clob();
        b.setBytes(2, new byte[] {4, 5}, 1, 1);
        c.setString(2, "xy", 1, 1);
        try (OutputStream out = b.setBinaryStream(4);
             Writer text = c.setCharacterStream(4);
             OutputStream ascii = c.setAsciiStream(1)) {
            out.write(6);
            text.write("z");
            ascii.write('A');
        }
        assertArrayEquals(new byte[] {1, 5, 3, 6}, b.getBytes(1, 10));
        assertEquals("Aycz", c.getSubString(1, 10));
        b.free();
        c.free();
        assertThrows(SQLException.class, () -> b.setBinaryStream(1));
        assertThrows(SQLException.class, () -> c.setCharacterStream(1));
        assertThrows(SQLException.class, () -> c.setAsciiStream(1));
    }
}
