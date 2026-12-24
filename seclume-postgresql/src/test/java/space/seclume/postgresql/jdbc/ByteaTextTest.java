package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class ByteaTextTest {

    private static MemorySegment of(String text) {
        return MemorySegment.ofArray(text.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] escaped(String text) {
        return ByteaText.escaped(of(text), 0, text.length());
    }

    private static byte[] hex(String text) {
        return ByteaText.hex(of(text), 0, text.length());
    }

    @Test
    void bothTextsAreTurnedBackIntoTheirBytes() {
        assertArrayEquals(new byte[] {0, -1, '\\', 'x'}, escaped("\\000\\377\\\\x"));
        assertArrayEquals(new byte[] {0, -1, '\\', 'x'}, hex("00fF5c78"));
        assertArrayEquals(new byte[0], escaped(""));
        assertArrayEquals(new byte[0], hex(""));
    }

    /** Refused and not guessed at: a wrong byte in a ciphertext or a key says nothing. */
    @Test
    void anythingElseIsRefused() {
        for (String text : new String[] {"\\", "\\0", "\\00", "\\08x", "a\\9"}) {
            assertThrows(IllegalArgumentException.class, () -> escaped(text), text);
        }
        for (String text : new String[] {"0", "0g", "g0", "0\u007f"}) {
            assertThrows(IllegalArgumentException.class, () -> hex(text), text);
        }
    }
}
