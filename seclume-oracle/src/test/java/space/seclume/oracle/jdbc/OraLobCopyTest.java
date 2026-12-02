package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.SplittableRandom;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * A LOB's contents copied in bulk give exactly what the byte-at-a-time loops
 * gave: the same bytes, the same chars - a lone surrogate kept, an odd last
 * byte dropped - across the chunk boundary and for an empty value.
 */
class OraLobCopyTest {

    private static String oldText(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length / 2);
        for (int i = 0; i + 1 < bytes.length; i += 2) {
            out.append((char) (((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff)));
        }
        return out.toString();
    }

    private static WireBuffer holding(byte[] bytes) {
        WireBuffer buffer = new WireBuffer(Math.max(16, bytes.length));
        for (byte b : bytes) {
            buffer.putByte(b);
        }
        return buffer;
    }

    @Test
    void bulkCopiesGiveWhatTheLoopsGave() {
        SplittableRandom random = new SplittableRandom(202612021);
        int[] sizes = {0, 1, 2, 3, 8191, 8192, 8193, 20_001, 65_536};
        for (int size : sizes) {
            for (int kind = 0; kind < 3; kind++) {
                byte[] bytes = new byte[size];
                for (int i = 0; i < size; i++) {
                    bytes[i] = (byte) (kind == 0 ? (i % 2 == 0 ? 0 : random.nextInt(0x20, 0x7f))
                            : kind == 1 ? random.nextInt(256)
                            : (i % 2 == 0 ? 0xd8 + random.nextInt(8) : random.nextInt(256)));
                }
                try (WireBuffer value = holding(bytes)) {
                    assertEquals(oldText(bytes), OraLob.utf16Text(value), size + "/" + kind);
                    assertArrayEquals(bytes, OraLob.bytesOf(value), size + "/" + kind);
                }
            }
        }
    }
}
