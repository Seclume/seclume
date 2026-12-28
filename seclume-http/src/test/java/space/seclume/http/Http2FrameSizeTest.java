package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A HEADERS frame with its priority fields and a full piece of headers behind them was 16389
 * bytes, five more than every server takes: it answers with a FRAME_SIZE_ERROR and ends the
 * connection, with every other stream on it.
 */
class Http2FrameSizeTest {

    private static final int LARGEST = 16384;

    private static void integer(ByteArrayOutputStream out, int value) {
        if (value < 127) {
            out.write(value);
            return;
        }
        out.write(127);
        int rest = value - 127;
        while (rest >= 128) {
            out.write(rest & 127 | 128);
            rest >>>= 7;
        }
        out.write(rest);
    }

    /** A header block of one field, its value {@code length} long. */
    private static byte[] block(int length) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0);                                  // literal, without indexing, a new name
        integer(out, 6);
        out.writeBytes("x-long".getBytes(StandardCharsets.US_ASCII));
        integer(out, length);
        out.writeBytes("a".repeat(length).getBytes(StandardCharsets.US_ASCII));
        return out.toByteArray();
    }

    private static void frame(ByteArrayOutputStream out, int type, int flags, byte[] payload) {
        out.write(payload.length >>> 16);
        out.write(payload.length >>> 8);
        out.write(payload.length);
        out.write(type);
        out.write(flags);
        out.writeBytes(new byte[] {0, 0, 0, 1});
        out.writeBytes(payload);
    }

    /** What the client writes for that block, with or without priority, in frames it may send. */
    private static byte[] request(byte[] block, boolean priority) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        byte[] before = priority ? new byte[] {0, 0, 0, 0, 15} : new byte[0];
        int first = Math.min(block.length, LARGEST - before.length);
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        payload.writeBytes(before);
        payload.write(block, 0, first);
        boolean whole = first == block.length;
        frame(out, 1, 1 | (whole ? 4 : 0) | (priority ? 32 : 0), payload.toByteArray());
        for (int at = first; at < block.length; ) {
            int piece = Math.min(LARGEST, block.length - at);
            byte[] part = java.util.Arrays.copyOfRange(block, at, at + piece);
            at += piece;
            frame(out, 9, at == block.length ? 4 : 0, part);
        }
        return out.toByteArray();
    }

    @Test
    void noFrameIsLargerThanEveryServerTakes() throws Exception {
        for (boolean priority : new boolean[] {true, false}) {
            for (int length : new int[] {10, 16_355, 16_360, 16_363, 16_364, 16_368, 16_370, 16_384,
                    32_750, 32_768, 50_000}) {
                byte[] block = block(length);
                ByteArrayOutputStream wire = new ByteArrayOutputStream();
                Http2Requests requests = new Http2Requests(bytes -> {
                    byte[] piece = new byte[bytes.remaining()];
                    bytes.get(piece);
                    wire.writeBytes(piece);
                }, "example.test");
                byte[] request = request(block, priority);
                requests.consume(request, 0, request.length);
                List<Integer> sizes = new ArrayList<>();
                ByteArrayOutputStream headers = new ByteArrayOutputStream();
                ByteBuffer sent = ByteBuffer.wrap(wire.toByteArray()).position(24);  // the preface
                int flags = 0;
                while (sent.hasRemaining()) {
                    int start = sent.getInt();         // the size, and the type behind it
                    int size = start >>> 8;
                    assertEquals(sizes.isEmpty() ? 1 : 9, start & 0xff);
                    flags = sent.get();
                    assertEquals(1, sent.getInt(), "the stream");
                    byte[] payload = new byte[size];
                    sent.get(payload);
                    int skip = (flags & 32) != 0 ? 5 : 0;
                    headers.write(payload, skip, size - skip);
                    sizes.add(size);
                }
                assertEquals(4, flags & 4, "the last frame ends the headers");
                assertTrue(sizes.stream().allMatch(size -> size <= LARGEST), length + ": " + sizes);
                org.junit.jupiter.api.Assertions.assertArrayEquals(block, headers.toByteArray(),
                        "the headers as they were, " + length);
            }
        }
    }
}
