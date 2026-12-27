package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/**
 * What a Bind says of bytes: as they are where the plan has a {@code bytea}, the text of one
 * everywhere else, since the server makes a value of the parameter's own type from that.
 */
class ByteaParameterTest {

    private static final int BYTEA = 17;
    private static final byte[] VALUE = {0, 1, (byte) 0xff, '\\'};

    private static byte[] written(int[] announced, Object... values) throws Exception {
        PgParameters parameters = new PgParameters(8);
        for (int i = 0; i < values.length; i++) {
            parameters.set(i + 1, values[i]);
        }
        parameters.announced(announced);
        try (WireBuffer out = new WireBuffer(256)) {
            parameters.write(out);
            return MemorySegment.ofArray(new byte[out.position()])
                    .copyFrom(out.slice(0, out.position())).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    private static byte[] message(int[] formats, byte[]... values) {
        ByteBuffer expected = ByteBuffer.allocate(256);
        expected.putShort((short) formats.length);
        for (int format : formats) {
            expected.putShort((short) format);
        }
        expected.putShort((short) values.length);
        for (byte[] value : values) {
            expected.putInt(value == null ? -1 : value.length);
            expected.put(value == null ? new byte[0] : value);
        }
        return java.util.Arrays.copyOf(expected.array(), expected.position());
    }

    private static byte[] text(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void bytesGoAsTheyAreToABytea() throws Exception {
        assertArrayEquals(message(new int[] {0, 1, 0, 1}, text("7"), VALUE, null, new byte[0]),
                written(new int[] {23, BYTEA, 25, BYTEA}, 7, VALUE, null, new byte[0]));
    }

    @Test
    void bytesAreATextForWhateverElseThePlanHas() throws Exception {
        byte[] hex = text("\\x0001ff5c");
        assertArrayEquals(message(new int[] {0}, hex), written(null, VALUE));
        assertArrayEquals(message(new int[] {0}, hex), written(new int[] {0}, VALUE));
        assertArrayEquals(message(new int[] {0}, hex), written(new int[] {25}, VALUE));
        assertArrayEquals(message(new int[] {0}, text("1"), hex), written(new int[] {BYTEA}, 1, VALUE),
                "a parameter behind those the plan was announced with");
    }

    @Test
    void whatIsNoBytesStaysATextForABytea() throws Exception {
        assertArrayEquals(message(new int[] {0}, text("\\x01")), written(new int[] {BYTEA}, "\\x01"));
    }
}
