package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import space.seclume.internal.WireBuffer;

/** vector(n) on the wire: 0xA9, version 1, the count, float32, three zeros, the elements. */
class TdsVectorTest {

    private static WireBuffer buffer(byte[] bytes) {
        WireBuffer in = new WireBuffer(bytes.length);
        for (byte b : bytes) {
            in.putByte(b);
        }
        return in;
    }

    @Test
    void theBytesAreTheLayoutAndReadBack() {
        float[] values = {1.5f, -0.0f, Float.MAX_VALUE};
        byte[] bytes = TdsVector.bytes(values);
        assertEquals(8 + 12, bytes.length);
        assertArrayEquals(new byte[] {(byte) 0xa9, 1, 3, 0, 0, 0, 0, 0},
                java.util.Arrays.copyOf(bytes, 8));
        assertArrayEquals(values, TdsVector.read(buffer(bytes), 0, bytes.length));
        assertEquals("[1.5,-0.0,3.4028235E38]", TdsVector.text(values));
    }

    /** A count past one byte, up to the most there may be; and a header alone is a vector of none. */
    @Test
    void theCountHasTwoBytes() {
        for (int count : new int[] {300, TdsVector.MOST_ELEMENTS}) {
            float[] values = new float[count];
            values[count - 1] = 2.5f;
            byte[] bytes = TdsVector.bytes(values);
            assertArrayEquals(values, TdsVector.read(buffer(bytes), 0, bytes.length));
        }
        byte[] none = {(byte) 0xa9, 1, 0, 0, 0, 0, 0, 0};
        assertEquals(0, TdsVector.read(buffer(none), 0, none.length).length);
    }

    @Test
    void whatIsNoFloat32VectorIsRefused() {
        byte[] good = TdsVector.bytes(new float[] {1f, 2f});
        byte[] wrongMarker = good.clone();
        wrongMarker[0] = 0x00;
        byte[] float16 = good.clone();
        float16[4] = 1;
        byte[] countTooLarge = good.clone();
        countTooLarge[2] = 3;
        for (byte[] bad : new byte[][] {wrongMarker, float16, countTooLarge}) {
            assertThrows(WireBuffer.Truncated.class,
                    () -> TdsVector.read(buffer(bad), 0, bad.length));
        }
        assertThrows(WireBuffer.Truncated.class, () -> TdsVector.read(buffer(good), 0, 7));
        assertThrows(IllegalArgumentException.class, () -> TdsVector.bytes(new float[0]));
        assertThrows(IllegalArgumentException.class,
                () -> TdsVector.bytes(new float[] {Float.NaN}));
        assertThrows(IllegalArgumentException.class,
                () -> TdsVector.bytes(new float[TdsVector.MOST_ELEMENTS + 1]));
    }
}
