package space.seclume.sqlserver.tds;

import space.seclume.internal.WireBuffer;

/**
 * SQL Server 2025's {@code vector(n)} on the wire: an eight-byte header -
 * 0xA9, layout version 1, the element count as a little-endian short, the
 * element type (0 = float32), three reserved bytes - and the elements,
 * little-endian. A login asks for version 1 of the feature, which has float32
 * elements only; anything else is refused rather than read as floats.
 */
public final class TdsVector {

    static final int HEADER = 8;
    private static final int MARKER = 0xa9;
    private static final int LAYOUT = 0x01;
    /** The element type of a float32 vector, the one version 1 knows. */
    public static final int FLOAT32 = 0x00;
    /** The most elements SQL Server allows in a vector. */
    public static final int MOST_ELEMENTS = 1998;

    private TdsVector() {
    }

    /** Bytes per element of {@code elementType}; refused unless float32. */
    static int bytesPerElement(int elementType) {
        if (elementType != FLOAT32) {
            throw WireBuffer.malformed("a vector element type of " + elementType
                    + " - this login asked for float32 vectors only");
        }
        return 4;
    }

    /** The elements of the value at {@code at}, {@code length} bytes. */
    public static float[] read(WireBuffer in, int at, int length) {
        if (length < HEADER || (in.getByte(at) & 0xff) != MARKER
                || (in.getByte(at + 1) & 0xff) != LAYOUT) {
            throw WireBuffer.malformed("a vector value without its header");
        }
        int count = (in.getByte(at + 2) & 0xff) | (in.getByte(at + 3) & 0xff) << 8;
        int size = bytesPerElement(in.getByte(at + 4) & 0xff);
        if ((long) HEADER + (long) count * size != length) {
            throw WireBuffer.malformed("a vector of " + count + " elements in " + length
                    + " bytes");
        }
        float[] elements = new float[count]; // seclume-allow: vector data, not a secret
        for (int i = 0; i < count; i++) {
            elements[i] = Float.intBitsToFloat(in.getIntLe(at + HEADER + i * 4));
        }
        return elements;
    }

    /** {@code [1.5,2.0,3.0]} - the JSON array SQL Server reads a vector from. */
    public static String text(float[] elements) {
        StringBuilder text = new StringBuilder(elements.length * 8 + 2).append('['); // mutation-equivalent: a first capacity, it grows
        for (int i = 0; i < elements.length; i++) {
            if (i > 0) {
                text.append(',');
            }
            text.append(Float.toString(elements[i]));
        }
        return text.append(']').toString();
    }

    /** The value's bytes, header and elements, for a parameter. */
    public static byte[] bytes(float[] elements) {
        if (elements.length == 0 || elements.length > MOST_ELEMENTS) {
            throw new IllegalArgumentException("a vector has 1 to " + MOST_ELEMENTS
                    + " elements, not " + elements.length);
        }
        byte[] out = new byte[HEADER + elements.length * 4]; // seclume-allow: vector data, not a secret
        out[0] = (byte) MARKER;
        out[1] = (byte) LAYOUT;
        out[2] = (byte) elements.length;
        out[3] = (byte) (elements.length >> 8);
        out[4] = (byte) FLOAT32;
        for (int i = 0; i < elements.length; i++) {
            if (!Float.isFinite(elements[i])) {
                throw new IllegalArgumentException("a vector element is a finite number, not "
                        + elements[i]);
            }
            int bits = Float.floatToRawIntBits(elements[i]);
            int p = HEADER + i * 4;
            out[p] = (byte) bits;
            out[p + 1] = (byte) (bits >> 8);
            out[p + 2] = (byte) (bits >> 16);
            out[p + 3] = (byte) (bits >> 24);
        }
        return out;
    }
}
