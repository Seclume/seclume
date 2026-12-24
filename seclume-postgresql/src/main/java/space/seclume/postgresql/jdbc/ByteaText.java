package space.seclume.postgresql.jdbc;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;

/** The two texts PostgreSQL writes a {@code bytea} as, turned back into its bytes. */
final class ByteaText {

    /** The value of each hex digit by its character, -1 for every other one. */
    private static final byte[] DIGIT = new byte[256]; // seclume-allow: a table of hex digits, not a secret

    static {
        Arrays.fill(DIGIT, (byte) -1);
        for (int i = 0; i < 10; i++) {
            DIGIT['0' + i] = (byte) i;
        }
        for (int i = 0; i < 6; i++) {
            DIGIT['a' + i] = (byte) (10 + i);
            DIGIT['A' + i] = (byte) (10 + i);
        }
    }

    private ByteaText() {
    }

    /** {@code length} hex digits at {@code offset}, the {@code \x} ahead of them left out. */
    static byte[] hex(MemorySegment data, long offset, int length) {
        if ((length & 1) != 0) {
            throw new IllegalArgumentException("a bytea value with half a byte");
        }
        byte[] out = new byte[length / 2]; // seclume-allow: user payload, not a secret
        int wrong = 0;
        for (int i = 0; i < out.length; i++) {
            int high = DIGIT[data.get(ValueLayout.JAVA_BYTE, offset + 2L * i) & 0xff];
            int low = DIGIT[data.get(ValueLayout.JAVA_BYTE, offset + 2L * i + 1) & 0xff];
            wrong |= high | low;                       // negative once one of them was no digit
            out[i] = (byte) ((high << 4) | low);
        }
        if (wrong < 0) {
            throw new IllegalArgumentException("not a hex digit in a bytea value");
        }
        return out;
    }

    /**
     * The escape format: a printable character stands for itself, a backslash is written
     * twice, and every other byte is a backslash and three octal digits.
     */
    static byte[] escaped(MemorySegment data, long offset, int length) {
        byte[] out = new byte[length]; // seclume-allow: user payload, not a secret
        int size = 0;
        int i = 0;
        while (i < length) {
            byte b = data.get(ValueLayout.JAVA_BYTE, offset + i);
            if (b != '\\') {
                out[size++] = b;
                i++;
                continue;
            }
            if (i + 1 < length && data.get(ValueLayout.JAVA_BYTE, offset + i + 1) == '\\') {
                out[size++] = b;
                i += 2;
                continue;
            }
            if (i + 3 >= length) {
                throw new IllegalArgumentException("a bytea value that ends inside an escape");
            }
            int value = 0;
            for (int d = 1; d <= 3; d++) {
                int digit = data.get(ValueLayout.JAVA_BYTE, offset + i + d) - '0';
                if (digit < 0 || digit > 7) {
                    throw new IllegalArgumentException("not an octal digit in a bytea value");
                }
                value = value * 8 + digit;
            }
            out[size++] = (byte) value;
            i += 4;
        }
        return Arrays.copyOf(out, size);
    }
}
