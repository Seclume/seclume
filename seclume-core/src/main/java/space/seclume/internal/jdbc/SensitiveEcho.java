package space.seclume.internal.jdbc;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.BitSet;
import java.util.List;

/**
 * A server's error that quotes a value bound with {@code setSensitive}, masked
 * before any of it becomes a String.
 *
 * <p>{@code SensitiveParameters} promises a value that never becomes a String.
 * The error path broke it: PostgreSQL's {@code DETAIL: Key (signing_key)=(...)
 * already exists} or {@code Failing row contains (...)}, MySQL's
 * {@code Duplicate entry '...'}, decoded as they came - the secret a String on
 * the heap and in every log that prints the exception. The receive buffer is
 * searched for each sensitive value's bytes first, and every occurrence is
 * overwritten with {@code *}.
 */
public final class SensitiveEcho {

    /** Shorter values are not looked for: two or three bytes are found anywhere. */
    static final int SHORTEST = 4;

    /**
     * This much of a value's beginning is masked where the rest is missing: a server cuts a
     * long value short when it quotes it - MySQL and PostgreSQL after 64 characters.
     */
    static final int CUT_SHORT = 16;

    private SensitiveEcho() {
    }

    /**
     * A short quote of one value may be the beginning of another. Finish comparing
     * all values before overwriting any bytes. Only positions in the wire buffer
     * are recorded, including just the low bytes for UTF-16LE.
     */
    private static void overwrite(MemorySegment buffer, long from, BitSet positions) {
        for (int i = positions.nextSetBit(0); i >= 0; i = positions.nextSetBit(i + 1)) {
            buffer.set(ValueLayout.JAVA_BYTE, from + i, (byte) '*');
        }
    }

    /**
     * Overwrites, in {@code buffer} from {@code from} to {@code to}, every
     * occurrence of each of {@code values} with {@code *}; returns how many.
     */
    public static int mask(MemorySegment buffer, long from, long to, List<NativeValue> values) {
        BitSet positions = new BitSet();
        int masked = 0;
        for (NativeValue value : values) {
            MemorySegment needle;
            long length;
            try {
                needle = value.memory();
                length = value.length();
            } catch (IllegalStateException released) {
                continue;                     // the caller's memory is gone; nothing to find
            }
            if (length < SHORTEST) {
                continue;
            }
            byte first;
            try {
                first = needle.get(ValueLayout.JAVA_BYTE, 0);
            } catch (IllegalStateException released) {
                continue;
            }
            for (long at = from; at < to; at++) {
                if (buffer.get(ValueLayout.JAVA_BYTE, at) != first) {
                    continue;
                }
                long most = Math.min(length, to - at);
                long same = MemorySegment.mismatch(buffer, at, at + most, needle, 0, most);
                if (same < 0) { // mutation-equivalent: never 0, the first byte is the same
                    same = most;
                }
                if (same == length || same >= CUT_SHORT) {
                    positions.set(Math.toIntExact(at - from), Math.toIntExact(at - from + same));
                    masked++;
                    at += same - 1;
                }
            }
        }
        overwrite(buffer, from, positions);
        return masked;
    }

    /**
     * The same for text the server writes as UTF-16LE - SQL Server's messages:
     * each byte of a value is looked for as a character, its high byte zero.
     */
    public static int maskWide(MemorySegment buffer, long from, long to, List<NativeValue> values) {
        BitSet positions = new BitSet();
        int masked = 0;
        for (NativeValue value : values) {
            MemorySegment needle;
            long length;
            try {
                needle = value.memory();
                length = value.length();
                needle.get(ValueLayout.JAVA_BYTE, 0);
            } catch (IllegalStateException | IndexOutOfBoundsException released) {
                continue;                     // gone, or empty: nothing to find
            }
            if (length < SHORTEST) {
                continue;
            }
            // Compared where it lies, byte for byte: no copy of it on the heap.
            for (long at = from; at < to; at++) { // mutation-equivalent: at the end itself no character fits any more
                long same = 0;
                while (same < length && at + 2 * same + 1 < to
                        && buffer.get(ValueLayout.JAVA_BYTE, at + 2 * same)
                                == needle.get(ValueLayout.JAVA_BYTE, same)
                        && buffer.get(ValueLayout.JAVA_BYTE, at + 2 * same + 1) == 0) {
                    same++;
                }
                if (same < length && same < CUT_SHORT) {
                    continue;
                }
                for (long i = 0; i < same; i++) {
                    positions.set(Math.toIntExact(at - from + 2 * i));
                }
                masked++;
                at += same * 2 - 1;
            }
        }
        overwrite(buffer, from, positions);
        return masked;
    }
}
