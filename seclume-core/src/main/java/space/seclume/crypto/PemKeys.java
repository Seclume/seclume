package space.seclume.crypto;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

/** Finds the private key in a PEM file that holds something else as well. */
final class PemKeys {

    private static final String BEGIN = "-----BEGIN ";
    private static final String END = "-----END ";
    private static final String KEY = "PRIVATE KEY-----";

    private PemKeys() {
    }

    /**
     * The first block whose label ends in {@code PRIVATE KEY}, its two lines included; what
     * was given where there is none, DER for one. {@code openssl ecparam -genkey} writes the
     * curve ahead of the key, and many a file has the certificate there: only the first block
     * was looked at, and the key was said to be encrypted, or no key at all.
     */
    static MemorySegment privateKey(MemorySegment encoded, int length) {
        long from = -1;
        for (long i = 0; i < length; i++) { // mutation-equivalent: (< to <=) nothing begins at the end
            if (at(encoded, length, i, BEGIN)) {
                from = at(encoded, length, lineEnd(encoded, length, i) - KEY.length(), KEY) ? i : -1;
            } else if (from >= 0 && at(encoded, length, i, END)) {
                return encoded.asSlice(from, lineEnd(encoded, length, i) - from);
            }
        }
        return encoded.asSlice(0, length);
    }

    /** Behind the last character of the line, which has one that is no blank. */
    private static long lineEnd(MemorySegment encoded, int length, long at) {
        long end = at;
        while (end < length && encoded.get(ValueLayout.JAVA_BYTE, end) != '\n') {
            end++;
        }
        while (encoded.get(ValueLayout.JAVA_BYTE, end - 1) <= ' ') {
            end--;
        }
        return end;
    }

    private static boolean at(MemorySegment encoded, int length, long at, String text) {
        if (at < 0 || at > length - text.length()) {
            return false;
        }
        for (int i = 0; i < text.length(); i++) {
            if (encoded.get(ValueLayout.JAVA_BYTE, at + i) != text.charAt(i)) {
                return false;
            }
        }
        return true;
    }
}
