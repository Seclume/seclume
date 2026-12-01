package space.seclume.crypto;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * Comparisons whose running time does not depend on the content.
 *
 * <p>Every comparison that touches a secret, or anything derived from one, goes
 * through here. An early {@code return false} at the first differing byte
 * reveals through timing how many bytes matched - with a server proof that is
 * enough to guess it byte by byte.
 *
 * <p>Where both ranges are native memory and OpenSSL is loaded, the comparison is
 * OpenSSL's {@code CRYPTO_memcmp}: written for exactly this, in C, and not
 * subject to what a JIT decides to do with a loop. Everywhere else it is the
 * Java loop below, eight bytes at a time. The JIT is not a constant-time
 * compiler, so the Java loop is measured rather than proven
 * ({@code ConstantTimeLeakageTest}); the native path is preferred for that
 * reason, not for speed.
 */
public final class ConstantTime {

    private ConstantTime() {
    }

    /** Equality of two ranges of the same length, without an early exit. */
    public static boolean equals(MemorySegment a, long aOffset,
                                 MemorySegment b, long bOffset, long length) {
        if (length < 0 || aOffset < 0 || bOffset < 0
                || aOffset > a.byteSize() - length || bOffset > b.byteSize() - length) {
            throw new IndexOutOfBoundsException("a range outside its segment");
        }
        if (length > 0 && a.isNative() && b.isNative() && Native.MEMCMP != null) {
            try {
                return (int) Native.MEMCMP.invokeExact(a.asSlice(aOffset, length),
                        b.asSlice(bOffset, length), length) == 0;
            } catch (Throwable unexpected) {
                throw new IllegalStateException("CRYPTO_memcmp failed", unexpected);
            }
        }
        return javaEquals(a, aOffset, b, bOffset, length);
    }

    /** Equality of two segments - differing lengths are never equal. */
    public static boolean equals(MemorySegment a, MemorySegment b) {
        if (a.byteSize() != b.byteSize()) {
            return false;
        }
        return equals(a, 0, b, 0, a.byteSize());
    }

    /** Which comparison {@link #equals} uses for native memory here: {@code openssl} or {@code java}. */
    static String implementation() {
        return Native.MEMCMP != null ? "openssl" : "java";
    }

    /** The Java comparison: every byte looked at, differences folded, no branch on them. */
    static boolean javaEquals(MemorySegment a, long aOffset, MemorySegment b, long bOffset,
                              long length) {
        long difference = 0;
        long i = 0;
        for (; i + Long.BYTES <= length; i += Long.BYTES) { // mutation-equivalent: with < the last eight bytes go through the loop below
            difference |= a.get(ValueLayout.JAVA_LONG_UNALIGNED, aOffset + i)
                    ^ b.get(ValueLayout.JAVA_LONG_UNALIGNED, bOffset + i);
        }
        for (; i < length; i++) {
            difference |= (a.get(ValueLayout.JAVA_BYTE, aOffset + i)
                    ^ b.get(ValueLayout.JAVA_BYTE, bOffset + i)) & 0xff;
        }
        // 0 stays 0; anything else sets the top bit of (d | -d): no branch on the value.
        return ((difference | -difference) >>> 63) == 0;
    }

    /** OpenSSL's CRYPTO_memcmp, bound once; null without OpenSSL (Windows: CNG has none). */
    private static final class Native {
        static final MethodHandle MEMCMP = bind();

        private static MethodHandle bind() {
            if (!LibCrypto.available()) {
                return null;
            }
            try {
                return LibCrypto.lookup().find("CRYPTO_memcmp")
                        .map(symbol -> Linker.nativeLinker().downcallHandle(symbol,
                                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)))
                        .orElse(null);
            } catch (RuntimeException | LinkageError unavailable) {
                return null;
            }
        }
    }
}
