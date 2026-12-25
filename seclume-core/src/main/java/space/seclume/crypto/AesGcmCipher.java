package space.seclume.crypto;

import java.lang.foreign.MemorySegment;

import space.seclume.internal.Platform;

/**
 * AES-GCM with one key, for as many messages as a TLS connection sends.
 *
 * <p>Where the platform has it, the work is the operating system's crypto
 * library: OpenSSL's EVP on Linux and macOS, CNG on Windows - the same libraries the TLS
 * stack already needs for P-256. Both run AES in hardware (AES-NI) or in
 * constant-time software, so the key never meets a lookup table indexed by a
 * secret, and they are an order of magnitude faster than anything written in
 * Java here. The key goes from native memory into the library's own key
 * object and is never on the heap.
 *
 * <p>Without such a library the connection is refused, with what to install.
 * {@link AesGcm}, written in Java, is branch- and table-free and measured to be
 * constant time (see {@link AesSubBytes}), but the JIT gives no guarantee of it
 * and it is hundreds of times slower - so it is used only where it is asked
 * for, never as a silent stand-in: {@code -Dseclume.crypto.aesGcm=auto} takes
 * it where no library is there (the behaviour before 0.16), {@code =java}
 * always. Both are named among the weakened settings.
 * Select the kernel implementation explicitly with {@code -Dseclume.crypto.aesGcm=kernel}.
 * {@link #implementation()} says which one a connection got.
 */
public interface AesGcmCipher extends AutoCloseable {

    /**
     * Encrypts {@code length} bytes and writes the ciphertext and then the
     * {@link AesGcm#TAG}-byte tag to {@code out}.
     */
    void encrypt(MemorySegment nonce, long nonceOffset,
                 MemorySegment aad, long aadOffset, long aadLength,
                 MemorySegment in, long inOffset, long length,
                 MemorySegment out, long outOffset);

    /**
     * The same for {@code length} bytes and one more behind them, which is where TLS 1.3 has a
     * record's type: without a copy of the plaintext to put it there.
     *
     * @return false where this cipher takes what it encrypts in one piece only - then nothing
     *         was written
     */
    default boolean encrypt(MemorySegment nonce, long nonceOffset,
                            MemorySegment aad, long aadOffset, long aadLength,
                            MemorySegment in, long inOffset, long length, byte last,
                            MemorySegment out, long outOffset) {
        return false;
    }

    /**
     * Decrypts {@code length} bytes of ciphertext, followed in {@code in} by
     * the tag. Returns false when the tag does not match, and then no byte of
     * plaintext is left in {@code out}: the Java version checks the tag first
     * and writes nothing, OpenSSL and CNG decrypt first and zero what they
     * wrote. So {@code out}, and {@code in} where the two are the same
     * memory, cannot be relied on after a refusal.
     */
    boolean decrypt(MemorySegment nonce, long nonceOffset,
                    MemorySegment aad, long aadOffset, long aadLength,
                    MemorySegment in, long inOffset, long length,
                    MemorySegment out, long outOffset);

    /** {@code openssl}, {@code cng}, {@code kernel} or {@code java}. */
    String implementation();

    /** Destroys the key. */
    @Override
    void close();

    /**
     * A cipher for a 16- or 32-byte key: native where possible, see above.
     * What it keeps of the key is in secret memory of its own, see
     * {@link #of(MemorySegment, long, int, MemorySegment)}.
     */
    static AesGcmCipher of(MemorySegment key, long offset, int length) {
        return of(key, offset, length, null);
    }

    /**
     * How much secret memory a cipher for a key this long keeps its key state
     * in here: CNG's key object or the Java version's round keys, whichever
     * this platform may end up with. OpenSSL keeps its own and needs none.
     */
    static long stateSize(int length) {
        long java = JavaAesGcm.stateSize(length);
        if (!Platform.isWindows()) {
            return java;
        }
        try {
            return Math.max(java, CngAesGcm.stateSize());
        } catch (LinkageError | RuntimeException unavailable) {
            // No CNG: of() says why, or takes the Java version under auto. Never
            // thrown from here - a caller asks before it has anything to clean up.
            return java;
        }
    }

    /**
     * A cipher for a 16- or 32-byte key, keeping its key state in
     * {@code state}: secret memory of the caller's, at least
     * {@link #stateSize} bytes, alive until the cipher is closed. Null gives
     * the cipher a {@link space.seclume.secret.SecretScope} of its own.
     *
     * <p>CNG's key object and the Java version's round keys go there. OpenSSL
     * does not take a buffer for its key schedule: it stays in the
     * {@code EVP_CIPHER_CTX} OpenSSL allocates, which is wiped when it is
     * freed but neither pinned nor kept out of crash dumps - THREAT-MODEL.md,
     * A5, says what that leaves.
     */
    static AesGcmCipher of(MemorySegment key, long offset, int length, MemorySegment state) {
        if (length != 16 && length != 32) {
            throw new IllegalArgumentException("AES-GCM takes a 16 or 32 byte key, not " + length);
        }
        String mode = AesGcmMode.of(System.getProperty(AesGcmMode.PROPERTY));
        if (mode.equals("java")) {
            return new JavaAesGcm(key, offset, length, state);
        }
        if (mode.equals("kernel")) {
            String refused = KernelAesGcm.unavailable();
            if (refused != null) {
                throw new IllegalStateException("-D" + AesGcmMode.PROPERTY + "=kernel asks for the "
                        + "kernel's AES-GCM, and " + refused);
            }
            return new KernelAesGcm(key, offset, length);
        }
        String why;
        Throwable cause = null;
        try {
            if (Platform.isWindows()) {
                return new CngAesGcm(key, offset, length, state);
            }
            if (LibCrypto.available()) {
                return new OpenSslAesGcm(key, offset, length);
            }
            why = "there is no native AES-GCM here: " + LibCrypto.missing();
        } catch (LinkageError | RuntimeException unavailable) {
            why = "the native AES-GCM could not be loaded";
            cause = unavailable;
        }
        if (mode.equals("auto")) {
            JavaAesGcm.warnOnce(why, cause);
            return new JavaAesGcm(key, offset, length, state);
        }
        throw new IllegalStateException(why + ". seclume encrypts TLS records with OpenSSL 3 "
                + "(Linux, macOS) or CNG (Windows): install OpenSSL 3, or name its libcrypto with "
                + "-Dseclume.crypto.libcrypto=<path>. -D" + AesGcmMode.PROPERTY + "=auto accepts "
                + "the slower Java implementation where there is none - a weakened setting", cause);
    }
}
