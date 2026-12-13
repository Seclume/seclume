package space.seclume.crypto;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import space.seclume.secret.SecretScope;

/**
 * AES-GCM through Windows CNG (bcrypt.dll): AES-NI where the CPU has it. The
 * key is imported once into a CNG key object, which CNG wipes when it is
 * destroyed.
 *
 * <p>The key object - the expanded key, everything CNG keeps of it - is in
 * memory this class hands to CNG ({@code pbKeyObject}), never in memory CNG
 * allocates itself: the state segment the caller gave, or a
 * {@link SecretScope} of this cipher's own. So it is pinned, out of crash
 * dumps and wiped like every other key here. Given a NULL buffer, CNG puts it
 * on its own heap, where none of that holds.
 */
final class CngAesGcm implements AesGcmCipher {

    private static final SymbolLookup LIB = SymbolLookup.libraryLookup("bcrypt.dll", Arena.global());
    private static final MethodHandle OPEN = bind("BCryptOpenAlgorithmProvider", ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
    private static final MethodHandle SET_PROPERTY = bind("BCryptSetProperty", ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
    private static final MethodHandle GET_PROPERTY = bind("BCryptGetProperty", ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);
    private static final MethodHandle GENERATE_KEY = bind("BCryptGenerateSymmetricKey", ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT);
    private static final MethodHandle ENCRYPT = bind("BCryptEncrypt", ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);
    private static final MethodHandle DECRYPT = bind("BCryptDecrypt", ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);
    private static final MethodHandle DESTROY_KEY = bind("BCryptDestroyKey", ADDRESS);
    private static final MethodHandle CLOSE = bind("BCryptCloseAlgorithmProvider", ADDRESS, JAVA_INT);

    /** STATUS_AUTH_TAG_MISMATCH. */
    private static final int TAG_MISMATCH = 0xC000A002;
    /** sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) on 64-bit Windows. */
    private static final int MODE_INFO_SIZE = 88;

    /** The key object is put on a 16-byte boundary inside the memory it is given. */
    private static final int ALIGN = 16;

    /** BCRYPT_OBJECT_LENGTH of AES in GCM mode, asked once; -1 until then. */
    private static volatile int objectLength = -1;

    private MemorySegment algorithm = MemorySegment.NULL;
    private MemorySegment key = MemorySegment.NULL;
    /** Where the key object lives, wiped once the key is destroyed. */
    private MemorySegment keyObject = MemorySegment.NULL;
    /** The secret memory of the key object, where nobody gave any; else null. */
    private SecretScope owned;
    /**
     * The mode information and the byte count of every call, made once: a record allocated
     * and freed them both (the nonce, the additional data and the tag's address - nothing
     * secret).
     */
    private final Arena scratch = Arena.ofShared();
    private final MemorySegment info = scratch.allocate(MODE_INFO_SIZE, 8);
    private final MemorySegment written = scratch.allocate(JAVA_INT);

    /**
     * @param state secret memory of at least {@link #stateSize()} bytes for
     *              the key object, kept alive by the caller until
     *              {@link #close}; or null for a {@link SecretScope} of this
     *              cipher's own
     */
    CngAesGcm(MemorySegment secret, long offset, int length, MemorySegment state) {
        if (ValueLayout.ADDRESS.byteSize() != 8) {
            throw new IllegalStateException("CNG AES-GCM is wired for 64-bit Windows");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment handle = arena.allocate(ADDRESS);
            algorithm = openGcm(arena, handle);
            int size = objectLength(arena, algorithm);
            if (state == null) {
                owned = SecretScope.allocate(size + ALIGN - 1);
                state = owned.segment();
            }
            long skip = -state.address() & (ALIGN - 1);
            if (state.byteSize() < skip + size) {
                throw new IllegalArgumentException("the CNG key object takes " + size
                        + " bytes and " + (ALIGN - 1) + " to align it, more than the "
                        + state.byteSize() + " it was given");
            }
            keyObject = state.asSlice(skip, size);
            check(call(GENERATE_KEY, algorithm, handle, keyObject, size,
                    secret.asSlice(offset, length), length, 0), "BCryptGenerateSymmetricKey");
            key = handle.get(ADDRESS, 0);
        } catch (RuntimeException | Error failure) {
            close();
            throw failure;
        }
    }

    /**
     * The secret memory a key object takes, alignment included: what CNG
     * says for AES in GCM mode. The same for every key length - the object
     * has room for the longest.
     */
    static long stateSize() {
        int size = objectLength;
        if (size < 0) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment provider = openGcm(arena, arena.allocate(ADDRESS));
                try {
                    size = objectLength(arena, provider);
                } finally {
                    call(CLOSE, provider, 0);
                }
            }
        }
        return size + ALIGN - 1L;
    }

    /** The AES provider, in GCM mode; closed again if the mode is refused. */
    private static MemorySegment openGcm(Arena arena, MemorySegment handle) {
        check(call(OPEN, handle, wide(arena, "AES"), MemorySegment.NULL, 0),
                "BCryptOpenAlgorithmProvider");
        MemorySegment provider = handle.get(ADDRESS, 0);
        MemorySegment mode = wide(arena, "ChainingModeGCM");
        int status = call(SET_PROPERTY, provider, wide(arena, "ChainingMode"), mode,
                (int) mode.byteSize(), 0);
        if (status != 0) {
            call(CLOSE, provider, 0);
            check(status, "BCryptSetProperty");
        }
        return provider;
    }

    private static int objectLength(Arena arena, MemorySegment provider) {
        MemorySegment value = arena.allocate(JAVA_INT);
        MemorySegment written = arena.allocate(JAVA_INT);
        check(call(GET_PROPERTY, provider, wide(arena, "ObjectLength"), value, 4, written, 0),
                "BCryptGetProperty");
        int size = value.get(JAVA_INT, 0);
        if (written.get(JAVA_INT, 0) != 4 || size <= 0 || size > 1 << 16) {
            throw new IllegalStateException("CNG named a key object of " + size
                    + " bytes for AES-GCM");
        }
        objectLength = size;
        return size;
    }

    @Override
    public synchronized void encrypt(MemorySegment nonce, long nonceOffset, MemorySegment aad, long aadOffset,
                        long aadLength, MemorySegment in, long inOffset, long length,
                        MemorySegment out, long outOffset) {
        checkOpen();
        int intLength = checkLength(length, "payload");
        int intAad = checkLength(aadLength, "additional data");
        modeInfo(nonce, nonceOffset, aad, aadOffset, intAad,
                out.asSlice(outOffset + length, AesGcm.TAG));
        check(crypt(ENCRYPT, key, in.asSlice(inOffset, length), intLength, info,
                MemorySegment.NULL, 0, out.asSlice(outOffset, length), intLength,
                written, 0), "BCryptEncrypt");
    }

    @Override
    public synchronized boolean decrypt(MemorySegment nonce, long nonceOffset, MemorySegment aad,
                           long aadOffset, long aadLength, MemorySegment in, long inOffset,
                           long length, MemorySegment out, long outOffset) {
        checkOpen();
        int intLength = checkLength(length, "payload");
        int intAad = checkLength(aadLength, "additional data");
        modeInfo(nonce, nonceOffset, aad, aadOffset, intAad,
                in.asSlice(inOffset + length, AesGcm.TAG));
        int status = crypt(DECRYPT, key, in.asSlice(inOffset, length), intLength, info,
                MemorySegment.NULL, 0, out.asSlice(outOffset, length), intLength,
                written, 0);
        if (status == TAG_MISMATCH) {
            if (length > 0) {
                out.asSlice(outOffset, length).fill((byte) 0);
            }
            return false;
        }
        check(status, "BCryptDecrypt");
        return true;
    }

    /** BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, version 1, for one message. */
    private void modeInfo(MemorySegment nonce, long nonceOffset, MemorySegment aad,
                          long aadOffset, int aadLength, MemorySegment tag) {
        info.fill((byte) 0);
        info.set(JAVA_INT, 0, MODE_INFO_SIZE);                       // cbSize
        info.set(JAVA_INT, 4, 1);                                    // dwInfoVersion
        info.set(ADDRESS, 8, nonce.asSlice(nonceOffset, AesGcm.NONCE)); // pbNonce
        info.set(JAVA_INT, 16, AesGcm.NONCE);                        // cbNonce
        if (aadLength > 0) {
            info.set(ADDRESS, 24, aad.asSlice(aadOffset, aadLength));   // pbAuthData
            info.set(JAVA_INT, 32, aadLength);                          // cbAuthData
        }
        info.set(ADDRESS, 40, tag);                                  // pbTag
        info.set(JAVA_INT, 48, AesGcm.TAG);                          // cbTag
        info.set(JAVA_LONG, 72, 0L);                                 // cbData
    }

    private static int checkLength(long length, String name) {
        if (length < 0 || length > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("the " + name + " length must be between 0 and 2^31-1: " + length);
        }
        return (int) length;
    }

    @Override
    public String implementation() {
        return "cng";
    }

    /**
     * A closed key is refused here, as the OpenSSL one is: after close the
     * handle is NULL, and CNG answered that with an invalid-handle status that
     * named nothing.
     */
    private void checkOpen() {
        if (key.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("this AES-GCM key is closed - its handle was destroyed");
        }
    }

    /**
     * Frees the native key. Synchronized with encrypt and decrypt: a close
     * from another thread freed the context under a call still using it - a
     * use after free in native memory that held the key schedule.
     */
    @Override
    public synchronized void close() {
        try {
            if (!key.equals(MemorySegment.NULL)) {
                MemorySegment old = key;
                key = MemorySegment.NULL;
                call(DESTROY_KEY, old);
            }
        } finally {
            try {
                if (!algorithm.equals(MemorySegment.NULL)) {
                    MemorySegment old = algorithm;
                    algorithm = MemorySegment.NULL;
                    call(CLOSE, old, 0);
                }
            } finally {
                // Only now: CNG uses the key object until the key is destroyed.
                if (!keyObject.equals(MemorySegment.NULL)) {
                    keyObject.fill((byte) 0);
                    keyObject = MemorySegment.NULL;
                }
                if (owned != null) {
                    owned.close();
                    owned = null;
                }
                if (scratch.scope().isAlive()) {
                    scratch.close();
                }
            }
        }
    }

    private static MemorySegment wide(Arena arena, String text) {
        MemorySegment out = arena.allocate((text.length() + 1L) * 2, 2);
        for (int i = 0; i < text.length(); i++) {
            out.set(ValueLayout.JAVA_CHAR, 2L * i, text.charAt(i));
        }
        return out;
    }

    private static void check(int status, String what) {
        if (status != 0) {
            throw new IllegalStateException("CNG AES-GCM failed in " + what + ": NTSTATUS 0x"
                    + Integer.toHexString(status));
        }
    }

    private static MethodHandle bind(String name, ValueLayout... arguments) {
        return Linker.nativeLinker().downcallHandle(LIB.find(name).orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, arguments));
    }

    /**
     * BCryptEncrypt or BCryptDecrypt, with its exact type: invokeWithArguments boxed the ten
     * arguments of every record into an array and went through a generic adapter - the cost
     * OpenSslAesGcm avoids the same way.
     */
    private static int crypt(MethodHandle function, MemorySegment key, MemorySegment in,
                             int inLength, MemorySegment info, MemorySegment iv, int ivLength,
                             MemorySegment out, int outLength, MemorySegment written, int flags) {
        try {
            return (int) function.invokeExact(key, in, inLength, info, iv, ivLength, out,
                    outLength, written, flags);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException("CNG AES-GCM downcall failed", e);
        }
    }

    private static int call(MethodHandle function, Object... arguments) {
        try {
            return (int) function.invokeWithArguments(arguments);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException("CNG AES-GCM downcall failed", e);
        }
    }
}
