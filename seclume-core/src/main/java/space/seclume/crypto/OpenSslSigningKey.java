package space.seclume.crypto;

import static java.lang.foreign.MemorySegment.NULL;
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

/**
 * A private key for signing - RSA or EC - held by OpenSSL and never by the JVM.
 *
 * <p>The key arrives as PEM or DER in native memory, read there by a secret
 * provider, and is decoded by OpenSSL's own decoder ({@code OSSL_DECODER}):
 * PKCS#8, PKCS#1 ({@code RSA PRIVATE KEY}) and SEC 1 ({@code EC PRIVATE KEY})
 * alike. From then on it is an {@code EVP_PKEY} in OpenSSL's memory, and what
 * this class hands out is a signature - which is public - over a message,
 * which is the caller's.
 *
 * <p>For JWS: {@code RS256}/{@code RS384}/{@code RS512} (PKCS#1 v1.5),
 * {@code PS256}/{@code PS384}/{@code PS512} (PSS, salt as long as the digest)
 * and {@code ES256}/{@code ES384}/{@code ES512} - the ECDSA signature comes
 * back as OpenSSL writes it, DER; JWS wants {@code r || s}, which
 * {@link #rawEcdsa} makes of it.
 *
 * <p>OpenSSL 3 on 64-bit Linux and macOS, where libcrypto is found; elsewhere
 * {@link #available()} says no.
 */
public final class OpenSslSigningKey implements PrivateSigningKey {

    /** The largest signature this makes: RSA-8192. */
    public static final int MAX_SIGNATURE = 1024;

    private static final int PARAM_SIZE = 40;
    private static final int PRIVATE_KEY_SELECTION = 0x87;   // keypair and parameters

    private MemorySegment key;

    private OpenSslSigningKey(MemorySegment key) {
        this.key = key;
        LiveKeys.opened(this);
    }

    /** Whether OpenSSL 3's libcrypto can be used here. */
    public static boolean available() {
        if (!LibCrypto.available()) {
            return false;
        }
        try {
            return Native.LIB != null;
        } catch (LinkageError | RuntimeException e) {
            return false;
        }
    }

    /** Why {@link #available()} says no. */
    static String why() {
        return LibCrypto.available()
                ? LibCrypto.file() + " does not have OpenSSL 3's decoder and signing functions"
                : LibCrypto.missing();
    }

    /**
     * Decodes a private key from {@code length} bytes of PEM or DER at the start
     * of {@code encoded}, which stays the caller's to wipe.
     */
    public static OpenSslSigningKey decode(MemorySegment encoded, int length) {
        if (!available()) {
            throw new IllegalStateException("signing with a private key needs OpenSSL 3, and "
                    + why());
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment result = arena.allocate(ADDRESS);
            result.set(ADDRESS, 0, NULL);
            MemorySegment decoder = Native.pointer(Native.DECODER_NEW, result, NULL, NULL, NULL,
                    PRIVATE_KEY_SELECTION, NULL, NULL);
            try {
                MemorySegment data = arena.allocate(ADDRESS);
                MemorySegment block = PemKeys.privateKey(encoded, length);
                data.set(ADDRESS, 0, block);
                MemorySegment left = arena.allocate(JAVA_LONG);
                left.set(JAVA_LONG, 0, block.byteSize());
                if ((int) Native.invoke(Native.DECODE, decoder, data, left) != 1) {
                    throw new IllegalArgumentException("the private key could not be read - "
                            + "PEM or DER, PKCS#8, PKCS#1 or SEC 1, without a passphrase "
                            + "(for a key encrypted at rest, use provider=encrypted)");
                }
            } finally {
                Native.invoke(Native.DECODER_FREE, decoder);
            }
            MemorySegment decoded = result.get(ADDRESS, 0);
            if (decoded.equals(NULL)) {
                throw new IllegalArgumentException("no private key in what was given");
            }
            return new OpenSslSigningKey(decoded);
        }
    }

    /** {@code RSA}, {@code EC}, {@code RSA-PSS} ... - whether this key is of that type. */
    @Override
    public boolean is(String type) {
        use.readLock().lock();               // as sign does: close() would free the key under it
        try (Arena arena = Arena.ofConfined()) {
            checkOpen();
            return (int) Native.invoke(Native.IS_A, key, arena.allocateFrom(type)) == 1;
        } finally {
            use.readLock().unlock();
        }
    }

    /**
     * The public half, as a DER {@code SubjectPublicKeyInfo} - what a
     * certificate carries and {@code X509EncodedKeySpec} reads. Public, and so
     * a {@code byte[]}.
     */
    @Override
    public byte[] publicKey() {
        use.readLock().lock();
        try {
            return publicKeyOpen();
        } finally {
            use.readLock().unlock();
        }
    }

    private byte[] publicKeyOpen() {
        checkOpen();
        int length = (int) Native.invoke(Native.PUBLIC_KEY, key, NULL);
        if (length <= 0) {
            throw new IllegalStateException("OpenSSL could not encode the public key");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(length);
            MemorySegment cursor = arena.allocate(ADDRESS);
            cursor.set(ADDRESS, 0, out);
            if ((int) Native.invoke(Native.PUBLIC_KEY, key, cursor) != length) {
                throw new IllegalStateException("OpenSSL encoded the public key twice "
                        + "differently");
            }
            return out.toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /**
     * Signs {@code length} bytes of {@code message}, hashing them with
     * {@code digest} ({@code SHA256}, {@code SHA384}, {@code SHA512}); with
     * {@code pss}, RSA-PSS with a salt as long as the digest. An Ed25519 key
     * takes {@code null}: it hashes as part of the signature.
     *
     * @return how many bytes of {@code signature} were written
     */
    @Override
    public int sign(String digest, boolean pss, MemorySegment message, long length,
                    MemorySegment signature) {
        use.readLock().lock();
        try {
            return signOpen(digest, pss, message, length, signature);
        } finally {
            use.readLock().unlock();
        }
    }

    /** Under the read lock: the key cannot be freed while OpenSSL holds it. */
    private int signOpen(String digest, boolean pss, MemorySegment message, long length,
                         MemorySegment signature) {
        checkOpen();
        if (pss && !is("RSA") && !is("RSA-PSS")) {
            // OpenSSL takes the padding parameter for an EC key and signs anyway;
            // PSS on a key that cannot do it is a configuration mistake, said here
            throw new IllegalStateException("PSS needs an RSA key, and this one is not");
        }
        MemorySegment context = Native.pointer(Native.MD_NEW);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment params = NULL;
            if (pss) {
                params = arena.allocate(3L * PARAM_SIZE, 8);
                utf8(arena, params, 0, "pad-mode", "pss");
                utf8(arena, params, 1, "saltlen", "digest");
            }
            // Ed25519 hashes inside the signature and takes no digest: NULL, and
            // one-shot EVP_DigestSign below is the only way it signs
            Native.ok(Native.SIGN_INIT, context, NULL,
                    digest == null ? NULL : arena.allocateFrom(digest), NULL, NULL, key, params);
            MemorySegment written = arena.allocate(JAVA_LONG);
            written.set(JAVA_LONG, 0, signature.byteSize());
            Native.ok(Native.SIGN, context, signature, written, message, length);
            return signatureLength(written.get(JAVA_LONG, 0), signature.byteSize());
        } finally {
            Native.invoke(Native.MD_FREE, context);
        }
    }

    @Override
    public int decryptOaep(String digest, MemorySegment ciphertext, int length,
                           MemorySegment plaintext) {
        use.readLock().lock();
        try {
            checkOpen(); // mutation-equivalent: is() refuses a closed key as well
            if (!is("RSA")) {
                throw new IllegalStateException("OAEP needs an RSA key, and this one is not");
            }
            String hash = oaepDigest(digest);
            MemorySegment context = Native.pointer(Native.PKEY_CTX_NEW, NULL, key, NULL);
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment params = arena.allocate(4L * PARAM_SIZE, 8);
                utf8(arena, params, 0, "pad-mode", "oaep");
                utf8(arena, params, 1, "digest", hash);
                utf8(arena, params, 2, "mgf1-digest", hash); // mutation-equivalent: OpenSSL takes the OAEP digest for MGF1 where none is named
                Native.ok(Native.DECRYPT_INIT, context, params);
                MemorySegment written = arena.allocate(JAVA_LONG);
                written.set(JAVA_LONG, 0, plaintext.byteSize());
                if ((int) Native.invoke(Native.DECRYPT, context, plaintext, written, ciphertext,
                        (long) length) != 1) {
                    throw new IllegalStateException("the key does not decrypt this ciphertext");
                }
                long size = written.get(JAVA_LONG, 0);
                if (size < 0
                        || size > plaintext.byteSize()) { // mutation-equivalent: OpenSSL refuses a buffer below the modulus, and OAEP's plaintext is at least 42 bytes shorter
                    throw new IllegalStateException("unexpected OpenSSL plaintext length");
                }
                return (int) size;
            } finally {
                Native.invoke(Native.PKEY_CTX_FREE, context);
            }
        } finally {
            use.readLock().unlock();
        }
    }

    /** The OAEP hashes both backends take, by their OpenSSL names. */
    static String oaepDigest(String digest) {
        return switch (digest == null ? "" : digest.toUpperCase(java.util.Locale.ROOT)
                .replace("-", "")) {
            case "SHA1" -> "SHA1";
            case "SHA256" -> "SHA256";
            default -> throw new IllegalArgumentException("OAEP with SHA1 or SHA256, not "
                    + digest);
        };
    }

    /**
     * What OpenSSL says it wrote, held to what it was given room for: a length
     * outside 1 to {@code capacity} would hand the caller bytes nobody signed.
     * Apart from {@code signOpen} so that both edges are tested - OpenSSL
     * itself never reports an empty signature.
     */
    static int signatureLength(long written, long capacity) {
        if (written <= 0 || written > capacity) {
            throw new IllegalStateException("unexpected OpenSSL signature length");
        }
        return (int) written;
    }

    /**
     * An ECDSA signature in DER ({@code SEQUENCE { r, s }}) as JWS wants it:
     * {@code r || s}, each padded to {@code field} bytes. The signature is
     * public; this is only its other spelling.
     */
    public static byte[] rawEcdsa(byte[] der, int field) {
        if (der == null || der.length < 2 || der[0] != 0x30) {
            throw new IllegalArgumentException("not a DER ECDSA signature");
        }
        int at;
        long seqLen;
        if ((der[1] & 0x80) == 0) {
            seqLen = der[1];
            at = 2;
        } else {
            int lengthBytes = der[1] & 0x7f;
            if (lengthBytes == 0 || lengthBytes > 4 || 2 + lengthBytes > der.length) {
                throw new IllegalArgumentException("an invalid DER sequence length header");
            }
            seqLen = 0;     // a long: four length bytes from 0x80 on are not negative
            for (int i = 0; i < lengthBytes; i++) {
                seqLen = (seqLen << 8) | (der[2 + i] & 0xff);
            }
            at = 2 + lengthBytes;
        }
        // The input is the signature as OpenSSL wrote it, cut to the length it
        // reported: the sequence is all of it, and the two integers are all of
        // the sequence. Anything else is not a signature this class made.
        if (at + seqLen > der.length) {
            throw new IllegalArgumentException("a DER sequence length exceeds input bounds");
        }
        if (at + seqLen < der.length) {
            throw new IllegalArgumentException("bytes after the DER sequence");
        }
        byte[] raw = new byte[2 * field];
        for (int part = 0; part < 2; part++) {
            if (at >= der.length || der[at] != 0x02) {
                throw new IllegalArgumentException("not a DER ECDSA signature");
            }
            if (at + 1 >= der.length) {
                throw new IllegalArgumentException("a DER integer length field is truncated");
            }
            int length = der[at + 1] & 0xff;
            int start = at + 2;
            if (start + length > der.length) {
                throw new IllegalArgumentException("a DER integer value exceeds input bounds");
            }
            // Longer than the field only by the zero that keeps a high bit
            // from reading as a sign; start stays inside the integer, as
            // length > field >= 0 bytes of it are left.
            while (length > field) {
                if (der[start] != 0) {
                    throw new IllegalArgumentException("an ECDSA integer longer than the field");
                }
                start++;
                length--;
            }
            System.arraycopy(der, start, raw, part * field + field - length, length);
            at = start + length;
        }
        if (at != der.length) {
            throw new IllegalArgumentException("bytes after the two DER integers");
        }
        return raw;
    }

    @Override
    public void close() {
        use.writeLock().lock();
        try {
            MemorySegment old = key;
            key = NULL;
            if (!old.equals(NULL)) {
                Native.invoke(Native.KEY_FREE, old);
                LiveKeys.closed(this);
            }
        } finally {
            use.writeLock().unlock();
        }
    }

    private final java.util.concurrent.locks.ReentrantReadWriteLock use =
            new java.util.concurrent.locks.ReentrantReadWriteLock();

    private void checkOpen() {
        if (key.equals(NULL)) {
            throw new IllegalStateException("this signing key is closed");
        }
    }

    /**
     * Entry {@code index} of an {@code OSSL_PARAM} array: key, data type,
     * data, data size, return size - 40 bytes on a 64-bit platform. Package
     * private for its test: the default provider reads a UTF-8 parameter up
     * to its terminating zero, so a wrong data size or return size passes
     * every signature here and would fail only with a provider, or a later
     * OpenSSL, that goes by the size the parameter states.
     */
    static void utf8(Arena arena, MemorySegment params, int index, String name,
                     String value) {
        long at = (long) index * PARAM_SIZE;
        MemorySegment text = arena.allocateFrom(value);
        params.set(ADDRESS, at, arena.allocateFrom(name));
        params.set(JAVA_INT, at + 8, 4);                     // OSSL_PARAM_UTF8_STRING
        params.set(ADDRESS, at + 16, text);
        params.set(JAVA_LONG, at + 24, value.length());
        params.set(JAVA_LONG, at + 32, -1L);
    }

    /** The downcalls, bound on first use - so that {@link #available()} can say no. */
    private static final class Native {

        static final SymbolLookup LIB =
                LibCrypto.lookup();

        static final MethodHandle DECODER_NEW = bind("OSSL_DECODER_CTX_new_for_pkey",
                ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        static final MethodHandle DECODE = bind("OSSL_DECODER_from_data",
                JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        static final MethodHandle DECODER_FREE = bind("OSSL_DECODER_CTX_free", null, ADDRESS);
        static final MethodHandle IS_A = bind("EVP_PKEY_is_a", JAVA_INT, ADDRESS, ADDRESS);
        static final MethodHandle MD_NEW = bind("EVP_MD_CTX_new", ADDRESS);
        static final MethodHandle MD_FREE = bind("EVP_MD_CTX_free", null, ADDRESS);
        static final MethodHandle SIGN_INIT = bind("EVP_DigestSignInit_ex",
                JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        static final MethodHandle SIGN = bind("EVP_DigestSign",
                JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG);
        static final MethodHandle KEY_FREE = bind("EVP_PKEY_free", null, ADDRESS);
        static final MethodHandle PUBLIC_KEY = bind("i2d_PUBKEY", JAVA_INT, ADDRESS, ADDRESS);
        static final MethodHandle PKEY_CTX_NEW = bind("EVP_PKEY_CTX_new_from_pkey",
                ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        static final MethodHandle PKEY_CTX_FREE = bind("EVP_PKEY_CTX_free", null, ADDRESS);
        static final MethodHandle DECRYPT_INIT = bind("EVP_PKEY_decrypt_init_ex",
                JAVA_INT, ADDRESS, ADDRESS);
        static final MethodHandle DECRYPT = bind("EVP_PKEY_decrypt",
                JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG);

        private static MethodHandle bind(String name, ValueLayout result,
                                         ValueLayout... arguments) {
            FunctionDescriptor descriptor = result == null ? FunctionDescriptor.ofVoid(arguments)
                    : FunctionDescriptor.of(result, arguments);
            return Linker.nativeLinker().downcallHandle(LIB.find(name).orElseThrow(),
                    descriptor);
        }

        static Object invoke(MethodHandle function, Object... arguments) {
            try {
                return function.invokeWithArguments(arguments);
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Throwable e) {
                throw new IllegalStateException("OpenSSL signing downcall failed", e);
            }
        }

        static void ok(MethodHandle function, Object... arguments) {
            if ((int) invoke(function, arguments) != 1) {
                throw new IllegalStateException("OpenSSL signing failed - does the algorithm "
                        + "fit the key (RS/PS for RSA, ES for EC)?");
            }
        }

        static MemorySegment pointer(MethodHandle function, Object... arguments) {
            MemorySegment result = (MemorySegment) invoke(function, arguments);
            if (result.equals(NULL)) {
                throw new IllegalStateException("OpenSSL allocation failure");
            }
            return result;
        }
    }
}
