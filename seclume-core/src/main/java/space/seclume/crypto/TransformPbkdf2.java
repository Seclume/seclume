package space.seclume.crypto;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteOrder;

/**
 * PBKDF2-HMAC where every byte that follows from the password lives in memory this
 * library chose - secret pages where the kernel has them - and only the compression
 * function is OpenSSL's: {@code SHA1_Transform}, {@code SHA256_Transform},
 * {@code SHA512_Transform}, each given a context that is this library's memory.
 *
 * <p><b>Why.</b> {@code PKCS5_PBKDF2_HMAC} keeps the password, its HMAC key, in a
 * context OpenSSL allocates itself, ordinary memory that root reads through
 * {@code /proc/<pid>/mem} (crash job, 21.12.2026: found in 3 of 20 reads during
 * PostgreSQL logins). So where secret pages are in use, that function is not used. The
 * Java digests keep everything in secret pages but are about four times slower for
 * SHA-256, a login's worth of CPU. Here the HMAC is this library's: the key, its padded
 * blocks, the chaining values after them, every U and the running XOR are in one secret
 * segment, and the transform reads its block from there and writes the chaining value
 * back there. The two padded-key chaining values are computed once, so each round is
 * two transforms, as in OpenSSL's own PBKDF2.
 *
 * <p>What the transform has in registers and on its stack while it runs is no more than
 * the Java digests have in theirs.
 */
final class TransformPbkdf2 {

    private TransformPbkdf2() {
    }

    /** One hash: its sizes, its initial value, its transform. */
    private record Shape(int blockLength, int hashLength, int wordBytes, int stateWords,
                         int contextBytes, int lengthFieldBytes, long[] iv, String transform) {
    }

    private static final Shape SHA1 = new Shape(64, 20, 4, 5, 96, 8, new long[] {
        0x67452301L, 0xefcdab89L, 0x98badcfeL, 0x10325476L, 0xc3d2e1f0L}, "SHA1_Transform");
    private static final Shape SHA256 = new Shape(64, 32, 4, 8, 112, 8, new long[] {
        0x6a09e667L, 0xbb67ae85L, 0x3c6ef372L, 0xa54ff53aL,
        0x510e527fL, 0x9b05688cL, 0x1f83d9abL, 0x5be0cd19L}, "SHA256_Transform");
    private static final Shape SHA384 = new Shape(128, 48, 8, 8, 216, 16, new long[] {
        0xcbbb9d5dc1059ed8L, 0x629a292a367cd507L, 0x9159015a3070dd17L, 0x152fecd8f70e5939L,
        0x67332667ffc00b31L, 0x8eb44a8768581511L, 0xdb0c2e0d64f98fa7L, 0x47b5481dbefa4fa4L},
        "SHA512_Transform");
    private static final Shape SHA512 = new Shape(128, 64, 8, 8, 216, 16, new long[] {
        0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
        0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L},
        "SHA512_Transform");

    private static final ValueLayout.OfInt BE_INT =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final ValueLayout.OfLong BE_LONG =
            ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    /** The chaining value as the library keeps it: words in the machine's order. */
    private static final ValueLayout.OfInt NE_INT = ValueLayout.JAVA_INT_UNALIGNED;
    private static final ValueLayout.OfLong NE_LONG = ValueLayout.JAVA_LONG_UNALIGNED;

    /**
     * Derives into {@code out}, or returns false when it cannot here - no OpenSSL 3, a
     * hash it does not cover, or a library without the transforms. Then {@code out} may
     * hold part of a result, which the caller's fallback overwrites.
     */
    static boolean derive(HashAlgorithm algorithm, MemorySegment password, MemorySegment salt,
                          int iterations, MemorySegment out) {
        if ("java".equals(System.getProperty("seclume.crypto.pbkdf2"))
                || ADDRESS.byteSize() != 8) {
            return false;
        }
        Shape shape = switch (algorithm) {
            case SHA_1 -> SHA1;
            case SHA_256 -> SHA256;
            case SHA_384 -> SHA384;
            case SHA_512 -> SHA512;
            default -> null;
        };
        if (shape == null) {
            return false;
        }
        MethodHandle transform;
        try {
            if (!LibCrypto.available()) {
                return false;
            }
            transform = Transforms.of(shape.transform());
        } catch (LinkageError | RuntimeException unavailable) {
            return false;
        }
        if (transform == null) {
            return false;
        }
        run(algorithm, shape, transform, password, salt, iterations, out);
        return true;
    }

    /** The transforms, looked up on first use; null for one the library does not export. */
    private static final class Transforms {

        private static final MethodHandle SHA1 = bind("SHA1_Transform");
        private static final MethodHandle SHA256 = bind("SHA256_Transform");
        private static final MethodHandle SHA512 = bind("SHA512_Transform");

        static MethodHandle of(String name) {
            return switch (name) {
                case "SHA1_Transform" -> SHA1;
                case "SHA256_Transform" -> SHA256;
                default -> SHA512;
            };
        }

        private static MethodHandle bind(String name) {
            // A call of a few hundred nanoseconds that does not block and does not call
            // back: no thread state change around it.
            return LibCrypto.lookup().find(name)
                    .map(symbol -> Linker.nativeLinker().downcallHandle(symbol,
                            FunctionDescriptor.ofVoid(ADDRESS, ADDRESS),
                            Linker.Option.critical(false)))
                    .orElse(null);
        }
    }

    private static void run(HashAlgorithm algorithm, Shape shape, MethodHandle transform,
                            MemorySegment password, MemorySegment salt, int iterations,
                            MemorySegment out) {
        int block = shape.blockLength();
        int hash = shape.hashLength();
        int chain = shape.stateWords() * shape.wordBytes();
        long outputLength = out.byteSize();
        long blocks = (outputLength + hash - 1) / hash;
        // One segment for all of it, each part at a multiple of 16 from its start.
        long context = 0;
        long innerChain = align(context + shape.contextBytes());
        long outerChain = align(innerChain + chain);
        long innerBlock = align(outerChain + chain);
        long outerBlock = innerBlock + block;
        long message = outerBlock + block;
        long key = message + block;
        long sum = key + block;
        long size = align(sum + hash);
        try (Arena arena = Arena.ofConfined()) {
            // Sixteen bytes more than needed, so that a slice at the next multiple of 16 fits.
            MemorySegment raw = space.seclume.internal.SecretMemoryArena.scratch(arena, size + 16);
            MemorySegment all = SegmentAllocator.slicingAllocator(raw).allocate(size, 16);
            try {
                MemorySegment ctx = all.asSlice(context, shape.contextBytes());
                MemorySegment inner = all.asSlice(innerBlock, block);
                MemorySegment outer = all.asSlice(outerBlock, block);
                MemorySegment k0 = all.asSlice(key, block);
                MemorySegment t = all.asSlice(sum, hash);

                // K0: a key longer than a block is hashed first, in the secret digest.
                if (password.byteSize() > block) {
                    try (Digest digest = algorithm.newDigest()) {
                        digest.update(password);
                        digest.digest(k0, 0);
                    }
                } else {
                    MemorySegment.copy(password, 0, k0, 0, password.byteSize());
                }
                MemorySegment pad = all.asSlice(message, block);
                padded(shape, transform, ctx, k0, pad, (byte) 0x36, all.asSlice(innerChain, chain));
                padded(shape, transform, ctx, k0, pad, (byte) 0x5c, all.asSlice(outerChain, chain));
                k0.fill((byte) 0);

                // Every later round hashes one block after each padded key: U, then the
                // inner hash, each followed by its padding and the length of a key block
                // and one hash.
                finalBlock(shape, inner, hash, (long) block + hash);
                finalBlock(shape, outer, hash, (long) block + hash);

                for (long index = 1; index <= blocks; index++) {
                    // U1 = HMAC(P, S || INT(i)): the inner hash over the salt and the index.
                    MemorySegment.copy(all, innerChain, ctx, 0, chain);
                    long used = 0;
                    used = feed(shape, transform, ctx, pad, used, salt);
                    MemorySegment counter = all.asSlice(sum, 4);
                    counter.set(BE_INT, 0, (int) index);
                    used = feed(shape, transform, ctx, pad, used, counter);
                    finish(shape, transform, ctx, pad, used, (long) block + salt.byteSize() + 4);
                    writeHash(shape, ctx, outer);
                    MemorySegment.copy(all, outerChain, ctx, 0, chain);
                    call(transform, ctx, outer);
                    writeHash(shape, ctx, inner);
                    MemorySegment.copy(inner, 0, t, 0, hash);

                    for (int round = 1; round < iterations; round++) {
                        MemorySegment.copy(all, innerChain, ctx, 0, chain);
                        call(transform, ctx, inner);
                        writeHash(shape, ctx, outer);
                        MemorySegment.copy(all, outerChain, ctx, 0, chain);
                        call(transform, ctx, outer);
                        writeHash(shape, ctx, inner);
                        xorInto(t, inner, hash);
                    }

                    long offset = (index - 1) * hash;
                    MemorySegment.copy(t, 0, out, offset, Math.min(hash, outputLength - offset));
                }
            } finally {
                all.fill((byte) 0);
            }
        }
    }

    private static long align(long offset) {
        return (offset + 15) & ~15L;
    }

    /** The chaining value after the key XOR {@code with}, one block, from the initial value. */
    private static void padded(Shape shape, MethodHandle transform, MemorySegment ctx,
                               MemorySegment k0, MemorySegment pad, byte with,
                               MemorySegment chainOut) {
        for (int i = 0; i < shape.blockLength(); i++) {
            pad.set(ValueLayout.JAVA_BYTE, i, (byte) (k0.get(ValueLayout.JAVA_BYTE, i) ^ with));
        }
        long[] iv = shape.iv();
        for (int i = 0; i < shape.stateWords(); i++) {
            if (shape.wordBytes() == 4) {
                ctx.set(NE_INT, i * 4L, (int) iv[i]);
            } else {
                ctx.set(NE_LONG, i * 8L, iv[i]);
            }
        }
        call(transform, ctx, pad);
        MemorySegment.copy(ctx, 0, chainOut, 0, chainOut.byteSize());
        pad.fill((byte) 0);
    }

    /** A block of {@code hash} bytes of message, its padding, and the length in bits. */
    private static void finalBlock(Shape shape, MemorySegment target, int hash, long totalBytes) {
        target.fill((byte) 0);
        target.set(ValueLayout.JAVA_BYTE, hash, (byte) 0x80);
        target.set(BE_LONG, shape.blockLength() - 8L, totalBytes * 8);
    }

    /** Adds bytes to the block under way, running the transform on each full one. */
    private static long feed(Shape shape, MethodHandle transform, MemorySegment ctx,
                             MemorySegment pad, long used, MemorySegment bytes) {
        int block = shape.blockLength();
        for (long i = 0; i < bytes.byteSize(); i++) {
            pad.set(ValueLayout.JAVA_BYTE, used++, bytes.get(ValueLayout.JAVA_BYTE, i));
            if (used == block) {
                call(transform, ctx, pad);
                used = 0;
            }
        }
        return used;
    }

    /** Pads the block under way and ends the hash: {@code totalBytes} were hashed in all. */
    private static void finish(Shape shape, MethodHandle transform, MemorySegment ctx,
                               MemorySegment pad, long used, long totalBytes) {
        int block = shape.blockLength();
        pad.asSlice(used).fill((byte) 0);
        pad.set(ValueLayout.JAVA_BYTE, used, (byte) 0x80);
        if (used + 1 > block - shape.lengthFieldBytes()) {
            call(transform, ctx, pad);
            pad.fill((byte) 0);
        }
        pad.set(BE_LONG, block - 8L, totalBytes * 8);
        call(transform, ctx, pad);
        pad.fill((byte) 0);
    }

    /** The hash in the context, written out big-endian at the start of {@code target}. */
    private static void writeHash(Shape shape, MemorySegment ctx, MemorySegment target) {
        int words = shape.hashLength() / shape.wordBytes();
        if (shape.wordBytes() == 4) {
            for (int i = 0; i < words; i++) {
                target.set(BE_INT, i * 4L, ctx.get(NE_INT, i * 4L));
            }
        } else {
            for (int i = 0; i < words; i++) {
                target.set(BE_LONG, i * 8L, ctx.get(NE_LONG, i * 8L));
            }
        }
    }

    /** Every hash length here is a multiple of four: 20, 32, 48, 64. */
    private static void xorInto(MemorySegment target, MemorySegment source, int length) {
        for (int i = 0; i < length; i += 4) {
            target.set(NE_INT, i, target.get(NE_INT, i) ^ source.get(NE_INT, i));
        }
    }

    private static void call(MethodHandle transform, MemorySegment ctx, MemorySegment data) {
        try {
            transform.invokeExact(ctx, data);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
