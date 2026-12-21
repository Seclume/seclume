package space.seclume.crypto;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;

/**
 * The shared scaffolding of the four Merkle-Damgard hashes.
 *
 * <p>The chaining value, the message schedule and the partial block live in an
 * {@link Arena} of their own and are zeroed on close. The round variables of
 * the compression function are local {@code int}/{@code long} values - those
 * sit on the stack or in registers and appear in no hprof dump; an hprof dump
 * contains objects and primitive arrays, not stack frames.
 */
abstract sealed class BlockDigest implements Digest
        permits Md5Digest, Sha1Digest, Sha256Digest, Sha512Digest {

    static final ValueLayout.OfInt BE_INT =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    static final ValueLayout.OfInt LE_INT =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);
    static final ValueLayout.OfLong BE_LONG =
            ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    static final ValueLayout.OfLong LE_LONG =
            ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);
    /**
     * The machine's own order, for the message schedule: it is read and
     * written only inside the compression function and never copied out, so
     * its byte order is nobody's business - and in big-endian each of its
     * several hundred accesses per block was a byte swap.
     */
    static final ValueLayout.OfInt NE_INT = ValueLayout.JAVA_INT_UNALIGNED;
    static final ValueLayout.OfLong NE_LONG = ValueLayout.JAVA_LONG_UNALIGNED;

    private final Arena arena = Arena.ofConfined();
    private final int blockLength;
    private final int lengthFieldBytes;

    /** The partial block; it holds plaintext and is therefore zeroed. */
    final MemorySegment block;
    /** The chaining value, and for SHA-1 and MD5 the message schedule; the subclass fixes the size. */
    final MemorySegment state;

    private int blockUsed;
    private long byteCount;
    private boolean closed;

    BlockDigest(int blockLength, int lengthFieldBytes, long stateBytes) {
        this(blockLength, lengthFieldBytes, stateBytes, false);
    }

    /**
     * @param secret whether what it hashes is key material - an HMAC key's
     *               padded block, and the chaining value after it. Then its
     *               buffers are secret pages where the kernel has them: an
     *               ordinary native buffer is readable by root through
     *               {@code /proc/<pid>/mem}, and key ^ ipad gives the key back
     *               (crash job, 21.12.2026).
     */
    BlockDigest(int blockLength, int lengthFieldBytes, long stateBytes, boolean secret) {
        this.blockLength = blockLength;
        this.lengthFieldBytes = lengthFieldBytes;
        this.block = allocate(arena, blockLength, secret);
        this.state = allocate(arena, stateBytes, secret);
        initState();
    }

    /** Secret pages for key material where there are any, an ordinary buffer otherwise. */
    static MemorySegment allocate(Arena arena, long length, boolean secret) {
        MemorySegment segment = secret
                ? space.seclume.internal.SecretMemory.allocate(length, arena) : null;
        return segment != null ? segment : arena.allocate(length);
    }

    /** Sets the chaining value to the constants of the algorithm. */
    abstract void initState();

    /** Processes exactly one block starting at {@code offset}. */
    abstract void compress(MemorySegment data, long offset);

    /** Writes the chaining value out as the result. */
    abstract void writeResult(MemorySegment out, long offset);

    /**
     * How many bytes at the start of {@link #state} are the chaining value -
     * the part {@link #saveChain} and {@link #restoreChain} carry. Not the
     * digest length: SHA-384 keeps all eight words of SHA-512.
     */
    abstract int chainLength();

    /**
     * Copies the chaining value into {@code into}, which must hold
     * {@link #chainLength()} bytes. Only at a block boundary, where nothing
     * is buffered: a partial block would not travel with it.
     *
     * <p>For HMAC: the state after the padded key block is the same for every
     * message under that key, so it is computed once and restored instead of
     * hashing the pad again - two of the four compressions in each PBKDF2
     * round.
     *
     * @return the byte count so far, to be handed back to {@link #restoreChain}
     */
    final long saveChain(MemorySegment into) {
        checkOpen();
        if (blockUsed != 0) {
            throw new IllegalStateException("the chaining value can only be saved at a block "
                    + "boundary");
        }
        MemorySegment.copy(state, 0, into, 0, chainLength());
        return byteCount;
    }

    /** Takes up a chaining value saved by {@link #saveChain}, discarding what was fed in. */
    final void restoreChain(MemorySegment from, long count) {
        checkOpen();
        if (blockUsed > 0) {
            block.asSlice(0, blockUsed).fill((byte) 0);
        }
        MemorySegment.copy(from, 0, state, 0, chainLength());
        blockUsed = 0;
        byteCount = count;
    }

    @Override
    public final int blockLength() {
        return blockLength;
    }

    @Override
    public final void update(MemorySegment data, long offset, long length) {
        checkOpen();
        if (length < 0 || offset < 0 || offset + length > data.byteSize()) {
            throw new IndexOutOfBoundsException("update outside of the segment");
        }
        long position = offset;
        long remaining = length;

        if (blockUsed > 0) {
            int missing = blockLength - blockUsed;
            int take = (int) Math.min(missing, remaining);
            MemorySegment.copy(data, position, block, blockUsed, take);
            blockUsed += take;
            position += take;
            remaining -= take;
            byteCount += take;
            if (blockUsed == blockLength) {
                compress(block, 0);
                blockUsed = 0;
            }
        }

        // Full blocks straight from the source - every intermediate copy
        // would be one more place the secret sits in.
        while (remaining >= blockLength) {
            compress(data, position);
            position += blockLength;
            remaining -= blockLength;
            byteCount += blockLength;
        }

        if (remaining > 0) {
            MemorySegment.copy(data, position, block, 0, remaining);
            blockUsed = (int) remaining;
            byteCount += remaining;
        }
    }

    @Override
    public final void digest(MemorySegment out, long offset) {
        finish(out, offset);
        reset();
    }

    /**
     * Finishes the hash into {@code out} and takes up a chaining value saved
     * by {@link #saveChain} - {@link #digest} and {@link #restoreChain} in
     * one, without setting the initial values that the restore overwrites
     * again. The block and the message schedule are wiped as by a reset.
     *
     * <p>For HMAC, twice in every PBKDF2 round.
     */
    final void digestAndRestore(MemorySegment out, long offset, MemorySegment chain,
                                long count) {
        finish(out, offset);
        // Wiped as reset() wipes them: the last block and the message
        // schedule were derived from the message, and a long-lived HMAC would
        // otherwise keep them until it is closed.
        block.fill((byte) 0);
        state.asSlice(chainLength()).fill((byte) 0);
        MemorySegment.copy(chain, 0, state, 0, chainLength());
        blockUsed = 0;
        byteCount = count;
    }

    private void finish(MemorySegment out, long offset) {
        checkOpen();
        if (offset < 0 || offset + digestLength() > out.byteSize()) {
            throw new IndexOutOfBoundsException("digest does not fit into the target");
        }
        long bitCount = byteCount * 8;

        block.set(ValueLayout.JAVA_BYTE, blockUsed++, (byte) 0x80);
        if (blockUsed > blockLength - lengthFieldBytes) {
            block.asSlice(blockUsed, blockLength - blockUsed).fill((byte) 0);
            compress(block, 0);
            blockUsed = 0;
        }
        block.asSlice(blockUsed, blockLength - lengthFieldBytes - blockUsed).fill((byte) 0);
        writeLength(blockLength - lengthFieldBytes, bitCount);
        compress(block, 0);

        writeResult(out, offset);
    }

    /** Writes the bit length in the byte order of the respective algorithm. */
    void writeLength(int at, long bitCount) {
        if (lengthFieldBytes == 16) {
            block.set(BE_LONG, at, 0L);
            block.set(BE_LONG, at + 8L, bitCount);
        } else {
            block.set(BE_LONG, at, bitCount);
        }
    }

    @Override
    public final void reset() {
        checkOpen();
        block.fill((byte) 0);
        state.fill((byte) 0);
        blockUsed = 0;
        byteCount = 0;
        initState();
    }

    @Override
    public final void close() {
        if (closed) {
            return;
        }
        closed = true;
        block.fill((byte) 0);
        state.fill((byte) 0);
        blockUsed = 0;
        byteCount = 0;
        arena.close();
    }

    private void checkOpen() {
        if (closed) {
            throw new IllegalStateException("this digest is closed - its state was wiped, build a new one");
        }
    }
}
