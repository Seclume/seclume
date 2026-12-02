package space.seclume.internal;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;

/**
 * Reading straight into an off-heap segment.
 *
 * <p>The decisive point is in {@link #readFully}: NIO only reads directly into
 * native memory via {@code pread(2)} or {@code ReadFile} when the target buffer
 * is a <b>direct</b> {@link ByteBuffer}. Hand the channel a heap buffer and the
 * JDK internally grabs a temporary direct buffer, copies into it, and from
 * there into the {@code byte[]} - and it is that {@code byte[]} which then
 * shows up in the heap dump. {@code asByteBuffer()} on a native segment yields
 * the direct buffer that prevents this.
 *
 * <p>The system call is not given the secret's own memory either, but a page of
 * ordinary native memory in between, wiped once the call is done: a file system
 * that pins the pages it reads into or writes from - 9p, as Docker Desktop's bind
 * mounts are, FUSE, NFS with direct I/O - cannot pin secret pages
 * ({@code memfd_secret}) and fails with {@code EFAULT}, "Bad address". The bytes
 * pass through that page for the length of one copy; the file system's own
 * cache holds them anyway.
 */
public final class OffHeapIo {

    /** The page in between: a secret is read or written in pieces of this size. */
    static final int BOUNCE = 4096;

    private OffHeapIo() {
    }

    /**
     * Reads until the segment is full or the channel ends.
     *
     * @return the number of bytes read
     * @throws IllegalArgumentException if the target is not native - with a heap
     *         segment the core property would be silently defeated
     */
    public static int readFully(ReadableByteChannel channel, MemorySegment target)
            throws IOException {
        requireNative(target);
        try (Arena arena = Arena.ofConfined()) {
            return readFully(channel, target, arena.allocate(BOUNCE));
        }
    }

    /** {@link #readFully} through the given page, which it leaves wiped. */
    static int readFully(ReadableByteChannel channel, MemorySegment target,
                         MemorySegment bounce) throws IOException {
        ByteBuffer buffer = bounce.asByteBuffer();
        long total = 0;
        try {
            while (total < target.byteSize()) {
                buffer.clear().limit((int) Math.min(buffer.capacity(), target.byteSize() - total));
                int read = channel.read(buffer);
                if (read < 0) {
                    break;
                }
                MemorySegment.copy(bounce, 0, target, total, read);
                total += read;
            }
        } finally {
            bounce.fill((byte) 0);
        }
        return (int) total;
    }

    /**
     * Writes the first {@code length} bytes of a native segment, all of them,
     * through a wiped page in between as {@link #readFully} reads.
     */
    public static void writeFully(WritableByteChannel channel, MemorySegment source, int length)
            throws IOException {
        requireNative(source);
        try (Arena arena = Arena.ofConfined()) {
            writeFully(channel, source.asSlice(0, length), arena.allocate(BOUNCE));
        }
    }

    /** {@link #writeFully} through the given page, which it leaves wiped. */
    static void writeFully(WritableByteChannel channel, MemorySegment source,
                           MemorySegment bounce) throws IOException {
        ByteBuffer buffer = bounce.asByteBuffer();
        try {
            long at = 0;
            while (at < source.byteSize()) {
                int piece = (int) Math.min(buffer.capacity(), source.byteSize() - at);
                MemorySegment.copy(source, at, bounce, 0, piece);
                buffer.clear().limit(piece);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                at += piece;
            }
        } finally {
            bounce.fill((byte) 0);
        }
    }

    /**
     * Whether the channel would have more data - in which case the segment was
     * too small. Reads a single byte into a direct one-byte buffer.
     */
    public static boolean hasMore(ReadableByteChannel channel) throws IOException {
        ByteBuffer probe = ByteBuffer.allocateDirect(1);
        boolean more = channel.read(probe) > 0;
        // The probe byte is part of the secret - do not leave it lying around.
        probe.clear();
        probe.put((byte) 0);
        return more;
    }

    /** Strips a trailing {@code \n} or {@code \r\n}. */
    public static int trimLineBreak(MemorySegment segment, int length) {
        int end = length;
        while (end > 0) {
            byte last = segment.get(ValueLayout.JAVA_BYTE, end - 1);
            if (last == '\n' || last == '\r') {
                segment.set(ValueLayout.JAVA_BYTE, end - 1, (byte) 0);
                end--;
            } else {
                break;
            }
        }
        return end;
    }

    public static void requireNative(MemorySegment segment) {
        if (!segment.isNative()) {
            throw new IllegalArgumentException(
                    "seclume writes secrets only into native memory; "
                    + "this segment is heap backed and would end up in a heap dump");
        }
    }
}
