package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import org.junit.jupiter.api.Test;

/**
 * A file system that pins the pages it reads into - 9p under Docker Desktop's
 * bind mounts - cannot pin secret pages: a read straight into one failed with
 * "Bad address". The channel is given a page in between, never the secret's
 * own memory, and that page is wiped afterwards.
 */
class OffHeapIoBounceTest {

    private static byte[] pattern(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i * 31 + 7);
        }
        return bytes;
    }

    /** Hands out its bytes at most {@code step} at a time; refuses the target's memory. */
    private static final class Source implements ReadableByteChannel {
        private final byte[] bytes;
        private final int step;
        private final MemorySegment forbidden;
        private int at;
        private long lastGiven;

        Source(byte[] bytes, int step, MemorySegment forbidden) {
            this.bytes = bytes;
            this.step = step;
            this.forbidden = forbidden;
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            long address = MemorySegment.ofBuffer(dst).address();
            if (address >= forbidden.address()
                    && address < forbidden.address() + forbidden.byteSize()) {
                throw new IOException("Bad address");
            }
            lastGiven = address;
            if (at == bytes.length) {
                return -1;
            }
            int n = Math.min(Math.min(step, dst.remaining()), bytes.length - at);
            dst.put(bytes, at, n);
            at += n;
            return n;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    @Test
    void aSecretLongerThanThePageArrivesWhole() throws IOException {
        byte[] secret = pattern(OffHeapIo.BOUNCE * 2 + 123);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(secret.length);
            Source source = new Source(secret, 1000, target);
            assertEquals(secret.length, OffHeapIo.readFully(source, target));
            assertArrayEquals(secret, target.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void aReadStopsWhereTheTargetEnds() throws IOException {
        byte[] secret = pattern(100);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(60);
            Source source = new Source(secret, 64, target);
            assertEquals(60, OffHeapIo.readFully(source, target));
            assertEquals(60, source.at, "not a byte past the target is taken from the channel");
            assertTrue(OffHeapIo.hasMore(source));
        }
    }

    @Test
    void aReadPastOnePageStopsWhereTheTargetEnds() throws IOException {
        byte[] secret = pattern(OffHeapIo.BOUNCE + 500);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(OffHeapIo.BOUNCE + 100);
            Source source = new Source(secret, OffHeapIo.BOUNCE, target);
            assertEquals(OffHeapIo.BOUNCE + 100, OffHeapIo.readFully(source, target));
            assertEquals(OffHeapIo.BOUNCE + 100, source.at);
            assertArrayEquals(java.util.Arrays.copyOf(secret, OffHeapIo.BOUNCE + 100),
                    target.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void aReadOfNothingYetIsNotTheEnd() throws IOException {
        byte[] secret = pattern(20);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(20);
            ReadableByteChannel slow = new ReadableByteChannel() {
                private final Source rest = new Source(secret, 20, target);
                private boolean first = true;

                @Override
                public int read(ByteBuffer dst) throws IOException {
                    if (first) {
                        first = false;
                        return 0;
                    }
                    return rest.read(dst);
                }

                @Override
                public boolean isOpen() {
                    return true;
                }

                @Override
                public void close() {
                }
            };
            assertEquals(20, OffHeapIo.readFully(slow, target));
            assertArrayEquals(secret, target.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void aShortSecretIsCountedAsItArrived() throws IOException {
        byte[] secret = pattern(10);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(64);
            assertEquals(10, OffHeapIo.readFully(new Source(secret, 3, target), target));
            assertArrayEquals(secret, target.asSlice(0, 10).toArray(ValueLayout.JAVA_BYTE));
            assertFalse(OffHeapIo.hasMore(new Source(new byte[0], 1, target)));
        }
    }

    @Test
    void thePageInBetweenIsWipedAfterARead() throws IOException {
        byte[] secret = pattern(300);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(secret.length);
            MemorySegment bounce = arena.allocate(128);
            Source source = new Source(secret, 128, target);
            assertEquals(secret.length, OffHeapIo.readFully(source, target, bounce));
            assertArrayEquals(secret, target.toArray(ValueLayout.JAVA_BYTE));
            assertArrayEquals(new byte[128], bounce.toArray(ValueLayout.JAVA_BYTE));
            assertEquals(bounce.address(), source.lastGiven, "the channel reads into the page");
        }
    }

    @Test
    void thePageInBetweenIsWipedWhenAReadFails() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(64);
            MemorySegment bounce = arena.allocate(32);
            ReadableByteChannel failing = new ReadableByteChannel() {
                private boolean first = true;

                @Override
                public int read(ByteBuffer dst) throws IOException {
                    if (first) {
                        first = false;
                        dst.put(pattern(32));
                        return 32;
                    }
                    throw new IOException("gone");
                }

                @Override
                public boolean isOpen() {
                    return true;
                }

                @Override
                public void close() {
                }
            };
            assertThrows(IOException.class, () -> OffHeapIo.readFully(failing, target, bounce));
            assertArrayEquals(new byte[32], bounce.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    /** Takes at most {@code step} bytes a call; refuses the source's memory. */
    private static final class Sink implements WritableByteChannel {
        final ByteArrayOutputStream taken = new ByteArrayOutputStream();
        private final int step;
        private final MemorySegment forbidden;

        Sink(int step, MemorySegment forbidden) {
            this.step = step;
            this.forbidden = forbidden;
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            long address = MemorySegment.ofBuffer(src).address();
            if (address >= forbidden.address()
                    && address < forbidden.address() + forbidden.byteSize()) {
                throw new IOException("Bad address");
            }
            int n = Math.min(step, src.remaining());
            byte[] piece = new byte[n];
            src.get(piece);
            taken.write(piece, 0, n);
            return n;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }
    }

    @Test
    void aWriteGivesTheLengthAskedForAndNoMore() throws IOException {
        byte[] secret = pattern(OffHeapIo.BOUNCE * 2 + 77);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment source = arena.allocate(secret.length + 50);
            MemorySegment.copy(secret, 0, source, ValueLayout.JAVA_BYTE, 0, secret.length);
            source.asSlice(secret.length).fill((byte) 0x55);
            Sink sink = new Sink(999, source);
            OffHeapIo.writeFully(sink, source, secret.length);
            assertArrayEquals(secret, sink.taken.toByteArray());
        }
    }

    @Test
    void thePageInBetweenIsWipedAfterAWrite() throws IOException {
        byte[] secret = pattern(200);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment source = arena.allocate(secret.length);
            MemorySegment.copy(secret, 0, source, ValueLayout.JAVA_BYTE, 0, secret.length);
            MemorySegment bounce = arena.allocate(64);
            Sink sink = new Sink(64, source);
            OffHeapIo.writeFully(sink, source, bounce);
            assertArrayEquals(secret, sink.taken.toByteArray());
            assertArrayEquals(new byte[64], bounce.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void aHeapSegmentIsRefused() {
        MemorySegment heap = MemorySegment.ofArray(new byte[8]);
        assertThrows(IllegalArgumentException.class,
                () -> OffHeapIo.readFully(new Source(new byte[1], 1, heap), heap));
        assertThrows(IllegalArgumentException.class,
                () -> OffHeapIo.writeFully(new Sink(1, heap), heap, 8));
    }
}
