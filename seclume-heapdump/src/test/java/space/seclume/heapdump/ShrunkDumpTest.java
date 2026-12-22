package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A dump that another process cuts short while it is read: its size, taken
 * when the reading began, is more than the file then holds. That is an error,
 * said at once - not windows that start again before the last one did, a
 * thread that spins for good and a folder watch that redacts nothing more.
 */
class ShrunkDumpTest {

    /** A file that says it is {@code extra} bytes longer than it is - as one cut after it was sized. */
    private static final class Shrunk extends FileChannel {
        private final FileChannel file;
        private final long extra;

        Shrunk(FileChannel file, long extra) {
            this.file = file;
            this.extra = extra;
        }

        @Override
        public long size() throws IOException {
            return file.size() + extra;
        }

        @Override
        public int read(ByteBuffer dst, long position) throws IOException {
            return file.read(dst, position);
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return file.read(dst);
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) throws IOException {
            return file.read(dsts, offset, length);
        }

        @Override
        public int write(ByteBuffer src) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long position() throws IOException {
            return file.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            file.position(newPosition);
            return this;
        }

        @Override
        public FileChannel truncate(long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void force(boolean metaData) {
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target)
                throws IOException {
            return file.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) {
            throw new UnsupportedOperationException();
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void implCloseChannel() throws IOException {
            file.close();
        }
    }

    private Path file(Path directory) throws IOException {
        byte[] data = new byte[5000];
        java.util.Arrays.fill(data, (byte) 0xa5);
        byte[] secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(secret, 0, data, 1000, secret.length);
        return Files.write(directory.resolve("shrinking.hprof"), data);
    }

    private static Shrunk shrunk(Path file) throws IOException {
        return new Shrunk(FileChannel.open(file, StandardOpenOption.READ), 3000);
    }

    private static void saysItChanged(org.junit.jupiter.api.function.Executable scan) {
        IOException e = assertTimeoutPreemptively(Duration.ofSeconds(20),
                () -> assertThrows(IOException.class, scan), "the scan does not end");
        assertTrue(e.getMessage().contains("changed while it was read"), e.getMessage());
    }

    @Test
    void discoveryEndsWithAnError(@TempDir Path directory) throws IOException {
        Path file = file(directory);
        for (int chunk : new int[] {1024, Discovery.CHUNK}) {
            try (Shrunk channel = shrunk(file)) {
                saysItChanged(() -> Discovery.scan(channel, Set.of(), chunk));
            }
        }
    }

    @Test
    void aNamedSecretsSearchEndsWithAnError(@TempDir Path directory) throws IOException {
        Path file = file(directory);
        for (int window : new int[] {512, 1 << 20}) {
            try (Shrunk channel = shrunk(file)) {
                saysItChanged(() -> Redactor.find(channel, Redactor.Needle.text("s",
                        "not-in-the-file-at-all"), new ArrayList<>(), window));
            }
        }
    }

    @Test
    void anOffHeapSecretsSearchEndsWithAnError(@TempDir Path directory) throws IOException {
        Path file = file(directory);
        try (Arena arena = Arena.ofShared(); Shrunk channel = shrunk(file)) {
            OffHeapSecrets.Needle needle = OffHeapSecrets.text("s", arena.allocateFrom(
                    ValueLayout.JAVA_BYTE, "not-in-the-file-at-all".getBytes(StandardCharsets.UTF_8)),
                    arena);
            saysItChanged(() -> Redactor.find(channel, needle, new ArrayList<>(), 512));
        }
    }
}
