package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.tck.HeapDumpScanner;

/**
 * A named secret could not be searched for in a dump over 2 GB - most
 * production heaps: the whole file was mapped at once, which a
 * {@code MappedByteBuffer} cannot do past {@code Integer.MAX_VALUE}, and the
 * check ended with exit 2. The raw search goes in windows now.
 */
class BigDumpTest {

    private static final String SECRET = "big-dump-secret-" + Long.toHexString(System.nanoTime());

    /** A sparse file of {@code size} bytes with {@code at} written at each position. */
    private static Path sparse(Path file, long size, byte[] at, long... positions)
            throws Exception {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE, StandardOpenOption.SPARSE)) {
            for (long position : positions) {
                channel.write(ByteBuffer.wrap(at), position);
            }
            channel.write(ByteBuffer.wrap(new byte[] {1}), size - 1);
        }
        return file;
    }

    @Test
    void aSecretBeyondTwoGigabytesIsFound(@TempDir Path directory) throws Exception {
        long gigabyte = 1L << 30;
        Path dump = sparse(directory.resolve("big.hprof"), 3 * gigabyte,
                SECRET.getBytes(StandardCharsets.UTF_8), 2 * gigabyte + 4096, gigabyte - 5);
        Path secretFile = Files.writeString(directory.resolve("secret"), SECRET);
        Path json = directory.resolve("big.json");
        int exit = HeapCheck.run(new HeapCheck.Options(null, dump, List.of(secretFile),
                List.of(json), null, false, java.util.Set.of(), false));
        assertEquals(1, exit, "the secret is in the dump, twice");
        String report = Files.readString(json);
        assertTrue(report.contains("\"position\": " + (2 * gigabyte + 4096)), report);
        assertTrue(report.contains("\"position\": " + (gigabyte - 5)),
                "the match across a window's end was missed: " + report);
    }

    /** Every match once - none lost at a window's end, none counted twice in the overlap. */
    @Test
    void windowsMissNothingAndCountNothingTwice(@TempDir Path directory) throws Exception {
        byte[] content = new byte[200];
        byte[] needle = "abcdef".getBytes(StandardCharsets.US_ASCII);
        long[] at = {0, 13, 30, 57, 64, 120, 194};
        for (long position : at) {
            System.arraycopy(needle, 0, content, (int) position, needle.length);
        }
        Path file = Files.write(directory.resolve("small"), content);
        for (long window : new long[] {7, 16, 32, 64, 1000}) {
            List<HeapDumpScanner.Finding> found = RawSearch.search(file,
                    Map.of("ASCII", needle), window);
            assertEquals(at.length, found.size(), "window " + window + ": " + found);
            for (int i = 0; i < at.length; i++) {
                assertEquals(at[i], found.get(i).position(), "window " + window);
            }
        }
    }
}
