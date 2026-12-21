package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The process that wrote a dump owns it and can swap the name for a link, a
 * FIFO or another file at any time. Once pinned, every reader reads the file
 * that was checked - whatever is at the name afterwards.
 */
class PinnedFileTest {

    @Test
    void aFileSwappedAfterTheCheckIsNotWhatIsRead(@TempDir Path directory) throws Exception {
        Path dump = Files.writeString(directory.resolve("d.hprof"), "the dump that was checked");
        Path other = Files.writeString(directory.resolve("other"), "a file of the checker's");
        try (PinnedFile pinned = PinnedFile.of(dump)) {
            boolean swapped;
            try {
                Files.move(dump, directory.resolve("moved"));
                Files.copy(other, dump);
                swapped = true;
            } catch (FileSystemException refused) {
                swapped = false;                // Windows: the open dump cannot be renamed
            }
            assertEquals("the dump that was checked", Files.readString(pinned.reader()),
                    swapped ? "the reader followed the swapped name" : "");
            assertEquals(25, pinned.size());
        }
    }

    @Test
    void aLinkInPlaceOfTheDumpIsRefused(@TempDir Path directory) throws Exception {
        Path target = Files.writeString(directory.resolve("checker-file"), "not the dump");
        Path dump = directory.resolve("d.hprof");
        try {
            Files.createSymbolicLink(dump, target);
        } catch (UnsupportedOperationException | FileSystemException notAllowed) {
            Assumptions.abort("no symbolic links here: " + notAllowed);
        }
        assertThrows(PinnedFile.NotARegularFile.class, () -> PinnedFile.of(dump));
    }

    @Test
    void aDirectoryInPlaceOfTheDumpIsRefused(@TempDir Path directory) throws Exception {
        Path dump = Files.createDirectory(directory.resolve("d.hprof"));
        assertThrows(java.io.IOException.class, () -> PinnedFile.of(dump).close());
    }

    /** A FIFO would block a reader for ever; it is refused without being opened for reading. */
    @Test
    void aFifoInPlaceOfTheDumpIsRefusedWithoutBlocking(@TempDir Path directory) throws Exception {
        Assumptions.assumeTrue(System.getProperty("os.name", "").startsWith("Linux"), "Linux");
        Path dump = directory.resolve("d.hprof");
        // By its absolute path, not whatever a PATH entry calls mkfifo.
        Path executable = java.util.stream.Stream.of("/usr/bin/mkfifo", "/bin/mkfifo")
                .map(Path::of).filter(Files::isExecutable).findFirst().orElse(null);
        Assumptions.assumeTrue(executable != null, "mkfifo in /usr/bin or /bin");
        Process mkfifo = new ProcessBuilder(executable.toString(), dump.toString()).start();
        Assumptions.assumeTrue(mkfifo.waitFor(30, TimeUnit.SECONDS) && mkfifo.exitValue() == 0,
                "mkfifo");
        long start = System.nanoTime();
        assertThrows(PinnedFile.NotARegularFile.class, () -> PinnedFile.of(dump));
        assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(10));
    }
}
