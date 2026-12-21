package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code --secret-dir} skipped every entry that was not a regular file here -
 * and so, beside a process in another container, every secret mounted as an
 * absolute link, which leads nowhere in this file system. The check then ran
 * without it and could say "NOT FOUND" while that secret was in the heap. An
 * entry is a secret to look for, or the check does not run; only dot-files -
 * Kubernetes' own {@code ..data} - are left out.
 */
class SecretDirTest {

    @Test
    void anEntryThatIsNotAFileStopsTheCheck(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("db"), "x");
        Files.createDirectory(directory.resolve("certs"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> HeapCheck.directory(directory, false));
        assertTrue(e.getMessage().contains("certs"), e.getMessage());
    }

    @Test
    void dotFilesAreLeftOutAndFilesAreTaken(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("db"), "x");
        Files.writeString(directory.resolve("api"), "y");
        Files.createDirectory(directory.resolve("..data"));
        assertEquals(List.of(directory.resolve("api"), directory.resolve("db")),
                HeapCheck.directory(directory, false));
    }

    @Test
    void aLinkThatLeadsNowhereStopsTheCheck(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("db"), "x");
        link(directory.resolve("api"), directory.resolve("missing"));
        assertThrows(IllegalArgumentException.class, () -> HeapCheck.directory(directory, false));
    }

    /**
     * Beside the process, a link's target is the process's to resolve - inside
     * its root, when the file is read - not this file system's: the entry is kept.
     */
    @Test
    void besideTheProcessAnAbsoluteLinkIsKept(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("db"), "x");
        link(directory.resolve("api"), Path.of("/vault-" + System.nanoTime() + "/secrets/api"));
        assertEquals(List.of(directory.resolve("api"), directory.resolve("db")),
                HeapCheck.directory(directory, true));
    }

    @Test
    void anEmptyDirectoryStopsTheCheck(@TempDir Path directory) throws Exception {
        Files.createDirectory(directory.resolve(".hidden"));
        assertThrows(IllegalArgumentException.class, () -> HeapCheck.directory(directory, false));
        assertThrows(IllegalArgumentException.class,
                () -> HeapCheck.directory(directory.resolve("none"), false));
    }

    private static void link(Path link, Path target) throws Exception {
        try {
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | FileSystemException notAllowed) {
            Assumptions.abort("no symbolic links here: " + notAllowed);
        }
    }
}
