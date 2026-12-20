package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RepositoryTest {

    @Test
    void aTrackedFileCountsAndAnUntrackedOneDoesNot(@TempDir Path dir) throws Exception {
        git(dir, "init", "-q");
        Files.writeString(dir.resolve("a.txt"), "one");
        git(dir, "add", "a.txt");
        String first = new Repository(dir).hash().orElseThrow();

        Files.writeString(dir.resolve("untracked.txt"), "x");
        assertEquals(first, new Repository(dir).hash().orElseThrow());

        Files.writeString(dir.resolve("a.txt"), "two");
        assertNotEquals(first, new Repository(dir).hash().orElseThrow());
    }

    @Test
    void withoutGitThereIsNoHash(@TempDir Path dir) {
        Optional<String> hash = new Repository(dir.resolve("no such directory")).hash();
        assertTrue(hash.isEmpty());
    }

    @Test
    void theRootIsWhereTheGitIs(@TempDir Path dir) throws IOException {
        Files.createDirectories(dir.resolve(".git"));
        Path deep = Files.createDirectories(dir.resolve("a/b"));
        assertEquals(dir.toAbsolutePath().normalize(), Repository.rootAbove(deep));
    }

    private static void git(Path dir, String... args) throws Exception {
        String[] command = new String[args.length + 1];
        command[0] = "git";
        System.arraycopy(args, 0, command, 1, args.length);
        Process p = new ProcessBuilder(command).directory(dir.toFile()).inheritIO().start();
        assertEquals(0, p.waitFor());
    }
}
