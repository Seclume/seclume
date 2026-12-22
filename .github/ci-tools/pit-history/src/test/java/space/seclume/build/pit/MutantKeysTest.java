package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MutantKeysTest {

    private static final String READS = "space.seclume.build.pit.fixture.ReadsWorkingDirectory";

    /**
     * A closure that reads the repository, where the repository has no hash
     * (no git): no key, and made once for every mutant of the same roots - it
     * was made, and counted, again for each.
     */
    @Test
    void aClosureWithoutAHashIsMadeOnce(@TempDir Path dir) {
        Path module = ProjectTest.module();
        Project project = new Project(List.of(ProjectTest.testClasses()), List.of(), module,
                Repository.rootAbove(module));
        MutantKeys keys = new MutantKeys("run", project, new Repository(dir.resolve("no git")));
        String first = keys.of(new MutantKeys.Mutant(READS, "1", "a", List.of("t()"), List.of()));
        String second = keys.of(new MutantKeys.Mutant(READS, "2", "b", List.of("t()"), List.of()));
        assertTrue(first.startsWith("unmatchable-") && second.startsWith("unmatchable-"));
        assertNotEquals(first, second);
        String counted = keys.statistics().get(0);
        assertTrue(counted.startsWith("1 test closures"), counted);
        assertTrue(counted.contains("1 reading the repository"), counted);
    }
}
