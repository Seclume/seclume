package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProjectTest {

    private static final String F = "space.seclume.build.pit.fixture.";

    static Path testClasses() {
        try {
            return Path.of(ProjectTest.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The plugin's own directory: it has a pom.xml, as a module has. */
    static Path module() {
        return testClasses().getParent().getParent();
    }

    private static Project project() {
        Path module = module();
        return new Project(List.of(testClasses()), List.of(), module, Repository.rootAbove(module));
    }

    @Test
    void aClassReachesWhatItCallsAndItsNestedClasses() {
        Project.Closure c = project().closure(List.of(F + "Uses"));
        assertTrue(c.classes().containsAll(Set.of(F + "Uses", F + "Used", F + "Uses$Nested",
                F + "Uses$Nested$Inner")), c.classes().toString());
        assertFalse(c.classes().contains(F + "Alone"));
        assertFalse(c.open());
        assertFalse(c.readsRepository());
    }

    @Test
    void whatAServicesFileNamesIsReachedFromEverywhere() {
        assertTrue(project().closure(List.of(F + "Alone")).classes().contains(F + "Provider"));
    }

    @Test
    void aFrameworkThatScansPackagesOpensTheClosure() {
        Project.Closure c = project().closure(List.of(F + "UsesScanner"));
        assertTrue(c.open());
        assertTrue(c.openedBy().toString().contains("org/reflections/"), c.openedBy().toString());
    }

    @Test
    void aWordThatIsAlsoAPackageReachesNothing() {
        assertEquals(Set.of(F + "Words", F + "Provider"), project().closure(List.of(F + "Words")).classes());
    }

    @Test
    void aPieceOfAConcatenationThatIsARepositoryPathReadsTheRepository() {
        assertTrue(project().closure(List.of(F + "ReadsByConcatenation")).readsRepository());
    }

    @Test
    void theWorkingDirectoryInATestReadsTheRepository() {
        assertTrue(project().closure(List.of(F + "ReadsWorkingDirectory")).readsRepository());
    }

    @Test
    void theWorkingDirectoryCountsInCodeUnderTestAsInATest() {
        Path module = module();
        Project asMain = new Project(List.of(testClasses()), List.of(testClasses()), module,
                Repository.rootAbove(module));
        assertTrue(asMain.closure(List.of(F + "ReadsWorkingDirectory")).readsRepository());
        assertTrue(asMain.closure(List.of(F + "ListsWorkingDirectory")).readsRepository());
        assertTrue(asMain.closure(List.of(F + "ReadsPom")).readsRepository());
    }

    @Test
    void aWordThatIsAlsoAFileOnlyCountsWhenItIsHandedToAPathCall() {
        assertFalse(project().closure(List.of(F + "Words")).readsRepository(), "the word src is no path");
        assertTrue(project().closure(List.of(F + "OpensWord")).readsRepository());
        assertTrue(Project.looksLikePath("pom.xml"));
        assertTrue(Project.looksLikePath("src/main"));
        assertFalse(Project.looksLikePath("KEYS"));
        assertFalse(Project.looksLikePath("written after the space."));
    }

    @Test
    void aTestThatFindsItsOwnLocationReadsTheRepositoryAndOneThatMakesATempPathAbsoluteDoesNot() {
        assertTrue(project().closure(List.of(F + "FindsItself")).readsRepository());
        assertFalse(project().closure(List.of(F + "AbsoluteTemp")).readsRepository());
    }

    @Test
    void anEmptyStringThatIsNoPathDoesNotCount() {
        assertFalse(project().closure(List.of(F + "EmptyStringOnly")).readsRepository());
    }

    @Test
    void aTestResourceThatNamesARepositoryPathCountsEverywhere(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("pom.xml"), "<project/>");
        Path classes = Files.createDirectories(dir.resolve("classes"));
        Files.writeString(classes.resolve("fixture.properties"), "file = pom.xml\n");
        assertTrue(new Project(List.of(classes), List.of(), dir, dir).closure(List.of()).readsRepository());
        assertFalse(new Project(List.of(classes), List.of(classes), dir, dir).closure(List.of()).readsRepository(),
                "a resource code under test ships is no test's fixture");
    }
    @Test
    void loadingByAComputedNameOpensTheClosureToEveryClass() {
        Project p = project();
        Project.Closure c = p.closure(List.of(F + "LoadsByName"));
        assertTrue(c.open());
        assertEquals(p.classNames(), c.classes());
    }

    @Test
    void anOpenClosureReadsTheRepositoryWhenAnyClassCan() {
        Project.Closure c = project().closure(List.of(F + "LoadsByName"));
        assertTrue(c.open());
        assertTrue(c.readsRepository(), "a class loaded by a computed name may be one that reads files");
        assertTrue(c.readBy().stream().anyMatch(x -> x.startsWith(F + "ReadsPom ")), c.readBy().toString());
    }

    @Test
    void anOpenClosureOfClassesThatReadNoFilesDoesNotReadTheRepository(@TempDir Path dir) throws IOException {
        Path fixtures = testClasses().resolve("space/seclume/build/pit/fixture");
        Path into = Files.createDirectories(dir.resolve("space/seclume/build/pit/fixture"));
        for (String name : List.of("LoadsByName", "Alone", "Used")) {
            Files.copy(fixtures.resolve(name + ".class"), into.resolve(name + ".class"));
        }
        Project.Closure c = new Project(List.of(dir), List.of(), dir, dir).closure(List.of(F + "LoadsByName"));
        assertTrue(c.open());
        assertFalse(c.readsRepository(), c.readBy().toString());
    }

    @Test
    void aMutantsKeyInAnOpenClosureChangesWithATrackedFile(@TempDir Path dir) throws Exception {
        Path fixtures = testClasses().resolve("space/seclume/build/pit/fixture");
        Path classes = dir.resolve("classes");
        Path into = Files.createDirectories(classes.resolve("space/seclume/build/pit/fixture"));
        for (String name : List.of("LoadsByName", "Used", "ReadsPom")) {
            Files.copy(fixtures.resolve(name + ".class"), into.resolve(name + ".class"));
        }
        Files.writeString(dir.resolve("pom.xml"), "<project/>");
        git(dir, "init", "-q");
        git(dir, "add", "pom.xml");
        MutantKeys.Mutant m = new MutantKeys.Mutant(F + "Used", "id", "d", List.of("t()"),
                List.of(F + "LoadsByName"));
        String before = new MutantKeys("run", new Project(List.of(classes), List.of(), dir, dir),
                new Repository(dir)).of(m);
        Files.writeString(dir.resolve("pom.xml"), "<project><!-- changed --></project>");
        assertNotEquals(before, new MutantKeys("run", new Project(List.of(classes), List.of(), dir, dir),
                new Repository(dir)).of(m), "a class reached only at run time reads pom.xml");
    }

    private static void git(Path dir, String... args) throws Exception {
        String[] command = new String[args.length + 1];
        command[0] = "git";
        System.arraycopy(args, 0, command, 1, args.length);
        Process p = new ProcessBuilder(command).directory(dir.toFile()).inheritIO().start();
        assertEquals(0, p.waitFor());
    }

    @Test
    void loadingAConstantNameReachesThatClassAndOpensNothing() {
        Project.Closure c = project().closure(List.of(F + "LoadsConstant"));
        assertFalse(c.open());
        assertTrue(c.classes().contains(F + "Used"));
    }

    @Test
    void theBuildOutputAndAWrongCaseAreNoRepositoryPaths() {
        assertFalse(project().closure(List.of(F + "NamesOutput")).readsRepository());
    }

    @Test
    void aPathOfTheRepositoryInALiteralReadsTheRepository() {
        assertTrue(project().closure(List.of(F + "ReadsPom")).readsRepository());
    }

    @Test
    void aTemporaryFileAloneDoesNot() {
        assertFalse(project().closure(List.of(F + "TempOnly")).readsRepository());
    }

    @Test
    void aClassThatCannotBeReadOpensTheClosureAndReadsTheRepository(@TempDir Path dir) throws IOException {
        Path broken = dir.resolve("x/Broken.class");
        Files.createDirectories(broken.getParent());
        Files.write(broken, new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 69, 0, 2, 99});
        Project.Closure c = new Project(List.of(dir), List.of(), dir, dir).closure(List.of("x.Broken"));
        assertTrue(c.open());
        assertTrue(c.readsRepository());
    }

    @Test
    void aMutantsKeyChangesWithAClassItReachesAndNotWithOneItDoesNot(@TempDir Path dir) throws IOException {
        copy(testClasses(), dir);
        Repository repository = new Repository(dir);
        MutantKeys.Mutant m = new MutantKeys.Mutant(F + "Used", "id", "replaced return", List.of("t()"),
                List.of(F + "Uses"));
        String before = new MutantKeys("run", new Project(List.of(dir), List.of(), dir, dir), repository).of(m);
        assertEquals(before, new MutantKeys("run", new Project(List.of(dir), List.of(), dir, dir), repository).of(m),
                "the same inputs make the same key");

        touch(dir.resolve("space/seclume/build/pit/fixture/Alone.class"));
        assertEquals(before, new MutantKeys("run", new Project(List.of(dir), List.of(), dir, dir), repository).of(m),
                "a class the tests do not reach does not count");

        touch(dir.resolve("space/seclume/build/pit/fixture/Uses$Nested$Inner.class"));
        assertNotEquals(before, new MutantKeys("run", new Project(List.of(dir), List.of(), dir, dir), repository).of(m),
                "a class the tests reach counts");
    }

    @Test
    void aMutantsKeyChangesWithItsTestsAndTheRun() {
        Project p = project();
        Repository r = new Repository(Repository.rootAbove(module()));
        MutantKeys.Mutant m = new MutantKeys.Mutant(F + "Used", "id", "d", List.of("a()"), List.of(F + "Uses"));
        String key = new MutantKeys("run", p, r).of(m);
        assertNotEquals(key, new MutantKeys("other run", p, r).of(m));
        assertNotEquals(key, new MutantKeys("run", p, r).of(
                new MutantKeys.Mutant(F + "Used", "id", "d", List.of("a()", "b()"), List.of(F + "Uses"))));
        assertNotEquals(key, new MutantKeys("run", p, r).of(
                new MutantKeys.Mutant(F + "Used", "other id", "d", List.of("a()"), List.of(F + "Uses"))));
        assertTrue(new MutantKeys("run", p, r).of(
                new MutantKeys.Mutant("not.Here", "id", "d", List.of("a()"), List.of(F + "Uses")))
                .startsWith("unmatchable-"));
    }

    private static void copy(Path from, Path to) throws IOException {
        try (Stream<Path> walk = Files.walk(from)) {
            for (Path p : (Iterable<Path>) walk::iterator) {
                Path target = to.resolve(from.relativize(p).toString());
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target);
                } else {
                    Files.copy(p, target);
                }
            }
        }
    }

    /** A class file with one more byte at its end: another class as far as a hash goes. */
    private static void touch(Path classFile) throws IOException {
        byte[] b = Files.readAllBytes(classFile);
        byte[] longer = java.util.Arrays.copyOf(b, b.length + 1);
        Files.write(classFile, longer);
    }
}
