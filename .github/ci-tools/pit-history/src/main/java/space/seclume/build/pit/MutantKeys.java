package space.seclume.build.pit;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;

/**
 * A mutant's key: one hash over everything its result can depend on.
 *
 * <ul>
 * <li>the run's inputs ({@link RunInputs}),</li>
 * <li>the mutant itself - class, method, descriptor, instruction indexes,
 *     mutator, description - and the class file it is made from,</li>
 * <li>the tests PIT runs against it, by name,</li>
 * <li>every class those tests and the mutated class reach, by content
 *     ({@link Project#closure}) - all classes when the closure is open,</li>
 * <li>every file git tracks, when the closure reads the repository.</li>
 * </ul>
 *
 * A result found under the same key was made from the same inputs. Where one
 * of them cannot be had - a class that is not there, files git cannot list -
 * the key is one no history holds, and the mutant runs.
 */
final class MutantKeys {

    /** A mutant, as far as its key is concerned. */
    record Mutant(String className, String id, String description, List<String> tests,
                  List<String> testClasses) {
    }

    private final String run;
    private final Project project;
    private final Repository repository;
    private final Map<String, String> closures = new HashMap<>();
    private int open;
    private int readsRepository;
    private int closuresMade;
    private final Map<String, Integer> causes = new java.util.TreeMap<>();

    MutantKeys(String run, Project project, Repository repository) {
        this.run = run;
        this.project = project;
        this.repository = repository;
    }

    synchronized String of(Mutant m) {
        String classHash = project.hash(m.className());
        if (classHash == null) {
            return unmatchable();
        }
        TreeSet<String> roots = new TreeSet<>(m.testClasses());
        roots.add(m.className());
        // A closure that cannot be hashed (git unavailable) is remembered as
        // such: computeIfAbsent keeps no null, and every mutant of the same
        // roots made it again and counted it again in the statistics.
        String rootsKey = String.join("\n", roots);
        String closure;
        if (closures.containsKey(rootsKey)) {
            closure = closures.get(rootsKey);
        } else {
            closure = closureHash(roots);
            closures.put(rootsKey, closure);
        }
        if (closure == null) {
            return unmatchable();
        }
        List<String> tests = new ArrayList<>(new TreeSet<>(m.tests()));
        Hashing.Builder b = new Hashing.Builder()
                .add("run", run)
                .add("mutant", m.className(), m.id(), m.description())
                .add("class", classHash)
                .add("closure", closure);
        b.add("tests", Integer.toString(tests.size()));
        for (String t : tests) {
            b.add(t);
        }
        return b.done();
    }

    /** Closures made, how many of them open, how many reading the repository. */
    synchronized List<String> statistics() {
        List<String> lines = new ArrayList<>();
        lines.add(closuresMade + " test closures, " + open + " open (every class counts), "
                + readsRepository + " reading the repository (every tracked file counts)");
        causes.entrySet().stream()
                .sorted((a, b) -> b.getValue() - a.getValue())
                .limit(40)
                .forEach(e -> lines.add("  " + e.getValue() + "x " + e.getKey()));
        return lines;
    }

    private String closureHash(TreeSet<String> roots) {
        Project.Closure c = project.closure(roots);
        closuresMade++;
        Hashing.Builder b = new Hashing.Builder();
        b.add("open", Boolean.toString(c.open()));
        for (String name : c.classes()) {
            b.add(name, project.hash(name));
        }
        if (c.open()) {
            open++;
            c.openedBy().forEach(x -> causes.merge("opens: " + x, 1, Integer::sum));
        }
        if (c.readsRepository()) {
            readsRepository++;
            c.readBy().forEach(x -> causes.merge("reads the repository: " + x, 1, Integer::sum));
            Optional<String> files = repository.hash();
            if (files.isEmpty()) {
                return null;
            }
            b.add("repository", files.get());
        }
        return b.done();
    }

    private static String unmatchable() {
        return "unmatchable-" + UUID.randomUUID();
    }
}
