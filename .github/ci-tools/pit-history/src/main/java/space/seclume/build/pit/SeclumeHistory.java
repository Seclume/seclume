package space.seclume.build.pit;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;

import org.pitest.coverage.CoverageDatabase;
import org.pitest.coverage.TestInfo;
import org.pitest.mutationtest.DetectionStatus;
import org.pitest.mutationtest.History;
import org.pitest.mutationtest.MutationResult;
import org.pitest.mutationtest.MutationStatusTestPair;
import org.pitest.mutationtest.config.ReportOptions;
import org.pitest.mutationtest.engine.MutationDetails;
import org.pitest.mutationtest.engine.MutationIdentifier;
import org.pitest.mutationtest.incremental.WriterFactory;

/**
 * PIT's history: takes over a mutant's result from the last run only when the
 * mutant's key ({@link MutantKeys}) is the same, and writes every KILLED and
 * SURVIVED result of this run, taken over or not, for the next.
 *
 * <p>In {@code verify} mode nothing is taken over: every mutant runs, and each
 * one that would have been taken over is compared with what it came to now.
 * A difference is written to the summary as a MISMATCH - the proof, run after
 * run, that a taken-over result is the result the mutant would have had.
 */
final class SeclumeHistory implements History {

    enum Mode { REUSE, VERIFY }

    static final String SUMMARY = "seclume-pit-history.txt";

    private final ReportOptions options;
    private final WriterFactory output;
    private final Optional<Reader> input;
    private final Mode mode;

    private MutantKeys keys;
    private Map<String, HistoryFile.Result> previous = Map.of();
    private final Map<String, HistoryFile.Result> next = new HashMap<>();
    private final Map<MutationIdentifier, String> keyOf = new HashMap<>();
    private final Map<MutationIdentifier, HistoryFile.Result> predicted = new HashMap<>();
    private final List<String> notes = new ArrayList<>();
    private final List<String> mismatches = new ArrayList<>();
    private int seen;
    private int found;
    private int verified;

    SeclumeHistory(ReportOptions options, WriterFactory output, Optional<Reader> input, Mode mode) {
        this.options = options;
        this.output = output;
        this.input = input;
        this.mode = mode;
    }

    @Override
    public synchronized void initialize() {
        Path module = options.getProjectBase() != null ? options.getProjectBase()
                : Path.of(System.getProperty("user.dir"));
        Repository repository = new Repository(Repository.rootAbove(module));
        List<String> classpath = new ArrayList<>(options.getClassPathElements());
        Collection<Path> directories = new LinkedHashSet<>();
        Collection<Path> code = new LinkedHashSet<>();
        for (String c : options.getCodePaths()) {
            Path p = Path.of(c);
            if (Files.isDirectory(p)) {
                code.add(p);
            }
        }
        for (String element : classpath) {
            Path p = Path.of(element);
            if (Files.isDirectory(p)) {
                directories.add(p);
            }
        }
        directories.addAll(code);
        String run = RunInputs.hash(classpath, settings(options), SeclumeHistory.class.getClassLoader());
        keys = new MutantKeys(run, new Project(directories, code, module, repository.root()), repository);
        if (input.isPresent()) {
            StringBuilder problem = new StringBuilder();
            try (Reader r = input.get()) {
                previous = HistoryFile.read(r, problem);
            } catch (IOException e) {
                problem.append("the history could not be read: ").append(e);
                previous = Map.of();
            }
            if (!problem.isEmpty()) {
                notes.add(problem + " - every mutant runs");
            }
        } else {
            notes.add("no history to read - every mutant runs");
        }
    }

    /** The settings that change how a mutant is run or judged, without this plugin's own feature. */
    static Map<String, String> settings(ReportOptions o) {
        Map<String, String> s = new TreeMap<>();
        s.put("mutators", String.join(",", o.getMutators()));
        s.put("features", String.join(",", o.getFeatures().stream()
                .filter(f -> !f.toLowerCase(Locale.ROOT).contains("seclume_history")).toList()));
        s.put("jvmArgs", String.join("\u001f", o.getJvmArgs()));
        s.put("argLine", String.valueOf(o.getArgLine()));
        s.put("timeoutFactor", Float.toString(o.getTimeoutFactor()));
        s.put("timeoutConstant", Long.toString(o.getTimeoutConstant()));
        s.put("fullMutationMatrix", Boolean.toString(o.isFullMutationMatrix()));
        s.put("mutationEngine", String.valueOf(o.getMutationEngine()));
        s.put("javaExecutable", String.valueOf(o.getJavaExecutable()));
        s.put("includeLaunchClasspath", Boolean.toString(o.isIncludeLaunchClasspath()));
        s.put("environment", String.valueOf(new TreeMap<>(o.getEnvironmentVariables())));
        Properties free = o.getFreeFormProperties();
        s.put("properties", free == null ? "" : String.valueOf(new TreeMap<>(free)));
        return s;
    }

    @Override
    public void processCoverage(CoverageDatabase coverageData) {
        // The tests PIT assigns to each mutant from this coverage are part of its key.
    }

    @Override
    public synchronized List<MutationResult> analyse(List<MutationDetails> mutations) {
        List<MutationResult> known = new ArrayList<>();
        for (MutationDetails m : mutations) {
            List<TestInfo> tests = m.getTestsInOrder();
            if (tests.isEmpty()) {
                continue;                      // PIT marks it NO_COVERAGE itself
            }
            seen++;
            String key = keys.of(mutant(m));
            keyOf.put(m.getId(), key);
            HistoryFile.Result r = previous.get(key);
            if (r == null) {
                continue;
            }
            found++;
            if (mode == Mode.VERIFY) {
                predicted.put(m.getId(), r);
                continue;
            }
            known.add(new MutationResult(m, new MutationStatusTestPair(r.testsRun(),
                    DetectionStatus.valueOf(r.status().name()), r.killing(), r.succeeding(),
                    tests.stream().map(TestInfo::getName).toList())));
        }
        return known;
    }

    @Override
    public synchronized void recordResult(MutationResult result) {
        DetectionStatus status = result.getStatus();
        MutationIdentifier id = result.getDetails().getId();
        HistoryFile.Result before = predicted.remove(id);
        if (before != null) {
            verified++;
            if (!before.status().name().equals(status.name())) {
                mismatches.add("MISMATCH " + id + " " + result.getDetails().getDescription()
                        + ": the history said " + before.status() + ", the run says " + status);
            }
        }
        if (status != DetectionStatus.KILLED && status != DetectionStatus.SURVIVED) {
            return;
        }
        if (result.getDetails().getTestsInOrder().isEmpty()) {
            return;
        }
        String key = keyOf.get(id);
        if (key == null) {
            key = keys.of(mutant(result.getDetails()));
        }
        if (key.startsWith("unmatchable-")) {
            return;
        }
        next.put(key, new HistoryFile.Result(HistoryFile.Status.valueOf(status.name()),
                result.getNumberOfTestsRun(), result.getKillingTests(), result.getSucceedingTests()));
    }

    @Override
    public synchronized void close() {
        PrintWriter out = output.create();
        int unholdable = HistoryFile.write(out, next);
        List<String> lines = new ArrayList<>();
        lines.add("seclume-pit-history, mode " + mode.name().toLowerCase(Locale.ROOT));
        if (unholdable > 0) {
            lines.add(unholdable + " results left out: a test name with a tab or a line break");
        }
        lines.addAll(notes);
        lines.add(seen + " mutants with tests, " + found + " of them with a result in the history "
                + (mode == Mode.REUSE ? "taken over" : "checked against this run (" + verified + " compared)"));
        if (keys == null) {
            lines.add("no keys made");
        } else {
            lines.addAll(keys.statistics());
        }
        lines.add(next.size() + " results written for the next run");
        if (mode == Mode.VERIFY) {
            lines.add(mismatches.size() + " mismatches");
            lines.addAll(mismatches);
        }
        lines.forEach(l -> System.out.println("[seclume-pit-history] " + l));
        try {
            Path dir = Path.of(options.getReportDir());
            Files.createDirectories(dir);
            Files.write(dir.resolve(SUMMARY), lines, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static MutantKeys.Mutant mutant(MutationDetails m) {
        List<TestInfo> tests = m.getTestsInOrder();
        return new MutantKeys.Mutant(m.getClassName().asJavaName(), m.getId().toString(), m.getDescription(),
                tests.stream().map(TestInfo::getName).toList(),
                tests.stream().map(t -> TestInfo.toDefiningClassName().apply(t).asJavaName()).toList());
    }
}
