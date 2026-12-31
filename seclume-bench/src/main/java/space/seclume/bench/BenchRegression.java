package space.seclume.bench;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Flags a benchmark regression without trusting a shared runner's clock.
 *
 * <pre>
 *   java -cp seclume-bench.jar space.seclume.bench.BenchRegression baseline.properties jmh.json
 *   java -cp seclume-bench.jar space.seclume.bench.BenchRegression --complete baseline.properties jmh.json
 *   java -cp seclume-bench.jar space.seclume.bench.BenchRegression --write baseline.properties jmh.json
 * </pre>
 *
 * <p>An absolute time from last night's runner says little about tonight's:
 * another machine, other neighbours, 20 % either way. What the README claims
 * is a <b>ratio</b> - seclume against the vendor driver - and both halves of a
 * ratio are measured in the same run, on the same runner, minutes apart, so
 * most of the runner's noise cancels. So the baseline keeps, per benchmark,
 * seclume's time divided by the vendor driver's, and a run fails when
 *
 * <ul>
 *   <li>a ratio has grown by more than the tolerance (15 % unless the baseline
 *       says otherwise) - seclume got slower relative to the vendor; or</li>
 *   <li>a ratio that was below 1 is now at or above it - a "faster than" in
 *       the README is no longer true, however small the step.</li>
 * </ul>
 *
 * <p>A pair the run did not measure is reported and not failed: a run by hand
 * is often of one benchmark. The nightly job passes {@code --complete}: it runs
 * every pair of the baseline, and one it did not measure fails it. A run that
 * measured none of them compared nothing, and fails either way with a status
 * of its own (3) - an empty result file once read "no regression". A pair the
 * baseline does not know is reported as new. A score that is missing, and two
 * scores in different units, make no pair.
 *
 * <p>On GitHub Actions a failing pair is also an error annotation on the run,
 * and the whole comparison a table in the job summary - with, for a failing
 * pair, the baseline line this run would write. Three nights of failures went
 * unread once because the reason was only in a step log nobody opened; the
 * line to paste is there so that accepting a cost deliberately is one reviewed
 * change to baseline.properties, with its reason beside it.
 */
public final class BenchRegression {

    /** Parameters that name the side of the comparison, not the workload. */
    private static final List<String> SIDE = List.of("driver", "combination");
    private static final List<String> SECLUME = List.of("seclume", "seclume-seclume");
    private static final List<String> VENDOR = List.of("vendor", "hikari-vendor");

    /**
     * Other sides a ratio can be taken against, each with its own key: the
     * workload's key, then {@code " vs "} and the side. {@code hikari-vendor-reset}
     * is HikariCP over the vendor driver resetting the session on every return,
     * as seclume's pool does: where the reset's server work is most of the
     * time, the ratio against a pool that does not reset follows the runner -
     * 2.03 to 2.42 for the same code on five runs - and the one against a pool
     * that does stays put (0.47 to 0.51).
     */
    private static final List<String> REFERENCES = List.of("hikari-vendor-reset");
    private static final double DEFAULT_TOLERANCE = 0.15;

    private BenchRegression() {
    }

    public static void main(String[] args) throws IOException {
        boolean write = args.length == 3 && "--write".equals(args[0]);
        boolean complete = args.length == 3 && "--complete".equals(args[0]);
        if (!write && !complete && args.length != 2) {
            System.err.println("usage: BenchRegression [--write | --complete] "
                    + "<baseline.properties> <jmh.json>");
            System.exit(2);
        }
        Path baseline = Path.of(args[args.length - 2]);
        String json = Files.readString(Path.of(args[args.length - 1]), StandardCharsets.UTF_8); // seclume-allow: JMH results, no secret
        Map<String, Double> measured = ratios(BenchRecord.parse(json));
        if (write) {
            if (measured.isEmpty()) {
                System.err.println("no pair of seclume and the vendor in the results - "
                        + baseline + " is as it was");
                System.exit(NOTHING_COMPARED);
            }
            Files.writeString(baseline, render(measured), StandardCharsets.UTF_8);
            System.out.println("wrote " + measured.size() + " ratios to " + baseline);
            return;
        }
        Report report = compare(Files.readString(baseline, StandardCharsets.UTF_8), measured, // seclume-allow: benchmark ratios, no secret
                complete);
        report.lines().forEach(System.out::println);
        if (System.getenv("GITHUB_ACTIONS") != null) { // seclume-allow: the runner's own flag, no secret
            annotations(report).forEach(System.out::println);
        }
        String summary = System.getenv("GITHUB_STEP_SUMMARY"); // seclume-allow: a file path the runner sets, no secret
        if (summary != null && !summary.isEmpty()) {
            Files.writeString(Path.of(summary), summary(report), StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        }
        System.exit(report.status());
    }

    /**
     * One pair's verdict: {@code before} is the baseline's ratio (NaN for a
     * new pair), {@code now} this run's (NaN when the run did not measure it).
     */
    record Row(String verdict, String key, double before, double now) {

        boolean failed() {
            return "REGRESSED".equals(verdict) || "LOST LEAD".equals(verdict);
        }

        /** Asked for, and not there. */
        boolean missing() {
            return MISSING.equals(verdict);
        }
    }

    private static final String MISSING = "MISSING";

    /** The status of a run that compared nothing. */
    static final int NOTHING_COMPARED = 3;

    /** What a comparison found, line by line, and the process's exit status. */
    record Report(List<String> lines, int status, List<Row> rows) {

        /** Whether the run fails. */
        boolean failed() {
            return status != 0;
        }
    }

    /** One GitHub error annotation per failing pair: the run page names it, not only the log. */
    static List<String> annotations(Report report) {
        List<String> out = new ArrayList<>();
        if (report.status() == NOTHING_COMPARED) {
            out.add("::error title=Nothing compared::the results hold no pair of the baseline - "
                    + "the benchmarks did not run, or wrote no scores");
            return out;
        }
        for (Row row : report.rows()) {
            if (row.missing()) {
                out.add("::error title=MISSING " + row.key() + "::the baseline has this pair and "
                        + "the run did not measure it");
            }
            if (row.failed()) {
                out.add(String.format(Locale.ROOT,
                        "::error title=%s %s::seclume / vendor %.3f -> %.3f (%+.0f %%). If the cost "
                        + "is meant, the baseline line is %s=%.4f - see the job summary.",
                        row.verdict(), row.key(), row.before(), row.now(),
                        (row.now() / row.before() - 1) * 100, row.key(), row.now()));
            }
        }
        return out;
    }

    private static String headline(Report report) {
        if (report.status() == NOTHING_COMPARED) {
            return "**Nothing was compared.** ";
        }
        if (report.rows().stream().anyMatch(Row::failed)) {
            return "**Regression.** ";
        }
        return report.failed() ? "**Incomplete: a pair of the baseline was not measured.** "
                : "No regression. ";
    }

    /** The comparison as a Markdown table, for the job summary. */
    static String summary(Report report) {
        StringBuilder text = new StringBuilder("### seclume / vendor against the baseline\n\n")
                .append(headline(report))
                .append("Below 1: seclume ahead. A ratio, so the runner's own speed cancels out.\n\n")
                .append("| | benchmark | baseline | this run | change |\n|---|---|---:|---:|---:|\n");
        List<String> replacements = new ArrayList<>();
        for (Row row : report.rows()) {
            String before = Double.isNaN(row.before()) ? "" : String.format(Locale.ROOT, "%.3f", row.before());
            String now = Double.isNaN(row.now()) ? "not measured" : String.format(Locale.ROOT, "%.3f", row.now());
            String change = Double.isNaN(row.before()) || Double.isNaN(row.now()) ? ""
                    : String.format(Locale.ROOT, "%+.0f %%", (row.now() / row.before() - 1) * 100);
            String verdict = row.failed() || row.missing() ? "**" + row.verdict() + "**" : row.verdict();
            text.append("| ").append(verdict).append(" | `").append(row.key()).append("` | ")
                    .append(before).append(" | ").append(now).append(" | ").append(change).append(" |\n");
            if (row.failed()) {
                replacements.add(String.format(Locale.ROOT, "%s=%.4f", row.key(), row.now()));
            }
        }
        if (!replacements.isEmpty()) {
            text.append("\nA slowdown nobody meant is a bug to find. One that is meant - the price of a ")
                    .append("security fix, say - goes into `seclume-bench/baseline.properties` in a pull ")
                    .append("request, with a comment saying which change it was and from which runs ")
                    .append("(more than one: a single run can be an outlier):\n\n```properties\n");
            replacements.forEach(line -> text.append(line).append('\n'));
            text.append("```\n");
        }
        return text.append('\n').toString();
    }

    /**
     * seclume's score over the vendor's, per workload - for "average time"
     * results as they are, for throughput results the other way round, so
     * that below 1 always means seclume is ahead.
     */
    static Map<String, Double> ratios(List<BenchRecord.Measured> results) {
        Map<String, BenchRecord.Measured> seclume = new LinkedHashMap<>();
        Map<String, BenchRecord.Measured> vendor = new LinkedHashMap<>();
        Map<String, Map<String, BenchRecord.Measured>> references = new LinkedHashMap<>();
        for (BenchRecord.Measured result : results) {
            String side = null;
            List<String> workload = new ArrayList<>();
            for (String pair : result.params().split(",\\s*")) {
                if (pair.isEmpty()) {
                    continue;
                }
                String[] nameValue = pair.split("=", 2);
                if (SIDE.contains(nameValue[0])) {
                    side = nameValue.length > 1 ? nameValue[1] : "";
                } else {
                    workload.add(pair);
                }
            }
            if (side == null) {
                continue;
            }
            String key = shortName(result.benchmark())
                    + (workload.isEmpty() ? "" : " [" + String.join(", ", workload) + "]");
            if (SECLUME.contains(side)) {
                seclume.put(key, result);
            } else if (VENDOR.contains(side)) {
                vendor.put(key, result);
            } else if (REFERENCES.contains(side)) {
                references.computeIfAbsent(side, any -> new LinkedHashMap<>())
                        .put(key, result);
            }
        }
        Map<String, Double> ratios = new LinkedHashMap<>();
        for (Map.Entry<String, BenchRecord.Measured> entry : seclume.entrySet()) {
            put(ratios, entry.getKey(), entry.getValue(), vendor.get(entry.getKey()));
            for (Map.Entry<String, Map<String, BenchRecord.Measured>> reference : references.entrySet()) {
                put(ratios, entry.getKey() + " vs " + reference.getKey(), entry.getValue(),
                        reference.getValue().get(entry.getKey()));
            }
        }
        return ratios;
    }

    private static void put(Map<String, Double> ratios, String key, BenchRecord.Measured seclume,
                            BenchRecord.Measured other) {
        // Written so that a NaN - a score that is not there - makes no pair either.
        if (other == null || !(other.score() > 0) || !(seclume.score() > 0)
                || !seclume.mode().equals(other.mode()) || !seclume.unit().equals(other.unit())
                || BenchRecord.UNKNOWN.equals(seclume.unit())) {
            return;
        }
        ratios.put(key, "thrpt".equals(seclume.mode()) ? other.score() / seclume.score()
                : seclume.score() / other.score());
    }

    /** {@code space.seclume.bench.QueryBenchmark.selectOne} -> {@code QueryBenchmark.selectOne}. */
    private static String shortName(String benchmark) {
        int method = benchmark.lastIndexOf('.');
        int type = method > 0 ? benchmark.lastIndexOf('.', method - 1) : -1;
        return benchmark.substring(type + 1);
    }

    static Report compare(String baselineText, Map<String, Double> measured) {
        return compare(baselineText, measured, false);
    }

    /** {@code complete}: a pair of the baseline that was not measured fails the run. */
    static Report compare(String baselineText, Map<String, Double> measured, boolean complete) {
        Map<String, Double> baseline = new LinkedHashMap<>();
        double tolerance = DEFAULT_TOLERANCE;
        for (String raw : baselineText.split("\\R")) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int equals = line.lastIndexOf('=');
            if (equals < 0) {
                throw new IllegalArgumentException("not a baseline line: " + line);
            }
            String key = line.substring(0, equals).strip();
            double value = Double.parseDouble(line.substring(equals + 1).strip());
            if ("tolerance".equals(key)) {
                tolerance = value;
            } else {
                baseline.put(key, value);
            }
        }
        List<String> lines = new ArrayList<>();
        List<Row> rows = new ArrayList<>();
        boolean failed = false;
        boolean missing = false;
        int compared = 0;
        lines.add(String.format(Locale.ROOT, "seclume / vendor per benchmark (below 1: seclume "
                + "ahead); tolerance %.0f %%", tolerance * 100));
        for (Map.Entry<String, Double> entry : baseline.entrySet()) {
            Double now = measured.get(entry.getKey());
            double before = entry.getValue();
            if (now == null) {
                String verdict = complete ? MISSING : "not measured";
                missing |= complete;
                lines.add(String.format(Locale.ROOT, "  %-12s  %-55s was %.3f", verdict,
                        entry.getKey(), before));
                rows.add(new Row(verdict, entry.getKey(), before, Double.NaN));
                continue;
            }
            compared++;
            String verdict;
            // A lead within the noise (a baseline of 0.99, say) is not a
            // claim anyone should make, and losing it is not news.
            if (before < 1 - tolerance / 3 && now >= 1) {
                verdict = "LOST LEAD";
                failed = true;
            } else if (now > before * (1 + tolerance)) {
                verdict = "REGRESSED";
                failed = true;
            } else {
                verdict = "ok";
            }
            lines.add(String.format(Locale.ROOT, "  %-12s  %-55s %.3f -> %.3f", verdict,
                    entry.getKey(), before, now));
            rows.add(new Row(verdict, entry.getKey(), before, now));
        }
        for (Map.Entry<String, Double> entry : measured.entrySet()) {
            if (!baseline.containsKey(entry.getKey())) {
                lines.add(String.format(Locale.ROOT, "  new           %-55s %.3f",
                        entry.getKey(), entry.getValue()));
                rows.add(new Row("new", entry.getKey(), Double.NaN, entry.getValue()));
            }
        }
        if (compared == 0) {
            lines.add("NOTHING COMPARED - the results hold no pair of the baseline");
            return new Report(lines, NOTHING_COMPARED, rows);
        }
        lines.add(failed ? "REGRESSION - see the lines above"
                : missing ? "INCOMPLETE - see the lines above" : "no regression");
        return new Report(lines, failed || missing ? 1 : 0, rows);
    }

    private static String render(Map<String, Double> ratios) {
        StringBuilder text = new StringBuilder(
                "# seclume's time over the vendor driver's, per benchmark (below 1: seclume ahead).\n"
                + "# Written by BenchRegression --write; read by the nightly benchmark job.\n"
                + "tolerance=" + DEFAULT_TOLERANCE + "\n");
        ratios.forEach((key, ratio) -> text.append(key).append('=')
                .append(String.format(Locale.ROOT, "%.4f", ratio)).append('\n'));
        return text.toString();
    }
}
