package space.seclume.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The nightly regression check: ratios from one run, compared with a
 * baseline, with the two ways to fail and the two ways not to.
 */
class BenchRegressionTest {

    /** A result in JMH's shape; {@code side} is the driver parameter. */
    private static String result(String method, String side, double score) {
        return """
                {
                    "jmhVersion" : "1.37",
                    "benchmark" : "space.seclume.bench.QueryBenchmark.%s",
                    "mode" : "avgt",
                    "forks" : 1,
                    "warmupIterations" : 3,
                    "measurementIterations" : 5,
                    "params" : {
                        "driver" : "%s",
                        "rows" : "1000"
                    },
                    "primaryMetric" : {
                        "score" : %s,
                        "scoreError" : 0.1,
                        "scoreUnit" : "us/op",
                        "rawData" : [[1.0, 1.0]]
                    }
                }""".formatted(method, side, Double.toString(score));
    }

    private static Map<String, Double> run(double seclumeOne, double vendorOne,
                                           double seclumeMany, double vendorMany) {
        String json = "[" + String.join(",", result("selectRow", "seclume", seclumeOne),
                result("selectRow", "vendor", vendorOne),
                result("selectManyRows", "seclume", seclumeMany),
                result("selectManyRows", "vendor", vendorMany)) + "]";
        return BenchRegression.ratios(BenchRecord.parse(json));
    }

    private static final String BASELINE = """
            # a comment
            tolerance=0.15
            QueryBenchmark.selectRow [rows=1000]=0.90
            QueryBenchmark.selectManyRows [rows=1000]=0.80
            InsertBenchmark.batch [rows=500]=0.62
            """;

    @Test
    void theRatioPairsTheTwoDriversOfTheSameWorkload() {
        Map<String, Double> ratios = run(45, 50, 700, 1000);
        assertEquals(0.9, ratios.get("QueryBenchmark.selectRow [rows=1000]"), 1e-9);
        assertEquals(0.7, ratios.get("QueryBenchmark.selectManyRows [rows=1000]"), 1e-9);
        assertEquals(2, ratios.size());
    }

    /** A slower runner makes both sides slower: the ratio stays, and nothing fails. */
    @Test
    void aSlowerRunnerIsNotARegression() {
        BenchRegression.Report report = BenchRegression.compare(BASELINE,
                run(45 * 1.6, 50 * 1.6, 800 * 1.6, 1000 * 1.6));
        assertFalse(report.failed(), String.join("\n", report.lines()));
        assertTrue(report.lines().stream().anyMatch(l -> l.contains("not measured")
                && l.contains("InsertBenchmark.batch")), "the unmeasured pair is reported");
    }

    @Test
    void seclumeFallingBehindItsOwnRatioIsARegression() {
        // selectManyRows 0.80 -> 0.95: still ahead, but 19 % worse.
        BenchRegression.Report report = BenchRegression.compare(BASELINE,
                run(45, 50, 950, 1000));
        assertTrue(report.failed());
        assertTrue(report.lines().stream().anyMatch(l -> l.contains("REGRESSED")
                && l.contains("selectManyRows")), String.join("\n", report.lines()));
    }

    @Test
    void losingAClearLeadFailsEvenWithinTheTolerance() {
        // selectRow 0.90 -> 1.01: within 15 %, but "faster" is no longer true.
        BenchRegression.Report report = BenchRegression.compare(BASELINE,
                run(50.5, 50, 800, 1000));
        assertTrue(report.failed());
        assertTrue(report.lines().stream().anyMatch(l -> l.contains("LOST LEAD")),
                String.join("\n", report.lines()));
    }

    @Test
    void aLeadWithinTheNoiseIsNotAClaimToLose() {
        String baseline = "QueryBenchmark.selectRow [rows=1000]=0.99\n";
        BenchRegression.Report report = BenchRegression.compare(baseline,
                run(51, 50, 800, 1000));
        assertFalse(report.failed(), String.join("\n", report.lines()));
        assertTrue(report.lines().stream().anyMatch(l -> l.contains("new")
                && l.contains("selectManyRows")), "an unknown pair is reported as new");
    }

    /**
     * A failing pair is named on the run page, not only in a step log - with
     * the line that would accept the cost, should it be meant.
     */
    @Test
    void aRegressionIsAnAnnotationWithTheLineThatWouldAcceptIt() {
        BenchRegression.Report report = BenchRegression.compare(BASELINE,
                run(90, 100, 95, 100));
        List<String> annotations = BenchRegression.annotations(report);
        assertEquals(1, annotations.size(), annotations.toString());
        String annotation = annotations.get(0);
        assertTrue(annotation.startsWith("::error title=REGRESSED QueryBenchmark.selectManyRows"),
                annotation);
        assertTrue(annotation.contains("0.800 -> 0.950 (+19 %)"), annotation);
        assertTrue(annotation.contains("QueryBenchmark.selectManyRows [rows=1000]=0.9500"),
                annotation);
    }

    @Test
    void noRegressionNoAnnotation() {
        assertEquals(List.of(), BenchRegression.annotations(
                BenchRegression.compare(BASELINE, run(90, 100, 80, 100))));
    }

    /** Every pair in the job summary; the lines to paste only for the failing ones. */
    @Test
    void theSummaryIsATableAndOffersOnlyTheFailingLines() {
        String summary = BenchRegression.summary(BenchRegression.compare(BASELINE,
                run(90, 100, 95, 100)));
        assertTrue(summary.contains("**Regression.**"), summary);
        assertTrue(summary.contains(
                "| **REGRESSED** | `QueryBenchmark.selectManyRows [rows=1000]` | 0.800 | 0.950 | +19 % |"),
                summary);
        assertTrue(summary.contains(
                "| ok | `QueryBenchmark.selectRow [rows=1000]` | 0.900 | 0.900 | +0 % |"), summary);
        assertTrue(summary.contains(
                "| not measured | `InsertBenchmark.batch [rows=500]` | 0.620 | not measured |  |"),
                summary);
        assertTrue(summary.contains("```properties\nQueryBenchmark.selectManyRows [rows=1000]=0.9500\n```"),
                summary);
        assertFalse(summary.contains("selectRow [rows=1000]=0.9"), summary);

        String clean = BenchRegression.summary(BenchRegression.compare(BASELINE,
                run(90, 100, 80, 100)));
        assertTrue(clean.contains("No regression."), clean);
        assertFalse(clean.contains("```"), clean);
    }

    @Test
    void aLostLeadIsAnAnnotationToo() {
        String baseline = "QueryBenchmark.selectRow [rows=1000]=0.80\n";
        List<String> annotations = BenchRegression.annotations(BenchRegression.compare(baseline,
                run(101, 100, 80, 100)));
        assertEquals(1, annotations.size(), annotations.toString());
        assertTrue(annotations.get(0).startsWith("::error title=LOST LEAD"), annotations.get(0));
    }

    private static String pool(String method, String combination, double score) {
        return """
                {
                    "jmhVersion" : "1.37",
                    "benchmark" : "space.seclume.bench.PoolBenchmark.%s",
                    "mode" : "avgt",
                    "forks" : 1,
                    "warmupIterations" : 3,
                    "measurementIterations" : 5,
                    "params" : {
                        "combination" : "%s",
                        "size" : "16"
                    },
                    "primaryMetric" : {
                        "score" : %s,
                        "scoreError" : 0.1,
                        "scoreUnit" : "us/op",
                        "rawData" : [[1.0, 1.0]]
                    }
                }""".formatted(method, combination, Double.toString(score));
    }

    /**
     * A pool row is taken against HikariCP twice: as almost everybody runs it,
     * under the workload's own key, and resetting the session as seclume's pool
     * does, under the key with " vs hikari-vendor-reset".
     */
    @Test
    void thePoolIsAlsoTakenAgainstAHikariThatResets() {
        String json = "[" + String.join(",",
                pool("borrowQueryReturn", "seclume-seclume", 400),
                pool("borrowQueryReturn", "hikari-vendor", 200),
                pool("borrowQueryReturn", "hikari-vendor-reset", 1000),
                pool("borrowQueryReturn", "seclume-vendor", 190)) + "]";
        Map<String, Double> ratios = BenchRegression.ratios(BenchRecord.parse(json));
        assertEquals(2.0, ratios.get("PoolBenchmark.borrowQueryReturn [size=16]"), 1e-9);
        assertEquals(0.4, ratios.get(
                "PoolBenchmark.borrowQueryReturn [size=16] vs hikari-vendor-reset"), 1e-9);
        assertEquals(2, ratios.size(), ratios.toString());
    }

    /**
     * The gate the baseline asks for: a faster runner doubles the first ratio's
     * share of fixed server work and leaves the second where it was.
     */
    @Test
    void aFasterRunnerMovesOnlyTheRatioAgainstAPoolThatDoesNotReset() {
        String baseline = "PoolBenchmark.borrowQueryReturn [size=16] vs hikari-vendor-reset=0.40\n";
        String json = "[" + String.join(",",
                pool("borrowQueryReturn", "seclume-seclume", 264),
                pool("borrowQueryReturn", "hikari-vendor", 114),
                pool("borrowQueryReturn", "hikari-vendor-reset", 620)) + "]";
        BenchRegression.Report report = BenchRegression.compare(baseline,
                BenchRegression.ratios(BenchRecord.parse(json)));
        assertFalse(report.failed(), String.join("\n", report.lines()));

        String slower = "[" + String.join(",",
                pool("borrowQueryReturn", "seclume-seclume", 300),
                pool("borrowQueryReturn", "hikari-vendor-reset", 620)) + "]";
        assertTrue(BenchRegression.compare(baseline,
                BenchRegression.ratios(BenchRecord.parse(slower))).failed(),
                "seclume's own reset 15 % dearer is a regression against either");
    }
}
