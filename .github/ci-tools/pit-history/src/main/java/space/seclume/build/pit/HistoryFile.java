package space.seclume.build.pit;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.Reader;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The history on disk: a header line, then one line per mutant result,
 * {@code key TAB status TAB tests run TAB killing tests TAB succeeding tests},
 * the test lists separated by U+001F.
 *
 * <p>Only two outcomes are kept: KILLED and SURVIVED, the ones a test decides.
 * A timeout, a memory error, a mutant the JVM rejected, a run that broke - each
 * says as much about the machine as about the tests, and runs again.
 *
 * <p>A file that is not exactly this - another header, a line that does not
 * parse - is not read at all: every mutant then runs.
 */
final class HistoryFile {

    static final String HEADER = "seclume-pit-history 1";
    private static final char LIST = '\u001f';

    enum Status { KILLED, SURVIVED }

    record Result(Status status, int testsRun, List<String> killing, List<String> succeeding) {
    }

    private HistoryFile() {
    }

    /** The results by key; empty, with the reason in {@code problem}, when the file cannot be trusted. */
    static Map<String, Result> read(Reader reader, StringBuilder problem) throws IOException {
        Map<String, Result> results = new HashMap<>();
        BufferedReader in = new BufferedReader(reader);
        String header = in.readLine();
        if (header == null) {
            problem.append("the history is empty");
            return Map.of();
        }
        if (!HEADER.equals(header)) {
            problem.append("the history is of another format: ").append(header);
            return Map.of();
        }
        int number = 1;
        for (String line; (line = in.readLine()) != null; ) {
            number++;
            String[] f = line.split("\t", -1);
            try {
                if (f.length != 5 || !f[0].matches("[0-9a-f]{64}")) {
                    throw new IllegalArgumentException("fields");
                }
                Result r = new Result(Status.valueOf(f[1]), Integer.parseInt(f[2]), list(f[3]), list(f[4]));
                if (r.testsRun() < 0 || results.put(f[0], r) != null) {
                    throw new IllegalArgumentException("a key twice or a count below zero");
                }
            } catch (IllegalArgumentException e) {
                problem.append("line ").append(number).append(" of the history does not parse");
                return Map.of();
            }
        }
        return results;
    }

    /**
     * Writes the results; one whose test names the format cannot hold (a tab,
     * a line break, the list separator - a display name may have them) is left
     * out, and its mutant runs again next time. Thrown half way, it cut the
     * file short and the run's close() with it.
     *
     * @return how many results were left out
     */
    static int write(PrintWriter out, Map<String, Result> results) {
        out.println(HEADER);
        int left = 0;
        for (Map.Entry<String, Result> entry : new TreeMap<>(results).entrySet()) {
            Result r = entry.getValue();
            if (!holdable(r.killing()) || !holdable(r.succeeding())) {
                left++;
                continue;
            }
            out.println(entry.getKey() + '\t' + r.status() + '\t' + r.testsRun()
                    + '\t' + join(r.killing()) + '\t' + join(r.succeeding()));
        }
        out.flush();
        return left;
    }

    private static boolean holdable(List<String> tests) {
        for (String t : tests) {
            if (t.indexOf('\t') >= 0 || t.indexOf('\n') >= 0 || t.indexOf('\r') >= 0
                    || t.indexOf(LIST) >= 0) {
                return false;
            }
        }
        return true;
    }

    private static List<String> list(String field) {
        return field.isEmpty() ? List.of() : Arrays.asList(field.split(String.valueOf(LIST), -1));
    }

    private static String join(List<String> tests) {
        return String.join(String.valueOf(LIST), tests);
    }
}
