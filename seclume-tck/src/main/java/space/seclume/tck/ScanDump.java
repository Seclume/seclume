package space.seclume.tck;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import space.seclume.internal.ServerText;

/**
 * Searches a heap dump for a secret - in a process of its own.
 *
 * <p>That last part is the whole point. Searching needs the secret as a
 * pattern, and a pattern is a {@code String}; doing it inside the process whose
 * heap is being examined puts the secret into exactly the place the search is
 * about. {@link NoSecretInHeap} therefore forks this class: the dump is written
 * by the test JVM, the searching happens here, and the test JVM never holds the
 * secret at all - only the path to it.
 *
 * <p>Arguments: the dump, then the files holding the secrets - never a secret
 * itself, because arguments are visible to every process on the machine - and
 * {@code --discover} to look for credentials of known shapes as well.
 *
 * <p>With seclume-heapdump on the classpath, each finding says what holds it -
 * the class and field of the object, which is the line of code to change - and
 * {@code --discover} can run. Without it a finding is a position in the file,
 * and {@code --discover} is refused: it would pass without looking.
 *
 * <p>Exit code 0 when nothing was found, 1 when something is in the dump, 2
 * when the search could not run.
 */
public final class ScanDump {

    static final String DISCOVER = "--discover";
    private static final String HEAPDUMP = "space.seclume.heapdump.";

    private final java.io.PrintStream out;
    private final java.io.PrintStream err;

    ScanDump(java.io.PrintStream out, java.io.PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public static void main(String[] arguments) {
        System.exit(new ScanDump(System.out, System.err).run(arguments));
    }

    /** The search; the exit code: 0 nothing found, 1 found, 2 the search could not run. */
    int run(String[] arguments) {
        boolean discover = false;
        List<Path> files = new ArrayList<>();
        for (int i = 1; i < arguments.length; i++) {
            if (DISCOVER.equals(arguments[i])) {
                discover = true;
            } else {
                files.add(Path.of(arguments[i]));
            }
        }
        if (arguments.length < 2 || (files.isEmpty() && !discover)) {
            err.println("usage: ScanDump <dump> [--discover] <secret-file>...");
            return 2;
        }
        Path dump = Path.of(arguments[0]);
        try {
            boolean found = false;
            for (Path file : files) {
                List<HeapDumpScanner.Finding> findings = search(dump, file);
                if (findings == null) {
                    return 2;
                }
                if (!findings.isEmpty()) {
                    found = true;
                    report(dump, file, findings);
                }
            }
            if (discover) {
                found |= discover(dump);
            }
            if (found && !heapdumpPresent()) {
                out.println("(with space.seclume:seclume-heapdump on the test classpath, "
                        + "each finding names the class and field that hold it)");
            }
            return found ? 1 : 0;
        } catch (IOException e) {
            err.println("could not search " + dump + " - " + e.getMessage());
            return 2;
        } catch (IllegalStateException e) {
            err.println(e.getMessage());
            return 2;
        }
    }

    /** The findings for one secret file; null - said - when it cannot be searched for. */
    private List<HeapDumpScanner.Finding> search(Path dump, Path secretFile)
            throws IOException {
        // The searcher holds the pattern it hunts for - and this process is
        // not the one under examination. A .bin or .der file is a secret of
        // bytes, a key rather than a password, and is searched as bytes.
        String name = secretFile.getFileName().toString();
        if (name.endsWith(".bin") || name.endsWith(".der")) {
            byte[] bytes = Files.readAllBytes(secretFile); // seclume-allow: the searcher needs its pattern
            if (bytes.length < 8) {
                err.println(secretFile + " is too short to be searched for meaningfully");
                return null;
            }
            return HeapDumpScanner.scanBytes(dump, bytes);
        }
        String secret = Files.readString(secretFile, StandardCharsets.UTF_8).strip(); // seclume-allow: the searcher needs its pattern
        if (secret.isEmpty()) {
            err.println(secretFile + " is empty - a search for nothing always "
                    + "passes, which would be worse than no search");
            return null;
        }
        return HeapDumpScanner.scan(dump, secret);
    }

    private void report(Path dump, Path file, List<HeapDumpScanner.Finding> findings) {
        out.println("the secret from " + file.getFileName() + ", " + findings.size()
                + " time(s):");
        List<Long> offsets = new ArrayList<>();
        for (HeapDumpScanner.Finding finding : findings) {
            if ("raw file".equals(finding.source())) {
                offsets.add(finding.position());
            }
        }
        Map<Long, String> holders = holders(dump, offsets);
        for (HeapDumpScanner.Finding finding : findings) {
            String holder = "raw file".equals(finding.source())
                    ? holders.get(finding.position()) : null;
            // A holder is a class and a field name from the dump - whoever wrote it chose them.
            out.println("  " + finding
                    + (holder == null ? "" : " - held by " + ServerText.printable(holder)));
        }
    }

    /**
     * What holds each offset, where seclume-heapdump can say - empty otherwise,
     * and empty when the dump's structure cannot be read: whether the secret is
     * there was answered already.
     */
    @SuppressWarnings("unchecked")
    private Map<Long, String> holders(Path dump, List<Long> offsets) {
        if (offsets.isEmpty() || !heapdumpPresent()) {
            return Map.of();
        }
        try {
            Method of = Class.forName(HEAPDUMP + "Attribution")
                    .getMethod("of", Path.class, long[].class);
            return (Map<Long, String>) of.invoke(null, dump,
                    offsets.stream().mapToLong(Long::longValue).toArray());
        } catch (ReflectiveOperationException | RuntimeException e) {
            out.println("(could not work out what holds the findings: " + e + ")");
            return Map.of();
        }
    }

    /** Credentials of known shapes, said without their values; whether any was found. */
    private boolean discover(Path dump) throws IOException {
        if (!heapdumpPresent()) {
            throw new IllegalStateException("seclume.tck.discover needs "
                    + "space.seclume:seclume-heapdump on the test classpath - without it "
                    + "nothing would be looked for, and the check would pass on that");
        }
        List<?> lines;
        try {
            lines = (List<?>) Class.forName(HEAPDUMP + "Discovery")
                    .getMethod("describe", Path.class).invoke(null, dump);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof IOException io) {
                throw io;
            }
            throw new IllegalStateException("the search for known credentials failed: "
                    + e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("this seclume-heapdump cannot search for known "
                    + "credentials - it is older than this seclume-tck: " + e);
        }
        if (lines.isEmpty()) {
            return false;
        }
        out.println("credentials of a known shape:");
        for (Object line : lines) {
            out.println("  " + ServerText.printable(String.valueOf(line)));
        }
        return true;
    }

    static boolean heapdumpPresent() {
        try {
            Class.forName(HEAPDUMP + "Attribution", false, ScanDump.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
}
