package space.seclume.tck;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * Proves, for <b>your</b> application, that its database password is not on
 * the heap.
 *
 * <pre>
 * &#64;ExtendWith(NoSecretInHeap.class)
 * class ApplicationTest {
 *     &#64;Test void startsUpAndQueries() { ... }
 * }
 * </pre>
 *
 * <p>Point it at the <b>file</b> that holds the password, with the system
 * property {@code seclume.tck.secret-file}:
 *
 * <pre>mvn test -Dseclume.tck.secret-file=/run/secrets/db</pre>
 *
 * <p>Several secrets: several files in {@code seclume.tck.secret-file},
 * separated as in a class path, or a directory in {@code seclume.tck.secret-dir}
 * whose every file is one - a mounted Kubernetes secret, say. And with
 * {@code seclume.tck.discover=true} it also looks for credentials of known
 * shapes nobody named: an API token, a private key, a password in a URL.
 *
 * <p>With {@code space.seclume:seclume-heapdump} on the test classpath, each
 * finding says what holds it - "{@code com.acme.Config.apiKey}" rather than a
 * byte offset: the line of code to change. Discovery needs it, and is refused
 * without it rather than passing without having looked.
 *
 * <p>After every test the extension dumps this JVM's heap, hands the dump and
 * the path to a <b>separate process</b> that does the searching, and fails the
 * test if that process finds the secret.
 *
 * <p><b>Why a separate process, and why a file.</b> Searching needs the secret
 * as a pattern, and a pattern is a {@code String}. Naming the secret in a
 * system property or an environment variable - which is what this extension
 * used to ask for - puts it into the heap of the very process being examined:
 * the check then finds its own configuration and fails on an application that
 * is perfectly clean. That is not a corner case, it happens on the first run,
 * and a test in this module pins it down. So the test JVM only ever holds the
 * <i>path</i>, and the pattern lives in the child.
 *
 * <p><b>Why this ships with the library.</b> A driver that keeps no password
 * on the heap is a claim, and claims about security are worth what their proof
 * is worth. This is the proof - and it does not stop at the driver: the
 * password usually reaches the heap through the application anyway, in a
 * configuration object, a log line, a {@code toString()} of a data source, an
 * exception message. Those are found here too, and they are the ones nobody
 * looks for.
 *
 * <p>It searches both raw and structured: the bytes as they lie in the dump,
 * and the strings the parser reconstructs. A hit reports where it was found,
 * never the value.
 */
public final class NoSecretInHeap implements AfterEachCallback {

    /** The file holding the secret to look for - a path, never the value. */
    public static final String SECRET_FILE_PROPERTY = "seclume.tck.secret-file";
    /** A directory whose every file holds a secret to look for - a mounted Kubernetes secret, say. */
    public static final String SECRET_DIR_PROPERTY = "seclume.tck.secret-dir";
    /** {@code true}: look for credentials of known shapes as well; needs seclume-heapdump. */
    public static final String DISCOVER_PROPERTY = "seclume.tck.discover";
    /** The old way of saying it, which cannot work - see the class comment. */
    public static final String SECRET_PROPERTY = "seclume.tck.secret";
    /** The same through the environment, and broken for the same reason. */
    public static final String SECRET_VARIABLE = "SECLUME_TCK_SECRET";

    @Override
    public void afterEach(ExtensionContext context) throws Exception {
        List<Path> secretFiles = secretFiles();
        boolean discover = Boolean.getBoolean(DISCOVER_PROPERTY);
        if (secretFiles.isEmpty() && !discover) {
            throw new IllegalStateException(
                    "NoSecretInHeap does not know what to look for - set the system property "
                    + SECRET_FILE_PROPERTY + " to the file holding the password this test "
                    + "uses, " + SECRET_DIR_PROPERTY + " to a directory of such files, or "
                    + DISCOVER_PROPERTY + "=true. A check that passes without looking would "
                    + "be worse than no check.");
        }
        for (Path secretFile : secretFiles) {
            if (!Files.isReadable(secretFile)) {
                throw new IllegalStateException(secretFile + " cannot be read - without the "
                        + "secret there is nothing to look for.");
            }
        }
        check(secretFiles, discover, "after " + context.getDisplayName());
    }

    /**
     * The same check at a moment of the test's choosing - right after the
     * login, between two steps, before the connection is closed - rather than
     * only after the test.
     *
     * <pre>
     *   dataSource.getConnection().close();
     *   NoSecretInHeap.assertAbsent(Path.of("/run/secrets/db"));
     * </pre>
     *
     * @param secretFile the file holding the secret - never the secret itself,
     *                   see the class comment for why. A file ending in
     *                   {@code .bin} or {@code .der} holds bytes - a key rather
     *                   than a password - and is searched for as bytes and in
     *                   base64; any other is text.
     * @throws AssertionError when the secret is on the heap, saying where
     */
    public static void assertAbsent(Path secretFile) throws IOException, InterruptedException {
        assertAbsent(secretFile, new Path[0]);
    }

    /**
     * {@link #assertAbsent(Path)} for several secrets at once, in one heap dump.
     *
     * @throws AssertionError when any of them is on the heap, saying which and where
     */
    public static void assertAbsent(Path secretFile, Path... more)
            throws IOException, InterruptedException {
        List<Path> secretFiles = new ArrayList<>();
        secretFiles.add(secretFile);
        secretFiles.addAll(List.of(more));
        for (Path file : secretFiles) {
            if (!Files.isReadable(file)) {
                throw new IllegalStateException(file + " cannot be read - without the "
                        + "secret there is nothing to look for.");
            }
        }
        check(secretFiles, false, "at this point");
    }

    /**
     * No credential of a known shape on the heap at this point - an API token,
     * a private key, a password in a URL - whether or not anybody named it.
     * Needs seclume-heapdump on the test classpath.
     *
     * @throws AssertionError when one is, saying which kind, where and what holds it
     */
    public static void assertNoKnownCredentials() throws IOException, InterruptedException {
        check(List.of(), true, "at this point");
    }

    private static void check(List<Path> secretFiles, boolean discover, String when)
            throws IOException, InterruptedException {
        if (discover && !ScanDump.heapdumpPresent()) {
            throw new IllegalStateException(DISCOVER_PROPERTY + " needs "
                    + "space.seclume:seclume-heapdump on the test classpath: without it "
                    + "nothing would be looked for, and the check would pass on that.");
        }
        List<String> arguments = new ArrayList<>();
        Path dump = Files.createTempFile("seclume-heap-", ".hprof");
        Files.delete(dump);                      // the JVM insists on writing it itself
        try {
            Heap.collect();
            Heap.dump(dump);
            // The search happens in a process of its own: it needs the secret
            // as a pattern, and a pattern here would be a String on the heap
            // that was just dumped.
            arguments.add(dump.toString());
            if (discover) {
                arguments.add(ScanDump.DISCOVER);
            }
            secretFiles.forEach(file -> arguments.add(file.toString()));
            ChildJvm.Result result = ChildJvm.run(ScanDump.class, arguments, 300);
            if (result.exitCode() == 1) {
                throw new AssertionError(message(when, result.output()));
            }
            if (result.exitCode() != 0) {
                throw new IllegalStateException("the heap search did not run: "
                        + result.output());
            }
        } finally {
            deleteQuietly(dump);
        }
    }

    private static String message(String when, String findings) {
        StringBuilder text = new StringBuilder(); // seclume-allow: a test report, the secret itself is never in it
        // "the secret is on the heap" whether one secret or several: tests
        // here and in applications look for those words.
        text.append("the secret is on the heap ")
                .append(when)
                .append(":\n").append(findings.strip());
        text.append("\n\nWhere it usually comes from: a configuration object that keeps it "
                + "as a String, a log line, the toString() of a data source, or an exception "
                + "message. The driver does not put it there.");
        return text.toString();
    }

    /**
     * The file to read the secret from.
     *
     * <p>The two older ways of naming it are refused rather than honoured: a
     * value in a property or in the environment is on the heap by the time the
     * search starts, and the result would say more about the configuration
     * than about the application.
     */
    private static List<Path> secretFiles() throws IOException {
        List<Path> files = new ArrayList<>();
        String named = System.getProperty(SECRET_FILE_PROPERTY);
        if (named != null) {
            for (String file : named.split(java.util.regex.Pattern.quote(File.pathSeparator))) {
                if (!file.isBlank()) {
                    files.add(Path.of(file.strip()));
                }
            }
        }
        String directory = System.getProperty(SECRET_DIR_PROPERTY);
        if (directory != null && !directory.isBlank()) {
            Path dir = Path.of(directory.strip());
            if (!Files.isDirectory(dir)) {
                throw new IllegalStateException(SECRET_DIR_PROPERTY + " points at " + dir
                        + ", which is no directory - without the secrets there is nothing "
                        + "to look for.");
            }
            // Every file, as a mounted Kubernetes secret has one per key; the
            // dot entries are its bookkeeping (..data and the like).
            try (Stream<Path> entries = Files.list(dir)) {
                List<Path> inside = entries
                        .filter(path -> !path.getFileName().toString().startsWith("."))
                        .filter(Files::isRegularFile)
                        .sorted()
                        .toList();
                if (inside.isEmpty()) {
                    throw new IllegalStateException(SECRET_DIR_PROPERTY + " points at " + dir
                            + ", which holds no file - without the secrets there is nothing "
                            + "to look for.");
                }
                files.addAll(inside);
            }
        }
        if (!files.isEmpty()) {
            return files;
        }
        if (System.getProperty(SECRET_PROPERTY) != null
                || System.getenv(SECRET_VARIABLE) != null) { // seclume-allow: only asked whether it is set, the value is never read
            throw new IllegalStateException(
                    SECRET_PROPERTY + " and " + SECRET_VARIABLE + " cannot work: a secret "
                    + "named that way is a String on the heap of this very process, so the "
                    + "check would find its own configuration and fail on an application "
                    + "that is clean. Use " + SECRET_FILE_PROPERTY + " and point it at the "
                    + "file the application reads.");
        }
        return files;
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // A leftover dump in the temporary directory is not worth failing
            // a test that has already answered its question.
        }
    }
}
