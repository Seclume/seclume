package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The tool against two processes: one that holds the secret in a
 * {@code String} and one that does not.
 *
 * <p>Both halves matter. That it finds the secret in the first proves the
 * search works at all - a check that never finds anything is worth nothing, and
 * a green run would mean the opposite of what it seems to. That it finds
 * nothing in the second is what the tool is for.
 */
class HeapCheckTest {

    /**
     * Made up when the test starts, 31 characters, and never a constant. A
     * constant is in this class's class file, and on macOS the probe JVMs were
     * found holding that file's bytes - this class loaded alongside the probe's
     * nested main class - and so the "secret" they were never given: six byte
     * arrays, each with the literal at offset 794, and the static field.
     */
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();
    private static final String SECRET = "hunter2-seclume-" + randomHex(15);

    private static String randomHex(int length) {
        byte[] bytes = new byte[(length + 1) / 2];
        RANDOM.nextBytes(bytes);
        return java.util.HexFormat.of().formatHex(bytes).substring(0, length);
    }

    @Test
    void itFindsASecretThatIsHeldInAString(@TempDir Path directory) throws Exception {
        assertEquals(1, check(directory, Holder.class),
                "the secret was in that process and the tool did not find it");
    }

    @Test
    void itFindsNothingInAProcessThatKeepsNoSecret(@TempDir Path directory) throws Exception {
        assertEquals(0, check(directory, Empty.class),
                "the tool found a secret in a process that never had one");
    }

    /**
     * The audit run: a dump that exists, several secrets - one held, one not,
     * one binary - and both reports, which say which is which and hold none of
     * them.
     */
    @Test
    void anAuditOfAnExistingDumpWithSeveralSecrets(@TempDir Path directory) throws Exception {
        Path dump = directory.resolve("app.hprof");
        Path secrets = Files.createDirectory(directory.resolve("secrets"));
        Path held = secrets.resolve("db-password");
        Files.writeString(held, SECRET, StandardCharsets.UTF_8);
        Path other = secrets.resolve("api-key");
        String otherSecret = "never-in-that-heap-" + System.nanoTime();
        Files.writeString(other, otherSecret, StandardCharsets.UTF_8);
        Path binary = secrets.resolve("key.der");
        byte[] key = new byte[48];
        RANDOM.nextBytes(key);
        key[0] = (byte) 0xff;                     // not UTF-8: looked for as bytes
        Files.write(binary, key);

        // the dump, taken and kept by the tool itself - then checked as a file
        withProbe(held, Holder.class, pid ->
                assertEquals(1, HeapCheck.run(pid, held, dump)));
        assertTrue(Files.exists(dump), "--keep-dump did not keep the dump");

        Path markdown = directory.resolve("report.md");
        Path json = directory.resolve("report.json");
        Path sarif = directory.resolve("report.sarif");
        Path sarifJson = directory.resolve("report.sarif.json");
        int exit = HeapCheck.run(new HeapCheck.Options(null, dump,
                List.of(other, held, binary), List.of(markdown, json, sarif, sarifJson), null));
        assertEquals(1, exit, "one of the three secrets was in the heap");
        assertTrue(Files.exists(dump), "a dump that was given must not be deleted");

        String md = Files.readString(markdown);
        String js = Files.readString(json);
        assertTrue(md.contains("SECRET FOUND") && md.contains("1 of 3 secret(s)"), md);
        assertTrue(md.contains("| `" + held + "` | text | **FOUND**"), md);
        assertTrue(md.contains("| `" + other + "` | text | not found"), md);
        assertTrue(md.contains("| `" + binary + "` | binary | not found"), md);
        assertTrue(js.contains("\"verdict\": \"FOUND\""), js);
        assertTrue(js.contains("\"source\": " + AuditReport.quote(held.toString())
                + ",\n      \"kind\": \"text\",\n      \"result\": \"FOUND\""), js);
        String sa = Files.readString(sarif);
        assertEquals(sa, Files.readString(sarifJson));
        assertTrue(sa.contains("\"version\": \"2.1.0\""));
        assertTrue(sa.contains("\"fullyQualifiedName\": " + AuditReport.quote(held.toString())));
        assertTrue(!sa.contains(AuditReport.quote(other.toString())));
        assertTrue(!sa.contains("\"position\"") && !sa.contains("\"length\""));
        for (String report : List.of(md, js, sa)) {
            assertTrue(!report.contains(SECRET) && !report.contains(otherSecret),
                    "a report holds a secret");
        }
    }

    @Test
    void aCleanProcessGivesACleanReport(@TempDir Path directory) throws Exception {
        Path secretFile = directory.resolve("secret");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);
        Path json = directory.resolve("clean.json");
        Path sarif = directory.resolve("clean.sarif");
        withProbe(secretFile, Empty.class, pid -> assertEquals(0, HeapCheck.run(
                new HeapCheck.Options(pid, null, List.of(secretFile), List.of(json, sarif), null))));
        assertTrue(Files.readString(sarif).contains("\"results\": [\n\n    ]"));
        String report = Files.readString(json);
        assertTrue(report.contains("\"verdict\": \"NOT_FOUND\"")
                && report.contains("\"pid\"") && report.contains("\"main\": "
                + AuditReport.quote(Empty.class.getName())), report);
    }

    /**
     * {@code --discover} on a real process: it holds credentials nobody named
     * - a JWT, a private key, a connection string with its password, a Vault
     * token in a {@code char[]} - and the tool finds each kind without being
     * told what to look for, and says so without saying what they are.
     */
    @Test
    void discoveryFindsWhatNobodyNamed(@TempDir Path directory) throws Exception {
        Path json = directory.resolve("discover.json");
        Path markdown = directory.resolve("discover.md");
        Path unused = directory.resolve("unused");
        Files.writeString(unused, "nothing", StandardCharsets.UTF_8);
        withProbe(unused, Unnamed.class, pid -> assertEquals(1, HeapCheck.run(
                new HeapCheck.Options(pid, null, List.of(), List.of(json, markdown), null,
                        true, java.util.Set.of()))));
        String report = Files.readString(json);
        for (String detector : List.of("jwt", "private-key", "url-password", "vault-token")) {
            assertTrue(report.contains("\"detector\": \"" + detector + "\""),
                    detector + " was not discovered: " + report);
        }
        assertTrue(report.contains("\"encoding\": \"UTF-16BE\""),
                "the char[] was not found as UTF-16BE: " + report);
        assertTrue(report.contains("\"verdict\": \"NOT_FOUND\""), "no secret was named");
        String md = Files.readString(markdown);
        assertTrue(md.contains("## Found without being named"), md);

        // And what holds each one - the line of code an audit asks for.
        String probe = Unnamed.class.getName();
        for (String holder : List.of(
                "String in static " + probe + ".jwt",
                "char[] in static " + probe + ".vaultToken",
                "String in " + Unnamed.Config.class.getName() + ".apiKey",
                "String as element of java.lang.Object[]")) {
            assertTrue(report.contains("\"heldBy\": " + AuditReport.quote(holder)),
                    holder + " was not named: " + report);
            assertTrue(md.contains(holder), holder + " is not in the Markdown report");
        }
        // Garbage, if the collector has not been there yet: then it says so.
        if (report.contains("\"detector\": \"stripe-key\"")) {
            int stripe = report.indexOf("\"detector\": \"stripe-key\"");
            String entry = report.substring(stripe, report.indexOf("]", stripe));
            assertTrue(entry.contains("unreferenced"), "garbage named as held: " + entry);
        }
        // The probe writes what it made up next to the file it was given.
        for (String value : Files.readAllLines(directory.resolve("unused.values"))) {
            assertTrue(!report.contains(value) && !md.contains(value), "a report holds a value");
        }
    }

    /**
     * And a JVM that holds no credential: the detectors must not find one in
     * what every JVM carries - the class library, its URLs, its key headers.
     * A false alarm here would be one in every audit.
     */
    @Test
    void discoveryFindsNothingInAPlainJvm(@TempDir Path directory) throws Exception {
        Path json = directory.resolve("clean.json");
        Path unused = directory.resolve("unused");
        Files.writeString(unused, "nothing", StandardCharsets.UTF_8);
        withProbe(unused, Empty.class, pid -> {
            int exit = HeapCheck.run(new HeapCheck.Options(pid, null, List.of(), List.of(json),
                    null, true, java.util.Set.of()));
            assertEquals(0, exit, () -> Files.exists(json) ? read(json) : "no report");
        });
        assertTrue(Files.readString(json)
                .contains("\"discovery\": {\n    \"verdict\": \"NOT_FOUND\""));
    }

    /**
     * {@code --redact} on a real dump with a named secret: the copy is
     * written, a second check of the copy finds nothing, and the original
     * still holds the secret - the redaction works on a copy, never in place.
     */
    @Test
    void aRedactedCopyOfARealDumpHoldsTheNamedSecretNoMore(@TempDir Path directory)
            throws Exception {
        Path secretFile = directory.resolve("db-password");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);
        Path dump = directory.resolve("app.hprof");
        withProbe(secretFile, Holder.class, pid ->
                assertEquals(1, HeapCheck.run(pid, secretFile, dump)));
        byte[] original = Files.readAllBytes(dump);
        Path copy = directory.resolve("redacted.hprof");

        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, dump, List.of(secretFile),
                List.of(), null, false, java.util.Set.of(), true, copy)),
                "the redaction was refused");
        assertEquals(original.length, Files.size(copy), "the copy changed its length");
        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, copy, List.of(secretFile),
                List.of(), null)), "the copy still holds the secret");
        assertEquals(1, HeapCheck.run(new HeapCheck.Options(null, dump, List.of(secretFile),
                List.of(), null)), "the original was changed");
        assertTrue(java.util.Arrays.equals(original, Files.readAllBytes(dump)),
                "the original was changed");
        // and a second redaction never overwrites the first
        assertEquals(2, HeapCheck.run(new HeapCheck.Options(null, dump, List.of(secretFile),
                List.of(), null, false, java.util.Set.of(), true, copy)));
    }

    /**
     * And with {@code --discover}: credentials nobody named go from the copy,
     * which a discovery of its own then finds clean, and which the copy's
     * structure still allows to be read.
     */
    @Test
    void aRedactedCopyHoldsNothingDiscoveryFinds(@TempDir Path directory) throws Exception {
        Path unused = directory.resolve("unused");
        Files.writeString(unused, "nothing", StandardCharsets.UTF_8);
        Path dump = directory.resolve("app.hprof");
        withProbe(unused, Unnamed.class, pid -> assertEquals(1, HeapCheck.run(
                new HeapCheck.Options(pid, null, List.of(), List.of(), dump, true,
                        java.util.Set.of()))));
        Path copy = directory.resolve("redacted.hprof");
        Path before = directory.resolve("before.json");
        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, dump, List.of(), List.of(before),
                null, true, java.util.Set.of(), true, copy)));
        Path json = directory.resolve("copy.json");
        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, copy, List.of(),
                List.of(json), null, true, java.util.Set.of())), () -> read(json));
        String data = new String(Files.readAllBytes(copy), StandardCharsets.ISO_8859_1);
        List<String> values = Files.readAllLines(directory.resolve("unused.values"));
        // The last is the Stripe key the probe dropped. Where the collector
        // took the key and left a piece of its body, that piece has no shape
        // and was named by nobody: out of reach, and the tool says so.
        boolean stripeSeen = read(before).contains("\"detector\": \"stripe-key\"");
        for (int i = 0; i < values.size() - (stripeSeen ? 0 : 1); i++) {
            assertTrue(!data.contains(values.get(i)), "value " + i + " is left in the copy");
        }
        assertTrue(data.contains("@db.internal:5432/app"),
                "the URL around the password should be left readable");
    }

    /**
     * {@code --in-target}, as {@code kubectl seclume heapcheck} runs it beside a
     * process in another container: the secret and the dump are reached through
     * {@code /proc/<pid>/root}. Here the process is in this container, where
     * that is the same file system - so every path goes the long way round and
     * still has to arrive. The report names the secret as it was given, and the
     * dump is gone from where the process wrote it.
     */
    @Test
    void besideTheProcessThroughItsRoot(@TempDir Path directory) throws Exception {
        // /proc/<pid>/root is Linux's: the mode is for kubectl debug --target.
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isDirectory(Path.of("/proc/self/root")),
                "--in-target reads through /proc/<pid>/root, which only Linux has");
        Path secretFile = directory.resolve("db-password");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);
        Path dumps = Files.createDirectory(directory.resolve("dumps"));
        Path json = directory.resolve("beside.json");
        Path copy = directory.resolve("redacted.hprof");
        withProbe(secretFile, Holder.class, pid -> {
            HeapCheck.Options options = new HeapCheck.Options(pid, null, List.of(secretFile),
                    List.of(json), null, false, java.util.Set.of(), true, null, dumps, true);
            assertEquals(Path.of("/proc", pid, "root", secretFile.toString().substring(1)),
                    options.local(secretFile));
            assertEquals(1, HeapCheck.run(options));
            assertEquals(0, HeapCheck.run(new HeapCheck.Options(pid, null, List.of(secretFile),
                    List.of(), null, false, java.util.Set.of(), true, copy, dumps, true)));
        });
        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, copy, List.of(secretFile),
                List.of(), null, false, java.util.Set.of())));
        String report = Files.readString(json);
        assertTrue(report.contains("\"source\": " + AuditReport.quote(secretFile.toString())),
                "the secret is not named as it was given: " + report);
        assertTrue(!report.contains("/proc/"), report);
        try (java.util.stream.Stream<Path> left = Files.list(dumps)) {
            assertEquals(0, left.count(), "the dump was left where the process wrote it");
        }
    }

    /**
     * {@code --redact-dir}: a folder as {@code -XX:HeapDumpPath} leaves it,
     * with a real dump holding a named secret. Afterwards it holds a redacted
     * copy only, and a check of that copy finds nothing.
     */
    @Test
    void aFolderOfDumpsIsRedactedWhereItLies(@TempDir Path directory) throws Exception {
        Path secretFile = directory.resolve("db-password");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);
        Path folder = Files.createDirectory(directory.resolve("dumps"));
        Path dump = folder.resolve("java_pid1.hprof");
        withProbe(secretFile, Holder.class, pid ->
                assertEquals(1, HeapCheck.run(pid, secretFile, dump)));

        assertEquals(0, HeapCheck.folder(folder, false, java.time.Duration.ofSeconds(1),
                List.of(secretFile), true, java.util.Set.of(), false));

        List<Path> left;
        try (java.util.stream.Stream<Path> files = Files.list(folder)) {
            left = files.toList();
        }
        assertEquals(1, left.size(), "the original or a partial copy is left: " + left);
        assertTrue(left.get(0).getFileName().toString().matches(
                "java_pid1-\\d{8}T\\d{6}Z\\.redacted\\.hprof"), left.get(0).toString());
        assertEquals(0, HeapCheck.run(new HeapCheck.Options(null, left.get(0),
                List.of(secretFile), List.of(), null, true, java.util.Set.of())),
                "the redacted copy still holds the secret, or something discovery knows");
        // Nothing left to do is not a failure.
        assertEquals(0, HeapCheck.folder(folder, false, java.time.Duration.ofSeconds(1),
                List.of(secretFile), true, java.util.Set.of(), false));
    }

    /**
     * A check stopped while the process writes its dump - Ctrl-C, SIGTERM, a
     * job's timeout - runs its shutdown hooks and halts; the {@code finally}
     * that deletes the dump never runs. The check here is a child JVM that
     * stops itself the moment the dump appears, through {@code System.exit},
     * which does what a signal does: hooks, then halt. The dump must be gone.
     */
    @Test
    void aCheckStoppedDuringTheDumpLeavesNoDump(@TempDir Path directory) throws Exception {
        Path secretFile = directory.resolve("db-password");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);
        Path dumps = Files.createDirectory(directory.resolve("dumps"));
        withProbe(secretFile, Holder.class, pid -> {
            space.seclume.tck.ChildJvm.Result stopped = space.seclume.tck.ChildJvm.run(
                    StoppedDuringTheDump.class, List.of(pid, secretFile.toString(),
                            dumps.toString()), 180);
            assertEquals(143, stopped.exitCode(), "the check was not stopped during the dump - "
                    + "nothing was shown: " + stopped.output());
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            List<Path> left;
            do {
                try (java.util.stream.Stream<Path> files = Files.list(dumps)) {
                    left = files.toList();
                }
                if (!left.isEmpty()) {
                    Thread.sleep(200);
                }
            } while (!left.isEmpty() && System.nanoTime() < deadline);
            assertEquals(List.of(), left, "a stopped check left its dump: " + stopped.output());
        });
    }

    /** The check of process {@code arguments[0]}, stopped as soon as its dump appears. */
    public static final class StoppedDuringTheDump {

        public static void main(String[] arguments) throws Exception {
            Path dumps = Path.of(arguments[2]);
            Thread watcher = new Thread(() -> {
                while (true) {
                    try (java.util.stream.Stream<Path> files = Files.list(dumps)) {
                        if (files.findAny().isPresent()) {
                            System.out.println("stopping the check");
                            System.exit(143);
                        }
                    } catch (java.io.IOException e) {
                        // looked again
                    }
                    Thread.onSpinWait();
                }
            });
            watcher.setDaemon(true);
            watcher.start();
            System.exit(HeapCheck.run(new HeapCheck.Options(arguments[0], null,
                    List.of(Path.of(arguments[1])), List.of(), null, false, java.util.Set.of(),
                    false, null, dumps, false)));
        }
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (java.io.IOException e) {
            return e.toString();
        }
    }

    interface Check {
        void with(String pid) throws Exception;
    }

    private static void withProbe(Path secretFile, Class<?> probe, Check check)
            throws Exception {
        Process process = new ProcessBuilder(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"),
                probe.getName(), secretFile.toString()))
                .redirectErrorStream(true)
                .start();
        try (BufferedReader output = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line = output.readLine();
            while (line != null && line.startsWith("Picked up ")) {
                line = output.readLine();         // the JVM announcing JAVA_TOOL_OPTIONS
            }
            assertTrue("ready".equals(line), "the probe said: " + line);
            check.with(String.valueOf(process.pid()));
        } finally {
            process.getOutputStream().close();
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        }
    }

    /**
     * Starts the probe, checks it, and stops it again.
     *
     * <p>The secret goes to the probe as a <b>file path</b>, never as an
     * argument - and that is not tidiness. The first version of this test
     * passed it on the command line, and then the process that holds nothing
     * contained it forty-four times: arguments live in the heap as
     * {@code String}s, in {@code sun.java.command}, and in the command line the
     * JVM keeps. The tool was right and the test was wrong, which is exactly
     * the mistake the tool exists to make visible.
     */
    private static int check(Path directory, Class<?> probe) throws Exception {
        Path secretFile = directory.resolve("secret");
        Files.writeString(secretFile, SECRET, StandardCharsets.UTF_8);

        Process process = new ProcessBuilder(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"),
                probe.getName(), secretFile.toString()))
                .redirectErrorStream(true)
                .start();
        try (BufferedReader output = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            // The probe says when it is ready; without that the dump might be
            // taken before the secret is even there.
            String line = output.readLine();
            while (line != null && line.startsWith("Picked up ")) {
                line = output.readLine();         // the JVM announcing JAVA_TOOL_OPTIONS
            }
            assertTrue("ready".equals(line), "the probe said: " + line);
            return HeapCheck.run(String.valueOf(process.pid()), secretFile, null);
        } finally {
            OutputStream in = process.getOutputStream();
            in.close();                           // the probe ends when stdin does
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        }
    }

    /** A process that does what almost every application does. */
    public static final class Holder {

        /** Held in a field so that no optimiser can argue it away. */
        static String password;

        public static void main(String[] arguments) throws Exception {
            // What almost every application does: read the secret into a
            // String and keep it.
            password = java.nio.file.Files.readString(Path.of(arguments[0]),
                    StandardCharsets.UTF_8); // seclume-allow: this probe leaks on purpose - see the class comment
            System.out.println("ready");
            System.out.flush();
            System.in.read();
            // Touched once at the very end, so the field is live until here.
            if (password.isEmpty()) {
                System.out.println("never");
            }
        }
    }

    /**
     * A process that keeps credentials of four known shapes, made up at
     * random when it starts - none of them in a file the check is given - and
     * writes them to {@code <file>.values} so the test can make sure
     * no report repeats them.
     */
    public static final class Unnamed {

        static String jwt;
        static String pem;
        static String url;
        static char[] vaultToken;
        /** An instance field, as a configuration object keeps one. */
        static Config config;
        /** A list element, as a cache or a collection of settings keeps one. */
        static List<Object> list;

        /** Holds its key the way configuration classes do. */
        static final class Config {
            String apiKey;
        }

        private static String alnum(java.security.SecureRandom random, int length) {
            String letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < length; i++) {
                out.append(letters.charAt(random.nextInt(letters.length())));
            }
            return out.toString();
        }

        public static void main(String[] arguments) throws Exception {
            java.security.SecureRandom random = new java.security.SecureRandom();
            java.util.Base64.Encoder url64 = java.util.Base64.getUrlEncoder().withoutPadding();
            byte[] bytes = new byte[96];
            random.nextBytes(bytes);
            // Each segment a String of its own first, as a JWT library holds them.
            String payload = "eyJ" + url64.encodeToString(bytes);
            random.nextBytes(bytes);
            String signature = url64.encodeToString(bytes);
            jwt = "eyJhbGciOiJSUzI1NiJ9." + payload + "." + signature;
            random.nextBytes(bytes);
            String key = java.util.Base64.getEncoder().encodeToString(bytes);
            pem = "-----BEGIN PRIVATE KEY-----\n" + key + "\n-----END PRIVATE KEY-----\n";
            random.nextBytes(bytes);
            String password = url64.encodeToString(bytes).substring(0, 20);
            url = "postgresql://app:" + password + "@db.internal:5432/app";
            random.nextBytes(bytes);
            String token = "hvs." + url64.encodeToString(bytes).substring(0, 48);
            vaultToken = token.toCharArray();
            config = new Config();
            String github = alnum(random, 36);
            config.apiKey = "ghp_" + github;
            String slack = alnum(random, 30);
            list = new java.util.ArrayList<>();
            list.add("xoxb-" + slack);
            // Made and dropped: garbage, which a dump without a collection keeps.
            String stripe = alnum(random, 24);
            if (("sk_live_" + stripe).hashCode() == 42) {
                System.out.println("unlikely");
            }
            // Whole values, not slices: a slice would be a String of its own,
            // a part of a secret at no boundary the secret has - which nothing
            // could find, and which no application makes.
            java.nio.file.Files.write(Path.of(arguments[0] + ".values"), List.of( // seclume-allow: this probe leaks on purpose - see the class comment
                    payload, key, password, token, github, slack, stripe));
            System.out.println("ready");
            System.out.flush();
            System.in.read();
            if (jwt.isEmpty() || pem.isEmpty() || url.isEmpty() || vaultToken.length == 0
                    || config.apiKey.isEmpty() || list.isEmpty()) {
                System.out.println("never");
            }
        }
    }

    /** And one that holds nothing at all. */
    public static final class Empty {

        public static void main(String[] arguments) throws Exception {
            System.out.println("ready");
            System.out.flush();
            System.in.read();
        }
    }
}
