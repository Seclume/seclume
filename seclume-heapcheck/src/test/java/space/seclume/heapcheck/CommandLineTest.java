package space.seclume.heapcheck;

import space.seclume.heapdump.Discovery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.tck.ChildJvm;

/**
 * The exit code, because that is the whole contract in a pipeline.
 *
 * <p>0 nothing found, 1 the secret is in the heap, 2 the check could not run -
 * and the difference between the last two is the entire point of the tool. A
 * check that cannot run and says 0 reports a clean heap it never looked at.
 * {@link HeapCheckTest} proves the searching; this proves the calling, which no
 * test touched before.
 *
 * <p>In a child process, because {@code main} ends in {@code System.exit}.
 */
class CommandLineTest {

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    @Test
    void withoutArgumentsItExplainsItselfAndFailsAsAMisuse() throws Exception {
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class, List.of(), 60);
        assertEquals(2, result.exitCode(), result.output());
        assertTrue(result.output().contains("usage:"), result.output());
    }

    /** Naming the secret itself is refused - arguments are public on this machine. */
    @Test
    void aSecretAsAnArgumentIsNotAccepted() throws Exception {
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class,
                List.of("--pid", "1", "--secret", "hunter2"), 60);
        assertEquals(2, result.exitCode(),
                "a secret on the command line must not be taken: " + result.output());
        assertTrue(result.output().contains("visible to every process"),
                "the refusal has to say why, or it reads as a missing feature: "
                + result.output());
    }

    /** A process that is not there cannot be examined - and must not look clean. */
    @Test
    void aProcessThatIsNotThereIsAFailureNotACleanHeap() throws Exception {
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class,
                List.of("--pid", "999999999", "--secret-file", "does-not-exist"), 60);
        assertEquals(2, result.exitCode(),
                "a check that could not run reported a clean heap: " + result.output());
    }

    /**
     * --keep-dump to a path that exists deleted the file there - the JVM
     * insists on writing its dump itself. It is refused now, as --redact is.
     */
    @Test
    void keepDumpDoesNotReplaceAFile(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path taken = java.nio.file.Files.writeString(dir.resolve("taken.hprof"),
                "somebody's file");
        java.nio.file.Path secret = java.nio.file.Files.writeString(dir.resolve("s"), "secret-x1");
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class, List.of("--pid", "1",
                "--secret-file", secret.toString(), "--keep-dump", taken.toString()), 60);
        assertEquals(2, result.exitCode(), result.output());
        assertTrue(result.output().contains("the file exists"), result.output());
        assertEquals("somebody's file", java.nio.file.Files.readString(taken));
    }

    /** A dump and a process at once is a misuse, not a guess at which was meant. */
    @Test
    void aDumpAndAProcessTogetherAreRefused() throws Exception {
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class,
                List.of("--pid", "1", "--dump", "x.hprof", "--secret-file", "s"), 60);
        assertEquals(2, result.exitCode(), result.output());
        assertTrue(result.output().contains("one of them"), result.output());
    }

    /** A dump that is not there is a failure, not a clean heap. */
    @Test
    void aDumpThatIsNotThereIsAFailure(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path secret = dir.resolve("s");
        java.nio.file.Files.writeString(secret, "some-secret-value");
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dir.resolve("missing.hprof").toString(), "--secret-file",
                        secret.toString()), 60);
        assertEquals(2, result.exitCode(), result.output());
    }

    @Test
    void theDetectorsCanBeListed() throws Exception {
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class, List.of("--list-detectors"), 60);
        assertEquals(0, result.exitCode(), result.output());
        for (String id : Discovery.ids()) {
            assertTrue(result.output().contains(id), id + " missing: " + result.output());
        }
    }

    /** With the first and the last record of a heap dump, and {@code text} between them. */
    private static String whole(String text) {
        return "JAVA PROFILE 1.0.2\0" + text + ",\0\0\0\0\0\0\0\0";
    }

    /** Nothing is found in what is no dump, and "nothing found" was exit 0. */
    @Test
    void whatIsNoFinishedDumpIsNotSearched(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        String whole = whole("nothing");
        java.util.Map<String, byte[]> files = new java.util.LinkedHashMap<>();
        files.put("empty.hprof", new byte[0]);
        files.put("noise.hprof", new byte[300_000]);
        files.put("cut.hprof", whole.substring(0, whole.length() - 1)
                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        files.put("cut.jfr", ("FLR\0" + "x".repeat(200))
                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        for (var file : files.entrySet()) {
            java.nio.file.Path dump = java.nio.file.Files.write(dir.resolve(file.getKey()),
                    file.getValue());
            ChildJvm.Result refused = ChildJvm.run(HeapCheck.class,
                    List.of("--dump", dump.toString(), "--discover"), 60);
            assertEquals(2, refused.exitCode(), file.getKey() + ": " + refused.output());
            assertTrue(refused.output().contains(file.getKey() + " is no finished "),
                    refused.output());
        }
    }

    /** --discover alone is a check; a detector that does not exist is a typo, not a filter. */
    @Test
    void discoverAloneRunsAndAnUnknownDetectorIsRefused(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path dump = dir.resolve("app.hprof");
        java.nio.file.Files.writeString(dump, whole("\u0001\u0002 nothing like a credential \u0003"));
        ChildJvm.Result clean = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dump.toString(), "--discover"), 60);
        assertEquals(0, clean.exitCode(), clean.output());
        assertTrue(clean.output().contains("DISCOVERED nothing"), clean.output());

        // Made up here rather than written down: a token-shaped literal in the
        // repository is what secret scanning is there to stop.
        byte[] random = new byte[24];
        RANDOM.nextBytes(random);
        String body = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        java.nio.file.Files.writeString(dump, whole("\u0001 hvs." + body + " \u0002"));
        ChildJvm.Result found = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dump.toString(), "--discover"), 60);
        assertEquals(1, found.exitCode(), found.output());
        assertTrue(found.output().contains("`vault-token`"), found.output());
        assertTrue(!found.output().contains(body.substring(0, 16)),
                "the value was printed: " + found.output());

        ChildJvm.Result ignored = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dump.toString(), "--discover", "--ignore", "vault-token"), 60);
        assertEquals(0, ignored.exitCode(), ignored.output());

        ChildJvm.Result typo = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dump.toString(), "--discover", "--ignore", "vault-tokens"), 60);
        assertEquals(2, typo.exitCode(), typo.output());
        assertTrue(typo.output().contains("no such detector"), typo.output());

        ChildJvm.Result withoutDiscover = ChildJvm.run(HeapCheck.class,
                List.of("--dump", dump.toString(), "--ignore", "jwt"), 60);
        assertEquals(2, withoutDiscover.exitCode(), withoutDiscover.output());
    }

    /** --in-target and --dump-dir only where they can mean something. */
    @Test
    void besideAProcessNeedsTheProcess(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path secret = java.nio.file.Files.writeString(dir.resolve("s"),
                "some-secret-value");
        for (List<String> misuse : List.of(
                List.of("--dump", "x.hprof", "--in-target", "--secret-file", secret.toString()),
                List.of("--pid", "1", "--in-target", "--keep-dump", "k.hprof", "--secret-file",
                        secret.toString()),
                List.of("--pid", "1", "--dump-dir", "relative/dir", "--secret-file",
                        secret.toString()))) {
            ChildJvm.Result result = ChildJvm.run(HeapCheck.class, misuse, 60);
            assertEquals(2, result.exitCode(), misuse + ": " + result.output());
        }
    }

    /** What the dump that --watch finds holds - kept in a field so the dump has it. */
    static String token;

    /**
     * {@code --watch}, as a sidecar runs it: a dump moved into the folder is
     * redacted next to itself and gone, while the watcher keeps running.
     */
    @Test
    void aWatchedFolderIsRedactedAsDumpsArrive(@org.junit.jupiter.api.io.TempDir
            java.nio.file.Path dir) throws Exception {
        java.nio.file.Path folder = java.nio.file.Files.createDirectory(dir.resolve("dumps"));
        byte[] random = new byte[24];
        RANDOM.nextBytes(random);
        String body = java.util.HexFormat.of().formatHex(random);
        token = "ghp_" + body.substring(0, 36);
        java.nio.file.Path made = dir.resolve("made.hprof");
        java.lang.management.ManagementFactory.getPlatformMXBean(
                com.sun.management.HotSpotDiagnosticMXBean.class).dumpHeap(made.toString(), true);

        Process watcher = new ProcessBuilder(java.nio.file.Path.of(System.getProperty(
                "java.home"), "bin", "java").toString(), "--enable-native-access=ALL-UNNAMED",
                "-cp", System.getProperty("java.class.path"), HeapCheck.class.getName(),
                "--watch", folder.toString(), "--interval", "1s", "--discover")
                .redirectErrorStream(true).redirectOutput(dir.resolve("watch.log").toFile())
                .start();
        try {
            java.nio.file.Files.move(made, folder.resolve("java_pid1.hprof"),
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            long deadline = System.nanoTime() + 60_000_000_000L;
            List<String> names = List.of();
            String log = "";
            while (System.nanoTime() < deadline) {
                try (java.util.stream.Stream<java.nio.file.Path> files =
                             java.nio.file.Files.list(folder)) {
                    names = files.map(f -> f.getFileName().toString()).toList();
                }
                log = java.nio.file.Files.readString(dir.resolve("watch.log"));
                // The copy is in place before the watcher says so: wait for both.
                if (names.size() == 1 && names.get(0).endsWith(".redacted.hprof")
                        && log.contains("redacted to")) {
                    break;
                }
                Thread.sleep(200);
            }
            assertTrue(names.size() == 1 && names.get(0).endsWith(".redacted.hprof"),
                    names + "\n" + log);
            assertTrue(watcher.isAlive(), "the watcher stopped: " + log);
            assertTrue(log.contains("redacted to") && !log.contains(body.substring(0, 36)), log);
            assertTrue(token.endsWith(body.substring(0, 36)));
        } finally {
            watcher.destroy();
            watcher.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
        }
    }

    /** A folder is redacted alone: not with a process, a dump, a report, or without anything to look for. */
    @Test
    void aFolderGoesAlone(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        for (List<String> misuse : List.of(
                List.of("--watch", dir.toString(), "--pid", "1", "--discover"),
                List.of("--redact-dir", dir.toString(), "--report", "r.json", "--discover"),
                List.of("--redact-dir", dir.toString(), "--watch", dir.toString(), "--discover"),
                List.of("--redact-dir", dir.toString()),
                List.of("--watch", dir.toString(), "--interval", "soon", "--discover"),
                List.of("--dump", "x.hprof", "--discover", "--delete-unredactable"))) {
            ChildJvm.Result result = ChildJvm.run(HeapCheck.class, misuse, 60);
            assertEquals(2, result.exitCode(), misuse + ": " + result.output());
        }
        ChildJvm.Result empty = ChildJvm.run(HeapCheck.class,
                List.of("--redact-dir", dir.toString(), "--discover"), 60);
        assertEquals(0, empty.exitCode(), empty.output());
        assertTrue(empty.output().contains("no finished heap dump"), empty.output());
    }

    /** --redact never overwrites a file: the one there may be the only copy of something. */
    @Test
    void aRedactionDoesNotOverwriteAFile(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path dump = dir.resolve("app.hprof");
        java.nio.file.Files.writeString(dump, "\u0001\u0002 nothing \u0003");
        java.nio.file.Path there = java.nio.file.Files.writeString(dir.resolve("copy.hprof"),
                "keep me");
        ChildJvm.Result result = ChildJvm.run(HeapCheck.class, List.of("--dump",
                dump.toString(), "--discover", "--redact", there.toString()), 60);
        assertEquals(2, result.exitCode(), result.output());
        assertTrue(result.output().contains("does not overwrite"), result.output());
        assertEquals("keep me", java.nio.file.Files.readString(there));

        ChildJvm.Result missing = ChildJvm.run(HeapCheck.class, List.of("--dump",
                dump.toString(), "--discover", "--redact"), 60);
        assertEquals(2, missing.exitCode(), missing.output());
    }

    /** The process a recording is made of: nothing to do, the recording is written at exit. */
    public static final class Recorded {
        public static void main(String[] arguments) {
            System.out.println("recorded");
        }
    }

    /**
     * The names a recording gives its secrets are the recorded process's, and
     * reach the terminal: a control character in one is escaped, so that an
     * escape sequence cannot redraw what the check reports.
     */
    @Test
    void aRecordedSecretsNameCannotDriveTheTerminal(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        String password = "env-" + Long.toHexString(RANDOM.nextLong())
                + Long.toHexString(RANDOM.nextLong());
        java.nio.file.Path recording = dir.resolve("app.jfr");
        ChildJvm.Result recorded = ChildJvm.run(Recorded.class,
                List.of("-XX:StartFlightRecording:dumponexit=true,filename=" + recording),
                List.of(), java.util.Map.of("DB_PASSWORD\u001b[2K", password), 120);
        assertEquals(0, recorded.exitCode(), recorded.output());

        ChildJvm.Result check = ChildJvm.run(HeapCheck.class,
                List.of("--dump", recording.toString()), 120);
        assertEquals(1, check.exitCode(), check.output());
        assertTrue(!check.output().contains("\u001b"), "an escape reached the terminal");
        assertTrue(check.output().contains("DB_PASSWORD\\x1b[2K (in the recording)"),
                check.output());
    }

    /**
     * A Flight Recorder recording is checked and redacted like a heap dump,
     * and needs no secret named: it names its own - here a password in the
     * environment. The output names where it was, never what.
     */
    @Test
    void aRecordingNamesItsOwnSecretsAndIsRedactedWithoutNamingAny(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        String password = "env-" + Long.toHexString(RANDOM.nextLong())
                + Long.toHexString(RANDOM.nextLong());
        java.nio.file.Path recording = dir.resolve("app.jfr");
        ChildJvm.Result recorded = ChildJvm.run(Recorded.class,
                List.of("-XX:StartFlightRecording:dumponexit=true,filename=" + recording),
                List.of(), java.util.Map.of("DB_PASSWORD", password), 120);
        assertEquals(0, recorded.exitCode(), recorded.output());

        ChildJvm.Result check = ChildJvm.run(HeapCheck.class,
                List.of("--dump", recording.toString()), 120);
        assertEquals(1, check.exitCode(), check.output());
        assertTrue(check.output().contains("environment variable DB_PASSWORD (in the recording)"),
                check.output());
        assertTrue(check.output().contains("recording is"), check.output());
        assertTrue(!check.output().contains(password), "the output holds the password");

        java.nio.file.Path copy = dir.resolve("app.redacted.jfr");
        ChildJvm.Result redact = ChildJvm.run(HeapCheck.class,
                List.of("--dump", recording.toString(), "--discover", "--redact",
                        copy.toString()), 120);
        assertEquals(0, redact.exitCode(), redact.output());
        assertTrue(redact.output().contains("REDACTED"), redact.output());

        ChildJvm.Result again = ChildJvm.run(HeapCheck.class,
                List.of("--dump", copy.toString(), "--discover"), 120);
        assertEquals(0, again.exitCode(), again.output());
        byte[] raw = java.nio.file.Files.readAllBytes(copy);
        assertTrue(!new String(raw, java.nio.charset.StandardCharsets.ISO_8859_1)
                .contains(password), "the password is still in the copy");
        jdk.jfr.consumer.RecordingFile.readAllEvents(copy);   // still a recording

        // A file that is no recording still needs a secret named, as ever.
        java.nio.file.Path dump = java.nio.file.Files.writeString(dir.resolve("x.hprof"), "x");
        assertEquals(2, ChildJvm.run(HeapCheck.class, List.of("--dump", dump.toString()), 60)
                .exitCode());
    }

    /**
     * A recording that names no secret - the events that would hold the
     * environment, properties and arguments are not in it - checked with
     * nothing named and no discovery: nothing is looked for, so "nothing
     * found" and exit 0 would pass a gate that checked nothing.
     */
    @Test
    void aRecordingThatNamesNoSecretIsNoCleanResultOnItsOwn(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path recording = dir.resolve("quiet.jfr");
        try (jdk.jfr.Recording quiet = new jdk.jfr.Recording()) {
            quiet.enable("jdk.CPULoad");   // no environment, no properties, no arguments
            quiet.start();
            quiet.stop();
            quiet.dump(recording);
        }
        assertTrue(space.seclume.heapdump.Recordings.secretSettings(recording).isEmpty());

        ChildJvm.Result check = ChildJvm.run(HeapCheck.class,
                List.of("--dump", recording.toString()), 120);
        assertEquals(2, check.exitCode(), check.output());
        assertTrue(check.output().contains("names no secret"), check.output());
        assertTrue(!check.output().contains("NOT FOUND"), check.output());

        ChildJvm.Result discovered = ChildJvm.run(HeapCheck.class,
                List.of("--dump", recording.toString(), "--discover"), 120);
        assertEquals(0, discovered.exitCode(), "discovery is something to look for: "
                + discovered.output());
    }

    /** A packed or cut-off dump holds nothing anybody finds: that was a clean heap, exit 0. */
    @Test
    void aPackedOrCutOffDumpIsNotAPass(@org.junit.jupiter.api.io.TempDir
            java.nio.file.Path dir) throws Exception {
        java.nio.file.Path folder = java.nio.file.Files.createDirectory(dir.resolve("dumps"));
        java.nio.file.Path packed = dir.resolve("java_pid1.hprof.gz");
        try (var out = new java.util.zip.GZIPOutputStream(
                java.nio.file.Files.newOutputStream(packed))) {
            out.write("JAVA PROFILE 1.0.2".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }
        ChildJvm.Result one = ChildJvm.run(HeapCheck.class,
                List.of("--dump", packed.toString(), "--discover"), 60);
        assertEquals(2, one.exitCode(), one.output());
        assertTrue(one.output().contains("packed with gzip"), one.output());

        java.nio.file.Files.copy(packed, folder.resolve("java_pid1.hprof.gz"));
        ChildJvm.Result all = ChildJvm.run(HeapCheck.class,
                List.of("--redact-dir", folder.toString(), "--discover"), 60);
        assertEquals(2, all.exitCode(), all.output());
        assertTrue(all.output().contains("packed with gzip"), all.output());

        java.nio.file.Files.delete(folder.resolve("java_pid1.hprof.gz"));
        java.nio.file.Files.writeString(folder.resolve("java_pid2.hprof"),
                "JAVA PROFILE 1.0.2\0\0\0\0\10cut off");
        ChildJvm.Result cut = ChildJvm.run(HeapCheck.class,
                List.of("--redact-dir", folder.toString(), "--discover"), 60);
        assertEquals(2, cut.exitCode(), cut.output());
        assertTrue(cut.output().contains("it has no end"), cut.output());
    }
}
