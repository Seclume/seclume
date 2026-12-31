package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

/**
 * The dumps a JVM leaves on an {@code OutOfMemoryError}: where they are looked
 * for, and a real one of this JVM, with a token in it, redacted where it lies.
 */
@Timeout(300)
class OomDumpRedactionTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** What the dump has to lose. */
    static String token;

    private static String alnum(int length) {
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < length; i++) {
            out.append(letters.charAt(RANDOM.nextInt(letters.length())));
        }
        return out.toString();
    }

    @Test
    void theFolderIsWhereTheJvmWritesItsDumps(@TempDir Path directory) {
        assertEquals(List.of(), OomDumpRedaction.places(null,
                new OomDumpRedaction.VmOptions(false, directory.toString())),
                "a JVM that writes no dumps has nothing to watch");
        assertEquals(List.of(new OomDumpRedaction.Place(directory, null)),
                OomDumpRedaction.places(null,
                        new OomDumpRedaction.VmOptions(true, directory.toString())));
        Path named = directory.resolve("app.hprof");
        assertEquals(List.of(new OomDumpRedaction.Place(directory, "app.hprof"),
                new OomDumpRedaction.Place(named, null)), OomDumpRedaction.places(null,
                        new OomDumpRedaction.VmOptions(true, named.toString())),
                "the file it names, and - while it does not exist - a directory of that name");
        assertEquals(List.of(new OomDumpRedaction.Place(Path.of(System.getProperty("user.dir")),
                null)), OomDumpRedaction.places(null, new OomDumpRedaction.VmOptions(true, "")));
        assertEquals(List.of(new OomDumpRedaction.Place(Path.of("/elsewhere"), null)),
                OomDumpRedaction.places("/elsewhere", new OomDumpRedaction.VmOptions(false, "")));
        // A folder configured is watched beside the JVM's own places, not in place of them, and
        // for the JVM's name for the file as well.
        Path archive = directory.resolve("archive");
        assertEquals(List.of(new OomDumpRedaction.Place(archive, "app.hprof"),
                new OomDumpRedaction.Place(directory, "app.hprof"),
                new OomDumpRedaction.Place(named, null)), OomDumpRedaction.places(
                        archive.toString(), new OomDumpRedaction.VmOptions(true, named.toString())));
        assertEquals(List.of(new OomDumpRedaction.Place(directory, null)), OomDumpRedaction.places(
                directory.toString(), new OomDumpRedaction.VmOptions(true, directory + "/.")),
                "the same folder once");
        // The name HotSpot gives: %p the pid, a second dump with .1 appended.
        var names = new OomDumpRedaction.Place(directory, "oom-%p.bin").names();
        assertTrue(names.test("oom-4711.bin"));
        assertTrue(names.test("oom-4711.bin.1"));
        assertFalse(names.test("oom-.bin"));
        assertFalse(names.test("oom-4711.bin.redacted"));
    }

    @Test
    void aDumpOfThisJvmIsRedactedWhereItLies(@TempDir Path folder) throws Exception {
        String body = alnum(36);
        token = "ghp_" + body;
        Path dump = folder.resolve("java_pid1.hprof");
        ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class)
                .dumpHeap(dump.toString(), true);
        try (OomDumpRedaction redaction = OomDumpRedaction.start(folder, Set.of(),
                Duration.ofHours(1))) {
            assertEquals(0, redaction.checkNow(), "taken at the first look");
            assertEquals(1, redaction.checkNow());
        }
        List<Path> left;
        try (Stream<Path> files = Files.list(folder)) {
            left = files.toList();
        }
        assertEquals(1, left.size(), "the original or a partial copy is still there: " + left);
        assertTrue(left.get(0).getFileName().toString().endsWith(".redacted.hprof"));
        assertFalse(contains(left.get(0), body.getBytes(StandardCharsets.US_ASCII)),
                "the token is in the redacted dump");
        assertTrue(token.endsWith(body));
    }

    /**
     * {@code -XX:HeapDumpPath=<dir>/heap.bin}: HotSpot writes the dump under
     * exactly that name, which ends in no {@code .hprof} - and it is redacted
     * all the same.
     */
    @Test
    void aDumpUnderTheFileNameHeapDumpPathGivesIsRedacted(@TempDir Path folder) throws Exception {
        String body = alnum(36);
        token = "ghp_" + body;
        Path dump = folder.resolve("heap.bin");
        Path taken = folder.resolve("taken.hprof");
        ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class)
                .dumpHeap(taken.toString(), true);
        Files.move(taken, dump);
        try (OomDumpRedaction redaction = OomDumpRedaction.start(OomDumpRedaction.places(null,
                new OomDumpRedaction.VmOptions(true, dump.toString())), Set.of(),
                Duration.ofHours(1), null)) {
            redaction.checkNow();
            redaction.checkNow();
        }
        assertRedactedAlone(folder, body);
        assertTrue(token.endsWith(body));
    }

    /**
     * {@code -XX:HeapDumpPath} names a directory that is made only after the
     * start: HotSpot writes {@code java_pid<n>.hprof} into it, and that dump is
     * redacted - not its parent watched in its place.
     */
    @Test
    void aHeapDumpPathMadeAfterTheStartIsWatched(@TempDir Path parent) throws Exception {
        String body = alnum(36);
        token = "ghp_" + body;
        Path later = parent.resolve("not-yet");
        try (OomDumpRedaction redaction = OomDumpRedaction.start(OomDumpRedaction.places(null,
                new OomDumpRedaction.VmOptions(true, later + java.io.File.separator)), Set.of(),
                Duration.ofHours(1), null)) {
            Files.createDirectory(later);
            ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class)
                    .dumpHeap(later.resolve("java_pid1.hprof").toString(), true);
            redaction.checkNow();
            redaction.checkNow();
        }
        assertRedactedAlone(later, body);
        assertTrue(token.endsWith(body));
    }

    /** {@code folder} holds one file, a redacted copy without {@code body}. */
    private static void assertRedactedAlone(Path folder, String body) throws IOException {
        List<Path> left;
        try (Stream<Path> files = Files.list(folder)) {
            left = files.toList();
        }
        assertEquals(1, left.size(), "the dump is still there, or more: " + left);
        assertTrue(left.get(0).getFileName().toString().endsWith(".redacted.hprof"),
                left.toString());
        assertFalse(contains(left.get(0), body.getBytes(StandardCharsets.US_ASCII)),
                "the token is in the redacted dump");
    }

    @Test
    void onByDefaultOffWhenSaidAndAnUnknownDetectorStopsTheStart(@TempDir Path folder) {
        try (AnnotationConfigApplicationContext context = context(Map.of(
                "seclume.heapdump.oom.folder", folder.toString()))) {
            assertEquals(folder, context.getBean(OomDumpRedaction.class).folder());
        }
        try (AnnotationConfigApplicationContext context = context(Map.of(
                "seclume.heapdump.oom.folder", folder.toString(),
                "seclume.heapdump.oom.redact", "false"))) {
            assertTrue(context.getBeansOfType(OomDumpRedaction.class).isEmpty());
        }
        Exception refused = org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> context(Map.of("seclume.heapdump.oom.folder", folder.toString(),
                        "seclume.heapdump.ignore", "jwts")).close());
        StringBuilder messages = new StringBuilder();
        for (Throwable t = refused; t != null; t = t.getCause()) {
            messages.append(t.getMessage());
        }
        assertTrue(messages.toString().contains("jwts"), messages.toString());
    }

    private static AnnotationConfigApplicationContext context(Map<String, Object> properties) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        context.register(SeclumeRedactionSecretsAutoConfiguration.class,
                SeclumeOomDumpAutoConfiguration.class);
        context.refresh();
        return context;
    }

    private static boolean contains(Path file, byte[] pattern) throws IOException {
        byte[] window = new byte[(8 << 20) + pattern.length];
        try (InputStream in = Files.newInputStream(file)) {
            int kept = 0;
            while (true) {
                int n = in.readNBytes(window, kept, window.length - kept);
                int length = kept + n;
                outer:
                for (int i = 0; i + pattern.length <= length; i++) {
                    for (int j = 0; j < pattern.length; j++) {
                        if (window[i + j] != pattern[j]) {
                            continue outer;
                        }
                    }
                    return true;
                }
                if (n == 0 || length < window.length) {
                    return false;
                }
                kept = pattern.length - 1;
                System.arraycopy(window, length - kept, window, 0, kept);
            }
        }
    }

    /** A JVM that packs its dumps has them redacted by nobody, and is told so at the start. */
    @Test
    void aJvmThatPacksItsDumpsIsWarnedAbout(@TempDir Path directory) {
        assertTrue(OomDumpRedaction.unredactable(new OomDumpRedaction.VmOptions(true, "", true))
                .contains("HeapDumpGzipLevel"));
        assertEquals(null, OomDumpRedaction.unredactable(new OomDumpRedaction.VmOptions(true, "")));
        assertEquals(null, OomDumpRedaction.unredactable(
                new OomDumpRedaction.VmOptions(false, "", true)));
        assertEquals(false, OomDumpRedaction.VmOptions.current().packed());
        assertTrue(new OomDumpRedaction.Place(directory, "oom-%p.bin").names()
                .test("oom-12.bin.1.gz"));
    }
}
