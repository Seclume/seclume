package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.springframework.boot.actuate.management.HeapDumpWebEndpoint;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.Resource;

import space.seclume.heapdump.Discovery;

/**
 * {@code /actuator/heapdump} through seclume: a dump of this very JVM, with
 * a token in it, comes out without the token - and a dump that cannot be made
 * clean does not come out at all.
 */
@Timeout(300)
class HeapDumpEndpointTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** What the dump is to lose: a token, and its body held apart as a library would. */
    static String token;
    static String body;

    @TempDir
    Path directory;

    private static String alnum(int length) {
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < length; i++) {
            out.append(letters.charAt(RANDOM.nextInt(letters.length())));
        }
        return out.toString();
    }

    @Test
    void aDumpOfThisJvmIsServedWithoutTheCredentialsItHolds() throws IOException {
        body = alnum(36);
        token = "ghp_" + body;
        WebEndpointResponse<Resource> response =
                new SeclumeHeapDumpWebEndpoint(Set.of()).heapDump(true);
        assertEquals(WebEndpointResponse.STATUS_OK, response.getStatus());
        Path served = directory.resolve("served.hprof");
        try (InputStream in = response.getBody().getInputStream()) {
            Files.copy(in, served);
        }
        assertFalse(response.getBody().getFile().exists(),
                "the served copy outlived its response");
        assertTrue(Discovery.scan(served, Set.of()).clean(),
                "the served dump still holds a credential of a known shape");
        assertFalse(contains(served, body.getBytes(StandardCharsets.US_ASCII)),
                "the token's body is in the served dump");
        assertFalse(contains(served, body.getBytes(StandardCharsets.UTF_16BE)));
        assertTrue(token.endsWith(body), "the token was held to the end");
    }

    /** A secret of no known shape that the application leaked - as it does, into a String. */
    static String leaked;

    /**
     * The application's own secret, named by {@code seclume.heapdump.secrets}:
     * a value of no known shape, which discovery cannot see. The application
     * leaked it into a String; the served dump must not have it.
     */
    @Test
    void aNamedSecretOfNoShapeIsRedactedFromTheServedDump() throws Exception {
        Path secretFile = directory.resolve("api-key");
        // Through /bin/sh, which finds openssl on the PATH; the file is an argument.
        Process openssl = space.seclume.tck.Shell.builder("-c", "exec openssl \"$@\"",
                "openssl", "rand", "-hex", "-out", secretFile.toString(), "20")
                .redirectErrorStream(true).start();
        assertTrue(openssl.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)
                && openssl.exitValue() == 0);
        leaked = Files.readString(secretFile).strip();   // what the application did
        try (RedactionSecrets secrets = new RedactionSecrets(Map.of("api-key",
                space.seclume.secret.SecretProviders.of(Map.of("provider", "file",
                        "path", secretFile.toString()))))) {
            assertEquals(List.of("api-key"), secrets.labels().stream()
                    .filter("api-key"::equals).toList());
            WebEndpointResponse<Resource> response =
                    new SeclumeHeapDumpWebEndpoint(Set.of(), secrets).heapDump(true);
            assertEquals(WebEndpointResponse.STATUS_OK, response.getStatus());
            Path served = directory.resolve("served.hprof");
            try (InputStream in = response.getBody().getInputStream()) {
                Files.copy(in, served);
            }
            assertFalse(contains(served, leaked.getBytes(StandardCharsets.US_ASCII)),
                    "the named secret is in the served dump");
            assertFalse(contains(served, leaked.getBytes(StandardCharsets.UTF_16BE)));
        }
        assertTrue(leaked.length() == 40);
    }

    @Test
    void aDumpThatCannotBeMadeCleanIsNotServedAndIsDeleted() throws IOException {
        // A credential in a file that is no HPROF: found, but the String
        // hashes cannot be cleared - so nothing goes out.
        byte[] random = new byte[24];
        RANDOM.nextBytes(random);
        String vault = "hvs." + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(random);
        Path raw = Files.writeString(directory.resolve("heap-raw.hprof"),
                "\u0001 " + vault + " \u0002");
        WebEndpointResponse<Resource> response = new SeclumeHeapDumpWebEndpoint(Set.of(),
                () -> raw.toFile()).heapDump(true);
        assertEquals(WebEndpointResponse.STATUS_INTERNAL_SERVER_ERROR, response.getStatus());
        assertFalse(Files.exists(raw), "the dump itself was left behind");
        try (Stream<Path> left = Files.list(directory)) {
            assertEquals(0, left.count(), "a copy was left behind");
        }
    }

    @Test
    void theDumpItselfIsDeletedOnceTheCopyIsMade() throws IOException {
        Path raw = Files.writeString(directory.resolve("heap-raw.hprof"),
                "\u0001 nothing like a credential \u0002");
        WebEndpointResponse<Resource> response = new SeclumeHeapDumpWebEndpoint(Set.of(),
                () -> raw.toFile()).heapDump(null);
        assertEquals(WebEndpointResponse.STATUS_OK, response.getStatus());
        assertFalse(Files.exists(raw), "the dump itself was left behind");
        try (InputStream in = response.getBody().getInputStream()) {
            assertEquals("\u0001 nothing like a credential \u0002",
                    new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        try (Stream<Path> left = Files.list(directory)) {
            assertEquals(0, left.count(), "the served copy outlived its response");
        }
    }

    @Test
    void anUnknownDetectorIsATypoNotAFilter() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> new SeclumeHeapDumpWebEndpoint(Set.of("jwts")));
        assertTrue(refused.getMessage().contains("jwts"), refused.getMessage());
    }

    private static AnnotationConfigApplicationContext context(Map<String, Object> properties) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        context.register(SeclumeRedactionSecretsAutoConfiguration.class,
                SeclumeHeapDumpAutoConfiguration.class);
        context.refresh();
        return context;
    }

    @Test
    void theEndpointTakesBootsPlaceUnlessToldNotTo() {
        try (AnnotationConfigApplicationContext context = context(Map.of())) {
            assertTrue(context.getBean(HeapDumpWebEndpoint.class)
                    instanceof SeclumeHeapDumpWebEndpoint);
        }
        Map<String, Object> off = new LinkedHashMap<>();
        off.put("seclume.heapdump.redact", "false");
        try (AnnotationConfigApplicationContext context = context(off)) {
            assertEquals(0, context.getBeansOfType(HeapDumpWebEndpoint.class).size());
        }
        Map<String, Object> ignore = new LinkedHashMap<>();
        ignore.put("seclume.heapdump.ignore", "jwt,url-password");
        try (AnnotationConfigApplicationContext context = context(ignore)) {
            assertTrue(context.getBean(HeapDumpWebEndpoint.class)
                    instanceof SeclumeHeapDumpWebEndpoint);
        }
        Map<String, Object> typo = new LinkedHashMap<>();
        typo.put("seclume.heapdump.ignore", "jwt,url-pasword");
        BeanCreationException refused = assertThrows(BeanCreationException.class,
                () -> context(typo).close());
        assertTrue(String.valueOf(refused.getMostSpecificCause().getMessage())
                .contains("url-pasword"), refused.toString());
    }

    /**
     * The switch is true or false. Anything else - {@code on}, {@code 1}, a
     * typo - stops the start: it turned the redaction off, and Boot's own
     * endpoint served the raw heap.
     */
    @Test
    void aRedactSwitchThatIsNeitherTrueNorFalseStopsTheStart() {
        for (String value : List.of("on", "1", "ture", "yes", " true")) {
            for (String name : List.of("seclume.heapdump.redact", "seclume.heapdump.oom.redact")) {
                Map<String, Object> properties = new LinkedHashMap<>();
                properties.put(name, value);
                properties.put("seclume.heapdump.oom.folder", directory.toString());
                AnnotationConfigApplicationContext started;
                try {
                    started = new AnnotationConfigApplicationContext();
                    started.getEnvironment().getPropertySources()
                            .addFirst(new MapPropertySource("test", properties));
                    started.register(SeclumeRedactionSecretsAutoConfiguration.class,
                            SeclumeHeapDumpAutoConfiguration.class,
                            SeclumeOomDumpAutoConfiguration.class);
                    started.refresh();
                } catch (RuntimeException refused) {
                    StringBuilder messages = new StringBuilder();
                    for (Throwable t = refused; t != null; t = t.getCause()) {
                        messages.append(t.getMessage()).append(" | ");
                    }
                    assertTrue(messages.toString().contains(name), messages.toString());
                    continue;
                }
                try (AnnotationConfigApplicationContext context = started) {
                    throw new AssertionError(name + "=" + value + " started, with "
                            + context.getBeansOfType(HeapDumpWebEndpoint.class).size()
                            + " endpoint(s) and "
                            + context.getBeansOfType(OomDumpRedaction.class).size()
                            + " OOM watch(es)");
                }
            }
        }
        Map<String, Object> upper = new LinkedHashMap<>();
        upper.put("seclume.heapdump.redact", "TRUE");
        try (AnnotationConfigApplicationContext context = context(upper)) {
            assertTrue(context.getBean(HeapDumpWebEndpoint.class)
                    instanceof SeclumeHeapDumpWebEndpoint);
        }
        Map<String, Object> off = new LinkedHashMap<>();
        off.put("seclume.heapdump.redact", "False");
        try (AnnotationConfigApplicationContext context = context(off)) {
            assertEquals(0, context.getBeansOfType(HeapDumpWebEndpoint.class).size());
        }
    }

    /** Where the endpoint keeps its dumps: a directory of this user's under the temporary one. */
    private static Path ownDirectory(Path temporary) {
        return temporary.resolve("seclume-heapdump-"
                + System.getProperty("user.name").replaceAll("[^A-Za-z0-9._-]", "_"));
    }

    /**
     * A JVM killed while the endpoint redacted leaves its dump and partial
     * copy behind, in a directory no running JVM holds; the next start removes
     * them - and nothing it did not write.
     */
    @Test
    void whatAKilledRedactionLeftIsRemovedAtTheNextStart() throws IOException {
        Path own = ownDirectory(Path.of(System.getProperty("java.io.tmpdir")));
        Path run = own.resolve("run-" + RANDOM.nextInt(1 << 30));
        Files.createDirectories(run);
        if (own.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(own,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
        }
        Path raw = Files.writeString(run.resolve("heap-raw-1.hprof"), "a dump");
        Path partial = Files.writeString(run.resolve(".seclume-redact-1.dump.part"), "a copy");
        Path foreign = Files.writeString(run.resolve("notes.txt"), "not the starter's");
        try (AnnotationConfigApplicationContext context = context(Map.of())) {
            assertTrue(context.isActive());
            assertFalse(Files.exists(raw), "the dump of a killed redaction is still there");
            assertFalse(Files.exists(partial), "its partial copy is still there");
            assertTrue(Files.exists(foreign), "a file the starter did not write was deleted");
        } finally {
            Files.deleteIfExists(raw);
            Files.deleteIfExists(partial);
            Files.deleteIfExists(foreign);
            Files.deleteIfExists(run.resolve(".lock"));
            Files.deleteIfExists(run);
        }
    }

    /**
     * The same with a real JVM: it takes a dump of itself for the endpoint
     * and is killed while the redaction waits for its secrets. The next start
     * of an endpoint - another JVM with the same temporary directory - leaves
     * no dump and no copy of it there.
     */
    @Test
    void aJvmKilledWhileRedactingLeavesNoDumpAfterTheNextStart() throws Exception {
        Path temporary = directory.resolve("tmp");
        Files.createDirectories(temporary);
        Process killed = child(temporary, KilledWhileRedacting.class);
        try {
            java.io.BufferedReader out = new java.io.BufferedReader(new java.io.InputStreamReader(
                    killed.getInputStream(), StandardCharsets.UTF_8));
            String line;
            StringBuilder said = new StringBuilder();
            while ((line = out.readLine()) != null && !line.equals("REDACTING")) {
                said.append(line).append('\n');
            }
            assertEquals("REDACTING", line, "the child never got to the redaction: " + said);
            assertTrue(dumpsUnder(temporary) > 0, "the child left no dump to clean up");
        } finally {
            killed.destroyForcibly().waitFor();
        }
        Process next = child(temporary, StartsAnEndpoint.class);
        String said = new String(next.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, next.waitFor(), said);
        assertEquals(0, dumpsUnder(temporary), "a dump or a copy of it survived the next start");
    }

    /**
     * A context that closes while a redaction runs - a shutdown that did not
     * wait for it - deletes that redaction's dump; the redaction then fails
     * and serves nothing.
     */
    @Test
    void closingDeletesTheDumpOfARedactionStillRunning() throws Exception {
        java.util.concurrent.CountDownLatch redacting = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
        space.seclume.heapdump.OffHeapSecrets waiting = () -> {
            redacting.countDown();
            try {
                closed.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new space.seclume.heapdump.OffHeapSecrets.Opened() {
                @Override
                public List<space.seclume.heapdump.OffHeapSecrets.Needle> needles() {
                    return List.of();
                }

                @Override
                public void close() {
                }
            };
        };
        Path base = directory.resolve("own");
        SeclumeHeapDumpWebEndpoint endpoint = new SeclumeHeapDumpWebEndpoint(Set.of(), null,
                waiting, new HeapDumpDirectory(base));
        java.util.concurrent.CompletableFuture<WebEndpointResponse<Resource>> response =
                java.util.concurrent.CompletableFuture.supplyAsync(() -> endpoint.heapDump(true));
        assertTrue(redacting.await(120, java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(dumpsUnder(base) > 0, "no dump was taken");
        endpoint.close();
        assertEquals(0, dumpsUnder(base), "the dump outlived the close");
        closed.countDown();
        assertEquals(WebEndpointResponse.STATUS_INTERNAL_SERVER_ERROR,
                response.get(120, java.util.concurrent.TimeUnit.SECONDS).getStatus());
        assertEquals(0, dumpsUnder(base));
    }

    private static Process child(Path temporary, Class<?> main) throws IOException {
        return new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java")
                .toString(), "-Xmx64m", "-Djava.io.tmpdir=" + temporary, "-cp",
                System.getProperty("java.class.path"), main.getName())
                .redirectErrorStream(true).start();
    }

    /** Files under {@code root} that hold a dump or part of one. */
    private static long dumpsUnder(Path root) throws IOException {
        try (Stream<Path> files = Files.walk(root)) {
            return files.filter(Files::isRegularFile).map(f -> f.getFileName().toString())
                    .filter(name -> name.endsWith(".hprof") || name.endsWith(".part")).count();
        }
    }

    /** Takes a dump of itself for the endpoint and waits, as a slow redaction would, to be killed. */
    static final class KilledWhileRedacting {
        public static void main(String[] args) throws Exception {
            space.seclume.heapdump.OffHeapSecrets waiting = () -> {
                System.out.println("REDACTING");
                System.out.flush();
                try {
                    Thread.sleep(Long.MAX_VALUE);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new IllegalStateException("interrupted");
            };
            new SeclumeHeapDumpWebEndpoint(Set.of(), waiting).heapDump(true);
        }
    }

    /** Starts an endpoint and stops. */
    static final class StartsAnEndpoint {
        public static void main(String[] args) {
            new SeclumeHeapDumpWebEndpoint(Set.of());
            System.out.println("STARTED");
        }
    }

    /** Searched in windows that overlap by the pattern's length, so a dump of any size fits. */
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
}
