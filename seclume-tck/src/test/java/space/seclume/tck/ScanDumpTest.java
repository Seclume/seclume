package space.seclume.tck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The search NoSecretInHeap forks, run here in this process - its exit code,
 * what it says, and what it refuses - against one dump of this JVM, taken
 * while two of four secrets are held and two are not.
 *
 * <p>Holding a secret in this JVM is the point here: this is the searcher's
 * test, not a proof about this process.
 */
class ScanDumpTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static Path directory;
    private static Path dump;
    private static Path heldText;
    private static Path heldBytes;
    private static Path neverHeld;
    private static Path neverHeldBytes;

    /** What the dump must find: one secret as text, one as bytes. */
    static String textOnTheHeap;
    static byte[] bytesOnTheHeap;

    @BeforeAll
    static void oneDump() throws Exception {
        directory = Files.createTempDirectory("scan-dump-test");
        heldText = write("held-password", hex(16));
        heldBytes = write("held-key.bin", random(32));
        neverHeld = write("never-held", hex(16));
        neverHeldBytes = write("never-held-key.der", random(32));
        textOnTheHeap = Files.readString(heldText, StandardCharsets.UTF_8); // seclume-allow: held on purpose, for the search to find
        bytesOnTheHeap = Files.readAllBytes(heldBytes); // seclume-allow: held on purpose
        dump = directory.resolve("heap.hprof");
        // The arrays the files were written from are garbage now, but a dump
        // with live=false would still hold them: collected first, as
        // NoSecretInHeap does.
        Heap.collect();
        Heap.dump(dump);
    }

    @AfterAll
    static void delete() throws Exception {
        try (var files = Files.list(directory)) {
            for (Path file : files.toList()) {
                Files.deleteIfExists(file);
            }
        }
        Files.deleteIfExists(directory);
    }

    private record Run(int code, String out, String err) {
    }

    private static Run run(String... arguments) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new ScanDump(new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8)).run(arguments);
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void secretsNeverHeldAreNotFound() {
        Run run = run(dump.toString(), neverHeld.toString(), neverHeldBytes.toString());
        assertEquals(0, run.code(), run.out() + run.err());
        assertEquals("", run.out());
    }

    @Test
    void theHeldOnesAreFoundAndNamedByTheirFiles() {
        Run run = run(dump.toString(), neverHeld.toString(), heldText.toString(),
                heldBytes.toString());
        assertEquals(1, run.code(), run.err());
        assertTrue(run.out().contains("the secret from held-password"), run.out());
        assertTrue(run.out().contains("the secret from held-key.bin"), run.out());
        assertFalse(run.out().contains("never-held"), "a secret not held was named: " + run.out());
        assertFalse(run.out().contains(textOnTheHeap), "the report carries the secret");
        // This module's tests do not have seclume-heapdump: the hint for it is given.
        assertTrue(run.out().contains("seclume-heapdump on the test classpath"), run.out());
    }

    @Test
    void withoutSomethingToLookForTheSearchDoesNotRun() {
        Run none = run();
        assertEquals(2, none.code());
        assertTrue(none.err().startsWith("usage: ScanDump"), none.err());
        assertEquals(2, run(dump.toString()).code(), "a dump and nothing to look for");
    }

    @Test
    void anEmptySecretOrTooShortAKeyIsNoSearch() throws Exception {
        Path empty = write("empty", new byte[0]);
        Run nothing = run(dump.toString(), empty.toString());
        assertEquals(2, nothing.code());
        assertTrue(nothing.err().contains("is empty"), nothing.err());
        Path tiny = write("tiny.bin", new byte[] {1, 2, 3});
        Run shortKey = run(dump.toString(), tiny.toString());
        assertEquals(2, shortKey.code());
        assertTrue(shortKey.err().contains("too short"), shortKey.err());
    }

    @Test
    void aDumpThatIsNotThereIsSaid() {
        Run run = run(directory.resolve("gone.hprof").toString(), neverHeld.toString());
        assertEquals(2, run.code());
        assertTrue(run.err().contains("could not search"), run.err());
    }

    /** Discovery needs seclume-heapdump, which this module's tests do not have: refused. */
    @Test
    void discoveryWithoutHeapdumpDoesNotRun() {
        Run run = run(dump.toString(), ScanDump.DISCOVER);
        assertEquals(2, run.code());
        assertTrue(run.err().contains("seclume-heapdump"), run.err());
        assertFalse(ScanDump.heapdumpPresent());
    }

    private static Path write(String name, byte[] content) throws Exception {
        Path file = directory.resolve(name);
        Files.write(file, content);
        return file;
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length]; // seclume-allow: random bytes on their way to a file
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /** Hex digits as bytes, never a String here until the test means it to be. */
    private static byte[] hex(int length) {
        byte[] random = random(length);
        byte[] hex = new byte[length * 2]; // seclume-allow: the same bytes as text
        for (int i = 0; i < length; i++) {
            hex[i * 2] = digit((random[i] >> 4) & 0xf);
            hex[i * 2 + 1] = digit(random[i] & 0xf);
        }
        return hex;
    }

    private static byte digit(int value) {
        return (byte) (value < 10 ? '0' + value : 'a' + value - 10);
    }
}
