package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.tck.HeapDumpScanner;

/**
 * A secret as an application leaves it, not only as itself: in an
 * {@code Authorization: Basic} header, whose Base64 has the password at
 * whatever offset the user name leaves it - nothing like the password's own
 * Base64 - URL-safe, percent-encoded, JSON-escaped. The redaction overwrote
 * none of those, its check after it passed, and heapcheck said NOT FOUND for a
 * process that held the secret in a header only.
 */
class RedactorEncodingsTest {

    private static final String SECRET = "Qz-decoy+pw/\"with\\needs?3";

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString(
                (user + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> forms() {
        return List.of(basic("svc"), basic("abcd"), basic("admin"), basic("orders"),
                Base64.getUrlEncoder().withoutPadding().encodeToString(SECRET.getBytes(StandardCharsets.UTF_8)),
                "jdbc:x://db/app?password=" + URLEncoder.encode(SECRET, StandardCharsets.UTF_8),
                "{\"password\":\"" + SECRET.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }

    private static Path dump(Path directory) throws Exception {
        TestHprof h = new TestHprof(4);
        long[] at = new long[1];
        int id = 0x400;
        for (String form : forms()) {
            h.byteArray(id++, form.getBytes(StandardCharsets.UTF_8), at);
        }
        h.finish();
        return Files.write(directory.resolve("app.hprof"), h.file.toByteArray());
    }

    /** Whether any Basic header in {@code data} decodes to something that holds the secret. */
    private static boolean decodable(byte[] data) {
        String text = new String(data, StandardCharsets.ISO_8859_1);
        java.util.regex.Matcher basic = java.util.regex.Pattern.compile("Basic ([A-Za-z0-9+/=]{8,})")
                .matcher(text);
        while (basic.find()) {
            try {
                if (new String(Base64.getDecoder().decode(basic.group(1)), StandardCharsets.UTF_8)
                        .contains(SECRET)) {
                    return true;
                }
            } catch (IllegalArgumentException redacted) {
                // overwritten: no longer Base64
            }
        }
        return false;
    }

    @Test
    void everyFormIsOverwrittenAndEachPlaceCountedOnce(@TempDir Path directory) throws Exception {
        Path dump = dump(directory);
        assertTrue(decodable(Files.readAllBytes(dump)), "the fixture holds the secret in headers");
        Path out = directory.resolve("redacted.hprof");
        Redactor.Report report = Redactor.redact(dump, out,
                List.of(Redactor.Needle.text("db-password", SECRET)), false, Set.of());
        byte[] after = Files.readAllBytes(out);
        assertFalse(decodable(after), "a Basic header still decodes to the password");
        String text = new String(after, StandardCharsets.ISO_8859_1);
        assertFalse(text.contains(URLEncoder.encode(SECRET, StandardCharsets.UTF_8)));
        assertFalse(text.contains(SECRET.replace("\\", "\\\\").replace("\"", "\\\"")));
        assertFalse(text.contains(Base64.getUrlEncoder().withoutPadding()
                .encodeToString(SECRET.getBytes(StandardCharsets.UTF_8))));
        assertEquals((long) forms().size(), (long) report.named().get("db-password"),
                "one place per form, whichever encodings matched it");
    }

    @Test
    void theScannerFindsASecretThatIsOnlyInAHeader(@TempDir Path directory) throws Exception {
        TestHprof h = new TestHprof(4);
        h.byteArray(0x400, basic("svc").getBytes(StandardCharsets.US_ASCII), new long[1]);
        h.finish();
        Path dump = Files.write(directory.resolve("header.hprof"), h.file.toByteArray());
        assertFalse(HeapDumpScanner.scan(dump, SECRET).isEmpty(),
                "heapcheck said NOT FOUND for a password in an Authorization header");
    }

    @Test
    void aShortSecretIsNotLookedForInsideBase64() {
        // Four characters of Base64 are found anywhere; a secret this short is looked for whole only.
        assertTrue(space.seclume.tck.SecretEncodings.ofText("abc12").keySet().stream()
                .noneMatch(name -> name.startsWith("Base64 inside")));
        assertTrue(space.seclume.tck.SecretEncodings.ofText("a-longer-secret").keySet().stream()
                .anyMatch(name -> name.startsWith("Base64 inside")));
    }

    /**
     * An encoded secret two bytes a character: in a {@code char[]}, or in a String that holds
     * one character past U+00FF beside it. It stayed in a copy said to hold none.
     */
    @Test
    void encodedFormsAreFoundInBothWidths(@TempDir Path directory) throws Exception {
        String secret = "pa=s:s \"w\\rd-\u00e4";
        byte[] utf8 = secret.getBytes(StandardCharsets.UTF_8);
        java.util.List<String> forms = new java.util.ArrayList<>(java.util.List.of(
                "Basic " + java.util.Base64.getEncoder().encodeToString(
                        ("app:" + secret).getBytes(StandardCharsets.UTF_8)),
                "q=" + java.net.URLEncoder.encode(secret, StandardCharsets.UTF_8) + "&",
                "{\"p\":\"pa=s:s \\\"w\\\\rd-\u00e4\"}"));
        java.util.Properties properties = new java.util.Properties();
        properties.setProperty("p", secret);
        java.io.StringWriter stored = new java.io.StringWriter();
        properties.store(stored, null);
        java.io.ByteArrayOutputStream ascii = new java.io.ByteArrayOutputStream();
        properties.store(ascii, null);
        for (String text : new String[] {stored.toString(), ascii.toString(StandardCharsets.US_ASCII)}) {
            forms.add(text.lines().filter(l -> l.startsWith("p=")).findFirst().orElseThrow());
        }
        assertTrue(forms.getLast().contains("\\u00E4"), forms.getLast());
        for (String form : forms) {
            for (java.nio.charset.Charset width : new java.nio.charset.Charset[] {
                StandardCharsets.UTF_8, StandardCharsets.UTF_16BE, StandardCharsets.UTF_16LE}) {
                Path file = Files.write(directory.resolve("form"), ("\u20ac" + form + "\u20ac")
                        .getBytes(width));
                java.util.List<Redactor.Region> named = new java.util.ArrayList<>();
                assertEquals(1, Redactor.find(file, Redactor.Needle.text("p", secret), named),
                        form + " as " + width);
                try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                    java.lang.foreign.MemorySegment held = arena.allocate(utf8.length);
                    held.copyFrom(java.lang.foreign.MemorySegment.ofArray(utf8));
                    java.util.List<Redactor.Region> native_ = new java.util.ArrayList<>();
                    assertEquals(1, Redactor.find(file, OffHeapSecrets.text("p", held, arena),
                            native_, 1 << 20), form + " as " + width + ", held in native memory");
                    assertEquals(java.util.Set.copyOf(spots(named)),
                            java.util.Set.copyOf(spots(native_)));
                }
                // Each character by a star of its width, so that a String stays one.
                for (Redactor.Region region : named) {
                    byte[] over = region.replacement();
                    assertEquals(width != StandardCharsets.UTF_8,
                            over.length > 1 && (over[0] == 0 || over[1] == 0), form);
                }
            }
        }
    }

    private static java.util.List<String> spots(java.util.List<Redactor.Region> regions) {
        return regions.stream().map(r -> r.position() + "+" + r.length() + r.fill()).toList();
    }

    /** All secrets are looked for in one reading, and each has its own count. */
    @Test
    void everySecretHasItsOwnCount(@TempDir Path directory) throws Exception {
        Path file = Files.write(directory.resolve("many"),
                "x one two one x1x two one".getBytes(StandardCharsets.US_ASCII));
        java.util.List<Redactor.Region> regions = new java.util.ArrayList<>();
        long[] counts = new long[4];
        String[] secrets = {"one", "two", "three", "1"};
        for (int window : new int[] {1, 2, 3, 7, 1 << 20}) {
            regions.clear();
            for (int i = 0; i < secrets.length; i++) {
                counts[i] = Redactor.find(file, Redactor.Needle.text("s", secrets[i]), regions, window);
            }
            assertEquals("[3, 2, 0, 1]", java.util.Arrays.toString(counts), "window " + window);
            assertEquals(6, regions.size());
        }
        // One byte at the very end of the file, with nothing behind it.
        Files.write(file, "abc1".getBytes(StandardCharsets.US_ASCII));
        assertEquals(1, Redactor.find(file, Redactor.Needle.text("s", "1"), regions));
    }
}
