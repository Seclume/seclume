package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import jdk.jfr.Label;
import jdk.jfr.Name;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;

import space.seclume.tck.ChildJvm;

/**
 * A secret with characters past ASCII in a string an application's own event
 * recorded: Flight Recorder writes such a string character by character, each
 * a variable-length number - {@code ä} is {@code E4 01}, {@code €} is
 * {@code AC 41} - which is neither UTF-8 nor UTF-16 nor Latin-1. It is found
 * in that form too, overwritten without changing how many characters the
 * string has, and the copy still reads event for event.
 */
class RecordedCharsRedactionTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The ASCII parts; the recorded process puts the other characters around them. */
    private static final String UNICODE_PART = alnum(16);
    private static final String LATIN1_PART = alnum(16);
    private static final String VISIBLE_PART = alnum(12);

    /** What the recorded process makes of them - the same escapes as there. */
    private static final String UNICODE = unicode(UNICODE_PART);
    private static final String LATIN1 = latin1(LATIN1_PART);
    private static final String VISIBLE = visible(VISIBLE_PART);

    @TempDir
    static Path shared;

    private static Path recording;

    private static String alnum(int length) {
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < length; i++) {
            out.append(letters.charAt(RANDOM.nextInt(letters.length())));
        }
        return out.toString();
    }

    static String unicode(String part) {
        return "P\u00e4ssw\u00f6rt\u20ac" + part + "\u00df";
    }

    static String latin1(String part) {
        return "Gr\u00fc\u00dfe-" + part + "-\u00e9";
    }

    static String visible(String part) {
        return "Gr\u00fc\u00dfe-visible-" + part;
    }

    /** An event of the recorded application's own. */
    @Name("seclume.test.Login")
    @Label("Login")
    static final class Login extends jdk.jfr.Event {
        @Label("Text")
        String text;
    }

    /** The recorded process: three events, then gone - the recording is written at exit. */
    public static final class Recorded {
        public static void main(String[] arguments) {
            for (String text : new String[] {
                    "login with " + unicode(arguments[0]),
                    "login with " + latin1(arguments[1]),
                    "hello " + visible(arguments[2])}) {
                Login login = new Login();
                login.text = text;
                login.commit();
            }
        }
    }

    @BeforeAll
    static void record() throws Exception {
        recording = shared.resolve("chars.jfr");
        ChildJvm.Result result = ChildJvm.run(Recorded.class,
                List.of("-XX:StartFlightRecording:dumponexit=true,filename=" + recording),
                List.of(UNICODE_PART, LATIN1_PART, VISIBLE_PART), 120);
        assertEquals(0, result.exitCode(), result.output());
    }

    /** A string's characters as Flight Recorder writes them: LEB128, seven bits a byte. */
    private static byte[] recorded(String text) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < text.length(); i++) {
            int c = text.charAt(i);
            while (c >= 0x80) {
                out.write((c & 0x7f) | 0x80);
                c >>>= 7;
            }
            out.write(c);
        }
        return out.toByteArray();
    }

    private static boolean contains(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static List<String> texts(Path file) throws IOException {
        return RecordingFile.readAllEvents(file).stream()
                .filter(e -> e.getEventType().getName().equals("seclume.test.Login"))
                .map((RecordedEvent e) -> e.getString("text")).toList();
    }

    @Test
    void theRecordingHoldsTheSecretsInTheirCharacterForm() throws IOException {
        byte[] raw = Files.readAllBytes(recording);
        for (String secret : List.of(UNICODE, LATIN1, VISIBLE)) {
            assertTrue(contains(raw, recorded(secret)), "the recording does not hold the "
                    + "form this test is about, so the test would prove nothing");
        }
        assertFalse(contains(raw, UNICODE.getBytes(StandardCharsets.UTF_8)),
                "the secret lies as UTF-8 too, so the test would prove nothing");
    }

    @Test
    void aSecretInItsCharacterFormIsRedactedAndTheStringKeepsItsLength(@TempDir Path out)
            throws IOException {
        Path copy = out.resolve("chars.redacted.jfr");

        Redactor.Report report = Redactor.redact(recording, copy,
                List.of(Redactor.Needle.text("unicode", UNICODE),
                        Redactor.Needle.text("latin1", LATIN1)), false, Set.of());

        byte[] raw = Files.readAllBytes(copy);
        assertEquals(Files.size(recording), raw.length);
        for (String secret : List.of(UNICODE, LATIN1)) {
            assertFalse(contains(raw, recorded(secret)), "a secret is still in the copy");
            assertFalse(contains(raw, secret.getBytes(StandardCharsets.ISO_8859_1)));
            assertFalse(contains(raw, secret.getBytes(StandardCharsets.UTF_8)));
        }
        assertTrue(contains(raw, recorded(VISIBLE)), "a text that is no secret went too");
        assertTrue(report.named().get("unicode") > 0, report.named().toString());
        assertTrue(report.named().get("latin1") > 0, report.named().toString());
        assertEquals(List.of("login with " + "*".repeat(UNICODE.length()),
                "login with " + "*".repeat(LATIN1.length()), "hello " + VISIBLE),
                texts(copy), "the events do not read as the original's, masked");
    }

    /** The fill takes from the pattern only where each character ends, never its value. */
    @Test
    void theFillKeepsEveryCharacterBoundary() {
        byte[] pattern = recorded("a\u00e4\u20ac\uffffb");
        byte[] fill = Redactor.Fill.VARINT_CHARS.over(pattern);
        assertEquals(pattern.length, fill.length);
        for (int i = 0; i < pattern.length; i++) {
            assertEquals(pattern[i] & 0x80, fill[i] & 0x80, "byte " + i
                    + " no longer says whether its character goes on");
        }
        assertEquals("2a aa 00 aa 00 aa 80 00 2a", hex(fill));
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            out.append(out.isEmpty() ? "" : " ").append(String.format("%02x", b & 0xff));
        }
        return out.toString();
    }
}
