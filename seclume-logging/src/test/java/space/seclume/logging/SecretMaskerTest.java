package space.seclume.logging;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.SecretProvider;
import space.seclume.tck.NoSecretInHeap;
import space.seclume.tck.StaticSecretProvider;

/**
 * The masker finds a secret in text as itself and as its Base64, masks it
 * under its label, leaves text without one untouched, takes up a rotated
 * secret - and holds no copy of any secret on the heap while it waits.
 */
@org.junit.jupiter.api.parallel.Isolated
class SecretMaskerTest {

    /**
     * Two secrets that overlap in a line, neither inside the other: the one
     * found second was dropped, and what of it reached beyond the first went
     * out in the clear. The mask covers both now.
     */
    @Test
    void twoSecretsThatOverlapAreBothMaskedWhole() {
        try (SecretMasker masker = new SecretMasker(Map.of(
                "first", new StaticSecretProvider("alpha-bravo-42"),
                "second", new StaticSecretProvider("bravo-42-zulu-99")))) {
            String masked = masker.mask("value alpha-bravo-42-zulu-99 end");
            assertTrue(masked.startsWith("value [redacted:") && masked.endsWith("] end"), masked);
            for (String piece : new String[] {"alpha", "bravo", "42", "zulu", "99"}) {
                assertTrue(!masked.contains(piece), piece + " in " + masked);
            }
        }
    }

    @Test
    void aSecretInALogLineIsMaskedUnderItsLabel() {
        try (SecretMasker masker = new SecretMasker(Map.of("db", new StaticSecretProvider(
                "s3cr3t-Pa55word")))) {
            assertTrue(masker.forms() >= 2, "itself and its Base64 at least");
            assertEquals("login with [redacted:db] failed, retrying with [redacted:db]",
                    masker.mask("login with s3cr3t-Pa55word failed, retrying with "
                            + "s3cr3t-Pa55word"));
            String encoded = Base64.getEncoder().encodeToString(
                    "s3cr3t-Pa55word".getBytes(StandardCharsets.UTF_8));
            assertEquals("header [redacted:db] sent", masker.mask("header " + encoded + " sent"));
            assertEquals("[redacted:db]", masker.mask("s3cr3t-Pa55word"));
            String clean = "nothing to see here, not even s3cr3t-Pa55wor";
            assertSame(clean, masker.mask(clean));
            assertSame(null, masker.mask(null));
        }
    }

    /**
     * A fingerprint beside the multiplier it is computed with is a hash like any other: whoever
     * has a heap dump tries passwords against the two until one fits. Both are in native memory
     * now, and what is beside a tag on the heap is covered.
     */
    @Test
    void noTwoNumbersOnTheHeapLetAGuessBeTested() throws Exception {
        String secret = "s3cr3t-Pa55word";
        try (SecretMasker masker = new SecretMasker(Map.of("db", new StaticSecretProvider(secret),
                "api", new StaticSecretProvider("another-secret-77")))) {
            masker.mask("a line with " + secret);
            java.util.Set<Long> numbers = new java.util.HashSet<>();
            numbersIn(masker, numbers, java.util.Collections.newSetFromMap(
                    new java.util.IdentityHashMap<>()));
            assertTrue(numbers.size() >= masker.forms(), "the forms were not even looked at");
            for (long base : numbers) {
                long fingerprint = 0;
                for (int i = 0; i < secret.length(); i++) {
                    fingerprint = fingerprint * base + secret.charAt(i);
                }
                assertFalse(base != 0 && base != 1 && numbers.contains(fingerprint),
                        "the secret's own fingerprint, and what it is computed with");
            }
        }
    }

    /** Every long that is reachable in objects of the masker's own classes and in collections. */
    private static void numbersIn(Object of, java.util.Set<Long> numbers,
            java.util.Set<Object> seen) throws Exception {
        if (of == null || !seen.add(of)) {
            return;
        }
        if (of instanceof long[] several) {
            for (long one : several) {
                numbers.add(one);
            }
        } else if (of instanceof Object[] several) {
            for (Object one : several) {
                numbersIn(one, numbers, seen);
            }
        } else if (of instanceof java.util.Collection<?> several) {
            numbersIn(several.toArray(), numbers, seen);
        } else if (of instanceof Map<?, ?> map) {
            numbersIn(map.values().toArray(), numbers, seen);
        } else if (of.getClass().getName().startsWith("space.seclume.logging.")
                && !of.getClass().isHidden()) {
            for (java.lang.reflect.Field field : of.getClass().getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                field.setAccessible(true);
                if (field.getType() == long.class) {
                    numbers.add(field.getLong(of));
                } else if (!field.getType().isPrimitive()) {
                    numbersIn(field.get(of), numbers, seen);
                }
            }
        }
    }

    /**
     * A line of some megabytes with one escape in it needed more secret memory than a process
     * may lock, and was withheld with a reason that was not the one.
     */
    @Test
    void aVeryLongLineIsMaskedAndNotWithheld() {
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider("s3cr3t-Pa55 word")))) {
            String filler = "x".repeat(6_000_000);
            String masked = masker.mask(filler + "%41 s3cr3t-Pa55%20word " + "s3cr3t-Pa55\\u0020word");
            assertTrue(masked.endsWith("x%41 [redacted:db] [redacted:db]"),
                    masked.substring(Math.max(0, masked.length() - 200)));
        }
    }

    /** Lines masked while the secrets are read again and again are masked all the same. */
    @Test
    void aLineOvertakenByARefreshIsMasked() throws Exception {
        java.util.concurrent.atomic.AtomicInteger turn =
                new java.util.concurrent.atomic.AtomicInteger();
        // Another secret beside it each time, so that every refresh has something to replace.
        try (SecretMasker masker = new SecretMasker(() -> Map.of("db",
                new StaticSecretProvider("s3cr3t-Pa55word"), "other",
                new StaticSecretProvider("rotated-" + turn.incrementAndGet())))) {
            java.util.concurrent.atomic.AtomicBoolean stop =
                    new java.util.concurrent.atomic.AtomicBoolean();
            Thread refreshing = Thread.ofPlatform().start(() -> {
                while (!stop.get()) {
                    masker.refresh();
                    java.util.concurrent.locks.LockSupport.parkNanos(200_000);
                }
            });
            try {
                String clean = "nothing at all to be seen ".repeat(200);
                for (int i = 0; i < 4000; i++) {
                    assertEquals(clean + "[redacted:db]", masker.mask(clean + "s3cr3t-Pa55word"));
                    assertSame(clean, masker.mask(clean));
                    assertFalse(Thread.currentThread().isInterrupted(),
                            "the refresh interrupted the thread that logs");
                }
            } finally {
                stop.set(true);
                refreshing.join();
            }
        }
    }

    @Test
    void textBeyondAsciiAndSecretsTooShortAreHandled() {
        Map<String, SecretProvider> secrets = new LinkedHashMap<>();
        secrets.put("api", new StaticSecretProvider("Grüße-🔑-geheim"));
        secrets.put("pin", new StaticSecretProvider("1234"));
        try (SecretMasker masker = new SecretMasker(secrets);
             SecretMasker apiOnly = new SecretMasker(Map.of("api",
                     new StaticSecretProvider("Grüße-🔑-geheim")))) {
            assertEquals(apiOnly.forms(), masker.forms(), "the PIN is too short to be looked for");
            assertEquals("key=[redacted:api]; pin=1234",
                    masker.mask("key=Grüße-🔑-geheim; pin=1234"));
        }
    }

    @Test
    void aRotatedSecretIsTakenUpOnRefresh() {
        AtomicReference<String> current = new AtomicReference<>("first-password");
        SecretProvider rotating = new CallbackSecretProvider(64, target -> {
            byte[] bytes = current.get().getBytes(StandardCharsets.UTF_8);
            java.lang.foreign.MemorySegment.copy(bytes, 0, target,
                    java.lang.foreign.ValueLayout.JAVA_BYTE, 0, bytes.length);
            return bytes.length;
        });
        try (SecretMasker masker = new SecretMasker(Map.of("db", rotating))) {
            current.set("second-password");
            assertEquals("x [redacted:db]", masker.mask("x first-password"));
            assertEquals("x second-password", masker.mask("x second-password"));
            masker.refresh();
            // The old one is still looked for until the next refresh: it may
            // still be good (RETAIN CURRENT PASSWORD, a rollout in progress).
            assertEquals("x [redacted:db]", masker.mask("x first-password"));
            assertEquals("x [redacted:db]", masker.mask("x second-password"));
            masker.refresh();
            assertEquals("x first-password", masker.mask("x first-password"));
            assertEquals("x [redacted:db]", masker.mask("x second-password"));
            SecretMasker.install(masker);
            assertEquals("x [redacted:db]", SecretMasker.maskInstalled("x second-password"));
        }
        assertFalse(SecretMasker.maskInstalled("x second-password").contains("second-password"),
                "a closed masker stays installed, and withholds");
        SecretMasker.install(null);
        assertEquals("x second-password", SecretMasker.maskInstalled("x second-password"),
                "uninstalled explicitly");
    }

    /**
     * A masker closed while it is still installed - a framework shutting down,
     * or failing to start, and logging on - passed every line through as it was.
     */
    @Test
    void aClosedInstalledMaskerDoesNotPassSecretsThrough() {
        SecretMasker masker = new SecretMasker(Map.of("db", new StaticSecretProvider("closed-Pa55word")));
        try {
            SecretMasker.install(masker);
            assertEquals("pw=[redacted:db]", SecretMasker.maskInstalled("pw=closed-Pa55word"));
            masker.close();
            assertFalse(SecretMasker.maskInstalled("pw=closed-Pa55word").contains("closed-Pa55word"));
            assertFalse(masker.mask("pw=closed-Pa55word").contains("closed-Pa55word"));
        } finally {
            SecretMasker.install(null);
        }
    }

    /**
     * The secret is made by openssl and read into native memory only; once
     * the masker has its fingerprints, no copy of it is on the heap.
     */
    @Test
    void theMaskerHoldsNoCopyOfTheSecret(@TempDir Path directory) throws Exception {
        Path secretFile = directory.resolve("api-key");
        Process openssl = space.seclume.tck.Shell.builder("-c", "exec openssl \"$@\"",
                "openssl", "rand", "-hex", "-out", secretFile.toString(), "16")
                .redirectErrorStream(true).start();
        assertTrue(openssl.waitFor(30, TimeUnit.SECONDS) && openssl.exitValue() == 0);
        // Without the newline openssl ends the file with.
        Path trimmed = directory.resolve("api-key-trimmed");
        try (var in = java.nio.channels.FileChannel.open(secretFile);
             var out = java.nio.channels.FileChannel.open(trimmed,
                     java.nio.file.StandardOpenOption.CREATE_NEW,
                     java.nio.file.StandardOpenOption.WRITE)) {
            in.transferTo(0, Files.size(secretFile) - 1, out);
        }
        // provider=file reads into native memory - StaticSecretProvider would leak on purpose.
        try (SecretMasker masker = new SecretMasker(Map.of("api",
                space.seclume.secret.SecretProviders.of(Map.of("provider", "file", "path",
                        trimmed.toString()))))) {
            assertTrue(masker.forms() >= 2);
            NoSecretInHeap.assertAbsent(trimmed);
        }
    }

    /**
     * A checkpoint wipes the key and every tag - with the key in the image a
     * tag would test guesses at the password offline - and the next line
     * masked after the restore is masked as before, under a new key.
     */
    @Test
    void aCheckpointWipesTheKeyAndTheNextLineIsMaskedAsBefore() {
        space.seclume.internal.Checkpoint.wipeAll();
        long before = space.seclume.secret.SecretScope.open();
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider("checkpointed-Pa55word")))) {
            assertEquals("x [redacted:db]", masker.mask("x checkpointed-Pa55word"));
            int forms = masker.forms();
            space.seclume.internal.Checkpoint.wipeAll();
            assertEquals(before, space.seclume.secret.SecretScope.open(),
                    "the masker's key would be in the image");
            assertEquals(0, masker.forms());
            assertEquals("x [redacted:db]", masker.mask("x checkpointed-Pa55word"));
            assertEquals(forms, masker.forms());
        }
        assertEquals(before, space.seclume.secret.SecretScope.open());
    }

    // ---- the forms a secret takes on its way into a log line ------------------------

    private static final String SECRET = "p@ss/w0rd+\"q\\x~ y";

    private static SecretMasker masker() {
        return new SecretMasker(Map.of("db", new StaticSecretProvider(SECRET)));
    }

    @Test
    void aBasicHeaderIsMaskedWhateverTheUserBeforeThePassword() {
        try (SecretMasker masker = masker()) {
            for (String user : new String[] {"", "a", "ab", "abc", "deploy", "jürgen"}) {
                String header = Base64.getEncoder().encodeToString((user + ":" + SECRET)
                        .getBytes(StandardCharsets.UTF_8));
                String masked = masker.mask("Authorization: Basic " + header);
                assertTrue(masked.contains("[redacted:db]"), user + ": " + masked);
                // What is left of the header is the user's part and at most two
                // characters it shares with the password.
                String left = masked.replace("Authorization: Basic ", "").replace("[redacted:db]",
                        "");
                assertTrue(left.length() <= Base64.getEncoder().encodeToString((user + ":")
                        .getBytes(StandardCharsets.UTF_8)).length() + 4, user + ": " + masked);
            }
        }
    }

    @Test
    void base64UnpaddedAndUrlSafeAreMasked() {
        try (SecretMasker masker = masker()) {
            byte[] bytes = SECRET.getBytes(StandardCharsets.UTF_8);
            for (String encoded : new String[] {
                Base64.getEncoder().encodeToString(bytes),
                Base64.getEncoder().withoutPadding().encodeToString(bytes),
                Base64.getUrlEncoder().encodeToString(bytes),
                Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)}) {
                String masked = masker.mask("token=" + encoded + "&x=1");
                assertTrue(masked.contains("[redacted:db]"), encoded + " -> " + masked);
                assertTrue(masked.endsWith("&x=1"), masked);
            }
        }
    }

    /**
     * URL-safe Base64 is looked for at each of the three offsets on its own:
     * this secret's Base64 has no {@code +} or {@code /} when it starts a
     * text, and has one when a byte stands before it - as in a token's payload.
     */
    @Test
    void urlSafeBase64InsideALongerTextIsMaskedAtEveryOffset() {
        String secret = "-Lzmdmrf/;~B";
        String own = Base64.getEncoder().encodeToString(secret.getBytes(StandardCharsets.UTF_8));
        assertTrue(!own.contains("+") && !own.contains("/"), "the secret was chosen for that");
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider(secret)))) {
            for (String before : new String[] {"", "u", "us", "use", "user"}) {
                byte[] bytes = (before + secret).getBytes(StandardCharsets.UTF_8);
                for (String encoded : new String[] {
                    Base64.getEncoder().encodeToString(bytes),
                    Base64.getUrlEncoder().encodeToString(bytes),
                    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)}) {
                    String masked = masker.mask("token " + encoded);
                    assertTrue(masked.contains("[redacted:db]"),
                            "'" + before + "': " + encoded + " -> " + masked);
                }
            }
        }
    }

    /** One line with many secrets of many lengths, some of the same length: each is masked. */
    @Test
    void everyOneOfManySecretsIsMasked() {
        Map<String, SecretProvider> providers = new LinkedHashMap<>();
        StringBuilder line = new StringBuilder("start");
        StringBuilder expected = new StringBuilder("start");
        for (int i = 0; i < 30; i++) {
            String secret = "pw-" + "x".repeat(i % 7) + "#" + (1000 + i);
            providers.put("s" + i, new StaticSecretProvider(secret));
            line.append(' ').append(secret);
            expected.append(" [redacted:s").append(i).append(']');
        }
        try (SecretMasker masker = new SecretMasker(providers)) {
            assertEquals(expected.toString(), masker.mask(line.toString()));
            String clean = "nothing of it: pw-xx#99 and pw-#100";
            assertSame(clean, masker.mask(clean));
        }
    }

    @Test
    void percentEncodedAsInAUrlOrAFormIsMasked() {
        try (SecretMasker masker = masker()) {
            String rfc3986 = java.net.URLEncoder.encode(SECRET, StandardCharsets.UTF_8)
                    .replace("+", "%20").replace("%7E", "~").replace("*", "%2A");
            String form = java.net.URLEncoder.encode(SECRET, StandardCharsets.UTF_8);
            assertEquals("jdbc:x://h/db?password=[redacted:db]&ssl=true",
                    masker.mask("jdbc:x://h/db?password=" + rfc3986 + "&ssl=true"));
            assertEquals("user=a&password=[redacted:db]",
                    masker.mask("user=a&password=" + form));
            // Some encoders write the hex digits in lower case.
            String lower = java.util.regex.Pattern.compile("%[0-9A-F]{2}").matcher(rfc3986)
                    .replaceAll(hex -> hex.group().toLowerCase(java.util.Locale.ROOT));
            assertTrue(!lower.equals(rfc3986), "the secret has a character that is encoded");
            assertEquals("?password=[redacted:db]&ssl=true",
                    masker.mask("?password=" + lower + "&ssl=true"));
        }
    }

    @Test
    void jsonEscapedIsMasked() {
        try (SecretMasker masker = masker()) {
            String escaped = SECRET.replace("\\", "\\\\").replace("\"", "\\\"");
            assertEquals("{\"password\":\"[redacted:db]\"}",
                    masker.mask("{\"password\":\"" + escaped + "\"}"));
            // And as itself, still.
            assertEquals("pw [redacted:db].", masker.mask("pw " + SECRET + "."));
        }
    }

    @Test
    void aSecretNoEncodingChangesIsLookedForOncePerForm() {
        try (SecretMasker plain = new SecretMasker(Map.of("k",
                new StaticSecretProvider("abcdefghijkl")))) {
            // itself, Base64 (whole and at three offsets); nothing to percent- or
            // JSON-escape, and the URL-safe alphabet is the standard one here.
            assertEquals(4, plain.forms());
        }
    }
}
