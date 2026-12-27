package space.seclume.logging;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.tck.StaticSecretProvider;

/**
 * A line of 200,000 '&' made the masker look for the end of a character
 * reference from every '&' again - quadratic, seconds per line. It is read
 * once now. Measured as what linear means: a line takes about as long as its
 * parts one after the other; and a bound on the time itself, with room for a
 * slow runner.
 */
@Timeout(120)
class LinearMaskingTest {

    /**
     * The fastest of seven rounds, each masking the line {@code times} times. The short line
     * eight times against the long one once: about the same time where the work is linear,
     * eight times the time where it is quadratic. One short line against one long one failed
     * on a busy runner: the short one fits between two turns of another process, the long
     * one never does.
     */
    private static long fastest(SecretMasker masker, String line, int times) {
        long least = Long.MAX_VALUE;
        for (int round = 0; round < 7; round++) {
            long started = System.nanoTime();
            for (int i = 0; i < times; i++) {
                masker.mask(line);
            }
            least = Math.min(least, System.nanoTime() - started);
        }
        return least;
    }

    @Test
    void aLineOfAmpersandsStaysLinear() {
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider("linear-Pa55word")))) {
            // Eight times the line, not twice: that put linear and quadratic so
            // close that a busy CI runner's noise crossed the line between them.
            String small = "&".repeat(100_000);
            String large = "&".repeat(800_000);
            for (int i = 0; i < 5; i++) {          // warm up, both sizes
                masker.mask(small);
                masker.mask(large);
            }
            long parts = fastest(masker, small, 8);
            long whole = fastest(masker, large, 1);
            assertTrue(parts < 8_000_000_000L, "800,000 '&' took " + parts / 1_000_000 + " ms");
            assertTrue(whole < 3 * parts + 5_000_000, "one line took " + (double) whole / parts
                    + " times as long as its eighth eight times - not linear ("
                    + whole / 1_000_000 + " ms against " + parts / 1_000_000 + " ms)");
        }
    }

    /**
     * A line with nothing to decode - a '+' in a timestamp's offset, a
     * Windows path, a URL's '&amp;' - took native secret memory for every view
     * of it, some eighty times the time of the same line without them.
     */
    @Test
    void aLineWithNothingToDecodeTakesNoSecretMemory() {
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider("linear-Pa55word")))) {
            String[] lines = {
                "2026-12-21T10:00:00.123+01:00  INFO 4711 --- [main] o.s.b.App : Started App in 3.2 seconds",
                "reading C:\\Users\\app\\config\\application.yml",
                "GET /search?q=a&page=2&size=20 200",
                "100% done, 5% left; 30+ items",
            };
            long before = space.seclume.secret.SecretScope.allocations();
            for (int i = 0; i < 1_000; i++) {
                for (String line : lines) {
                    masker.mask(line);
                }
            }
            long allocated = space.seclume.secret.SecretScope.allocations() - before;
            assertTrue(allocated == 0, allocated + " secret scopes for 4,000 lines with nothing to decode");
            // And a secret that needs the view is still found.
            assertTrue(masker.mask("2026-12-21T10:00:00+01:00 pw=linear-Pa55word").endsWith("pw=[redacted:db]"));
        }
    }

    /**
     * A query string or form body of many short {@code %XX} runs - logged,
     * and shaped by whoever sent it: each run cost work in the length of the
     * whole line.
     */
    @Test
    void manyPercentRunsAreLinear() {
        try (SecretMasker masker = new SecretMasker(Map.of("db",
                new StaticSecretProvider("linear-Pa55word")))) {
            String small = "GET /search?q=" + "%41a".repeat(2_000);
            String large = "GET /search?q=" + "%41a".repeat(16_000);
            for (int i = 0; i < 3; i++) {
                masker.mask(small);
                masker.mask(large);
            }
            long parts = fastest(masker, small, 8);
            long whole = fastest(masker, large, 1);
            assertTrue(whole < 3 * parts + 5_000_000, "one line took " + (double) whole / parts
                    + " times as long as its eighth eight times - not linear ("
                    + whole / 1_000_000 + " ms against " + parts / 1_000_000 + " ms)");
        }
    }
}
