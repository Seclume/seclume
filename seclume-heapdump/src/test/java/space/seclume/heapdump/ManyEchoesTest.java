package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/** The values discovery found, looked for once more - when there are many, and when they are alike. */
class ManyEchoesTest {

    private static List<Redactor.Region> regions(String text, String... values) {
        List<Redactor.Region> found = new ArrayList<>();
        int at = 0;
        for (String value : values) {
            at = text.indexOf(value, at);
            found.add(new Redactor.Region(at, value.length(), Redactor.Fill.ASCII));
        }
        return found;
    }

    private static List<String> places(List<Redactor.Region> regions) {
        return regions.stream().filter(r -> r.fill() == Redactor.Fill.ASCII)
                .sorted(Comparator.comparingLong(Redactor.Region::position)
                        .thenComparingInt(Redactor.Region::length))
                .map(r -> r.position() + "+" + r.length()).toList();
    }

    /**
     * Values of two letters only: many begin with others, some are the same. What is found is what
     * a search for each on its own finds.
     */
    @Test
    void valuesThatBeginWithOneAnotherAreAllFound(@TempDir Path directory) throws Exception {
        Random random = new Random(20261227);
        for (int round = 0; round < 40; round++) {
            StringBuilder text = new StringBuilder();
            while (text.length() < 3000) {
                text.append(random.nextInt(9) == 0 ? "aaaaaaaaaa" : random.nextBoolean() ? "a" : "b");
            }
            String all = text.toString();
            List<Redactor.Region> found = new ArrayList<>();
            Set<String> values = new TreeSet<>();
            for (int i = 0; i < 60; i++) {
                int length = Redactor.SHORTEST_ECHO + random.nextInt(7);
                int at = random.nextInt(all.length() - length);
                found.add(new Redactor.Region(at, length, Redactor.Fill.ASCII));
                values.add(all.substring(at, at + length));
            }
            List<Redactor.Region> expected = new ArrayList<>();
            for (String value : values) {
                for (int at = all.indexOf(value); at >= 0; at = all.indexOf(value, at + 1)) {
                    expected.add(new Redactor.Region(at, value.length(), Redactor.Fill.ASCII));
                }
            }
            Path file = Files.writeString(directory.resolve("r" + round), all);
            for (int window : new int[] {16, 100, 1 << 20}) {
                List<Redactor.Region> echoes = new ArrayList<>();
                assertEquals(expected.size(), Redactor.Echoes.of(file, found).find(file, echoes, window),
                        "round " + round + ", windows of " + window);
                assertEquals(places(expected), places(echoes));
            }
        }
    }

    /** The last bytes of the file are a value, and the beginning of a longer one. */
    @Test
    void aValueAtTheVeryEndIsFoundAndALongerOneIsNot(@TempDir Path directory) throws Exception {
        String text = "abcdefgh1 abcdefgh12345 zz abcdefgh1";
        Path file = Files.writeString(directory.resolve("end"), text);
        List<Redactor.Region> echoes = new ArrayList<>();
        assertEquals(4, Redactor.Echoes.of(file, regions(text, "abcdefgh1", "abcdefgh12345"))
                .find(file, echoes, 1 << 20));
        assertEquals(List.of("0+9", "10+9", "10+13", "27+9"), places(echoes));
    }

    /**
     * Tokens of one issuer begin with the same forty characters. Each place that did was compared
     * with every one of them: 32 000 in a dump took 38 seconds, twice over, and a hundred thousand ten
     * times that, in which the dump lay there as it was.
     */
    @Test
    @Timeout(60)
    void manyTokensOfOneIssuerCostNoMoreThanOthers(@TempDir Path directory) throws Exception {
        int tokens = 100_000;
        StringBuilder text = new StringBuilder();
        List<Redactor.Region> found = new ArrayList<>();
        for (int i = 0; i < tokens; i++) {
            String token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI"
                    + String.format("%010dabcdefgh", i * 7919L);
            found.add(new Redactor.Region(text.length(), token.length(), Redactor.Fill.ASCII));
            text.append(token).append(" \0");
        }
        Path file = Files.write(directory.resolve("many"),
                text.toString().getBytes(StandardCharsets.US_ASCII));
        List<Redactor.Region> echoes = new ArrayList<>();
        Redactor.Echoes.of(file, found).find(file, echoes, 1 << 20);
        assertEquals(tokens, echoes.stream().filter(r -> r.length() == 66).count());
    }
}
