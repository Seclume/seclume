package space.seclume;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * CONFIGURATION.md names every option the four drivers read.
 *
 * <p>The options are read in a handful of ways - {@code parsed.option("x")},
 * {@code .flag("x", ...)}, {@code .number("x", ...)}, {@code .size("x", ...)},
 * {@code options.get("x")} - and this collects the names from the sources the
 * same way a reader would, so an option added to a driver and not to the
 * reference fails here rather than staying unknown to everybody but its author.
 */
class ConfigurationReferenceTest {

    private static final Pattern READ = Pattern.compile(
            "(?:\\.(?:option|flag|number|size)\\(\\s*|options\\.get\\(|value\\(options, )\"([a-zA-Z][a-zA-Z0-9_]*)\"");

    /**
     * Read but not options a user sets - parts of the URL itself, the provider's, or what a
     * connection writes down about itself for whoever resumes its session (idlePlans).
     */
    private static final Set<String> NOT_OPTIONS = Set.of(
            "provider", "path", "key", "target", "entropy", "command", "idlePlans");

    private static Path root() {
        Path root = Path.of("").toAbsolutePath();
        while (root != null && !Files.isDirectory(root.resolve("seclume-bom"))) {
            root = root.getParent();
        }
        assertTrue(root != null, "not inside the seclume repository");
        return root;
    }

    /** The option names read in a module's main sources. */
    static Set<String> readIn(Path sources) throws IOException {
        Set<String> names = new TreeSet<>();
        try (Stream<Path> files = Files.walk(sources)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
                Matcher matcher = READ.matcher(Files.readString(file, StandardCharsets.UTF_8));
                while (matcher.find()) {
                    names.add(matcher.group(1));
                }
            }
        }
        return names;
    }

    @Test
    void everyOptionTheDriversReadIsInTheReference() throws IOException {
        Path root = root();
        String reference = Files.readString(root.resolve("CONFIGURATION.md"), StandardCharsets.UTF_8)
                .toLowerCase(Locale.ROOT);
        Set<String> missing = new TreeSet<>();
        Set<String> seen = new TreeSet<>();
        for (String module : List.of("seclume-core", "seclume-postgresql", "seclume-mysql",
                "seclume-sqlserver", "seclume-oracle")) {
            for (String name : readIn(root.resolve(module).resolve("src/main/java"))) {
                if (NOT_OPTIONS.contains(name)) {
                    continue;
                }
                seen.add(name);
                if (!reference.contains("`" + name.toLowerCase(Locale.ROOT) + "`")) {
                    missing.add(module + ": " + name);
                }
            }
        }
        assertEquals(Set.of(), missing, "options the drivers read that CONFIGURATION.md does not name");
        seen.removeIf(name -> space.seclume.internal.jdbc.DriverOptions.names().contains(name));
        assertEquals(Set.of(), seen, "options the drivers read that DriverOptions does not know");
        for (String name : space.seclume.internal.jdbc.DriverOptions.names()) {
            assertTrue(reference.contains("`" + name.toLowerCase(Locale.ROOT) + "`"),
                    "CONFIGURATION.md does not name " + name);
        }
    }

    @Test
    void theScanFindsTheOptions() throws IOException {
        Set<String> seen = new TreeSet<>();
        for (String module : List.of("seclume-core", "seclume-postgresql", "seclume-mysql",
                "seclume-sqlserver", "seclume-oracle")) {
            seen.addAll(readIn(root().resolve(module).resolve("src/main/java")));
        }
        assertTrue(seen.size() > 30, "the scan found only " + seen + " - has the reading changed?");
    }

    @Test
    void theScanFindsEveryWayAnOptionIsRead() {
        String source = """
                parsed.option("one"); parsed.option("two", "x"); parsed.flag("three", false);
                parsed.number( "four", 1); parsed.size("five", 0); options.get("six"); value(options, "seven");
                other.get("not");
                """;
        Matcher matcher = READ.matcher(source);
        Set<String> found = new TreeSet<>();
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        assertEquals(new TreeSet<>(List.of("one", "two", "three", "four", "five", "six", "seven")), found);
    }
}
