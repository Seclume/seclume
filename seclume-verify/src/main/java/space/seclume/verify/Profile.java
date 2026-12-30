package space.seclume.verify;

import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The named protection profiles of {@code --doctor --profile}, each a fixed
 * list of conditions.
 *
 * <p>A profile judges, it does not configure: it reads the lines the doctor
 * has already written, so the summary cannot say something else than the
 * report above it. A line that is missing - because the login failed, say -
 * counts as not met, never as passed.
 *
 * <p>Each profile holds everything the one before it does. What makes the
 * <em>application</em> refuse to run without the protection is
 * {@link #enforcedBy}; the doctor only looks.
 */
enum Profile {

    DEVELOPMENT("Development", "nothing - seclume warns where a protection is missing",
            Condition.HEAP, Condition.PROVIDER),
    STANDARD("Standard", "tls=verify-full, the default, for the certificate; the rest warns",
            Condition.CERTIFICATE, Condition.VALIDITY, Condition.LOCK),
    PRODUCTION("Production", "-Dseclume.strict=true",
            Condition.DUMPS, Condition.PROCESS, Condition.STRICT),
    HIGH_ASSURANCE("High Assurance", "-Dseclume.strict=true -Dseclume.secretmem=required",
            Condition.PAGES);

    /** One condition: its name in the summary, and the doctor's lines that decide it. */
    enum Condition {
        HEAP("Heap protection", "TLS stack"),
        PROVIDER("Secret provider", "connection"),
        CERTIFICATE("Certificate validation", "certificate trust"),
        VALIDITY("Certificate validity", "certificate validity"),
        LOCK("Native memory locking", "memory lock"),
        DUMPS("Dump exclusion", "crash dumps"),
        PROCESS("Process protection", "process"),
        STRICT("Strict mode", "strict profile", "strict settings", "strict TLS"),
        PAGES("Secret memory pages", "secret pages", "secret pages required");

        private final String title;
        private final List<String> lines;

        Condition(String title, String... lines) {
            this.title = title;
            this.lines = List.of(lines);
        }

        private boolean metBy(Report report) {
            return lines.stream().allMatch(line -> {
                List<String> values = report.facts().stream()
                        .filter(fact -> fact[0].equals(line)).map(fact -> fact[1]).toList();
                return !values.isEmpty() && values.stream()
                        .allMatch(value -> value.startsWith("PASS") || value.startsWith("ON "));
            });
        }

        private boolean lookedAtBy(Report report) {
            return report.facts().stream().anyMatch(fact -> lines.contains(fact[0]));
        }
    }

    private final String title;
    private final String enforcedBy;
    private final List<Condition> own;

    Profile(String title, String enforcedBy, Condition... own) {
        this.title = title;
        this.enforcedBy = enforcedBy;
        this.own = List.of(own);
    }

    static Profile of(String name) {
        String wanted = name.strip().toLowerCase(Locale.ROOT).replace('_', '-').replace(' ', '-');
        for (Profile profile : values()) {
            if (profile.option().equals(wanted)) {
                return profile;
            }
        }
        // The value is not repeated: an argument in the wrong place can be a URL.
        throw new IllegalArgumentException("--profile is one of " + options());
    }

    String option() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    static String options() {
        return Stream.of(values()).map(Profile::option).collect(Collectors.joining(", "));
    }

    /** What this profile asks for: its own conditions and those of every profile before it. */
    List<Condition> conditions() {
        return Stream.of(values()).limit(ordinal() + 1L).flatMap(p -> p.own.stream()).toList();
    }

    /**
     * Writes the summary and says whether every condition holds. Conditions
     * the profile does not ask for are listed too, marked as such, so that a
     * lower profile does not hide what is missing.
     */
    boolean judge(Report report) {
        List<Condition> asked = conditions();
        boolean met = true;
        List<String[]> summary = new java.util.ArrayList<>();
        for (Condition condition : Condition.values()) {
            boolean holds = condition.metBy(report);
            String state = holds ? "PASS" : condition.lookedAtBy(report) ? "FAIL" : "NOT CHECKED";
            if (!asked.contains(condition)) {
                state = holds ? "PASS (not asked for)" : "not asked for by this profile";
            } else if (!holds) {
                met = false;
            }
            summary.add(new String[] {condition.title, state});
        }
        report.title("protection report");
        report.line("Profile", title);
        summary.forEach(line -> report.line(line[0], line[1]));
        report.line("Overall status", met ? "MET - for this process and this connection"
                : "NOT MET");
        report.line("Enforced in the app by", enforcedBy);
        return met;
    }
}
