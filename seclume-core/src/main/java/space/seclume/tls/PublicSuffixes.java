package space.seclume.tls;

import java.io.IOException;
import java.io.InputStream;
import java.net.IDN;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Public suffix boundaries: the ICANN section for certificate wildcards, and
 * the whole list - ICANN and the private section ({@code duckdns.org},
 * {@code herokuapp.com}) - for deciding which hosts a credential may follow.
 * Internal; public only for the other packages of seclume.
 */
public final class PublicSuffixes {
    /** The pinned list is about 330 KiB; refuse unexpectedly large replacement resources. */
    private static final int MAX_LIST_BYTES = 1024 * 1024;

    private PublicSuffixes() {
    }

    /**
     * Whether {@code domain} is a suffix under which anybody may register a
     * name - in the ICANN or the private section. A host allow-list must not
     * extend to everything under one: {@code db.co.uk} would admit
     * {@code attacker.co.uk}. Missing data counts as shared.
     */
    public static boolean isSharedSuffix(String domain) {
        return isSuffix(domain, Holder.ALL);
    }

    /** Unknown one-label suffixes are public too, as required by the PSL default rule. */
    static boolean isPublicSuffix(String domain) {
        return isSuffix(domain, Holder.RULES);
    }

    private static boolean isSuffix(String domain, Rules rules) {
        final String ascii;
        try {
            ascii = canonical(domain);
        } catch (IllegalArgumentException invalid) {
            return true; // An invalid wildcard base cannot establish a registrable domain.
        }
        if (ascii.isEmpty() || ascii.startsWith(".") || ascii.endsWith(".") || ascii.contains("..")) {
            return true;
        }
        if (rules == null) {
            return true; // Missing or unreadable data must never widen certificate acceptance.
        }
        // Exceptions prevail over every other rule, including rules on a descendant.
        for (String suffix = ascii; ; ) {
            if (rules.exceptions.contains(suffix)) {
                return false;
            }
            int dot = suffix.indexOf('.');
            if (dot < 0) {
                break;
            }
            suffix = suffix.substring(dot + 1);
        }
        int dot = ascii.indexOf('.');
        return dot < 0 || rules.exact.contains(ascii)
                || rules.wildcards.contains(ascii.substring(dot + 1));
    }

    private static String canonical(String domain) {
        return IDN.toASCII(domain, IDN.USE_STD3_ASCII_RULES | IDN.ALLOW_UNASSIGNED)
                .toLowerCase(Locale.ROOT);
    }

    /** Loaded only when a wildcard is checked; no DNS or runtime network access. */
    private static final class Holder {
        private static final Rules[] BOTH = load();
        private static final Rules RULES = BOTH[0];
        private static final Rules ALL = BOTH[1];
    }

    private record Rules(Set<String> exact, Set<String> wildcards, Set<String> exceptions) {
    }

    /**
     * Both rule sets in one pass over the list: [0] the ICANN section, [1] it
     * and the private section. Each is null unless its sections were read to
     * their end markers - a list cut short must not look complete.
     */
    private static Rules[] load() {
        Rules[] none = new Rules[2];
        InputStream stream = PublicSuffixes.class.getResourceAsStream("public_suffix_list.dat");
        if (stream == null) {
            return none;
        }
        Set<String> exact = new HashSet<>();
        Set<String> wildcards = new HashSet<>();
        Set<String> exceptions = new HashSet<>();
        Set<String> allExact = new HashSet<>();
        Set<String> allWildcards = new HashSet<>();
        Set<String> allExceptions = new HashSet<>();
        boolean inIcann = false;
        boolean inPrivate = false;
        boolean icannComplete = false;
        boolean privateComplete = false;
        try (stream) {
            byte[] bytes = stream.readNBytes(MAX_LIST_BYTES + 1);
            if (bytes.length > MAX_LIST_BYTES) {
                return none;
            }
            // Only the fixed public resource is decoded. Invalid UTF-8 cannot silently lose rules.
            String data = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
            for (var lines = data.lines().iterator(); lines.hasNext(); ) {
                String rule = lines.next().strip();
                if (rule.equals("// ===BEGIN ICANN DOMAINS===")) {
                    inIcann = true;
                    continue;
                }
                if (rule.equals("// ===END ICANN DOMAINS===")) {
                    icannComplete = inIcann;
                    inIcann = false;
                    continue;
                }
                if (rule.equals("// ===BEGIN PRIVATE DOMAINS===")) {
                    inPrivate = icannComplete;
                    continue;
                }
                if (rule.equals("// ===END PRIVATE DOMAINS===")) {
                    privateComplete = inPrivate;
                    break;
                }
                if (!(inIcann || inPrivate) || rule.isEmpty() || rule.startsWith("//")) {
                    continue;
                }
                // The PSL format permits a comment after whitespace following a rule.
                for (int i = 0; i < rule.length(); i++) {
                    if (Character.isWhitespace(rule.charAt(i))) {
                        rule = rule.substring(0, i);
                        break;
                    }
                }
                Set<String> into;
                String name;
                if (rule.startsWith("!")) {
                    name = canonical(rule.substring(1));
                    into = inIcann ? exceptions : null;
                    allExceptions.add(name);
                } else if (rule.startsWith("*.")) {
                    name = canonical(rule.substring(2));
                    into = inIcann ? wildcards : null;
                    allWildcards.add(name);
                } else {
                    name = canonical(rule);
                    into = inIcann ? exact : null;
                    allExact.add(name);
                }
                if (into != null) {
                    into.add(name);
                }
            }
        } catch (IOException | IllegalArgumentException unreadable) {
            return none;
        }
        if (!icannComplete || exact.isEmpty()) {
            return none;
        }
        Rules icann = new Rules(Set.copyOf(exact), Set.copyOf(wildcards), Set.copyOf(exceptions));
        Rules all = privateComplete
                ? new Rules(Set.copyOf(allExact), Set.copyOf(allWildcards), Set.copyOf(allExceptions))
                : null;
        return new Rules[] {icann, all};
    }
}
