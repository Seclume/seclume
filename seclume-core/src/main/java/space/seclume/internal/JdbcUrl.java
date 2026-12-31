package space.seclume.internal;

import space.seclume.internal.jdbc.HostList;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * The common shape of the seclume JDBC URLs.
 *
 * <p>{@code jdbc:seclume:<database>://host:port/name?key=value&...}
 *
 * <p>Every driver brings its own prefix and interprets the options itself;
 * taking the URL apart is the same for all of them and therefore lives here.
 * That way {@code provider=file} means the same in every URL of this library -
 * and a {@code password=} is refused the same way everywhere, because the same
 * {@code SecretProviders} sits behind all of them.
 */
public final class JdbcUrl {

    /** What a URL says, before any driver interprets it. */
    public record Parsed(String host, int port, String database, Map<String, String> options,
                         HostList hosts) {

        /** One server, as every URL without a comma in it names. */
        public Parsed(String host, int port, String database, Map<String, String> options) {
            this(host, port, database, options, HostList.of(host, port));
        }

        /** Bind all login targets from the parsed URL, overwriting any supplied routing hints. */
        public void bindSecretTarget(Map<String, String> settings) {
            settings.putIfAbsent("host", host);
            settings.putIfAbsent("port", String.valueOf(port));
            settings.put(space.seclume.secret.SecretProviders.CONNECTION_HOST, host);
            settings.put(space.seclume.secret.SecretProviders.CONNECTION_PORT, String.valueOf(port));
            boolean same = hosts.hosts().stream().allMatch(target ->
                    host.equalsIgnoreCase(target.host()) && port == target.port());
            if (hosts.topology() instanceof space.seclume.internal.jdbc.AuroraTopology aurora) {
                same &= aurora.matchesCluster(host, port);
            }
            settings.put(space.seclume.secret.SecretProviders.OTHER_TARGETS,
                    Boolean.toString(!same || !option("patroniHosts", "").isBlank()));
        }

        /** A value, even when the URL spelled it with a hyphen. */
        public String option(String key) {
            return value(options, key);
        }

        public String option(String key, String fallback) {
            String value = option(key);
            return value == null ? fallback : value;
        }

        /** A size, which may well be larger than an int - bytes usually are. */
        public long size(String key, long fallback) {
            String value = option(key);
            if (value == null) {
                return fallback;
            }
            try {
                return Long.parseLong(value.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(key + " must be a number: " + value);
            }
        }

        public int number(String key, int fallback) {
            String value = option(key);
            if (value == null) {
                return fallback;
            }
            try {
                return Integer.parseInt(value.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(key + " must be a number: " + value);
            }
        }

        public boolean flag(String key, boolean fallback) {
            String value = option(key);
            return value == null ? fallback : Boolean.parseBoolean(value.trim());
        }
    }

    private JdbcUrl() {
    }

    /** An option's value, in whatever case and with whatever hyphens it was spelt. */
    private static String value(Map<String, String> options, String key) {
        String direct = options.get(key);
        if (direct != null) {
            return direct;
        }
        for (Map.Entry<String, String> entry : options.entrySet()) {
            if (entry.getKey().replace("-", "").equalsIgnoreCase(key.replace("-", ""))) {
                return entry.getValue();
            }
        }
        return null;
    }

    /**
     * Takes URL and {@link Properties} apart.
     *
     * <p>Values from the {@code Properties} win over the URL: that way a
     * connection pool can take the URL from configuration and override
     * individual points deliberately.
     *
     * @param prefix       the driver prefix, for example {@code jdbc:seclume:mysql:}
     * @param defaultPort  the port to use when the URL names none
     * @throws IllegalArgumentException if the URL does not belong to this
     *         driver or names no database
     */
    public static Parsed parse(String url, Properties properties, String prefix, int defaultPort) {
        if (url == null || !url.startsWith(prefix)) {
            throw new IllegalArgumentException(
                    "not a seclume URL for this driver: " + redact(url) + " - expected "
                    + prefix + "//host:port/database");
        }
        String rest = url.substring(prefix.length());
        if (!rest.startsWith("//")) {
            throw new IllegalArgumentException(
                    "malformed seclume URL - expected " + prefix + "//host:port/database");
        }
        rest = rest.substring(2);

        Map<String, String> options = new LinkedHashMap<>();
        int question = rest.indexOf('?');
        if (question >= 0) {
            parseQuery(rest.substring(question + 1), options);
            rest = rest.substring(0, question);
        }
        if (properties != null) {
            beside(options, properties);
        }

        space.seclume.internal.jdbc.DriverOptions.warnOfMisspelt(options.keySet());

        // jdbc:sqlserver://host:1433;databaseName=db;password=... is how another driver's URL
        // looks. Taken apart as ours, the password was part of a port or of the database.
        int semicolon = rest.indexOf(';');
        if (semicolon != -1 && rest.indexOf('=', semicolon) != -1) {
            throw new IllegalArgumentException("a seclume URL has its options behind a ?, with & "
                    + "between them, and not behind a ;: " + redact(url));
        }
        String hostPort = rest;
        String database = "";
        int slash = rest.indexOf('/');
        if (slash >= 0) {
            hostPort = rest.substring(0, slash);
            database = rest.substring(slash + 1);
        }
        // //user:password@host is how most vendors' URLs carry a login. Taken
        // as a host it became "user:password", the password a port: refused
        // with the password in the message ("app:hunter2 has no usable port"),
        // or, with a port after the host, a server named "app:hunter2@db" in
        // every connect failure. A seclume URL names its user in user= and its
        // password nowhere, so whatever stands before an @ is refused - and
        // the message shows the URL with it masked.
        if (hostPort.indexOf('@') >= 0) {
            throw new IllegalArgumentException("a seclume URL has nothing before its host - "
                    + "no user@ and no user:password@: " + redact(url) + ". The user goes in "
                    + "user=, the password in a secret provider (provider=file&path=...).");
        }
        // Several servers, separated by commas, are allowed here: that is how
        // failover is configured, and the same spelling other drivers use.
        HostList written = HostList.parse(
                hostPort.isEmpty() ? "127.0.0.1" : hostPort, defaultPort);
        // Patroni names the members; only the URL's own hosts may be one. An
        // answer over plain HTTP, or from a host taken over, would otherwise
        // send the login to any server it names.
        java.util.List<String> urlHosts = new java.util.ArrayList<>();
        for (HostList.Host host : written.hosts()) {
            urlHosts.add(host.host());
        }
        HostList hosts = written
                // targetServerType=primary|secondary|any, the name pgjdbc
                // uses. It belongs on the list rather than on the connection:
                // it says which of these servers to take, and with one server
                // it changes nothing and costs nothing.
                .looking(space.seclume.internal.jdbc.TargetServer.of(
                        value(options, "targetServerType")))
                // hostSelection=ordered|quality: the list as written, or the
                // best measured server first - see HostQuality.
                .selecting(space.seclume.internal.jdbc.HostSelection.of(
                        value(options, "hostSelection")))
                // patroni=http://db1:8008,...: the cluster says where its leader
                // is now - see PatroniTopology.
                .discovering(space.seclume.internal.jdbc.PatroniTopology.of(
                        value(options, "patroni"), urlHosts, value(options, "patroniHosts")));
        // aurora=true: the instances an Aurora cluster reported, remembered
        // for the next connect - see AuroraTopology.
        space.seclume.internal.jdbc.AuroraTopology aurora =
                space.seclume.internal.jdbc.AuroraTopology.of(value(options, "aurora"),
                        value(options, "auroraInstanceHost"), hosts.hosts());
        if (aurora != null) {
            hosts = hosts.discovering(aurora);
        }
        if (database.isEmpty()) {
            database = options.getOrDefault("database", "");
        }
        identityPlain("the database", database);
        for (Map.Entry<String, String> option : options.entrySet()) {
            if (IDENTITY.contains(normalize(option.getKey()))) {
                identityPlain("the option " + option.getKey(), option.getValue());
            }
        }
        return new Parsed(hosts.first().host(), hosts.first().port(), database, options, hosts);
    }

    /**
     * The options every driver writes into its login as text - each protocol
     * frames them its own way (a NUL, a length, a key=value list), and a
     * control character in one has ended a field or started another in all
     * four before. Refused here, once, before any socket is opened.
     */
    private static final java.util.Set<String> IDENTITY = java.util.Set.of("user", "username",
            "database", "databasename", "applicationname", "programname", "servicename");

    private static void identityPlain(String what, String value) {
        if (value == null) {
            return;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                throw new IllegalArgumentException(what + " holds a control character (at "
                        + i + ") - refused, it would end its field in the login");
            }
        }
    }

    /**
     * The properties over the URL's options, whichever way each spells a name. Put beside a
     * {@code tls=prefer} of the URL, a {@code TLS=verify-full} of the properties was an option of
     * its own, and the URL's was found first. Two spellings of one name among the properties are
     * refused, as in the URL: which one counts would be a guess.
     */
    private static void beside(Map<String, String> options, Properties properties) {
        Map<String, String> spelt = new java.util.HashMap<>();
        for (String name : properties.stringPropertyNames()) {
            String same = spelt.put(normalize(name), name);
            if (same != null && !properties.getProperty(same).equals(properties.getProperty(name))) {
                throw new IllegalArgumentException("the properties give " + name + " and " + same
                        + ", which are one option - give it once");
            }
        }
        options.keySet().removeIf(name -> spelt.containsKey(normalize(name)));
        spelt.values().forEach(name -> options.put(name, properties.getProperty(name)));
    }

    /**
     * The query's options. A key given twice is refused: the last one used to
     * win, so {@code ...?tls=verify-full&...&tls=off} was off, and anything
     * that appended an option to an application's URL - a migration, a
     * template, a value someone else chose - could turn a protection off.
     * Keys compare as {@link #normalize} has them: {@code tls-Pin} is
     * {@code tlspin}.
     */
    private static void parseQuery(String query, Map<String, String> into) {
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int equals = pair.indexOf('=');
            String key = decode(equals < 0 ? pair : pair.substring(0, equals));
            String value = equals < 0 ? "" : pair.substring(equals + 1);
            if (!seen.add(normalize(key))) {
                throw new IllegalArgumentException("the URL gives " + key + " twice - which one "
                        + "counts would be a guess; give it once");
            }
            into.put(key, decode(value));
        }
    }

    private static String decode(String text) {
        return URLDecoder.decode(text, StandardCharsets.UTF_8);
    }

    /**
     * What {@code properties} say of an option, however its name is spelt: {@code tls-pin} is
     * {@code tlsPin}, as in {@link #parse}. For who reads one option before a URL is parsed.
     *
     * @return null where it is not there at all, and an empty text where it is there and empty
     */
    public static String given(Properties properties, String name) {
        if (properties == null) {
            return null;
        }
        String wanted = normalize(name);
        for (String key : properties.stringPropertyNames()) {
            if (normalize(key.trim()).equals(wanted)) {
                return properties.getProperty(key).trim();
            }
        }
        return null;
    }

    /** One option of either, the properties first; null where it is empty as well. */
    public static String option(String url, Properties properties, String name) {
        String value = given(properties, name);
        if (value == null || value.isEmpty()) {
            value = written(url, name);
        }
        return value == null || value.isEmpty() ? null : value;
    }

    /**
     * The same from the URL's query: the value as it is written, not decoded, and an empty text
     * for a name with no {@code =} behind it.
     */
    public static String written(String url, String name) {
        int query = url == null ? -1 : url.indexOf('?');
        if (query < 0) {
            return null;
        }
        String wanted = normalize(name);
        for (String pair : url.substring(query + 1).split("[&;]")) {
            String[] parts = pair.split("=", 2);
            if (normalize(plain(parts[0])).equals(wanted)) {
                return parts.length < 2 ? "" : parts[1].trim();
            }
        }
        return null;
    }

    /** A name without its %-escapes; as it stands where they are broken - it is not ours then. */
    private static String plain(String name) {
        try {
            return decode(name).trim();
        } catch (IllegalArgumentException broken) {
            return name.trim();
        }
    }

    /** Lower case without locale surprises - for comparing keys. */
    public static String normalize(String key) {
        return key.replace("-", "").toLowerCase(Locale.ROOT);
    }

    /**
     * A URL fit to put in a message, with the values of its options removed.
     *
     * <p><b>The case this is for is a URL that is not ours.</b> A seclume URL
     * carries a provider and a path and no credential - that is the whole
     * design. But the message that names a wrong URL is precisely the message
     * that gets a <i>vendor's</i> URL, and those carry passwords in four
     * spellings: {@code ?user=app&amp;password=hunter2} (PostgreSQL, MySQL),
     * {@code ;user=sa;password=hunter2} (SQL Server, a value with a {@code ;}
     * in braces), {@code //app:hunter2@db} (MySQL, MariaDB, MongoDB) and
     * {@code thin:scott/tiger@db} (Oracle), and MySQL's key-value hosts
     * {@code (host=db,password=hunter2)}. Echoing one back puts the password
     * in the application's log, at the moment somebody is already confused
     * and reading logs.
     *
     * <p>So the shape is kept - scheme, host, port, database, and which
     * options were given - and every value after an {@code =} becomes
     * {@code ?}, as does the password of a {@code user:password@} or a
     * {@code user/password@}. That is enough to see what is wrong with a URL,
     * which is the only reason to print one.
     *
     * <p>Not a parser: this runs on strings that are malformed by definition,
     * so it does textual things that hold for any input - and where a
     * character can be the password's or the URL's, takes it for the
     * password's: too much hidden is a line less clear, too little a password
     * in a log.
     */
    public static String redact(String url) {
        if (url == null) {
            return "null";
        }
        // What is hidden is marked first and replaced after: the login's
        // password and the values of options overlap where a value has an @
        // in it or a password an =, and either may then only be cut out
        // whole. Each run of hidden characters becomes one ?.
        boolean[] hidden = new boolean[url.length()];
        hideLoginPassword(url, hidden);
        hideValues(url, hidden);
        hideAmbiguousPasswordTail(url, hidden);
        StringBuilder out = new StringBuilder(url.length());
        for (int i = 0; i < url.length(); i++) {
            if (!hidden[i]) {
                out.append(url.charAt(i));
            } else if (i == 0 || !hidden[i - 1]) {
                out.append('?');
            }
        }
        return out.toString();
    }

    /**
     * {@code //app:hunter2@db} and Oracle's {@code thin:scott/tiger@db}: the
     * password between the {@code :} or {@code /} and the {@code @}. For the
     * first, the last {@code @} ahead of the options ends the login; for Oracle too, where the
     * first {@code @} outside quotes stands before any {@code //}, as its
     * password may be quoted and have one.
     */
    private static void hideLoginPassword(String url, boolean[] hidden) {
        // A // in quotes may be an Oracle password's - "a//b" - or the start of
        // a quoted authority. Taken for the authority only, the Oracle rule never
        // applied and the whole password was shown; so both readings are made,
        // and whatever either hides is hidden.
        int anywhere = url.indexOf("//");
        int outside = firstOutsideQuotes(url, "//");
        hideOracleLogin(url, hidden, outside);
        hideAuthorityLogin(url, hidden, anywhere);
        if (outside != anywhere) {
            hideAuthorityLogin(url, hidden, outside);
        }
    }

    private static void hideOracleLogin(String url, boolean[] hidden, int authority) {
        int oracleAt = firstOutsideQuotes(url, '@');
        if (oracleAt >= 0 && (authority < 0 || oracleAt < authority)) {
            int slash = url.indexOf('/');
            if (slash >= 0 && slash < oracleAt) {
                // To the last one ahead of the options, as below: a password with an @ belongs in
                // quotes, and one that is in none was shown from its @ on.
                int equals = url.indexOf('=', oracleAt);
                int last = url.lastIndexOf('@', equals == -1 ? url.length() : equals);
                java.util.Arrays.fill(hidden, slash + 1, last, true);
            }
            // No user/password before that @: Oracle's EZConnect "thin:@//"
            // with a user:password@ typed into its authority - the authority's
            // rule applies to it as to any other URL (JdbcUrlRedactEdgeTest).
        }
    }

    private static void hideAuthorityLogin(String url, boolean[] hidden, int authority) {
        int[] password = authority < 0 ? null : loginPassword(url, authority);
        if (password != null) {
            java.util.Arrays.fill(hidden, password[0], password[1], true);
        }
    }

    /**
     * Where the password of a {@code user:password@} behind the {@code //} at {@code authority}
     * begins and ends, or null. RFC 3986 ends the authority at the first {@code / ? #}, and a
     * password with one of them in it is to be %-encoded; written as it is - {@code
     * //app:a/b@db} - the rule found no login at all, and all of it was shown. So the login
     * ends at the last {@code @} before the options, which begin at a {@code ?} that no
     * {@code @} follows ahead of an {@code =}. Where what stands ahead of the first {@code ?}
     * is no server - {@code //app:a?b=c@db}, and {@code a} is no port - it is a password still,
     * and all of it up to the last {@code @} is hidden: too much rather than too little.
     */
    public static int[] loginPassword(String url, int authority) {
        int options = url.indexOf('?', authority + 2);
        if (options != -1 && !AHEAD_OF_OPTIONS.matcher(url.substring(authority + 2, options))
                .matches()) {
            options = -1;
        }
        while (options != -1) {
            int at = url.indexOf('@', options);
            int equals = url.indexOf('=', options);
            if (at == -1 || equals != -1 && equals < at) { // mutation-equivalent: (<= for <) two characters are not in one place
                break;
            }
            options = url.indexOf('?', options + 1);
        }
        int at = url.lastIndexOf('@', options == -1 ? url.length() : options);
        int colon = url.indexOf(':', authority + 2);
        return colon != -1 && colon < at ? new int[] {colon + 1, at} : null; // mutation-equivalent: (<= for <) two characters are not in one place
    }

    /**
     * What may stand ahead of the options: no colon at all, a login that is over, an address in
     * brackets, or a port behind the last colon. Anything else is the beginning of a password.
     */
    private static final java.util.regex.Pattern AHEAD_OF_OPTIONS = java.util.regex.Pattern
            .compile("(?s)[^:]*|.*@.*|\\[.*|.*:\\d+(?:[/;,\\\\][^:]*)?");

    private static int firstOutsideQuotes(String text, String wanted) {
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && text.startsWith(wanted, i)) {
                return i;
            }
        }
        return -1;
    }

    private static int firstOutsideQuotes(String text, char wanted) {
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (c == wanted && !quoted) {
                return i;
            }
        }
        return -1;
    }

    /**
     * The value of every {@code key=value}. Before the query - SQL Server's
     * {@code ;password=}, MySQL's {@code (password=)}, an Oracle descriptor's
     * {@code (HOST=)} - a value ends at {@code ; , ( )} or, in braces, at the
     * brace that closes them ({@code }}} being a brace inside), and a
     * {@code ?} in it is part of it: SQL Server's values may have one. The
     * query starts at the first {@code ?} outside a value and outside quotes;
     * there a value ends at {@code &}. An {@code =} in the login's password
     * starts a value too: with SQL Server's {@code ;password=a@b?c} the
     * login rule takes {@code a@b} for a login, and only the value hides it
     * all.
     */
    private static void hideValues(String url, boolean[] hidden) {
        boolean[] loginHidden = hidden.clone();
        int i = 0;
        boolean quoted = false;
        // Which syntax a value is in: inside ( ) - MySQL's key-value hosts, an
        // Oracle descriptor - values end at , and ); outside, where ; separates
        // the settings - SQL Server's, jTDS's, DB2's - only a ; ends one, and
        // a , ( ) " in it is the value's. One set for both cut a SQL Server
        // password at its ( or , and a MySQL one at its ;, the rest shown.
        int depth = 0;
        while (i < url.length()) {
            char c = url.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && c == '(') {
                depth++;
            } else if (!quoted && c == ')' && depth > 0) {
                depth--;
            }
            // A ? in the login's password is the password's, not the query's.
            if (quoted || (c != '=' && c != '?') || (c == '?' && loginHidden[i])) {
                i++;
                continue;
            }
            if (c == '?') {
                break;
            }
            int end = i + 1;
            if (end < url.length() && url.charAt(end) == '(') {
                // address=(host=...)(...), DESCRIPTION=(ADDRESS=...): what follows
                // is structure, whose own values are hidden as such.
                i = end;
                continue;
            }
            if (end < url.length() && url.charAt(end) == '{') {
                end++;
                while (end < url.length()) {
                    if (url.charAt(end) == '}') {
                        if (end + 1 < url.length() && url.charAt(end + 1) == '}') {
                            end += 2;
                            continue;
                        }
                        end++;
                        break;
                    }
                    end++;
                }
            } else {
                String ends = depth > 0 ? ",)" : ";";
                while (end < url.length() && ends.indexOf(url.charAt(end)) < 0) {
                    end++;
                }
            }
            java.util.Arrays.fill(hidden, i + 1, end, true);
            i = end;
        }
        // The query's values are hidden from its first ? on even where a
        // value before it ran over that ? - a password ending in = before an
        // @ makes one do that, and it ended at a ; in the query, not at the end.
        boolean inQuotes = false;
        for (int q = 0; q < url.length(); q++) {
            char c = url.charAt(q);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == '?' && !inQuotes && !loginHidden[q]) {
                hideQueryValues(url, q + 1, hidden);
                return;
            }
        }
    }

    /**
     * A bare flag following a password looks exactly like its unescaped tail.
     * Keep a following name=value option or the end of a host descriptor.
     * Where that structure is missing, stop showing the URL at the password.
     */
    private static void hideAmbiguousPasswordTail(String url, boolean[] hidden) {
        int n = url.length();
        for (int i = 0; i < n; i++) {
            if (url.charAt(i) != '=' || hidden[i]) {
                continue;
            }
            if (!url.regionMatches(true, i - 8, "password", 0, 8)
                    && !url.regionMatches(true, i - 6, "passwd", 0, 6)
                    && !url.regionMatches(true, i - 4, "pass", 0, 4)
                    && !url.regionMatches(true, i - 3, "pwd", 0, 3)) {
                continue;
            }
            int end = i + 1;
            while (end < n && hidden[end]) {
                end++;
            }
            if (end == n) {
                return;
            }
            if (url.charAt(end) == ')') {
                if (end + 1 == n || "()/,?".indexOf(url.charAt(end + 1)) >= 0) {
                    continue;
                }
            } else if ("&;,".indexOf(url.charAt(end)) >= 0) {
                int next = end + 1;
                while (next < n && "&;,()=".indexOf(url.charAt(next)) < 0) {
                    next++;
                }
                if (next > end + 1 && next < n && url.charAt(next) == '=') {
                    continue;
                }
            } else {
                continue;
            }
            java.util.Arrays.fill(hidden, end, n, true);
            return;
        }
    }

    private static void hideQueryValues(String url, int from, boolean[] hidden) {
        boolean inValue = false;
        for (int i = from; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c == '&') {
                inValue = false;
            } else if (inValue) {
                hidden[i] = true;
            } else if (c == '=') {
                inValue = true;
            }
        }
    }

}
