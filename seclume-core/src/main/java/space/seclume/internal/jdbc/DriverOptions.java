package space.seclume.internal.jdbc;

import java.sql.DriverPropertyInfo;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The options of the four drivers, by name - what a tool shows through
 * {@code Driver.getPropertyInfo}, and what a misspelt option is compared with.
 *
 * <p>An option nobody reads is not refused: a URL carries the secret provider's
 * settings too, and a {@code Properties} whatever a pool puts there. But
 * {@code tlsPinn=...} read by nobody is a pin that is not checked, and
 * {@code requireAut=...} a login method that is not refused - so a name close
 * to an option and none itself is said, once, as a warning. The warning names
 * the option that was probably meant and never what was written: an unknown
 * key may hold anything, a secret included.
 *
 * <p>{@code ConfigurationReferenceTest} holds this table to what the drivers
 * read.
 */
public final class DriverOptions {

    /** The databases an option is for. */
    public enum Db { POSTGRESQL, MYSQL, SQLSERVER, ORACLE }

    /** One option: its name, what it does, its values if they are few. */
    private record Option(Set<Db> databases, String description, String... choices) {
    }

    private static final System.Logger LOG = System.getLogger(DriverOptions.class.getName());
    private static final Set<Db> ALL = Set.of(Db.values());
    private static final Set<Db> PG = Set.of(Db.POSTGRESQL);
    private static final Set<Db> MY = Set.of(Db.MYSQL);
    private static final Set<Db> MS = Set.of(Db.SQLSERVER);
    private static final Set<Db> ORA = Set.of(Db.ORACLE);
    private static final Set<Db> TLS_MODE = Set.of(Db.POSTGRESQL, Db.MYSQL, Db.ORACLE);
    private static final Map<String, Option> OPTIONS = new java.util.LinkedHashMap<>();

    static {
        add(ALL, "user", "the database user");
        add(Set.of(Db.POSTGRESQL, Db.MYSQL, Db.SQLSERVER), "applicationName",
                "shown in the server's session list");
        add(ALL, "connectTimeout", "milliseconds to wait for the socket");
        add(ALL, "maxResultRows", "a result with more rows is refused; 0 for no limit");
        add(ALL, "maxResultBytes", "a result with more bytes is refused; 0 for no limit");
        add(TLS_MODE, "tls", "verify-full checks the server's certificate and name; the others "
                + "are weaker", "verify-full", "require", "prefer", "off");
        add(ALL, "tlsStack", "seclume's own TLS or the JDK's");
        add(ALL, "tlsRootCert", "a PEM file of the certificate authorities to trust, or aws-rds");
        add(ALL, "tlsPin", "the server's public key: sha256/ and the Base64 of its hash");
        add(ALL, "secret-tlsRootCert", "the authorities to trust for the secret manager, where "
                + "tlsRootCert is not to hold for it as well: a PEM file, or jvm");
        add(ALL, "secret-tlsPin", "the secret manager's public key, as tlsPin names the server's");
        add(ALL, "targetServerType", "which of several servers to take",
                "any", "primary", "secondary");
        add(ALL, "hostSelection", "the servers in the order written, or the best measured first",
                "ordered", "quality");
        add(ALL, "patroni", "the Patroni REST addresses to ask for the leader");
        add(ALL, "patroniHosts", "the networks Patroni's members may be in");
        add(ALL, "aurora", "learn an Aurora cluster's instances", "true", "false");
        add(ALL, "auroraInstanceHost", "the pattern of an Aurora instance's host name");

        add(PG, "tlsNegotiation", "direct starts with TLS (PostgreSQL 17 and later)",
                "postgres", "direct");
        add(PG, "sslnegotiation", "tlsNegotiation under libpq's name", "postgres", "direct");
        add(PG, "requireAuth", "the login methods the server may ask for");
        add(PG, "require_auth", "requireAuth under libpq's name");
        add(PG, "currentSchema", "the search path to start with, as pgjdbc's");
        add(PG, "options", "startup settings, -c name=value, as pgjdbc's");
        add(PG, "replication", "database for a logical replication connection");
        add(PG, "autosave", "what a failed statement in a transaction takes back",
                "never", "always", "conservative");
        add(PG, "parameterTypes", "whether the server is told the types of numbers, booleans, "
                + "bytes and UUIDs", "java", "unspecified");
        add(PG, "stringtype", "unspecified, as seclume always sends a string parameter");
        add(PG, "statementCacheSize", "prepared statements kept per connection; 0 for none");
        add(PG, "proxyMode", "transaction behind a transaction pooler", "none", "transaction");
        add(Set.of(Db.POSTGRESQL, Db.MYSQL, Db.SQLSERVER), "rewriteBatchedInserts",
                "send a batch of inserts as multi-row inserts", "true", "false");
        add(Set.of(Db.POSTGRESQL, Db.MYSQL), "allowLegacyHashOverUnverifiedTls",
                "answer md5, mysql_native_password, caching_sha2_password or client_ed25519 "
                + "to a server that was not checked",
                "true", "false");

        add(Set.of(Db.MYSQL, Db.SQLSERVER), "allowCleartextOverUnverifiedTls",
                "send the password itself to a server that was not checked", "true", "false");
        add(MY, "allowPublicKeyRetrieval",
                "take the RSA key from a server that was not checked", "true", "false");
        add(MY, "disabledAuthenticationPlugins", "login plugins that are refused");
        add(MY, "loadDataLocal", "allow LOAD DATA LOCAL from a stream", "true", "false");
        add(MY, "useAffectedRows", "an UPDATE counts the rows changed", "true", "false");
        add(MY, "tinyInt1isBit", "TINYINT(1) is a boolean", "true", "false");
        add(MY, "connectionTimeZone", "the zone of a point in time: LOCAL, UTC or a zone id");
        add(MY, "serverTimezone", "connectionTimeZone under its older name");
        add(MY, "zeroDateTimeBehavior", "what a getter makes of 0000-00-00",
                "EXCEPTION", "CONVERT_TO_NULL", "ROUND");
        add(MY, "sessionVariables", "name=value pairs set at the login and after every reset");

        add(MS, "trustServerCertificate", "accept any certificate", "true", "false");
        add(MS, "applicationIntent", "a read-only login, routed to a secondary",
                "ReadOnly", "ReadWrite");
        add(MS, "multiSubnetFailover", "dial every address of the host at once",
                "true", "false");
        add(MS, "tds", "8.0 starts with TLS", "7.4", "8.0");
        add(MS, "columnEncryptionSetting", "decrypt Always Encrypted columns with the "
                + "column master key from the columnMasterKey- provider", "Enabled", "Disabled");
        add(Set.of(Db.SQLSERVER, Db.ORACLE), "authentication",
                "how to log in, where not by password");
        add(MS, "authenticationScheme", "the scheme of integratedSecurity");
        add(MS, "integratedSecurity", "log in as the operating system's user", "true", "false");
        add(MS, "serverSpn", "the server's Kerberos name");
        add(MS, "sendTimeAsDatetime", "send a java.sql.Time as a datetime", "true", "false");
        add(MS, "varcharParameters", "strings as varchar where the column is one", "auto", "off");

        add(ORA, "nativeEncryption", "Oracle Native Network Encryption",
                "off", "accepted", "requested", "required");
        add(ORA, "legacyVerifier", "11g for Oracle 11g's password verifier");
        add(ORA, "sessionUser", "the user each session runs as, opened through the login");
        add(Set.of(Db.POSTGRESQL, Db.MYSQL, Db.SQLSERVER, Db.ORACLE), "commitOutcome",
                "find out what became of a COMMIT whose answer was lost: ask the server "
                + "(PostgreSQL, Oracle), or keep a table of its own",
                "ask", "table", "off");
    }

    private static final Map<String, String> BY_NORMALIZED = new java.util.HashMap<>();
    private static final Set<String> SAID = ConcurrentHashMap.newKeySet();
    /** Keys already found not to be misspelt. */
    private static final Set<String> FINE = ConcurrentHashMap.newKeySet();

    static {
        OPTIONS.keySet().forEach(name -> BY_NORMALIZED.put(normalize(name), name));
    }

    private DriverOptions() {
    }

    private static void add(Set<Db> databases, String name, String description, String... choices) {
        OPTIONS.put(name, new Option(databases, description, choices));
    }

    /** Every option's name. */
    public static Set<String> names() {
        return Set.copyOf(OPTIONS.keySet());
    }

    /** The driver's own list, and every option of its database that is not on it yet. */
    public static DriverPropertyInfo[] complete(Db database, DriverPropertyInfo... own) {
        List<DriverPropertyInfo> all = new ArrayList<>(List.of(own));
        for (Map.Entry<String, Option> entry : OPTIONS.entrySet()) {
            if (!entry.getValue().databases().contains(database)
                    || all.stream().anyMatch(info -> info.name.equals(entry.getKey()))) {
                continue;
            }
            DriverPropertyInfo info = new DriverPropertyInfo(entry.getKey(), null);
            info.description = entry.getValue().description();
            String[] choices = entry.getValue().choices();
            info.choices = choices.length == 0 ? null : choices.clone();
            all.add(info);
        }
        return all.toArray(DriverPropertyInfo[]::new);
    }

    /** Warns, once per option, of keys that are nearly one. */
    public static void warnOfMisspelt(Iterable<String> keys) {
        for (String key : keys) {
            // Parsed several times per connect, with the same few keys each time. Only so
            // many are remembered: a key may come from outside.
            if (FINE.contains(key)) {
                continue;
            }
            String meant = meant(key);
            if (meant == null) {
                remember(FINE, key);
            } else if (SAID.add(meant)) {
                LOG.log(System.Logger.Level.WARNING, "seclume: a connection option is spelt "
                        + "almost like " + meant + " and is not it - it has no effect. "
                        + "CONFIGURATION.md lists the options");
            }
        }
    }

    /** Whether {@code key} is an option of one of the drivers, in either spelling. */
    public static boolean known(String key) {
        return BY_NORMALIZED.containsKey(normalize(key));
    }

    /** Whether this key is known not to be misspelt, and is not looked at again - for the tests. */
    static boolean remembered(String key) {
        return FINE.contains(key);
    }

    /** Keeps a key unless it is long or there are many already. */
    static void remember(Set<String> keys, String key) {
        if (key.length() <= 64 && keys.size() < 256) {
            keys.add(key);
        }
    }

    /**
     * The option a key nearly spells, or null: for one that is an option, for
     * a short one (provider settings are short and near one another), and for
     * one that is nothing like any.
     */
    static String meant(String key) {
        String normalized = normalize(key);
        return normalized.length() < 5 || BY_NORMALIZED.containsKey(normalized) ? null
                : nearest(normalized, BY_NORMALIZED);
    }

    /** The name that {@code written} is, or nearly is: one of the drivers' options or another. */
    public static String nearest(String written, Iterable<String> others) {
        Map<String, String> names = new java.util.LinkedHashMap<>(BY_NORMALIZED);
        for (String other : others) {
            names.putIfAbsent(normalize(other), other);
        }
        String normalized = normalize(written);
        String itself = names.get(normalized);
        return itself != null ? itself : nearest(normalized, names);
    }

    private static String nearest(String normalized, Map<String, String> names) {
        if (normalized.length() > 64) {
            return null;
        }
        String found = null;
        int best = Integer.MAX_VALUE;
        for (Map.Entry<String, String> option : names.entrySet()) {
            if (option.getKey().length() < 5) {
                continue;
            }
            int distance = distance(normalized, option.getKey());
            if (distance <= (option.getKey().length() < 8 ? 1 : 2) && distance < best) {
                best = distance;
                found = option.getValue();
            }
        }
        return found;
    }

    /** Insertions, deletions, replacements and swapped neighbours between two names. */
    private static int distance(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 2) {
            return 3;
        }
        int[][] d = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) {
            for (int j = 0; j <= b.length(); j++) {
                if (i == 0 || j == 0) {
                    d[i][j] = i + j;
                    continue;
                }
                int change = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                d[i][j] = Math.min(Math.min(d[i - 1][j], d[i][j - 1]) + 1, d[i - 1][j - 1] + change);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2)
                        && a.charAt(i - 2) == b.charAt(j - 1)) {
                    d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
                }
            }
        }
        return d[a.length()][b.length()];
    }

    private static String normalize(String key) {
        return key.replace("-", "").toLowerCase(Locale.ROOT);
    }
}
