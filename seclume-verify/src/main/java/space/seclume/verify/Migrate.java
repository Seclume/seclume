package space.seclume.verify;

import java.io.IOException;
import java.io.PrintStream;
import java.io.Reader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Translates an existing configuration - pgjdbc, MySQL Connector/J, MariaDB,
 * mssql-jdbc, Oracle thin, HikariCP, Spring's {@code spring.datasource.*} -
 * into seclume's, and says out loud which of its settings were unsafe.
 *
 * <pre>
 *   java -jar seclume-verify.jar --migrate application.properties
 *   java -jar seclume-verify.jar --migrate "jdbc:postgresql://db/app?sslmode=require"
 * </pre>
 *
 * <p>The lowest entry barrier there is: nobody has to learn the option names
 * of a new driver to try it, and the settings that were quietly wrong -
 * {@code trustServerCertificate=true}, {@code sslmode=prefer}, a password in
 * the file - are named on the way, which is worth knowing whether or not
 * seclume is ever used.
 *
 * <p>The properties reader materializes strings. Password properties are
 * discarded before translation and replaced by a secret provider reference.
 *
 * <p>Exit code: 0 translated and nothing unsafe found, 1 translated with
 * unsafe settings found, 2 called wrongly or nothing to translate.
 */
public final class Migrate {

    /** How much a finding matters. */
    public enum Level {
        /** A setting that weakens the connection's security. */
        UNSAFE,
        /** Translated, but it now means something slightly different. */
        CHANGED,
        /** No seclume equivalent - left out, with the reason. */
        NOT_TRANSLATED
    }

    /** One remark about the configuration. */
    public record Finding(Level level, String text) {
    }

    /** The translated properties, and what was found on the way. */
    public record Result(List<String> properties, List<Finding> findings) {

        /** Whether anything unsafe was found. */
        public boolean unsafe() {
            return findings.stream().anyMatch(finding -> finding.level() == Level.UNSAFE);
        }

        /** As printed: the properties, then the findings. */
        public String render() {
            StringBuilder out = new StringBuilder(); // seclume-allow: configuration text, the password never reaches it
            out.append("# seclume - translated").append(System.lineSeparator());
            for (String line : properties) {
                out.append(line).append(System.lineSeparator());
            }
            if (!findings.isEmpty()) {
                out.append(System.lineSeparator()).append("# findings").append(System.lineSeparator());
                for (Finding finding : findings) {
                    out.append("# ").append(String.format(Locale.ROOT, "%-15s", finding.level()))
                            .append(finding.text()).append(System.lineSeparator());
                }
            }
            return out.toString();
        }
    }

    private static final String DROPPED = "\u0000password";

    private Migrate() {
    }

    /** The command line: a properties file or a bare URL. */
    static int run(String argument, PrintStream out, PrintStream err) {
        Result result;
        try {
            if (argument.startsWith("jdbc:")) {
                result = translateUrl(argument);
            } else {
                Path file = Path.of(argument);
                if (!Files.isRegularFile(file)) {
                    err.println("no such file: " + argument);
                    return 2;
                }
                String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                if (name.endsWith(".yml") || name.endsWith(".yaml")) {
                    err.println("YAML is not read - pass the JDBC URL itself, or the same "
                            + "settings as a .properties file");
                    return 2;
                }
                result = translate(load(file));
            }
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            return 2;
        }
        if (result.properties().isEmpty()) {
            err.println("found no data source to translate - no spring.datasource.url and no "
                    + "property holding a jdbc: URL");
            return 2;
        }
        out.print(result.render());
        return result.unsafe() ? 1 : 0;
    }

    /** A properties file, with every password value dropped as it is read. */
    static Map<String, String> load(Path file) {
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) { // seclume-allow: the application's configuration file; password values are dropped as it is read
            properties.load(reader);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read " + file + ": " + e.getMessage());
        }
        Map<String, String> config = new LinkedHashMap<>();
        for (String key : properties.stringPropertyNames()) {
            config.put(key, isPasswordKey(key) ? DROPPED : properties.getProperty(key));
        }
        properties.clear();
        return config;
    }

    /** One URL, as the data source {@code main}. */
    public static Result translateUrl(String url) {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("spring.datasource.url", url);
        return translate(config);
    }

    /**
     * A whole configuration: every data source in it, Spring's own under
     * {@code main} and any other property holding a JDBC URL under a name taken
     * from its key.
     */
    public static Result translate(Map<String, String> config) {
        config = normalize(config);
        List<String> lines = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();
        var sources = new java.util.HashSet<String>();
        for (Map.Entry<String, String> entry : config.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (key.startsWith("hikari.") || key.contains(".hikari.") || DROPPED.equals(value)
                    || value == null || !value.trim().startsWith("jdbc:")) {
                continue;
            }
            String prefix = prefixOf(key);
            String name = key.startsWith("spring.datasource.") ? "main" : nameOf(prefix);
            if (!sources.add(name)) {
                throw new IllegalArgumentException("multiple URLs for the same target data source"
                        + " - translate each source separately");
            }
            translateSource(name, value.trim(), prefix, config, lines, findings);
        }
        for (Map.Entry<String, String> entry : config.entrySet()) {
            if (DROPPED.equals(entry.getValue()) && !entry.getKey().contains("datasource")) {
                findings.add(new Finding(Level.UNSAFE, entry.getKey() + " holds a password in "
                        + "plain text - it is a String on the heap for the life of the "
                        + "application; seclume's starter names such properties at start "
                        + "(seclume.secret-guard)"));
            }
        }
        return new Result(lines, findings);
    }

    /**
     * HikariConfig uses jdbcUrl and dataSource.* alongside the pool settings.
     * Spring puts the same settings below hikari.* and can bind the URL there
     * too. Keep each named Spring source within its own prefix.
     */
    private static Map<String, String> normalize(Map<String, String> input) {
        boolean standalone = input.containsKey("jdbcUrl") || input.containsKey("jdbc-url");
        Map<String, String> result = new LinkedHashMap<>();
        for (var entry : input.entrySet()) {
            String key = entry.getKey();
            String value = isPasswordKey(key) ? DROPPED : entry.getValue();
            if (standalone && (!key.contains(".") || key.startsWith("dataSource."))) {
                if (key.startsWith("dataSource.")) {
                    key = "data-source-properties." + key.substring("dataSource.".length());
                }
                key = "hikari." + key;
            }
            int at = key.lastIndexOf(".hikari.") + 1;
            if (key.startsWith("hikari.", at)) {
                String prefix = key.substring(0, at);
                String setting = key.substring(at + "hikari.".length());
                if (setting.equals("jdbcUrl") || setting.equals("jdbc-url") || setting.equals("url")) {
                    key = prefix + "url";
                } else if (setting.equals("username") || setting.equals("password")) {
                    key = prefix + setting;
                } else if (setting.startsWith("dataSourceProperties.")) {
                    key = prefix + "hikari.data-source-properties."
                            + setting.substring("dataSourceProperties.".length());
                }
            }
            if (result.containsKey(key) && !java.util.Objects.equals(result.get(key), value)) {
                throw new IllegalArgumentException("conflicting Hikari and data source settings"
                        + " - keep one value for each property");
            }
            result.put(key, value);
        }
        return result;
    }

    // ---- one data source -------------------------------------------------

    private static void translateSource(String name, String url, String prefix,
                                        Map<String, String> config, List<String> lines,
                                        List<Finding> findings) {
        String target = "seclume.datasources." + name + ".";
        Parsed parsed = parse(url, findings);
        if (parsed == null) {
            return;
        }
        // Properties beside the URL - Hikari's data-source-properties, and
        // the user - count as if they were in it.
        for (Map.Entry<String, String> entry : config.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(prefix + "hikari.data-source-properties.")) {
                String option = key.substring((prefix + "hikari.data-source-properties.").length());
                String previous = parsed.options.putIfAbsent(option, entry.getValue());
                if (previous != null && !previous.equals(entry.getValue())) {
                    findings.add(new Finding(Level.CHANGED, name
                            + ": conflicting driver property, the URL value takes precedence"));
                }
            }
        }
        String user = firstOf(config, prefix + "username", prefix + "user");
        String driverUser = parsed.options.remove("user");
        if (user == null) {
            user = driverUser;
        } else if (driverUser != null && !driverUser.equals(user)) {
            throw new IllegalArgumentException("conflicting database users - choose one before migration");
        }
        boolean passwordSeen = parsed.passwordInUrl
                || DROPPED.equals(parsed.options.get("password"))
                || DROPPED.equals(config.get(prefix + "password"));
        parsed.options.remove("password");

        Map<String, String> seclume = new LinkedHashMap<>();
        switch (parsed.kind) {
            case "postgresql" -> postgres(parsed.options, seclume, findings);
            case "mysql" -> mysql(parsed.options, seclume, findings);
            case "sqlserver" -> sqlServer(parsed.options, seclume, findings);
            default -> oracle(parsed, seclume, findings);
        }
        if (parsed.hosts.contains(".rds.amazonaws.com") && !seclume.containsKey("tlsRootCert")
                && !"off".equals(seclume.get("tls"))) {
            seclume.put("tlsRootCert", "aws-rds");
            findings.add(new Finding(Level.CHANGED, name + ": an RDS host - tlsRootCert=aws-rds "
                    + "uses the RDS CA bundle that ships with seclume, so verify-full needs no "
                    + "trust store change"));
        }
        for (String left : parsed.options.keySet()) {
            findings.add(new Finding(Level.NOT_TRANSLATED, name + ": " + left
                    + " - no seclume equivalent, left out"));
        }

        StringBuilder out = new StringBuilder(parsed.tnsAlias != null // seclume-allow: a URL without its password
                ? "jdbc:seclume:oracle:tns:" + plain(parsed.tnsAlias, "TNS alias")
                : "jdbc:seclume:" + parsed.kind + "://" + plain(parsed.hosts, "host")
                        + "/" + encoded(parsed.database));
        char separator = '?';
        for (Map.Entry<String, String> option : seclume.entrySet()) {
            // Encoded, not copied: a value decoded from the source URL - an
            // application name with "&tls=off" in it, or a line break - must
            // stay one value of one option on one line.
            out.append(separator).append(encoded(option.getKey())).append('=')
                    .append(encoded(option.getValue()));
            separator = '&';
        }
        readsBack(out.toString(), parsed, seclume);
        lines.add(target + "url=" + out);
        if (user != null) {
            lines.add(target + "username=" + plain(user, "user name"));
        }
        lines.add(target + "secret-uri=file:/run/secrets/" + name + "-db-password");
        findings.add(new Finding(passwordSeen ? Level.UNSAFE : Level.CHANGED, name + ": "
                + (passwordSeen ? "the password stood in the configuration - "
                : "the password comes from a secret provider now - ")
                + "put it into /run/secrets/" + name + "-db-password, or pick another "
                + "provider (vault, the cloud vaults, dpapi ... - see PROVIDERS.md)"));
        pool(prefix, target, config, lines, findings, name);
    }

    private static void postgres(Map<String, String> in, Map<String, String> out,
                                 List<Finding> findings) {
        String sslmode = lower(in.remove("sslmode"));
        String ssl = lower(in.remove("ssl"));
        String factory = in.remove("sslfactory");
        if (in.remove("sslhostnameverifier") != null) {
            findings.add(new Finding(Level.UNSAFE, "custom sslhostnameverifier - cannot verify "
                    + "its host checks, dropped. Check the server name with tls=verify-full"));
        }
        if (factory != null && !factory.contains("NonValidatingFactory")) {
            findings.add(new Finding(Level.NOT_TRANSLATED, "sslfactory - review the original "
                    + "trust policy and configure tlsRootCert or tlsPin explicitly"));
        }
        if (factory != null && factory.contains("NonValidatingFactory")) {
            out.put("tls", "require");
            findings.add(new Finding(Level.UNSAFE, "sslfactory=NonValidatingFactory accepts any "
                    + "certificate - translated to tls=require, which says so; tlsRootCert or "
                    + "tlsPin keep the check without a trust store change"));
        } else if (sslmode != null) {
            tlsMode(sslmode, out, findings, "sslmode");
        } else if ("true".equals(ssl)) {
            // pgjdbc: ssl=true without sslmode means verify-full.
            out.put("tls", "verify-full");
        } else {
            out.put("tls", "prefer");
            findings.add(new Finding(Level.UNSAFE, "no sslmode: pgjdbc prefers TLS without "
                    + "checking the certificate, and so does this translation (tls=prefer) - "
                    + "tls=verify-full is the setting that authenticates the server"));
        }
        move(in, "sslrootcert", out, "tlsRootCert");
        move(in, "sslnegotiation", out, "tlsNegotiation");
        move(in, "ApplicationName", out, "applicationName");
        seconds(in, "connectTimeout", out, 1000, findings);
        target(in, out, findings);
        clientCertificate(in, "sslcert", "sslkey", out, findings);
        if (in.remove("sslpassword") != null) {
            findings.add(new Finding(Level.UNSAFE, "sslpassword - the client key's password stood "
                    + "in the configuration, a String for the life of the application. Dropped: "
                    + "give the key through clientKey-provider (PROVIDERS.md), which reads it off "
                    + "the heap"));
        }
        move(in, "currentSchema", out, "currentSchema");
        String stringType = in.remove("stringtype");
        if (stringType != null) {
            findings.add(new Finding(Level.CHANGED, "stringtype=" + stringType + " - seclume "
                    + "always leaves a string parameter's type to the server, as pgjdbc's "
                    + "stringtype=unspecified does; dropped"));
        }
        for (String ignored : List.of("prepareThreshold", "preparedStatementCacheQueries",
                "loginTimeout", "tcpKeepAlive")) {
            if (in.remove(ignored) != null) {
                findings.add(new Finding(Level.CHANGED, ignored + " - handled by seclume on its "
                        + "own (plan cache, keepalive, timeouts), dropped"));
            }
        }
    }

    private static void mysql(Map<String, String> in, Map<String, String> out,
                              List<Finding> findings) {
        String mode = lower(in.remove("sslMode"));
        String useSsl = lower(in.remove("useSSL"));
        String verify = lower(in.remove("verifyServerCertificate"));
        if (mode != null) {
            switch (mode.replace('_', '-')) {
                case "disabled" -> tlsMode("disable", out, findings, "sslMode");
                case "preferred" -> tlsMode("prefer", out, findings, "sslMode");
                case "required" -> tlsMode("require", out, findings, "sslMode");
                case "verify-ca" -> tlsMode("verify-ca", out, findings, "sslMode");
                default -> tlsMode("verify-full", out, findings, "sslMode");
            }
        } else if ("false".equals(useSsl)) {
            tlsMode("disable", out, findings, "useSSL");
        } else if ("true".equals(useSsl)) {
            tlsMode("false".equals(verify) ? "require" : "verify-full", out, findings, "useSSL");
        } else {
            tlsMode("prefer", out, findings, "sslMode (not set)");
        }
        if (!"verify-full".equals(out.get("tls")) && !"verify-ca".equals(out.get("tls"))) {
            findings.add(new Finding(Level.UNSAFE, "tls=" + out.get("tls") + " checks no "
                    + "certificate, and seclume sends a fast hash of the password "
                    + "(caching_sha2_password, mysql_native_password) only to a checked server: "
                    + "the login is refused unless allowLegacyHashOverUnverifiedTls=true is "
                    + "added - not added here; tlsRootCert or tlsPin keep the check instead"));
        }
        String retrieval = lower(in.remove("allowPublicKeyRetrieval"));
        if ("true".equals(retrieval)) {
            out.put("allowPublicKeyRetrieval", "true");
            String tls = out.get("tls");
            if (!"require".equals(tls) && !"verify-full".equals(tls)) {
                findings.add(new Finding(Level.UNSAFE, "allowPublicKeyRetrieval=true without "
                        + "required TLS: whoever sits in between hands over their own key and "
                        + "reads the password"));
            }
        }
        move(in, "connectionAttributes", out, null);
        seconds(in, "connectTimeout", out, 1, findings);  // Connector/J counts milliseconds already
        // Multi-row inserts change what a failing batch leaves behind, so
        // they stay what the configuration asked for: on only when it was on.
        if ("true".equalsIgnoreCase(in.remove("rewriteBatchedStatements"))) {
            out.put("rewriteBatchedInserts", "true");
        }
        // What changes the values read and written, under the names
        // Connector/J gives it - seclume reads them the same way.
        for (String same : List.of("serverTimezone", "connectionTimeZone",
                "zeroDateTimeBehavior", "useAffectedRows")) {
            move(in, same, out, same);
        }
        for (String ignored : List.of("characterEncoding", "useUnicode",
                "cachePrepStmts", "prepStmtCacheSize", "prepStmtCacheSqlLimit",
                "useServerPrepStmts", "autoReconnect", "tcpKeepAlive")) {
            if (in.remove(ignored) != null) {
                findings.add(new Finding(Level.CHANGED, ignored + " - not needed: seclume "
                        + "prepares, caches, batches and keeps connections alive on its own"));
            }
        }
        if (in.containsKey("trustCertificateKeyStoreUrl")) {
            in.remove("trustCertificateKeyStoreUrl");
            in.remove("trustCertificateKeyStorePassword");
            findings.add(new Finding(Level.CHANGED, "trustCertificateKeyStoreUrl - export the CA "
                    + "as PEM and name it with tlsRootCert=..."));
        }
    }

    private static void sqlServer(Map<String, String> in, Map<String, String> out,
                                  List<Finding> findings) {
        String encrypt = lower(in.remove("encrypt"));
        if ("strict".equals(encrypt)) {
            out.put("tds", "8.0");
        } else if ("false".equals(encrypt) || "optional".equals(encrypt)) {
            findings.add(new Finding(Level.CHANGED, "encrypt=" + encrypt + " - seclume always "
                    + "encrypts; the server needs a certificate the client can check"));
        }
        if ("true".equals(lower(in.remove("trustServerCertificate")))) {
            out.put("trustServerCertificate", "true");
            findings.add(new Finding(Level.UNSAFE, "trustServerCertificate=true accepts any "
                    + "certificate - kept, but tlsRootCert=<ca.pem> or tlsPin=sha256/... "
                    + "(seclume-verify --print-pin) keep the check instead. Under it seclume "
                    + "refuses a SQL login, whose password LOGIN7 only scrambles, unless "
                    + "allowCleartextOverUnverifiedTls=true is added - not added here"));
        }
        move(in, "applicationName", out, "applicationName");
        seconds(in, "loginTimeout", out, 1000, findings);
        if ("false".equals(lower(in.remove("sendStringParametersAsUnicode")))) {
            findings.add(new Finding(Level.CHANGED, "sendStringParametersAsUnicode=false - "
                    + "seclume decides per parameter instead (varchar where the column is, "
                    + "for ASCII text); dropped"));
        }
        for (String unsupported : List.of("integratedSecurity", "authentication",
                "instanceName")) {
            String value = in.remove(unsupported);
            if (value != null) {
                findings.add(new Finding(Level.NOT_TRANSLATED, unsupported + "=" + value
                        + " - not supported yet (see README, \"What it does not do yet\")"));
            }
        }
        in.remove("hostNameInCertificate");
    }

    private static void oracle(Parsed parsed, Map<String, String> out, List<Finding> findings) {
        if (parsed.tcps) {
            out.put("tls", "verify-full");
        }
        if (parsed.sid) {
            findings.add(new Finding(Level.CHANGED, "the SID " + parsed.database + " is used as "
                    + "a service name - if the database only knows it as a SID, register a "
                    + "service for it"));
        }
        parsed.options.remove("oracle.jdbc.timezoneAsRegion");
    }

    // ---- shared translations ---------------------------------------------

    private static void tlsMode(String mode, Map<String, String> out, List<Finding> findings,
                                String from) {
        switch (mode) {
            case "disable", "disabled" -> {
                out.put("tls", "off");
                findings.add(new Finding(Level.UNSAFE, from + " switches encryption off - the "
                        + "password and every row travel in the clear"));
            }
            case "allow", "prefer", "preferred" -> {
                out.put("tls", "prefer");
                findings.add(new Finding(Level.UNSAFE, from + "=" + mode + " encrypts only when "
                        + "the server offers it and checks nothing - it stops a listener, not "
                        + "a man in the middle; tls=verify-full does"));
            }
            case "require", "required" -> {
                out.put("tls", "require");
                findings.add(new Finding(Level.UNSAFE, from + "=" + mode + " encrypts but "
                        + "checks no certificate - tls=verify-full, with tlsRootCert when the "
                        + "CA is your own"));
            }
            case "verify-ca" -> {
                out.put("tls", "verify-full");
                findings.add(new Finding(Level.CHANGED, from + "=verify-ca became verify-full: "
                        + "the host name is checked too, which is stricter"));
            }
            default -> out.put("tls", "verify-full");
        }
    }

    private static void target(Map<String, String> in, Map<String, String> out,
                               List<Finding> findings) {
        String target = in.remove("targetServerType");
        if (target == null) {
            return;
        }
        switch (target.toLowerCase(Locale.ROOT)) {
            case "primary", "master" -> out.put("targetServerType", "primary");
            case "secondary", "slave" -> out.put("targetServerType", "secondary");
            case "any" -> { }
            default -> findings.add(new Finding(Level.NOT_TRANSLATED, "targetServerType="
                    + target + " - seclume knows primary and secondary"));
        }
    }

    private static void clientCertificate(Map<String, String> in, String certKey, String keyKey,
                                          Map<String, String> out, List<Finding> findings) {
        String cert = in.remove(certKey);
        String key = in.remove(keyKey);
        if (cert == null && key == null) {
            return;
        }
        if (cert != null) {
            out.put("clientCert", cert);
        }
        if (key != null) {
            out.put("clientKey-provider", "file");
            out.put("clientKey-path", key);
        }
        out.put("tlsStack", "seclume");
        findings.add(new Finding(Level.CHANGED, "client certificate: seclume signs with a "
                + "P-256 key kept off the heap, on its own TLS stack (tlsStack=seclume) - an RSA "
                + "key is refused"));
    }

    private static void pool(String prefix, String target, Map<String, String> config,
                             List<String> lines, List<Finding> findings, String name) {
        String hikari = prefix + "hikari.";
        Map<String, String> durations = Map.of(
                "connection-timeout", "connection-timeout", "idle-timeout", "idle-timeout",
                "max-lifetime", "max-lifetime", "keepalive-time", "keepalive-time",
                "validation-timeout", "validation-timeout",
                "leak-detection-threshold", "leak-detection-threshold");
        for (Map.Entry<String, String> entry : config.entrySet()) {
            if (!entry.getKey().startsWith(hikari)
                    || entry.getKey().startsWith(hikari + "data-source-properties.")) {
                continue;
            }
            String setting = kebab(entry.getKey().substring(hikari.length()));
            String value = entry.getValue().trim();
            // A value goes into a properties line as it stands, where a
            // backslash or a line break is Properties.load's to read: only what
            // has the setting's shape is written, the rest is reported.
            if (setting.equals("maximum-pool-size") || setting.equals("minimum-idle")) {
                if (!value.matches("\\d{1,9}")) {
                    findings.add(new Finding(Level.NOT_TRANSLATED, name + ": hikari." + setting
                            + " is not a number - left out"));
                    continue;
                }
                lines.add(target + "pool." + setting + "=" + value);
            } else if (durations.containsKey(setting)) {
                if (!value.matches("\\d{1,12}(ms|s|m|h|d)?")) {
                    findings.add(new Finding(Level.NOT_TRANSLATED, name + ": hikari." + setting
                            + " is not a duration - left out"));
                    continue;
                }
                lines.add(target + "pool." + setting + "="
                        + (value.matches("\\d+") ? value + "ms" : value));
            } else if (setting.equals("connection-init-sql")) {
                findings.add(new Finding(Level.NOT_TRANSLATED, name + ": connection-init-sql "
                        + "omitted - review role, schema and tenant setup before switching pools"));
            } else if (setting.equals("connection-test-query")) {
                findings.add(new Finding(Level.CHANGED, name + ": connection-test-query - "
                        + "seclume checks a connection with the protocol's own ping, dropped"));
            } else if (!setting.equals("pool-name") && !setting.equals("driver-class-name")) {
                findings.add(new Finding(Level.NOT_TRANSLATED, name + ": hikari." + setting
                        + " - no pool equivalent, left out"));
            }
        }
    }

    // ---- parsing the vendors' URLs ---------------------------------------

    private static final class Parsed {
        String kind;
        String hosts;
        String database = "";
        final Map<String, String> options = new LinkedHashMap<>();
        boolean passwordInUrl;
        /** Connector/J's {@code (host=..,password=..)} or {@code address=(..)}: not translated. */
        boolean keyValueHosts;
        boolean tcps;
        boolean sid;
        /** An Oracle net service name, {@code @ORDERS} - resolved through tnsnames.ora. */
        String tnsAlias;
    }

    private static Parsed parse(String url, List<Finding> findings) {
        Parsed parsed = new Parsed();
        String lower = url.toLowerCase(Locale.ROOT);
        if (lower.startsWith("jdbc:postgresql:")) {
            parsed.kind = "postgresql";
            slashForm(url.substring("jdbc:postgresql:".length()), "5432", parsed);
        } else if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mariadb:")) {
            parsed.kind = "mysql";
            String rest = url.substring(url.indexOf(':', 5) + 1);
            for (String variant : List.of("loadbalance:", "replication:", "aurora:",
                    "sequential:")) {
                if (rest.startsWith(variant)) {
                    rest = rest.substring(variant.length());
                    findings.add(new Finding(Level.CHANGED, "the " + variant.replace(":", "")
                            + " URL form became a host list tried in order - add "
                            + "targetServerType or hostSelection=quality as needed"));
                }
            }
            slashForm(rest, "3306", parsed);
        } else if (lower.startsWith("jdbc:sqlserver:")) {
            parsed.kind = "sqlserver";
            sqlServerForm(url.substring("jdbc:sqlserver:".length()), parsed);
        } else if (lower.startsWith("jdbc:oracle:thin:")) {
            parsed.kind = "oracle";
            if (!oracleForm(url.substring("jdbc:oracle:thin:".length()), parsed, findings)) {
                return null;
            }
        } else {
            // Only the scheme: the rest of a URL nobody parsed may hold a
            // password (jdbc:h2:mem:x;PASSWORD=...), and this goes to stderr.
            int second = url.indexOf(':', 5);
            throw new IllegalArgumentException("not a URL seclume can translate: "
                    + (second < 0 || second > 40 ? "jdbc:..." : url.substring(0, second + 1))
                    + " - it reads jdbc:postgresql, jdbc:mysql, jdbc:mariadb, jdbc:sqlserver "
                    + "and jdbc:oracle:thin");
        }
        // Connector/J's further factors (password1, password2, password3) are
        // passwords as much as the first; none of them is carried on.
        for (String factor : List.of("password1", "password2", "password3")) {
            if ("mysql".equals(parsed.kind) && parsed.options.remove(factor) != null) {
                parsed.passwordInUrl = true;
            }
        }
        if (parsed.options.containsKey("password")) {
            parsed.options.put("password", DROPPED);
        }
        if (parsed.keyValueHosts) {
            findings.add(new Finding(Level.NOT_TRANSLATED, "a host written in Connector/J's "
                    + "key-value form ((host=...,port=...) or address=(...)) - write each as "
                    + "host:port; its properties are not carried over"));
            if (parsed.passwordInUrl) {
                findings.add(new Finding(Level.UNSAFE, "the password stood in the URL - it "
                        + "belongs in a secret provider (see PROVIDERS.md)"));
            }
            return null;
        }
        return parsed;
    }

    /** {@code //host[:port][,host[:port]]/database?query} - PostgreSQL and MySQL. */
    private static void slashForm(String rest, String port, Parsed parsed) {
        int question = rest.indexOf('?');
        String query = question < 0 ? "" : rest.substring(question + 1);
        String address = question < 0 ? rest : rest.substring(0, question);
        if (!address.startsWith("//")) {
            parsed.hosts = "localhost:" + port;
            parsed.database = address;
        } else {
            address = address.substring(2);
            int slash = address.indexOf('/');
            String authority = slash < 0 ? address : address.substring(0, slash);
            parsed.database = slash < 0 ? "" : address.substring(slash + 1);
            if (authority.indexOf('(') >= 0 || authority.indexOf('=') >= 0) {
                // (host=a,port=1,password=..) and address=(host=a)(password=..):
                // properties per host, a password among them perhaps. Printed
                // as it stands, the host list carried it into the output.
                parsed.keyValueHosts = true;
                parsed.passwordInUrl = authority.toLowerCase(Locale.ROOT).contains("password");
                parsed.hosts = "";
            } else {
                // user:password@host - Connector/J reads it, so a URL may have it.
                int at = authority.lastIndexOf('@');
                if (at >= 0) {
                    String userInfo = authority.substring(0, at);
                    int colon = userInfo.indexOf(':');
                    if (colon >= 0) {
                        parsed.passwordInUrl = true;
                    }
                    String user = colon < 0 ? userInfo : userInfo.substring(0, colon);
                    if (!user.isEmpty()) {
                        parsed.options.put("user", URLDecoder.decode(user,
                                StandardCharsets.UTF_8));
                    }
                    authority = authority.substring(at + 1);
                }
                parsed.hosts = withPorts(authority, port);
            }
        }
        for (String pair : query.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                parsed.options.put(pair.substring(0, equals),
                        URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
    }

    /** {@code //host[\instance][:port];key=value;...} - mssql-jdbc. */
    private static void sqlServerForm(String rest, Parsed parsed) {
        List<String> parts = sqlServerParts(rest);
        String address = parts.get(0).startsWith("//") ? parts.get(0).substring(2) : parts.get(0);
        for (int i = 1; i < parts.size(); i++) {
            int equals = parts.get(i).indexOf('=');
            if (equals > 0) {
                parsed.options.put(sqlServerKey(parts.get(i).substring(0, equals).trim()),
                        unbrace(parts.get(i).substring(equals + 1).trim()));
            }
        }
        int backslash = address.indexOf('\\');
        if (backslash >= 0) {
            String instance = address.substring(backslash + 1);
            int colon = instance.indexOf(':');
            parsed.options.put("instanceName", colon < 0 ? instance : instance.substring(0, colon));
            address = address.substring(0, backslash) + (colon < 0 ? "" : instance.substring(colon));
        }
        String server = parsed.options.remove("serverName");
        String port = parsed.options.remove("portNumber");
        if (address.isEmpty() && server != null) {
            address = server;
        }
        if (port != null && !address.contains(":")) {
            address = address + ":" + port;
        }
        parsed.hosts = withPorts(address, "1433");
        String database = parsed.options.remove("databaseName");
        if (database == null) {
            database = parsed.options.remove("database");
        }
        parsed.database = database == null ? "master" : database;
    }

    /**
     * mssql-jdbc's {@code ;}-separated parts, a value in braces taken whole:
     * {@code password={a;b=c}} is one part. Split at every {@code ;}, the
     * rest of such a password became a property whose name - a piece of the
     * password - was printed as "not translated".
     */
    static List<String> sqlServerParts(String rest) {
        List<String> parts = new ArrayList<>();
        StringBuilder part = new StringBuilder(); // seclume-allow: URL text; a password among it is dropped, never printed
        boolean braced = false;
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (braced) {
                if (c == '}' && i + 1 < rest.length() && rest.charAt(i + 1) == '}') {
                    part.append("}}");
                    i++;
                    continue;
                }
                if (c == '}') {
                    braced = false;
                }
                part.append(c);
            } else if (c == ';') {
                parts.add(part.toString());
                part.setLength(0);
            } else {
                if (c == '{' && part.indexOf("=") >= 0 && part.substring(part.indexOf("=") + 1)
                        .isBlank()) {
                    braced = true;
                }
                part.append(c);
            }
        }
        parts.add(part.toString());
        return parts;
    }

    /** {@code {a;b}} as {@code a;b}, {@code }}} as {@code }}. */
    private static String unbrace(String value) {
        if (value.length() >= 2 && value.startsWith("{") && value.endsWith("}")) {
            return value.substring(1, value.length() - 1).replace("}}", "}");
        }
        return value;
    }

    /**
     * mssql-jdbc reads property names in any case: {@code Password=},
     * {@code TrustServerCertificate=true} and {@code ENCRYPT=false} are what
     * the lower-case spelling is. Taken by their spelling alone, the password
     * went unnoticed and an unsafe setting was "not translated" instead of
     * named.
     */
    private static String sqlServerKey(String key) {
        String lower = key.toLowerCase(Locale.ROOT);
        for (String known : List.of("password", "user", "encrypt", "trustServerCertificate",
                "applicationName", "loginTimeout", "sendStringParametersAsUnicode",
                "integratedSecurity", "authentication", "instanceName", "hostNameInCertificate",
                "serverName", "portNumber", "databaseName", "database")) {
            if (known.toLowerCase(Locale.ROOT).equals(lower)) {
                return known;
            }
        }
        return "username".equals(lower) ? "user" : key;
    }

    /** {@code [user/password]@//host:port/service}, {@code @host:port:SID}, {@code @tcps://...}. */
    private static boolean oracleForm(String rest, Parsed parsed, List<Finding> findings) {
        // The first @ outside double quotes: scott/"p@ss"@//db/svc is how
        // Oracle writes a password with an @ in it. At the first @ the rest
        // of the password became the host, and was printed in the URL.
        int at = -1;
        boolean quoted = false;
        for (int i = 0; i < rest.length() && at < 0; i++) {
            char c = rest.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (c == '@' && !quoted) {
                at = i;
            }
        }
        if (at < 0 && rest.indexOf('"') >= 0) {
            // An open quote: what follows it may be a password - not shown.
            findings.add(new Finding(Level.NOT_TRANSLATED, "an Oracle URL with an unclosed "
                    + "quote - not translated"));
            return false;
        }
        if (at > 0) {
            String credentials = rest.substring(0, at);
            int slash = credentials.indexOf('/');
            parsed.options.put("user", slash < 0 ? credentials : credentials.substring(0, slash));
            parsed.passwordInUrl = slash >= 0;
        }
        String address = at < 0 ? rest : rest.substring(at + 1);
        int question = address.indexOf('?');
        // One more @ that is in no option's value: the password has one and is not in quotes. What
        // is taken for the server is the rest of the password then, and the refusal showed it.
        int another = address.indexOf('@');
        int equals = address.indexOf('=', Math.max(question, 0));
        if (another >= 0 && (question < 0 || another < question || equals < 0 || another < equals)) { // mutation-equivalent: (<= for <) two characters are not in one place
            findings.add(new Finding(Level.NOT_TRANSLATED, "an Oracle URL with more than one @ "
                    + "ahead of its options - a password with an @ goes in double quotes"));
            return false;
        }
        if (question >= 0) {
            for (String pair : address.substring(question + 1).split("&")) {
                int named = pair.indexOf('=');
                if (named > 0) {
                    parsed.options.put(pair.substring(0, named), pair.substring(named + 1));
                }
            }
            address = address.substring(0, question);
        }
        if (address.startsWith("(")) {
            findings.add(new Finding(Level.NOT_TRANSLATED, "a TNS descriptor "
                    + "(DESCRIPTION=...) - put it into tnsnames.ora under an alias and use "
                    + "jdbc:seclume:oracle:tns:ALIAS?tnsAdmin=<its directory>"));
            return false;
        }
        if (!address.startsWith("//") && !address.contains(":") && !address.contains("/")) {
            parsed.tnsAlias = address;
            parsed.hosts = "";
            findings.add(new Finding(Level.CHANGED, "the net service name " + address + " is "
                    + "looked up in tnsnames.ora - name its directory with tnsAdmin=..., "
                    + "-Doracle.net.tns_admin or TNS_ADMIN"));
            return true;
        }
        String lowerAddress = address.toLowerCase(Locale.ROOT);
        if (lowerAddress.startsWith("tcps://")) {
            parsed.tcps = true;
            address = "//" + address.substring("tcps://".length());
        } else if (lowerAddress.startsWith("tcp://")) {
            address = "//" + address.substring("tcp://".length());
        }
        if (address.startsWith("//")) {
            address = address.substring(2);
            int slash = address.indexOf('/');
            parsed.hosts = withPorts(slash < 0 ? address : address.substring(0, slash),
                    parsed.tcps ? "2484" : "1521");
            parsed.database = slash < 0 ? "" : address.substring(slash + 1);
        } else {
            String[] pieces = address.split(":");
            parsed.hosts = pieces[0] + ":" + (pieces.length > 1 ? pieces[1] : "1521");
            parsed.database = pieces.length > 2 ? pieces[2] : "";
            parsed.sid = pieces.length > 2;
        }
        return true;
    }

    // ---- small things ----------------------------------------------------

    private static String withPorts(String hosts, String port) {
        List<String> each = new ArrayList<>();
        for (String host : hosts.split(",")) {
            String trimmed = host.trim();
            boolean hasPort = trimmed.startsWith("[") ? trimmed.contains("]:")
                    : trimmed.contains(":");
            each.add(hasPort ? trimmed : trimmed + ":" + port);
        }
        return String.join(",", each);
    }

    private static void move(Map<String, String> in, String from, Map<String, String> out,
                             String to) {
        String value = in.remove(from);
        if (value != null && to != null) {
            out.put(to, value);
        }
    }

    /** A timeout in the vendor's unit, as seclume's connectTimeout in milliseconds. */
    private static void seconds(Map<String, String> in, String key, Map<String, String> out,
                                int factor, List<Finding> findings) {
        String value = in.remove(key);
        if (value == null) {
            return;
        }
        try {
            String digits = value.trim();
            if (!digits.matches("\\d+")) {
                throw new NumberFormatException("timeout must be nonnegative digits");
            }
            long milliseconds = Math.multiplyExact(Long.parseLong(digits), factor);
            if (milliseconds > 0) {
                out.put("connectTimeout", String.valueOf(milliseconds));
            }
        } catch (NumberFormatException | ArithmeticException invalidTimeout) {
            findings.add(new Finding(Level.NOT_TRANSLATED, key
                    + " is invalid or too large to express in milliseconds - dropped"));
        }
    }

    private static String firstOf(Map<String, String> config, String... keys) {
        for (String key : keys) {
            String value = config.get(key);
            if (value != null && !DROPPED.equals(value)) {
                return value.trim();
            }
        }
        return null;
    }

    private static String lower(String value) {
        return value == null ? null : value.trim().toLowerCase(Locale.ROOT);
    }

    /** {@code maximumPoolSize} and {@code maximum-pool-size} alike. */
    private static String kebab(String key) {
        return key.replaceAll("([a-z])([A-Z])", "$1-$2").toLowerCase(Locale.ROOT);
    }

    /** The key's prefix up to the URL property: {@code spring.datasource.} for {@code spring.datasource.url}. */
    private static String prefixOf(String key) {
        int dot = key.lastIndexOf('.');
        return dot < 0 ? "" : key.substring(0, dot + 1);
    }

    /** A data source name from a prefix: {@code app.reporting.datasource.} becomes {@code reporting}. */
    private static String nameOf(String prefix) {
        String[] parts = prefix.split("\\.");
        for (int i = parts.length - 1; i >= 0; i--) {
            if (!parts[i].isEmpty() && !parts[i].equals("datasource") && !parts[i].equals("jdbc")
                    && !parts[i].equals("hikari")) {
                return parts[i].replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
            }
        }
        return "main";
    }

    private static boolean isPasswordKey(String key) {
        String lower = key.toLowerCase(Locale.ROOT);
        return lower.endsWith("password") || lower.endsWith("passwd") || lower.endsWith("pwd")
                || lower.endsWith(".secret");
    }

    /**
     * {@code text} for a seclume URL: everything but the unreserved characters percent-encoded,
     * as UTF-8 - written out code point by code point, without a byte array of the text.
     */
    static String encoded(String text) {
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9')
                    || cp == '-' || cp == '.' || cp == '_' || cp == '~' || cp == '/' || cp == ':'
                    || cp == ',') {
                out.append((char) cp);
            } else if (cp < 0x80) {
                percent(out, cp);
            } else if (cp < 0x800) {
                percent(out, 0xc0 | cp >> 6);
                percent(out, 0x80 | cp & 0x3f);
            } else if (cp < 0x10000) {
                percent(out, 0xe0 | cp >> 12);
                percent(out, 0x80 | cp >> 6 & 0x3f);
                percent(out, 0x80 | cp & 0x3f);
            } else {
                percent(out, 0xf0 | cp >> 18);
                percent(out, 0x80 | cp >> 12 & 0x3f);
                percent(out, 0x80 | cp >> 6 & 0x3f);
                percent(out, 0x80 | cp & 0x3f);
            }
        }
        return out.toString();
    }

    private static void percent(StringBuilder out, int b) {
        out.append('%').append(Character.toUpperCase(Character.forDigit(b >> 4 & 0xf, 16)))
                .append(Character.toUpperCase(Character.forDigit(b & 0xf, 16)));
    }

    /**
     * The URL just written, read back as the driver will read it - its
     * database and every option the same as meant, or the translation is
     * refused. What a value decoded from the source turns into on the way out
     * is what this is about: an option that came out as two, or as another,
     * would be a migration that changed the security of the connection.
     */
    static void readsBack(String url, Parsed meant, Map<String, String> options) {
        readsBack(url, meant.kind, meant.tnsAlias, meant.database, options);
    }

    static void readsBack(String url, String kind, String tnsAlias, String meantDatabase,
                          Map<String, String> options) {
        Map<String, String> read;
        String database;
        if (tnsAlias != null) {
            int query = url.indexOf('?');
            read = new LinkedHashMap<>();
            if (query >= 0) {
                for (String pair : url.substring(query + 1).split("&")) {
                    int equals = pair.indexOf('=');
                    read.put(URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals),
                                    StandardCharsets.UTF_8),
                            equals < 0 ? "" : URLDecoder.decode(pair.substring(equals + 1),
                                    StandardCharsets.UTF_8));
                }
            }
            database = meantDatabase;
        } else {
            String prefix = "jdbc:seclume:" + kind + ":";
            space.seclume.internal.JdbcUrl.Parsed back =
                    space.seclume.internal.JdbcUrl.parse(url, null, prefix, 1);
            read = back.options();
            database = back.database();
        }
        if (!read.equals(options) || !java.util.Objects.equals(
                database == null || database.isEmpty() ? null : database,
                meantDatabase == null || meantDatabase.isEmpty() ? null : meantDatabase)) {
            throw new IllegalArgumentException("the translation does not read back as it was "
                    + "meant - options " + options.keySet() + " came back as " + read.keySet()
                    + "; not written");
        }
    }

    /** A host list or user name as it is, refused if it holds anything that would start something else. */
    static String plain(String text, String what) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c == 0x7f || c == '?' || c == '&' || c == '#' || c == '=') {
                throw new IllegalArgumentException("the " + what + " holds '" + (c < 0x20
                        ? String.format("\\u%04x", (int) c) : String.valueOf(c))
                        + "' - not translated");
            }
        }
        return text;
    }
}
