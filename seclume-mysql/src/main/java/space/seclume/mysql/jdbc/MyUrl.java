package space.seclume.mysql.jdbc;

import java.sql.SQLException;
import java.util.HashMap;
import java.util.Properties;

import space.seclume.internal.JdbcUrl;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.mysql.MySession;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * The JDBC URL of the MySQL driver.
 *
 * <p>Shape: {@code jdbc:seclume:mysql://host:port/database?user=...&provider=...}
 *
 * <p>{@code mariadb} is accepted as a spelling too - it is the same protocol,
 * and whoever talks to a MariaDB server should be allowed to say so in the
 * URL.
 *
 * <p>No {@code password}: the URL says <b>where</b> the password comes from. A
 * {@code password=} leads to an abort with a reason.
 */
final class MyUrl {

    static final String PREFIX = "jdbc:seclume:mysql:";
    static final String MARIADB_PREFIX = "jdbc:seclume:mariadb:";
    static final int DEFAULT_PORT = 3306;

    private MyUrl() {
    }

    static boolean accepts(String url) {
        return url != null && (url.startsWith(PREFIX) || url.startsWith(MARIADB_PREFIX));
    }

    /**
     * The URL taken apart under the prefix it has. These options were read
     * under {@link #PREFIX} alone, so on a {@code jdbc:seclume:mariadb:} URL
     * the parse failed and each fell back to its default without a word -
     * connectionTimeZone among them.
     */
    private static JdbcUrl.Parsed parsed(String url, Properties properties) {
        String prefix = url != null && url.startsWith(MARIADB_PREFIX) ? MARIADB_PREFIX : PREFIX;
        return JdbcUrl.parse(url, properties, prefix, DEFAULT_PORT);
    }

    /** {@code loadDataLocal=true}: the session offers LOCAL INFILE - see MySession#loadData. */
    static boolean loadDataLocal(String url, java.util.Properties properties) {
        try {
            return parsed(url, properties).flag("loadDataLocal", false);
        } catch (RuntimeException e) {
            return false;                     // reported by settings() already
        }
    }

    /** Connector/J's {@code sessionVariables}, as given; null when it is not. */
    static String sessionVariables(String url, java.util.Properties properties) {
        try {
            return parsed(url, properties).option("sessionVariables", null);
        } catch (RuntimeException e) {
            return null;                      // reported by settings() already
        }
    }

    /** {@code commitOutcome}: table or off, the default - see OutcomeMode. */
    static space.seclume.internal.jdbc.OutcomeMode commitOutcome(String url, java.util.Properties properties)
            throws SQLException {
        String value;
        try {
            value = parsed(url, properties).option("commitOutcome", null);
        } catch (RuntimeException e) {
            value = null;                     // reported by settings() already
        }
        return space.seclume.internal.jdbc.OutcomeMode.of(value, false);
    }

    /**
     * {@code rewriteBatchedInserts=true}: a batch of {@code INSERT ... VALUES (?, ...)}
     * goes as multi-row inserts - see MyPreparedStatement#executeLargeBatch.
     */
    static boolean rewriteBatchedInserts(String url, java.util.Properties properties) {
        try {
            return parsed(url, properties).flag("rewriteBatchedInserts", false);
        } catch (RuntimeException e) {
            return false;                     // reported by settings() already
        }
    }

    /**
     * Connector/J's {@code connectionTimeZone}: the zone an {@code Instant} or
     * {@code OffsetDateTime} is written in, as the wall clock MySQL's
     * {@code datetime} keeps. {@code LOCAL} or absent is the JVM's zone, as
     * with Connector/J; {@code UTC} or any zone id names one. {@code SERVER}
     * is refused rather than taken as the JVM's: seclume does not ask the
     * server for its zone, and a guess would store the wrong time.
     *
     * <p>{@code serverTimezone} is the same option under its older name, as
     * in Connector/J since 8.0.23 - the one most configurations still carry
     * as {@code serverTimezone=UTC}. When both are given,
     * {@code connectionTimeZone} wins, as there.
     */
    static String connectionTimeZone(String url, Properties properties) {
        try {
            JdbcUrl.Parsed options = parsed(url, properties);
            return options.option("connectionTimeZone", options.option("serverTimezone", null));
        } catch (RuntimeException e) {
            return null;                      // reported by settings() already
        }
    }

    /** Connector/J's {@code zeroDateTimeBehavior}, as given; null when it is not. */
    static String zeroDateTimeBehavior(String url, Properties properties) {
        try {
            return parsed(url, properties).option("zeroDateTimeBehavior", null);
        } catch (RuntimeException e) {
            return null;                      // reported by settings() already
        }
    }

    /**
     * What a temporal getter makes of a zero date ({@code 0000-00-00}), by
     * Connector/J's names: {@code EXCEPTION} (the default) refuses it,
     * {@code CONVERT_TO_NULL} reads it as SQL NULL, {@code ROUND} as
     * 0001-01-01. The spellings Connector/J also takes - {@code convertToNull},
     * {@code round}, any case - are taken. Anything else is refused rather
     * than read as the default: a configuration that asks for NULL and gets
     * an exception at the first zero date would learn it in production.
     */
    static MyResultSet.ZeroDates zeroDates(String option) throws SQLException {
        if (option == null || option.isBlank()) {
            return MyResultSet.ZeroDates.EXCEPTION;
        }
        return switch (option.trim().replace("_", "").toLowerCase(java.util.Locale.ROOT)) {
            case "exception" -> MyResultSet.ZeroDates.EXCEPTION;
            case "converttonull" -> MyResultSet.ZeroDates.CONVERT_TO_NULL;
            case "round" -> MyResultSet.ZeroDates.ROUND;
            default -> throw new SQLException("zeroDateTimeBehavior is EXCEPTION, CONVERT_TO_NULL "
                    + "or ROUND, not '" + option + "'", "08001");
        };
    }

    /** The zone {@link #connectionTimeZone} names - the JVM's for none or LOCAL. */
    static java.time.ZoneId zone(String option) throws SQLException {
        if (option == null || option.isBlank() || option.equalsIgnoreCase("LOCAL")) {
            return java.time.ZoneId.systemDefault();
        }
        if (option.equalsIgnoreCase("SERVER")) {
            throw new SQLException("connectionTimeZone (or serverTimezone) SERVER is not "
                    + "supported - name the zone, such as connectionTimeZone=UTC, or leave it "
                    + "out for the JVM's", "08001");
        }
        try {
            // The three-letter ids too - serverTimezone=EST is common - as
            // java.util.TimeZone, which Connector/J asks, reads them. An id
            // it does not know is refused; TimeZone would make it GMT.
            return java.time.ZoneId.of(option.trim(), java.time.ZoneId.SHORT_IDS);
        } catch (java.time.DateTimeException unknown) {
            throw new SQLException("connectionTimeZone (or serverTimezone) names no time zone "
                    + "this JVM knows: " + option, "08001", unknown);
        }
    }

    static MySession.Settings settings(String url, Properties properties) throws SQLException {
        String prefix = url != null && url.startsWith(MARIADB_PREFIX) ? MARIADB_PREFIX : PREFIX;
        JdbcUrl.Parsed parsed;
        try {
            parsed = JdbcUrl.parse(url, properties, prefix, DEFAULT_PORT);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        String user = parsed.option("user");
        if (user == null || user.isBlank()) {
            throw new SQLException("no 'user' - seclume does not guess the database user");
        }

        SecretProvider secret;
        try {
            HashMap<String, String> secretOptions = new HashMap<>(parsed.options());
            parsed.bindSecretTarget(secretOptions);
            space.seclume.internal.TrustChoice.requireTlsForPin(parsed.options(),
                    space.seclume.internal.jdbc.TlsMode.of(parsed.option("tls", null)));
            secret = SecretProviders.of(secretOptions);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        try {
            return new MySession.Settings(parsed.host(), parsed.port(), parsed.database(), user,
                    secret, parsed.option("applicationName", "seclume"),
                    parsed.number("connectTimeout", 10_000),
                    parsed.flag("allowPublicKeyRetrieval", false), parsed.hosts(),
                    ResultLimit.of(parsed.size("maxResultBytes", 0),
                            parsed.size("maxResultRows", 0)),
                    space.seclume.internal.jdbc.TlsMode.of(
                            parsed.option("tls", null)),
                    space.seclume.internal.jdbc.TlsStack.of(
                            parsed.option("tlsStack", null)),
                    // A client certificate, when one is configured. Building
                    // it here rather than per connection is deliberate - see
                    // ClientIdentities: the key is loaded once and shared.
                    space.seclume.tls.ClientIdentities.of(parsed.options()),
                    // On by default, as in Connector/J: a tinyint(1) is a
                    // boolean to every ORM that writes one. tinyInt1isBit=false
                    // gives back the integer for whoever wants the raw column.
                    parsed.flag("tinyInt1isBit", true),
                    // Connector/J's disabledAuthenticationPlugins: a server that
                    // asks for one of these gets no answer computed with it.
                    disabledPlugins(parsed.option("disabledAuthenticationPlugins", null)),
                    // The password itself only to a server whose certificate
                    // was checked, unless this says otherwise.
                    parsed.flag("allowCleartextOverUnverifiedTls",
                            MySession.Settings.cleartextByDefault()),
                    // mysql_native_password only to a server that proved who
                    // it is, unless this says otherwise.
                    parsed.flag("allowLegacyHashOverUnverifiedTls",
                            MySession.Settings.legacyHashByDefault()),
                    // Connector/J's: an UPDATE counts the rows it changed
                    // rather than the rows it matched.
                    parsed.flag("useAffectedRows", false));
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    /**
     * {@code disabledAuthenticationPlugins=mysql_native_password,...} - plugin
     * names, as Connector/J takes them. A name the driver does not know is an
     * error rather than a no-op: a misspelt exclusion would quietly exclude
     * nothing.
     */
    static java.util.Set<String> disabledPlugins(String value) {
        if (value == null || value.isBlank()) {
            return java.util.Set.of();
        }
        java.util.Set<String> plugins = new java.util.LinkedHashSet<>();
        for (String part : value.split(",", -1)) {
            String plugin = part.strip().toLowerCase(java.util.Locale.ROOT);
            if (!MySession.PLUGINS.contains(plugin)) {
                throw new IllegalArgumentException("disabledAuthenticationPlugins names '"
                        + part.strip() + "' - it knows " + String.join(", ",
                        new java.util.TreeSet<>(MySession.PLUGINS)));
            }
            plugins.add(plugin);
        }
        return plugins;
    }
}
