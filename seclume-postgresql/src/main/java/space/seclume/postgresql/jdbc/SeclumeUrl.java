package space.seclume.postgresql.jdbc;

import java.sql.SQLException;
import java.util.HashMap;
import java.util.Properties;

import space.seclume.internal.JdbcUrl;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.postgresql.PgSession;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * The JDBC URL of this driver.
 *
 * <p>Shape: {@code jdbc:seclume:postgresql://host:port/database?user=...&provider=...}
 *
 * <p>What stands out is what is missing: no {@code password}. Anyone who does
 * pass one gets a message instead of a connection - see
 * {@link SecretProviders}. Instead the URL says where the password comes from,
 * and the driver fetches it there, straight into native memory, every time
 * afresh.
 */
final class SeclumeUrl {

    static final String PREFIX = "jdbc:seclume:postgresql:";
    static final int DEFAULT_PORT = 5432;

    private SeclumeUrl() {
    }

    static boolean accepts(String url) {
        return url != null && url.startsWith(PREFIX);
    }

    /** Takes URL and {@link Properties} apart into connection settings. */
    static PgSession.Settings settings(String url, Properties properties) throws SQLException {
        JdbcUrl.Parsed parsed;
        try {
            parsed = JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        if (parsed.database().isEmpty()) {
            throw new SQLException(
                    "no database in the URL - expected " + PREFIX + "//host:port/database");
        }
        String user = parsed.option("user");
        if (user == null || user.isBlank()) {
            throw new SQLException("no 'user' - seclume does not guess the database user");
        }
        stringType(parsed.option("stringtype", null));

        SecretProvider secret;
        try {
            HashMap<String, String> secretOptions = new HashMap<>(parsed.options());
            parsed.bindSecretTarget(secretOptions);
            space.seclume.internal.TrustChoice.requireTlsForPin(parsed.options(),
                    space.seclume.internal.jdbc.TlsMode.of(parsed.option("tls", null)));
            secret = SecretProviders.of(secretOptions);
        } catch (IllegalArgumentException e) {
            // The DriverManager only passes SQLException on; the caller still
            // has to be able to read the reason.
            throw new SQLException(e.getMessage(), "08001", e);
        }
        try {
            return new PgSession.Settings(parsed.host(), parsed.port(), parsed.database(), user,
                    secret, parsed.option("applicationName", "seclume"),
                    parsed.number("connectTimeout", 10_000), parsed.hosts(),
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
                    // tlsNegotiation=direct (libpq's sslnegotiation=direct):
                    // PostgreSQL 17 and later, one round trip fewer per connect.
                    directTls(parsed.option("tlsNegotiation",
                            parsed.option("sslnegotiation", "postgres"))),
                    // requireAuth (libpq's require_auth): the login methods the
                    // server may ask for - md5 or the password itself refused.
                    space.seclume.postgresql.RequireAuth.of(parsed.option("requireAuth",
                            parsed.option("require_auth", null))),
                    // md5 only to a server that proved who it is, unless this
                    // says otherwise.
                    parsed.flag("allowLegacyHashOverUnverifiedTls",
                            PgSession.Settings.legacyHashByDefault()),
                    // pgjdbc's currentSchema: the search path to start with.
                    parsed.option("currentSchema", null),
                    // pgjdbc's options: startup settings, -c name=value.
                    parsed.option("options", null))
                    .withReplication(replication(parsed.option("replication", null)));
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    /**
     * pgjdbc's {@code stringtype}, checked: {@code unspecified} is what
     * seclume always does - a string parameter goes without a type and the
     * server gives it the one its place needs, so {@code setString} fills a
     * {@code uuid}, {@code jsonb} or enum column. {@code varchar}, pgjdbc's
     * default, types it {@code character varying}, and those inserts fail;
     * seclume has no such mode. Refused rather than read as unspecified: a
     * configuration that names it relies on a string being a varchar - in
     * an overload, in {@code select ?}'s column type - and would get
     * something else without a word.
     */
    static String stringType(String value) throws SQLException {
        if (value == null || value.isBlank()
                || value.trim().equalsIgnoreCase("unspecified")) {
            return "unspecified";
        }
        if (value.trim().equalsIgnoreCase("varchar")) {
            throw new SQLException("stringtype=varchar is not supported - seclume leaves a "
                    + "string parameter's type to the server, as pgjdbc's stringtype=unspecified "
                    + "does; leave the option out or say unspecified", "08001");
        }
        throw new SQLException("stringtype is unspecified, not '" + value + "'", "08001");
    }

    /**
     * pgjdbc's {@code replication}: {@code database} opens a connection for
     * logical replication - see {@link space.seclume.postgresql.PgReplicationStream}.
     * {@code true}, physical replication, is refused: nothing here reads WAL
     * as it is.
     */
    static boolean replication(String value) {
        if (value == null || value.equalsIgnoreCase("false")) {
            return false;
        }
        if (value.equalsIgnoreCase("database")) {
            return true;
        }
        throw new IllegalArgumentException("replication is database (logical replication) or "
                + "false, not '" + space.seclume.internal.ServerText.printable(value)
                + "' - physical replication is not offered");
    }

    /** pgjdbc's {@code autosave}, as given; null when it is not. */
    static String autosave(String url, java.util.Properties properties) {
        try {
            return JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT).option("autosave", null);
        } catch (RuntimeException e) {
            return null;                      // reported by settings() already
        }
    }

    /**
     * {@code never} (null too), {@code always} or {@code conservative}, as
     * pgjdbc spells them.
     *
     * @throws SQLException ({@code 08001}) for anything else - before a
     *         connection is opened for it
     */
    static PgSession.Autosave autosaveMode(String value) throws SQLException {
        if (value == null) {
            return PgSession.Autosave.NEVER;
        }
        return switch (value.strip().toLowerCase(java.util.Locale.ROOT)) {
            case "never" -> PgSession.Autosave.NEVER;
            case "always" -> PgSession.Autosave.ALWAYS;
            case "conservative" -> PgSession.Autosave.CONSERVATIVE;
            default -> throw new SQLException("autosave is never, always or conservative, not "
                    + space.seclume.internal.ServerText.printable(value), "08001");
        };
    }

    /**
     * {@code parameterTypes}: {@code java} (the default) tells the server the types of
     * numbers, booleans, bytes and UUIDs, as pgjdbc does; {@code unspecified} leaves every
     * parameter to it, as before 0.19.
     *
     * @throws SQLException ({@code 08001}) for anything else
     */
    static boolean typedParameters(String value) throws SQLException {
        if (value == null || value.isBlank() || value.strip().equalsIgnoreCase("java")) {
            return true;
        }
        if (value.strip().equalsIgnoreCase("unspecified")) {
            return false;
        }
        throw new SQLException("parameterTypes is java or unspecified, not "
                + space.seclume.internal.ServerText.printable(value), "08001");
    }

    /** {@code parameterTypes}, as given; null when it is not. */
    static String parameterTypes(String url, java.util.Properties properties) {
        try {
            return JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT)
                    .option("parameterTypes", null);
        } catch (RuntimeException e) {
            return null;                      // reported by settings() already
        }
    }

    /**
     * {@code rewriteBatchedInserts=true}: a batch of {@code INSERT ... VALUES
     * (?, ...)} goes out as multi-row inserts - pgjdbc's
     * {@code reWriteBatchedInserts}. Off by default: a block succeeds or fails
     * as a whole, which is not what row by row means.
     */
    static boolean rewriteBatchedInserts(String url, java.util.Properties properties) {
        try {
            return JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT)
                    .flag("rewriteBatchedInserts", false);
        } catch (RuntimeException e) {
            return false;                     // reported by settings() already
        }
    }

    /**
     * How many server-side plans one connection keeps for reuse; 0 switches it
     * off.
     *
     * <p>Not part of {@link PgSession.Settings} on purpose: the session knows
     * nothing about JDBC statements, and this is a JDBC-level concern.
     */
    static int statementCacheSize(String url, java.util.Properties properties) {
        try {
            return JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT)
                    .number("statementCacheSize", DEFAULT_STATEMENT_CACHE);
        } catch (RuntimeException e) {
            // The URL is parsed properly a line earlier and its errors reported
            // there; a second failure here must not turn into a different one.
            return DEFAULT_STATEMENT_CACHE;
        }
    }

    /**
     * {@code proxyMode=transaction}: a transaction pooler (PgBouncer in
     * transaction mode, RDS Proxy) sits in front, so the server session is
     * shared between clients from one transaction to the next. See
     * PgConnection#transactionPooler.
     */
    static boolean transactionPooler(String url, java.util.Properties properties)
            throws SQLException {
        String value;
        try {
            value = JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT).option("proxyMode", "none");
        } catch (RuntimeException e) {
            return false;                     // reported by settings() already
        }
        return switch (value.trim().toLowerCase(java.util.Locale.ROOT)) {
            case "none", "session", "off" -> false;
            case "transaction" -> true;
            default -> throw new SQLException("proxyMode=" + value
                    + " - it is none or transaction", "08001");
        };
    }

    /** {@code commitOutcome}: ask (the default), table or off - see OutcomeMode. */
    static space.seclume.internal.jdbc.OutcomeMode commitOutcome(String url, java.util.Properties properties)
            throws SQLException {
        String value;
        try {
            value = JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT).option("commitOutcome", null);
        } catch (RuntimeException e) {
            value = null;                     // reported by settings() already
        }
        return space.seclume.internal.jdbc.OutcomeMode.of(value, true);
    }

    /** Enough for the statements one request touches, small enough to forget. */
    static final int DEFAULT_STATEMENT_CACHE = 32;

    /** {@code direct} or {@code postgres} (the SSLRequest first, the default). */
    private static boolean directTls(String value) throws SQLException {
        return switch (value.toLowerCase(java.util.Locale.ROOT)) {
            case "direct" -> true;
            case "postgres", "postgresql" -> false;
            default -> throw new SQLException("tlsNegotiation is direct or postgres, not '"
                    + value + "'", "08001");
        };
    }
}
