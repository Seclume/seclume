package space.seclume.oracle.jdbc;

import java.sql.SQLException;
import java.util.HashMap;
import java.util.Properties;

import space.seclume.internal.JdbcUrl;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.oracle.OracleSession;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * The JDBC URL of the Oracle driver.
 *
 * <p>Shape:
 * {@code jdbc:seclume:oracle://host:1521/service?user=...&provider=file&path=...}
 *
 * <p>The same shape as the other three drivers, and deliberately not Oracle's
 * own {@code thin:@//host:port/service} - one syntax for all four is worth more
 * than being familiar to one of them. What follows the port is the
 * <b>service name</b>, not a database: Oracle has no catalogs.
 *
 * <p>No {@code password}: the URL says <b>where</b> the password comes from. A
 * {@code password=} leads to an abort with a reason.
 */
final class OraUrl {

    static final String PREFIX = "jdbc:seclume:oracle:";
    static final int DEFAULT_PORT = 1521;

    private OraUrl() {
    }

    static boolean accepts(String url) {
        return url != null && url.startsWith(PREFIX);
    }

    static OracleSession.Settings settings(String url, Properties properties)
            throws SQLException {
        // jdbc:seclume:oracle:tns:ALIAS becomes the //host:port/service form.
        url = TnsNames.resolve(url, properties);
        JdbcUrl.Parsed parsed;
        try {
            parsed = JdbcUrl.parse(url, properties, PREFIX, DEFAULT_PORT);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        String authentication = parsed.option("authentication");
        space.seclume.oracle.OracleOsLogin osLogin = null;
        if (authentication != null && !authentication.isBlank()) {
            osLogin = switch (authentication.trim().toLowerCase(java.util.Locale.ROOT)) {
                case "kerberos" -> space.seclume.oracle.OracleOsLogin.KERBEROS;
                case "nts" -> space.seclume.oracle.OracleOsLogin.NTS;
                default -> throw new SQLException("authentication is kerberos or nts, or left "
                        + "out for a password login - not '" + authentication + "'", "08001");
            };
        }
        String user = parsed.option("user");
        if (osLogin != null) {
            user = "";                              // the system says who it is
        } else if (user == null || user.isBlank()) {
            throw new SQLException("no 'user' - seclume does not guess the database user");
        }
        if (parsed.database().isEmpty()) {
            throw new SQLException("no service name - it goes after the port, as in "
                    + PREFIX + "//host:1521/FREEPDB1", "08001");
        }

        SecretProvider secret;
        try {
            if (osLogin != null) {
                boolean nts = osLogin == space.seclume.oracle.OracleOsLogin.NTS;
                SecretProviders.requireAllowed(nts ? "nts" : "kerberos", "authentication="
                        + (nts ? "nts" : "kerberos") + " logs in with this process's "
                        + (nts ? "Windows session" : "Kerberos ticket"));
            }
            space.seclume.internal.jdbc.TlsMode tls =
                    space.seclume.internal.jdbc.TlsMode.of(parsed.option("tls", null));
            space.seclume.internal.TrustChoice.requireTlsForPin(parsed.options(), tls);
            if (tls == space.seclume.internal.jdbc.TlsMode.PREFER) {
                System.getLogger(OraUrl.class.getName()).log(System.Logger.Level.WARNING,
                        "tls=prefer is a connection in the clear on Oracle: a listener speaks TLS "
                        + "from the first byte or never, so there is nothing to try. Use "
                        + "tls=verify-full with the TCPS port, or say tls=off");
            }
            HashMap<String, String> secretOptions = new HashMap<>(parsed.options());
            parsed.bindSecretTarget(secretOptions);
            secret = osLogin != null ? osLogin : SecretProviders.of(secretOptions);
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
        try {
            return new OracleSession.Settings(parsed.host(), parsed.port(),
                    parsed.database(), user, secret,
                    parsed.number("connectTimeout", 10_000), parsed.hosts(),
                    ResultLimit.of(parsed.size("maxResultBytes", 0),
                            parsed.size("maxResultRows", 0)),
                    // Oracle has no negotiation: a TCPS listener speaks TLS
                    // from the first byte and a TCP one never does. So the
                    // default is off, and prefer - which means „try it" on the
                    // other drivers - can only mean off here too. Whoever
                    // wants encryption says require and points at the TCPS
                    // port, usually 2484.
                    space.seclume.internal.jdbc.TlsMode.of(
                            parsed.option("tls", null)),
                    space.seclume.internal.jdbc.TlsStack.of(
                            parsed.option("tlsStack", null)),
                    // A client certificate, when one is configured. Building
                    // it here rather than per connection is deliberate - see
                    // ClientIdentities: the key is loaded once and shared.
                    space.seclume.tls.ClientIdentities.of(parsed.options()),
                    // Oracle's own encryption, for listeners that require it
                    // (SQLNET.ENCRYPTION_SERVER) rather than offering TCPS.
                    space.seclume.oracle.net.AdvancedNegotiation.Mode.of(
                            parsed.option("nativeEncryption", null)),
                    // An account that has only the 11g password verifier
                    // (SHA-1) - off unless asked for by name.
                    legacyVerifier(parsed.option("legacyVerifier", null)),
                    // The user the sessions run as, opened through the
                    // login (proxy authentication) - see OracleSession.logInAgain.
                    sessionUser(parsed.option("sessionUser", null)));
        } catch (IllegalArgumentException e) {
            throw new SQLException(e.getMessage(), "08001", e);
        }
    }

    /** ojdbc's name for it, as a connection property and as a system property. */
    static final String J2EE13_COMPLIANT = "oracle.jdbc.J2EE13Compliant";

    /** {@code commitOutcome}: ask (the default), table or off - see OutcomeMode. */
    static space.seclume.internal.jdbc.OutcomeMode commitOutcome(String url, Properties properties)
            throws SQLException {
        String value;
        try {
            value = JdbcUrl.parse(TnsNames.resolve(url, properties), properties, PREFIX,
                    DEFAULT_PORT).option("commitOutcome", null);
        } catch (RuntimeException | SQLException e) {
            value = null;                     // reported by settings() already
        }
        return space.seclume.internal.jdbc.OutcomeMode.of(value, true);
    }

    /** The URL's or the properties' {@link #J2EE13_COMPLIANT}, as given; null when absent. */
    static String j2ee13Compliant(String url, Properties properties) {
        try {
            return JdbcUrl.parse(TnsNames.resolve(url, properties), properties, PREFIX,
                    DEFAULT_PORT).option(J2EE13_COMPLIANT, null);
        } catch (RuntimeException | SQLException e) {
            return null;                      // reported by settings() already
        }
    }

    /**
     * ojdbc's {@code oracle.jdbc.J2EE13Compliant}: {@code true} makes a
     * {@code FLOAT} column - {@code float(n)}, {@code real},
     * {@code double precision} - a {@code Double} to getObject and
     * {@code Types.FLOAT} to the metadata, where it is otherwise a
     * {@code BigDecimal} and {@code NUMERIC}. Its other effect, a
     * {@code TIMESTAMP} as {@code java.sql.Timestamp}, is seclume's at any
     * setting. The connection's value wins, then the system property, as in
     * ojdbc, which reads both per connection.
     *
     * <p>{@code true} or {@code false} in any case. ojdbc reads anything
     * else as false; seclume refuses it, since a value that was meant to
     * switch something on and does not would show only in the types of the
     * results.
     */
    static boolean j2ee13Compliant(String option) throws SQLException {
        String value = option != null ? option : System.getProperty(J2EE13_COMPLIANT);
        if (value == null || value.isBlank() || value.trim().equalsIgnoreCase("false")) {
            return false;
        }
        if (value.trim().equalsIgnoreCase("true")) {
            return true;
        }
        throw new SQLException(J2EE13_COMPLIANT + " is true or false, not '" + value + "'",
                "08001");
    }

    /** {@code sessionUser}: blank is none. */
    static String sessionUser(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /** {@code legacyVerifier=11g} allows the 11g verifier; nothing else is a value. */
    static boolean legacyVerifier(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        if (value.trim().equalsIgnoreCase("11g")) {
            return true;
        }
        throw new IllegalArgumentException("legacyVerifier takes 11g, not '" + value + "'");
    }
}
