package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.Locale;

/**
 * How much encryption a connection asks for.
 *
 * <p>The names follow what the ecosystem already says, because a driver that
 * invents its own words for this makes people guess at exactly the setting
 * they must not guess at.
 *
 * <p>The important distinction is not on/off but **encrypted** against
 * **authenticated**: {@link #REQUIRE} stops somebody listening on the wire,
 * {@link #VERIFY_FULL} also stops somebody standing in the middle of it. A
 * driver that offers only the first and calls it „secure" is lying by omission,
 * so both are here and the difference is written down.
 */
public enum TlsMode {

    /** No TLS at all. The payload travels in the clear. */
    OFF,

    /**
     * Use TLS if the server offers it, carry on in the clear if it does not.
     * The certificate is not checked, so this protects against a listener and
     * not against a man in the middle.
     */
    PREFER,

    /** TLS or no connection — still without checking the certificate. */
    REQUIRE,

    /**
     * TLS, with the certificate checked against the trust store <b>and</b>
     * against the host that was dialled. The only mode that authenticates the
     * server.
     */
    VERIFY_FULL;

    /** Whether the certificate and the host name are checked. */
    public boolean verifies() {
        return this == VERIFY_FULL;
    }

    /** Whether a server that offers no TLS is an error. */
    public boolean demands() {
        return this == REQUIRE || this == VERIFY_FULL;
    }

    /**
     * Parses the value of a URL option or a property. Not given, it is
     * {@link #VERIFY_FULL}: a connection checks the server's certificate and
     * name unless the URL says otherwise - a weaker mode is a choice written
     * down, and named among the weakened settings.
     */
    public static TlsMode of(String value) throws SQLException {
        if (value == null || value.isEmpty()) {
            return VERIFY_FULL;
        }
        TlsMode mode = parse(value);
        if (isVerifyCa(value) && VERIFY_CA_SAID.compareAndSet(false, true)) {
            // pgjdbc's verify-ca checks the chain and not the name; this one
            // checks both. Stricter, but a server reached by an address its
            // certificate does not name is now refused - said once.
            System.getLogger("space.seclume").log(System.Logger.Level.INFO,
                    "seclume: tls=verify-ca is taken as verify-full - the host name is "
                            + "checked as well as the certificate chain");
        }
        if (mode != VERIFY_FULL && WEAKENED_SAID.add(mode)) {
            // Without Spring nothing else names it: once per mode and process.
            System.getLogger("space.seclume").log(System.Logger.Level.WARNING,
                    "seclume: a connection URL says tls=" + value + " - "
                            + (mode == OFF ? "no encryption" : "the server's certificate is not "
                            + "checked, so whoever stands in the middle is taken for the "
                            + "database") + "; verify-full is the default");
        }
        return mode;
    }

    private static final java.util.Set<TlsMode> WEAKENED_SAID =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    /** Whether verify-ca has been said to be verify-full - package-private for its test. */
    static final java.util.concurrent.atomic.AtomicBoolean VERIFY_CA_SAID =
            new java.util.concurrent.atomic.AtomicBoolean();

    private static boolean isVerifyCa(String value) {
        return "verify-ca".equals(value.toLowerCase(Locale.ROOT).replace('_', '-'));
    }

    private static TlsMode parse(String value) throws SQLException {
        return switch (value.toLowerCase(Locale.ROOT).replace('_', '-')) {
            case "off", "false", "disable", "disabled" -> OFF;
            case "prefer", "allow" -> PREFER;
            case "require" -> REQUIRE;
            // "true" is somebody asking for TLS, not for TLS that falls back to
            // the clear when a man in the middle leaves it out: up to 0.15.0 it
            // was prefer. The opposite of "false" is the default.
            case "verify-full", "verify-ca", "full", "true" -> VERIFY_FULL;
            default -> throw new SQLException("unknown tls mode \"" + value
                    + "\" - use off, prefer, require or verify-full", "08001");
        };
    }
}
