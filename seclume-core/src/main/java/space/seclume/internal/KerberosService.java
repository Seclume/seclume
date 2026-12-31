package space.seclume.internal;

import java.util.Locale;

/**
 * The Kerberos service a server names for its own login - MariaDB in the plugin switch, Oracle in
 * the negotiation.
 *
 * <p>The ticket is for whatever name comes, and mutual authentication proves that the other end
 * holds the key of that name - not that it is the host this connection was made to. A server could
 * name somebody else's service, {@code HTTP/intranet}, and pass the ticket on to it. So the
 * service's host has to be the connection's. Where it is not - an alias, an address, a cluster's
 * common name - the JVM names the service: {@code -Dseclume.kerberos.services=mariadb/db1.example.com}.
 */
public final class KerberosService {

    /** The services a server may name beside its own host's, comma-separated, with or without realm. */
    public static final String SERVICES_PROPERTY = "seclume.kerberos.services";

    private KerberosService() {
    }

    /**
     * @param principal what the server named: {@code service/host}, perhaps with {@code @REALM}
     * @param host      the host the connection was made to, or null if that is not known
     * @throws IllegalArgumentException if the service is another host's
     */
    public static void requireHost(String principal, String host) {
        if (matches(principal, host) || listed(principal, System.getProperty(SERVICES_PROPERTY))) {
            return;
        }
        throw new IllegalArgumentException("the server names the Kerberos service "
                + ServerText.printable(principal) + ", which is not one of the host this "
                + "connection was made to (" + host + ") - no ticket was fetched. Connect to the "
                + "host by the name in its principal, or allow the service: -D" + SERVICES_PROPERTY
                + "=" + ServerText.printable(withoutRealm(principal)));
    }

    /** Whether the service's host is {@code host}; a name without a dot stands for its first label. */
    static boolean matches(String principal, String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String service = withoutRealm(principal);
        int slash = service.indexOf('/');
        if (slash < 1) {
            return false;                       // no host in it
        }
        if (service.indexOf('/', slash + 1) >= 0) { // mutation-equivalent: (> for >=) a second slash is never at 0
            return false;                       // a third part
        }
        String named = plain(service.substring(slash + 1));
        String own = plain(host);
        return !named.isEmpty() && (named.equals(own)
                || own.indexOf('.') < 0 && own.indexOf(':') < 0 && named.startsWith(own + "."));
    }

    static boolean listed(String principal, String services) {
        if (services == null) {
            return false;
        }
        for (String one : services.split(",")) {
            String allowed = one.strip();
            if (!allowed.isEmpty() && (allowed.equalsIgnoreCase(principal)
                    || allowed.indexOf('@') < 0
                            && allowed.equalsIgnoreCase(withoutRealm(principal)))) {
                return true;
            }
        }
        return false;
    }

    private static String withoutRealm(String principal) {
        int at = principal.lastIndexOf('@');
        return at < 0 ? principal : principal.substring(0, at);
    }

    private static String plain(String host) {
        String name = host.strip().toLowerCase(Locale.ROOT);
        return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
    }
}
