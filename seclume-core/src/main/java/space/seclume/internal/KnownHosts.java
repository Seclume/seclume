package space.seclume.internal;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Which servers a credential may go to, where the servers name each other: a cluster's nodes, a
 * failover target. What a URL lists - a host, an address, a {@code .suffix}, or {@code *} for
 * any - and nothing else.
 */
public final class KnownHosts {

    private KnownHosts() {
    }

    /** {@code a,b,.example.com} as a list, in lower case; null is none. */
    public static List<String> list(String written) {
        List<String> hosts = new ArrayList<>();
        if (written != null) {
            for (String one : written.split(",")) {
                if (!one.isBlank()) {
                    hosts.add(bare(one.trim().toLowerCase(Locale.ROOT)));
                }
            }
        }
        return hosts;
    }

    /** Whether one of {@code allowed} means {@code host}. */
    public static boolean allowed(List<String> allowed, String host) {
        String name = bare(host.toLowerCase(Locale.ROOT));
        for (String one : allowed) {
            if (one.equals("*") || one.startsWith(".") && name.endsWith(one) || same(one, name)) {
                return true;
            }
        }
        return false;
    }

    /** The same name, or the same address however it is written. No name is looked up. */
    public static boolean same(String a, String b) {
        String one = bare(a);
        String other = bare(b);
        if (one.equalsIgnoreCase(other)) {
            return true;
        }
        // An IPv6 address has many spellings: 2001:db8::1 comes back from a resolver as
        // 2001:db8:0:0:0:0:0:1.
        InetAddress first = address(one);
        return first != null && first.equals(address(other));
    }

    /** Whether that is an address by its digits, and no name. */
    public static boolean isAddress(String host) {
        return address(bare(host)) != null;
    }

    /** An address by its digits, or null for a name. */
    private static InetAddress address(String host) {
        if (host.isEmpty() || host.indexOf(':') < 0 && !Character.isDigit(host.charAt(0))) {
            return null;
        }
        try {
            return InetAddress.ofLiteral(host);
        } catch (IllegalArgumentException aName) {
            return null;
        }
    }

    private static String bare(String host) {
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1)
                : host;
    }
}
