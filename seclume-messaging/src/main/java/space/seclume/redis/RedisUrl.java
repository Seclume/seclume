package space.seclume.redis;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import space.seclume.internal.ClientUrl;
import space.seclume.internal.KnownHosts;
import space.seclume.internal.TrustChoice;
import space.seclume.internal.UrlOptions;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * A {@code redis://}, {@code rediss://}, {@code redis-sentinel://} or
 * {@code rediss-sentinel://} URL as Jedis and Lettuce take it here: one or
 * more {@code host:port} nodes separated by commas, {@code user},
 * {@code sentinelMasterId} (with optional {@code sentinelUser} and
 * {@code sentinel-*} secret provider settings when Sentinel itself takes a
 * login), {@code tlsRootCert} or {@code tlsPin}, {@code connectTimeout} and
 * {@code timeout} in milliseconds - and the rest the secret provider's
 * options, as in a seclume JDBC URL. A password in the URL is refused.
 */
record RedisUrl(List<Node> nodes, String user, String sentinelMasterId, String sentinelUser,
                SecretProvider sentinelSecret, boolean tls, TrustChoice.Choice trust,
                int connectTimeout, int timeout, SecretProvider secret, List<String> discovered,
                boolean allowPlainDiscovery) {

    /** Whether {@code host:port} is one of the URL's own nodes - the Sentinels, with a master id. */
    boolean isListedNode(String host, int port) {
        for (Node node : nodes) {
            if (node.port() == port && KnownHosts.same(node.host(), host)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a node that discovery named - a cluster redirect, a topology
     * refresh, the master a Sentinel names - may be given the password: a host
     * of the URL, or one {@code cluster-hosts=} / {@code master-hosts=} allows
     * (a host, an IP, a {@code .suffix}, or {@code *} for any). Anything else
     * gets the placeholder: one forged {@code -MOVED} or Sentinel answer used to
     * send the password where it pointed.
     */
    boolean mayReceive(String host) {
        for (Node node : nodes) {
            if (KnownHosts.same(node.host(), host)) {
                return true;
            }
        }
        return KnownHosts.allowed(discovered, host);
    }

    record Node(String host, int port) {
    }

    String host() {
        return nodes.get(0).host();
    }

    int port() {
        return nodes.get(0).port();
    }

    static RedisUrl parse(String url) {
        if (url == null) {
            throw new IllegalArgumentException(
                    "a Redis URL begins with redis://, rediss://, redis-sentinel:// or rediss-sentinel://");
        }
        int schemeEnd = url.indexOf("://");
        if (schemeEnd <= 0) {
            throw new IllegalArgumentException(
                    "a Redis URL begins with redis://, rediss://, redis-sentinel:// or rediss-sentinel://");
        }
        String scheme = url.substring(0, schemeEnd);
        boolean tls;
        boolean sentinelScheme;
        switch (scheme) {
            case "redis" -> {
                tls = false;
                sentinelScheme = false;
            }
            case "rediss" -> {
                tls = true;
                sentinelScheme = false;
            }
            case "redis-sentinel" -> {
                tls = false;
                sentinelScheme = true;
            }
            case "rediss-sentinel" -> {
                tls = true;
                sentinelScheme = true;
            }
            default -> throw new IllegalArgumentException(
                    "a Redis URL begins with redis://, rediss://, redis-sentinel:// or rediss-sentinel://");
        }
        String rest = url.substring(schemeEnd + 3);
        int question = rest.indexOf('?');
        String authorityAndPath = question < 0 ? rest : rest.substring(0, question);
        String query = question < 0 ? null : rest.substring(question + 1);
        if (authorityAndPath.contains("@")) {
            throw new IllegalArgumentException("a user or password in front of the host is not "
                    + "taken: the password would be a String for the life of the application. "
                    + "Name the user with user= and the secret with provider= and path=");
        }
        String authority = authorityAndPath.endsWith("/")
                ? authorityAndPath.substring(0, authorityAndPath.length() - 1)
                : authorityAndPath;
        if (authority.isEmpty() || authority.contains("/")) {
            throw new IllegalArgumentException("a Redis URL names a host: redis://host:port?...");
        }
        Map<String, String> options = UrlOptions.of(query);
        String sentinelMasterId = removeFirst(options, "sentinelMasterId", "sentinel-master-id",
                "sentinelMaster");
        if (sentinelMasterId != null && sentinelMasterId.isBlank()) {
            throw new IllegalArgumentException(
                    "sentinelMasterId in the Redis URL is empty; set sentinelMasterId=<name>");
        }
        if (sentinelScheme && sentinelMasterId == null) {
            throw new IllegalArgumentException(
                    "a Sentinel URL needs sentinelMasterId=<name> in the query to name the master");
        }
        int defaultPort = sentinelMasterId != null ? 26379 : 6379;
        List<Node> nodes = parseNodes(authority, defaultPort);
        String user = options.remove("user");
        String sentinelUser = removeFirst(options, "sentinelUser", "sentinel-user");
        String sentinelAuth = removeFirst(options, "sentinelAuth", "sentinel-auth");
        List<String> discovered = new ArrayList<>();
        for (String key : new String[] {"cluster-hosts", "clusterHosts", "master-hosts",
                "masterHosts"}) {
            discovered.addAll(KnownHosts.list(options.remove(key)));
        }
        // A cluster asked over plain redis:// names its nodes in answers anybody
        // on the way can write: the data would go where they say. Allowed only
        // where the URL says so.
        String plainDiscovery = removeFirst(options, "allow-plain-discovery",
                "allowPlainDiscovery");
        if (plainDiscovery != null && !plainDiscovery.equals("true")
                && !plainDiscovery.equals("false")) {
            throw new IllegalArgumentException("allow-plain-discovery is true or false, not "
                    + ClientUrl.shown(plainDiscovery));
        }
        boolean allowPlainDiscovery = "true".equals(plainDiscovery);
        if (sentinelMasterId == null && (sentinelUser != null || sentinelAuth != null)) {
            throw new IllegalArgumentException("sentinelUser and sentinelAuth are for a Sentinel, "
                    + "and this URL names none: add sentinelMasterId=<name>");
        }
        int connectTimeout = millis(options.remove("connectTimeout"), 5000, 1, "connectTimeout");
        int timeout = millis(options.remove("timeout"), 2000, 0, "timeout");
        TrustChoice.Choice trust = TrustChoice.take(options, "");
        if (!tls && trust != null) {
            // One letter short of "only this server": the password went out in the clear.
            throw new IllegalArgumentException("tlsPin and tlsRootCert say whom to trust, and "
                    + scheme + ":// has no TLS to check anybody with - write "
                    + scheme.replace("redis", "rediss") + "://");
        }
        Map<String, String> sentinelOptions = UrlOptions.nested(options, "sentinel-");
        options.keySet().removeIf(name -> name.startsWith("sentinel-"));
        String inline = options.remove("sentinelPassword");
        if (inline != null) {
            sentinelOptions.put("password", inline);         // and refused, as one is anywhere
        }
        SecretProvider secret = SecretProviders.of(options);
        SecretProvider sentinelSecret = null;
        if (!sentinelOptions.isEmpty()) {
            sentinelSecret = SecretProviders.of(sentinelOptions);
        } else if (sentinelUser != null || "true".equalsIgnoreCase(sentinelAuth)) {
            sentinelSecret = secret;
        }
        return new RedisUrl(List.copyOf(nodes), user, sentinelMasterId, sentinelUser,
                sentinelSecret, tls, trust, connectTimeout, timeout, secret,
                List.copyOf(discovered), allowPlainDiscovery);
    }

    private static int millis(String text, int otherwise, int least, String name) {
        if (text == null) {
            return otherwise;
        }
        int value;
        try {
            value = Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            value = -1;
        }
        if (value < least) {
            throw new IllegalArgumentException(name + " is a number of milliseconds, " + least
                    + " or more");
        }
        return value;
    }

    private static List<Node> parseNodes(String authority, int defaultPort) {
        String[] parts = authority.split(",", -1);
        List<Node> nodes = new ArrayList<>(parts.length);
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                throw new IllegalArgumentException(
                        "a Redis URL names a host: redis://host:port?...");
            }
            URI single = ClientUrl.of("redis://" + trimmed, "Redis");
            String host = single.getHost();
            if (host == null || (single.getPath() != null && !single.getPath().isEmpty())) {
                throw new IllegalArgumentException(
                        "a Redis URL names a host: redis://host:port?...");
            }
            if (host.startsWith("[") && host.endsWith("]")) {
                host = host.substring(1, host.length() - 1);
            }
            int port = single.getPort() < 0 ? defaultPort : single.getPort();
            nodes.add(new Node(host, port));
        }
        return nodes;
    }

    private static String removeFirst(Map<String, String> options, String... keys) {
        for (String key : keys) {
            String value = options.remove(key);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static String decode(String text) {
        return java.net.URLDecoder.decode(text, StandardCharsets.UTF_8);
    }
}

