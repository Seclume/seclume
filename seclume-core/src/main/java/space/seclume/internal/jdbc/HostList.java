package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Several servers for one database, and the order to try them in.
 *
 * <p>This is failover at the moment of connecting - the case that covers a
 * rolling update, a restarted node, a switched-over cluster. It is deliberately
 * the whole of it: a connection that is already open cannot be moved, and
 * pretending otherwise is how a driver quietly runs a statement twice.
 *
 * <p><b>Which failure moves on to the next server.</b> Only a connection one -
 * SQLState class {@code 08}. A rejected password or a missing database is not a
 * reason to ask the next server the same question: the answer would be the
 * same, and on the way there the account collects failed logins on every node
 * in the list. Those errors are passed straight through.
 *
 * <p>The last server that worked is tried first next time. Without that, a
 * list whose first entry is down pays for the timeout on every single connect,
 * which turns a failover into a permanent slowdown.
 *
 * <p><b>Or the best one, with {@code hostSelection=quality}.</b> Every attempt
 * is measured either way - connect time, failures, the role a server reported
 * - in {@link HostQuality}, which the whole process shares. With
 * {@code quality} the order is taken from there: servers in a back-off after
 * a failure last, the rest fastest and most reliable first, and a server whose
 * measurement has gone stale tried once to renew it. That is the part of a
 * load balancer a driver can do honestly, because it is only about which
 * server the next connection goes to.
 */
public final class HostList {

    /**
     * One server: where it listens.
     *
     * <p>The host is a name, an IPv4 address or an IPv6 address - nothing
     * else, checked here for every driver and for every list: the URL's
     * first host, its failover hosts, and what a topology adds. It goes into
     * DNS, into the TLS server name and into log lines; a space, a slash, an
     * {@code @} or a control character in it was taken as it stood.
     */
    public record Host(String host, int port) {

        public Host {
            host = checked(host);
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("port " + port + " is not a port");
            }
        }

        private static String checked(String host) {
            if (host == null || host.isEmpty() || host.length() > 253) {
                throw new IllegalArgumentException("no usable host name: "
                        + (host == null ? "none" : host.isEmpty() ? "empty" : "too long"));
            }
            int before = host.indexOf('@');
            if (before >= 0) {
                throw new IllegalArgumentException("not a host name or an address - character "
                        + (before + 1) + " is not one a host has: nothing comes before a host, "
                        + "no user@ and no user:password@");
            }
            boolean bracketed = host.startsWith("[") && host.endsWith("]");
            String inner = bracketed ? host.substring(1, host.length() - 1) : host;
            boolean v6 = inner.indexOf(':') >= 0;
            for (int i = 0; i < inner.length(); i++) {
                char c = inner.charAt(i);
                boolean fine = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '.' || c == '-'
                        || (!v6 && c == '_')                     // _service names in DNS
                        || (v6 && (c == ':' || c == '%'));        // fe80::1%eth0
                if (!fine) {
                    // As far as it is a host: behind that may stand what a URL of another
                    // driver has there, "db;password=...", and messages are logged.
                    throw new IllegalArgumentException("the host \"" + inner.substring(0, i)
                            + "...\" is not a host name or an address - character " + (i + 1)
                            + " is not one a host has");
                }
            }
            if (bracketed && !v6) {
                throw new IllegalArgumentException("brackets are for an IPv6 address, not "
                        + host);
            }
            return host;
        }

        @Override
        public String toString() {
            return host + ":" + port;
        }
    }

    /** What opens a connection to one server. */
    @FunctionalInterface
    public interface Opener<T> {
        T open(Host host) throws SQLException;
    }

    private final List<Host> hosts;
    /**
     * Which kind of server this list is looking for.
     *
     * <p>It lives here rather than in each driver's settings for a plain
     * reason: it is a property of the list, not of the connection, and the
     * four settings records would otherwise each grow a component and eight
     * constructors would each grow an argument. A list of one with no
     * preference behaves exactly as it always did.
     */
    private final TargetServer target;
    /** How the next server is chosen - see {@link HostSelection}. */
    private final HostSelection selection;
    /** The one that worked last - tried first, so a dead head costs nothing. */
    private volatile int preferred;

    private HostList(List<Host> hosts, TargetServer target) {
        this(hosts, target, HostSelection.ORDERED);
    }

    private HostList(List<Host> hosts, TargetServer target, HostSelection selection) {
        this(hosts, target, selection, null);
    }

    private HostList(List<Host> hosts, TargetServer target, HostSelection selection,
                     ClusterTopology topology) {
        this.hosts = List.copyOf(hosts);
        this.target = target;
        this.selection = selection;
        this.topology = topology;
    }

    /** Asked for the cluster's members before each open - see ClusterTopology; null for none. */
    private final ClusterTopology topology;

    /** The same servers, and a cluster to ask where its leader is now. */
    public HostList discovering(ClusterTopology cluster) {
        return cluster == null ? this : new HostList(hosts, target, selection, cluster);
    }

    /** The cluster this list asks, or null. */
    public ClusterTopology topology() {
        return topology;
    }

    /**
     * The list for this attempt: the cluster's members as it reports them now,
     * or these hosts when there is no cluster to ask or it does not answer.
     */
    private HostList current() {
        if (topology == null) {
            return this;
        }
        List<Host> members = topology.hosts(target);
        return members.isEmpty() ? new HostList(hosts, target, selection)
                : new HostList(members, target, HostSelection.ORDERED);
    }

    /** The same servers, looking for a particular kind of one. */
    public HostList looking(TargetServer wanted) {
        return wanted == target ? this : new HostList(hosts, wanted, selection, topology);
    }

    /** The same servers, chosen between the way this says. */
    public HostList selecting(HostSelection how) {
        return how == selection ? this : new HostList(hosts, target, how, topology);
    }

    /** How this list picks - {@link HostSelection#ORDERED} unless told. */
    public HostSelection selection() {
        return selection;
    }

    /**
     * The order of this attempt, as indices.
     *
     * <p>{@code ORDERED}: the list as written, starting at the one that
     * worked last. {@code QUALITY}: whatever {@link HostQuality} ranks best.
     */
    private int[] attemptOrder() {
        if (selection == HostSelection.QUALITY) {
            return HostQuality.order(hosts, target);
        }
        int[] order = new int[hosts.size()];
        int start = preferred;
        for (int i = 0; i < order.length; i++) {
            order[i] = (start + i) % hosts.size();
        }
        return order;
    }

    /** Opens one, and writes down how it went. */
    private static <T> T measured(Opener<T> opener, Host host) throws SQLException {
        long began = System.nanoTime();
        try {
            T opened = opener.open(host);
            HostQuality.succeeded(host, System.nanoTime() - began);
            return opened;
        } catch (SQLException e) {
            if (isUnreachable(e)) {
                HostQuality.failed(host);
            }
            throw e;
        }
    }

    /** What this list is looking for - {@link TargetServer#ANY} unless told. */
    public TargetServer target() {
        return target;
    }

    /** A single server, the ordinary case. */
    public static HostList of(String host, int port) {
        return new HostList(List.of(new Host(host, port)), TargetServer.ANY);
    }

    /**
     * Reads {@code db1:5432,db2:5432,db3} - the port may be left out and is
     * then the default one. Blanks around the commas are allowed because
     * people put them there.
     *
     * @throws IllegalArgumentException if the text names no server at all, or
     *         a port that is not a port - a typo here is better found at
     *         startup than at three in the morning
     */
    public static HostList parse(String text, int defaultPort) {
        List<Host> found = new ArrayList<>();
        for (String part : text.split(",")) {
            String entry = part.strip();
            if (entry.isEmpty()) {
                continue;
            }
            int colon = entry.lastIndexOf(':');
            // IPv6 in brackets: the colon inside is not a port separator.
            int bracket = entry.lastIndexOf(']');
            if (colon > bracket) {
                String host = entry.substring(0, colon).strip();
                String port = entry.substring(colon + 1).strip();
                found.add(new Host(host, parsePort(port, host)));
            } else {
                found.add(new Host(entry, defaultPort));
            }
        }
        if (found.isEmpty()) {
            throw new IllegalArgumentException("no server in the host list");
        }
        return new HostList(found, TargetServer.ANY);
    }

    /** The host is named and what stands for the port is not: it may be a password. */
    private static int parsePort(String text, String host) {
        int port = 0;
        if (text.length() <= 5 && text.chars().allMatch(c -> c >= '0' && c <= '9')
                && !text.isEmpty()) {
            port = Integer.parseInt(text);
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("what follows the host "
                    + new Host(host, 1).host() + " is no port - one is a number up to 65535");
        }
        return port;
    }

    /** The servers, in the order they were configured. */
    public List<Host> hosts() {
        return hosts;
    }

    /** The first server - what a driver reports as "the" host. */
    public Host first() {
        return hosts.get(0);
    }

    public int size() {
        return hosts.size();
    }

    /** The list as it is written in a URL - {@code parse} reads this back. */
    public String text() {
        StringBuilder text = new StringBuilder(); // seclume-allow: server names, not a secret
        for (Host host : hosts) {
            if (text.length() > 0) {
                text.append(',');
            }
            text.append(host.host()).append(':').append(host.port());
        }
        return text.toString();
    }

    /**
     * What a freshly opened connection says about the server behind it, and
     * how to give it back when it is the wrong one.
     *
     * <p>Two methods rather than one because a rejected connection has to be
     * closed, and only the caller knows how. A host list that left them open
     * would leak one per attempt, which on a three-node cluster asked for a
     * primary is two leaked sessions every time the primary moves.
     */
    public interface Roles<T> {

        /** Asks the server, or answers {@link ServerRole#UNKNOWN}. */
        ServerRole of(T opened) throws SQLException;

        /** Gives back a connection to a server that was the wrong kind. */
        void giveBack(T opened);
    }

    /**
     * The same, but only accepting a server of the kind asked for.
     *
     * <p>This is the difference between failing over and knowing where to.
     * Without it a list of three opens a connection to whichever node answers
     * first - and after a switchover that is a standby, so the application
     * connects successfully and fails on its first write, at exactly the
     * moment a cluster is least able to explain itself.
     *
     * <p>A server of the wrong kind is treated like one that did not answer:
     * closed, recorded, and the next one tried. <b>It is not an error on its
     * own</b> - a standby in a list asked for a primary is a normal state of
     * affairs during a switchover, not a misconfiguration.
     *
     * <p>When none of them fits, the message says what each one said. "None of
     * the 3 servers could be reached" would be wrong and, worse, would send
     * whoever reads it to look at the network.
     */
    public <T> T open(Opener<T> opener, Roles<T> roles) throws SQLException {
        if (topology != null) {
            return current().open(opener, roles);
        }
        TargetServer wanted = target;
        if (!wanted.needsToAsk()) {
            return open(opener);
        }
        int[] order = attemptOrder();
        SQLException failure = null;
        List<String> refused = new ArrayList<>();
        for (int i = 0; i < order.length; i++) {
            int index = order[i];
            Host host = hosts.get(index);
            Host next = hosts.get(order[(i + 1) % order.length]);
            T opened = null;
            // Begun here and committed only where this server is passed over:
            // what the event measures is how long it took to not answer, and
            // that clock starts before the attempt, not after it fails.
            space.seclume.jfr.SeclumeEvents.Failover attempt =
                    space.seclume.jfr.Observed.beginAttempt();
            try {
                opened = measured(opener, host);
                ServerRole role = roles.of(opened);
                HostQuality.role(host, role);
                if (wanted.accepts(role)) {
                    preferred = index;
                    return opened;
                }
                refused.add(host + " is a " + role.name().toLowerCase(java.util.Locale.ROOT));
                roles.giveBack(opened);
                opened = null;
                // Recorded like a failover, because that is what it is: this
                // connection is going somewhere else, and which node was
                // passed over is the fact somebody will want afterwards.
                space.seclume.jfr.Observed.failover(attempt, host.toString(), next.toString(),
                        "not the " + wanted + " this connection asked for", i + 1);
            } catch (SQLException e) {
                if (opened != null) {
                    roles.giveBack(opened);
                }
                if (!isUnreachable(e)) {
                    throw e;
                }
                if (failure != null) {
                    e.addSuppressed(failure);
                }
                failure = e;
                space.seclume.jfr.Observed.failover(attempt, host.toString(), next.toString(),
                        e.getMessage(), i + 1);
            }
        }
        if (refused.isEmpty()) {
            throw unreachable(failure);
        }
        String reached = String.join(", ", refused);
        throw new SQLException("no server in " + hosts + " is a " + wanted
                + " - " + reached + (failure == null ? ""
                        : ", and the rest could not be reached: " + failure.getMessage()),
                "08004", failure);
    }

    /**
     * Opens a connection, taking the next server when one cannot be reached.
     *
     * <p>What comes back is the first connection that worked. If none did, the
     * failure of the last server is thrown with the others attached as
     * suppressed exceptions - all of them, because "the database is not
     * reachable" without saying what each server answered is a message that
     * helps nobody.
     */
    public <T> T open(Opener<T> opener) throws SQLException {
        if (topology != null) {
            return current().open(opener);
        }
        if (hosts.size() == 1) {
            return opener.open(hosts.get(0));       // nothing to fail over to, nothing to rank
        }
        int[] order = attemptOrder();
        SQLException failure = null;
        for (int i = 0; i < order.length; i++) {
            int index = order[i];
            Host host = hosts.get(index);
            Host next = hosts.get(order[(i + 1) % order.length]);
            space.seclume.jfr.SeclumeEvents.Failover attempt =
                    space.seclume.jfr.Observed.beginAttempt();
            try {
                T opened = measured(opener, host);
                preferred = index;                  // this one answers, ask it first
                return opened;
            } catch (SQLException e) {
                if (!isUnreachable(e)) {
                    throw e;                        // not the server's fault
                }
                if (failure != null) {
                    e.addSuppressed(failure);
                }
                failure = e;
                // Recorded here rather than where the connection finally
                // succeeds, because the interesting fact is which server did
                // not answer - and on a run where none of them does, that is
                // the only place it is known.
                space.seclume.jfr.Observed.failover(attempt, host.toString(), next.toString(),
                        e.getMessage(), i + 1);
            }
        }
        throw unreachable(failure);
    }

    private SQLException unreachable(SQLException failure) {
        String reason = failure == null ? "no candidate server" : failure.getMessage();
        return new SQLException("none of the " + hosts.size() + " servers could be reached ("
                + hosts + "): " + reason, "08001", failure);
    }

    /**
     * SQLState class 08 - the connection, as opposed to what was asked - and a server that is
     * there and lets nobody in: PostgreSQL shutting down (57P01, 57P02), starting up or
     * recovering (57P03), or full (53300). The next one is asked, as after a refused connect.
     */
    private static boolean isUnreachable(SQLException failure) {
        String state = failure.getSQLState();
        return state != null && (state.startsWith("08") || state.equals("57P01")
                || state.equals("57P02") || state.equals("57P03") || state.equals("53300"));
    }

    @Override
    public String toString() {
        return hosts.toString();
    }
}
