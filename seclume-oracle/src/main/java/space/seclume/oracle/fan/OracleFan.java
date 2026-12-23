package space.seclume.oracle.fan;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Predicate;

import space.seclume.internal.Transport;
import space.seclume.internal.Transports;
import space.seclume.internal.TrustChoice;
import space.seclume.oracle.OracleInstance;
import space.seclume.oracle.jdbc.OraConnection;
import space.seclume.tls.ClientHandshake;
import space.seclume.tls.TlsConnection;

/**
 * Fast Application Notification for a pool: subscribes to the Oracle
 * Notification Service (ONS) of a RAC cluster and, when an event says that a
 * service stopped on an instance, an instance or a database went down or a
 * node failed, hands the pool a predicate that picks the connections it
 * concerns - {@code SeclumePool.drain} closes the free ones at once and the
 * lent ones when they come back. Planned maintenance thereby costs no failed
 * request, and a failure costs no wait for a TCP timeout.
 *
 * <pre>{@code
 * OracleFan fan = OracleFan.subscribe(Map.of(
 *         "onsNodes", "rac1:6200,rac2:6200",
 *         "onsTlsPin", "sha256/..."), pool::drain);
 * }</pre>
 *
 * <p><b>TLS, the server checked by its key.</b> The cluster's ONS speaks TLS
 * with a certificate from the cluster's own wallet that names no host, so a
 * check by CA and host name has nothing to hold on to; {@code onsTlsPin}
 * pins the key of that certificate instead, as {@code tlsPin} does for a
 * database. Nothing is sent before the key matched.
 *
 * <p><b>Pin the cluster's CA, not the node.</b> The ONS makes a new
 * certificate with a new key each time it starts, signed by the CA in the
 * cluster's wallet - so a pin of the node's key stops matching at the next
 * ONS restart, and from then on no event arrives (a warning says so). The
 * CA's key stays: pinned, it holds along a chain whose signatures verify up
 * to that CA. Its pin, from any node - they share the wallet - is that of the
 * last certificate the ONS sends:
 * {@code openssl s_client -connect rac1:6200 -showcerts </dev/null
 * | awk '/BEGIN CERT/{c=""} {c=c $0 "\n"} /END CERT/{last=c} END{printf "%s", last}'
 * | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der
 * | openssl dgst -sha256 -binary | base64}, prefixed with {@code sha256/}.
 * The node's own key is still taken as a pin. {@code onsTls=off} subscribes in the clear
 * instead, which a cluster allows with {@code allowunsecuresubscriber}; what
 * a forged event could do then is close connections - availability, never a
 * secret - and it is still an explicit choice, not a fallback.
 *
 * <p>Every node is subscribed to at once, each on its own virtual thread,
 * and a node that drops is dialled again after a pause that grows to half a
 * minute; events from several nodes about one instance drain it once more,
 * which costs nothing.
 */
public final class OracleFan implements AutoCloseable {

    /** The ONS daemons, {@code host:port} separated by commas. */
    public static final String NODES = "onsNodes";
    /** {@code sha256/<base64>} of the key of the ONS certificate. */
    public static final String PIN = "onsTlsPin";
    /** {@code verify} (the default: TLS, the key pinned) or {@code off} (cleartext). */
    public static final String TLS = "onsTls";

    private static final System.Logger LOG = System.getLogger(OracleFan.class.getName());
    private static final int CONNECT_TIMEOUT_MILLIS = 10_000;
    private static final long LONGEST_PAUSE_MILLIS = 30_000;

    private record Node(String host, int port) {
    }

    private final List<Node> nodes;
    private final String pin;
    private final Consumer<Predicate<Connection>> drain;
    private final List<Thread> threads = new ArrayList<>();
    private final List<Transport> open = new ArrayList<>();
    private final AtomicLong events = new AtomicLong();
    private final AtomicLong drains = new AtomicLong();
    private volatile boolean closed;

    private OracleFan(List<Node> nodes, String pin, Consumer<Predicate<Connection>> drain) {
        this.nodes = nodes;
        this.pin = pin;
        this.drain = drain;
    }

    /**
     * Subscribes to every node named in {@code options} and drains through
     * {@code drain} from now on, until closed.
     *
     * @throws IllegalArgumentException for options that name no node, or
     *                                  neither a pin nor {@code onsTls=off}
     */
    public static OracleFan subscribe(Map<String, String> options,
            Consumer<Predicate<Connection>> drain) {
        Objects.requireNonNull(drain, "drain");
        Map<String, String> settings = new LinkedHashMap<>();
        options.forEach((name, value) -> settings.put(name.toLowerCase(Locale.ROOT), value));
        List<Node> nodes = nodes(settings.get(NODES.toLowerCase(Locale.ROOT)));
        String tls = settings.getOrDefault(TLS.toLowerCase(Locale.ROOT), "verify").trim();
        String pin = settings.get(PIN.toLowerCase(Locale.ROOT));
        if (tls.equalsIgnoreCase("off")) {
            if (pin != null) {
                throw new IllegalArgumentException(TLS + "=off and " + PIN
                        + " contradict each other: a pin needs TLS");
            }
            LOG.log(System.Logger.Level.WARNING, "seclume: ONS subscribed in the clear ("
                    + TLS + "=off) - anyone on the network path can forge events that close "
                    + "pooled connections");
        } else if (!tls.equalsIgnoreCase("verify")) {
            throw new IllegalArgumentException(TLS + " is verify or off, not '"
                    + space.seclume.internal.ServerText.printable(tls) + "'");
        } else if (pin == null || pin.isBlank()) {
            throw new IllegalArgumentException("the ONS is subscribed to over TLS with its key "
                    + "pinned: set " + PIN + "=sha256/<base64 of the SHA-256 of the key of "
                    + "the ONS certificate> (OracleFan's documentation shows how to read it), "
                    + "or " + TLS + "=off to subscribe in the clear");
        } else {
            pin = pin(pin);
        }
        OracleFan fan = new OracleFan(nodes, pin, drain);
        for (Node node : nodes) {
            fan.threads.add(Thread.ofVirtual().name("seclume-ons-" + node.host() + ":"
                    + node.port()).start(() -> fan.follow(node)));
        }
        return fan;
    }

    private static String pin(String text) {
        try {
            return TrustChoice.canonicalPin(text);
        } catch (SQLException malformed) {
            throw new IllegalArgumentException(malformed.getMessage().replace("tlsPin", PIN));
        }
    }

    static List<Node> nodes(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException(NODES + " names no ONS node - host:port, "
                    + "separated by commas, as in the cluster's ons.config");
        }
        List<Node> nodes = new ArrayList<>();
        for (String part : text.split(",")) {
            String item = part.trim();
            int colon = item.lastIndexOf(':');
            if (colon <= 0 || colon == item.length() - 1 || nodes.size() == 64) {
                throw new IllegalArgumentException(NODES + ": '"
                        + space.seclume.internal.ServerText.printable(item)
                        + "' is not host:port");
            }
            int port;
            try {
                port = Integer.parseInt(item.substring(colon + 1));
            } catch (NumberFormatException e) {
                port = -1;
            }
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException(NODES + ": '"
                        + space.seclume.internal.ServerText.printable(item)
                        + "' has no port 1 to 65535");
            }
            String host = item.substring(0, colon);
            if (host.startsWith("[") && host.endsWith("]")) {
                host = host.substring(1, host.length() - 1);
            }
            nodes.add(new Node(host, port));
        }
        return List.copyOf(nodes);
    }

    /** How many FAN events have arrived - for metrics and tests. */
    public long events() {
        return events.get();
    }

    /** How many of them were handed to the pool as a drain. */
    public long drains() {
        return drains.get();
    }

    /** One node, subscribed to and dialled again until closed. */
    private void follow(Node node) {
        long pause = 500;
        while (!closed) {
            try {
                subscribeTo(node);
                pause = 500;
            } catch (IOException | RuntimeException failure) {
                if (closed) {
                    return;
                }
                LOG.log(System.Logger.Level.DEBUG, () -> "seclume: ONS " + node.host() + ":"
                        + node.port() + ": " + failure.getMessage());
            }
            try {
                Thread.sleep(pause);
            } catch (InterruptedException e) {
                return;
            }
            pause = Math.min(LONGEST_PAUSE_MILLIS, pause * 2);
        }
    }

    private void subscribeTo(Node node) throws IOException {
        Transport transport = Transports.open(null, node.host(), node.port(),
                CONNECT_TIMEOUT_MILLIS);
        if (!track(transport)) {
            transport.close();
            return;
        }
        // Closed with the subscription: the TLS connection's keys go with it,
        // or each time a node is dialled again would leave a set behind.
        try (Stream stream = connect(transport, node);
             InputStream in = new java.io.BufferedInputStream(stream, 8192)) {
            Transports.loggedIn(transport);
            stream.write(connectMessage());
            stream.write(new OnsMessage("/subscribe", Map.of("Subscription", "",
                    "SubscriberID", "1"), new byte[0]).encode());
            while (!closed) {
                OnsMessage message = OnsMessage.read(in);
                if (message == null) {
                    return;
                }
                if (message.path().equals("/status")) {
                    String result = message.header("Result");
                    if (result != null && !result.equalsIgnoreCase("success")) {
                        throw new IOException("the ONS refused the subscription: "
                                + space.seclume.internal.ServerText.printable(
                                        String.valueOf(message.header("Message"))));
                    }
                    continue;
                }
                take(message);
            }
        } finally {
            untrack(transport);
            transport.close();
        }
    }

    /** The stream to a node, through TLS unless that is off, its key checked against the pin. */
    private Stream connect(Transport transport, Node node) throws IOException {
        if (pin == null) {
            return new Stream(transport, null);
        }
        // The check is the pin, below, before a byte is sent: the
        // certificate names no host for a chain check to bind.
        TlsConnection tls = ClientHandshake.connectWithoutAuthenticating(transport, node.host());
        String refused = pinned(tls.peerChain(), pin);
        if (refused != null) {
            tls.close();
            String message = "the ONS's certificate does not match the pin - " + PIN + " is "
                    + pin + ", " + node.host() + ":" + node.port() + " " + refused;
            // Loud, and once per answer: a pin that no longer matches - after
            // an ONS restart, with the node's key pinned - is no events at
            // all, and nobody looks at a debug log for that.
            if (!message.equals(lastRefusal.put(node, message))) {
                LOG.log(System.Logger.Level.WARNING, "seclume: no FAN events from "
                        + node.host() + ":" + node.port() + ": " + message);
            }
            throw new IOException(message);
        }
        lastRefusal.remove(node);
        return new Stream(transport, tls);
    }

    private final Map<Node, String> lastRefusal = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Whether the chain the ONS sent matches the pin: null if it does, what
     * it presented if not.
     *
     * <p>The pin is the key of the node's own certificate, or the key of the
     * cluster's CA that signed it. The ONS makes a new certificate, with a new
     * key, each time it starts - signed by the CA of the cluster's wallet,
     * which stays - so the CA's key is the pin that outlives an ONS restart.
     * A CA's pin holds only along signatures that verify, from the node's
     * certificate up to a certificate that is a CA, each within its dates; the
     * handshake has already checked that the node holds the key of its own
     * certificate.
     */
    static String pinned(List<java.security.cert.X509Certificate> chain, String pin) {
        if (chain.isEmpty()) {
            return "presented no certificate";
        }
        if (pin.equals(TrustChoice.pinOf(chain.get(0)))) {
            return null;
        }
        java.util.Date now = new java.util.Date();
        for (int ca = 1; ca < chain.size(); ca++) {
            if (!pin.equals(TrustChoice.pinOf(chain.get(ca)))) {
                continue;
            }
            if (chain.get(ca).getBasicConstraints() < 0) {
                return "presented the pinned key in a certificate that is not a CA";
            }
            try {
                for (int i = 0; i < ca; i++) {
                    chain.get(i).checkValidity(now);
                    chain.get(i).verify(chain.get(i + 1).getPublicKey());
                }
                chain.get(ca).checkValidity(now);
                return null;
            } catch (java.security.GeneralSecurityException broken) {
                return "presented a chain to the pinned CA that does not hold: "
                        + broken.getMessage();
            }
        }
        StringBuilder presented = new StringBuilder("presented ");
        for (int i = 0; i < chain.size(); i++) {
            presented.append(i == 0 ? "" : ", its CA ").append(TrustChoice.pinOf(chain.get(i)));
        }
        return presented.toString();
    }

    private static byte[] connectMessage() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Version", "6");
        headers.put("SelfId", "seclume");
        return new OnsMessage("/connect", headers, new byte[0]).encode();
    }

    /** An event from the ONS, handed to the pool if it says something went away. */
    void take(OnsMessage message) {
        String type = message.header("eventType");
        FanEvent event = FanEvent.parse(type, message.body());
        if (event == null) {
            return;
        }
        events.incrementAndGet();
        if (!event.isDown()) {
            return;
        }
        Predicate<OracleInstance> instances = concerns(event);
        if (instances == null) {
            return;
        }
        Predicate<Connection> which = at(instances);
        LOG.log(System.Logger.Level.INFO, () -> space.seclume.internal.ServerText.printable(
                "seclume: FAN " + event.kind() + " " + event.status() + " (" + event.reason()
                + ") - instance " + event.instance() + ", service " + event.service()
                + ", host " + event.host() + ": draining its connections"));
        drain.accept(which);
        drains.incrementAndGet();
    }

    /**
     * The connections an event that something went down concerns, or null
     * if it names nothing to match.
     */
    static Predicate<OracleInstance> concerns(FanEvent event) {
        String kind = event.kind() == null ? "" : event.kind().toUpperCase(Locale.ROOT);
        String database = event.database();
        String instance = event.instance();
        String service = event.service();
        String host = event.host();
        if ("nodedown".equalsIgnoreCase(event.status()) || kind.equals("NODE")) {
            if (host == null) {
                return null;
            }
            return i -> equal(host, i.host());
        }
        Predicate<OracleInstance> sameDatabase = i -> database == null || i.database() == null
                || equal(database, i.database());
        switch (kind) {
            case "DATABASE":
                if (database == null) {
                    return null;
                }
                return i -> equal(database, i.database());
            case "INSTANCE":
                if (instance == null) {
                    return null;
                }
                return sameDatabase.and(i -> equal(instance, i.instance()));
            case "SERVICEMEMBER", "SERVICE":
                if (service == null) {
                    return null;
                }
                return sameDatabase.and(i -> (instance == null || equal(instance, i.instance()))
                        && sameService(service, i));
            default:
                return null;
        }
    }

    private static Predicate<Connection> at(Predicate<OracleInstance> test) {
        return connection -> {
            try {
                if (!connection.isWrapperFor(OraConnection.class)) {
                    return false;
                }
                OracleInstance instance = connection.unwrap(OraConnection.class).instance();
                return instance != null && test.test(instance);
            } catch (SQLException e) {
                return false;
            }
        };
    }

    /** The event's service, with or without the domain, against the connection's. */
    private static boolean sameService(String service, OracleInstance at) {
        String own = at.service();
        if (own == null) {
            return false;
        }
        if (equal(service, own)) {
            return true;
        }
        String domain = at.domain();
        if (domain != null && !domain.isEmpty()) {
            return equal(service, own + "." + domain) || equal(service + "." + domain, own);
        }
        return false;
    }

    private static boolean equal(String a, String b) {
        return a != null && b != null && a.equalsIgnoreCase(b);
    }

    private synchronized boolean track(Transport transport) {
        if (closed) {
            return false;
        }
        open.add(transport);
        return true;
    }

    private synchronized void untrack(Transport transport) {
        open.remove(transport);
    }

    /** Ends every subscription and waits a little for the threads to go. */
    @Override
    public void close() {
        List<Transport> closing;
        synchronized (this) {
            closed = true;
            closing = List.copyOf(open);
        }
        for (Transport transport : closing) {
            transport.close();
        }
        for (Thread thread : threads) {
            thread.interrupt();
            try {
                thread.join(Duration.ofSeconds(2));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    /** The bytes of one subscription, through TLS or not, as a stream. */
    private static final class Stream extends InputStream {

        private final Transport transport;
        private final TlsConnection tls;
        private final ByteBuffer one = ByteBuffer.allocate(1); // seclume-allow: ONS messages carry public cluster state, never a secret

        Stream(Transport transport, TlsConnection tls) {
            this.transport = transport;
            this.tls = tls;
        }

        void write(byte[] bytes) throws IOException {
            ByteBuffer out = ByteBuffer.wrap(bytes);
            while (out.hasRemaining()) {
                if (tls != null) {
                    tls.write(out);
                } else {
                    transport.write(out);
                }
            }
        }

        @Override
        public int read() throws IOException {
            one.clear();
            int n = read(one.array(), 0, 1);
            return n <= 0 ? -1 : one.array()[0] & 0xff;
        }

        @Override
        public int read(byte[] into, int offset, int length) throws IOException {
            if (length == 0) {
                return 0;
            }
            ByteBuffer target = ByteBuffer.wrap(into, offset, length);
            int n;
            do {
                n = tls != null ? tls.read(target) : transport.read(target);
            } while (n == 0);
            return n;
        }

        @Override
        public void close() {
            if (tls != null) {
                tls.close();
            }
        }
    }

    @Override
    public String toString() {
        return "OracleFan" + nodes + (pin == null ? " (cleartext)" : "");
    }
}
