package space.seclume.redis;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;

import redis.clients.jedis.JedisSocketFactory;
import redis.clients.jedis.exceptions.JedisConnectionException;
import space.seclume.internal.SocketTransport;
import space.seclume.internal.TlsLayer;
import space.seclume.internal.TlsLayers;
import space.seclume.internal.TrustChoice;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * Connections for Jedis that are logged in before Jedis gets them - with the
 * password read into native memory, written from there, and wiped.
 *
 * <pre>
 * JedisSocketFactory sockets = SeclumeRedisSocketFactory.of(
 *         "rediss://cache:6380?user=orders&amp;provider=file&amp;path=/run/secrets/redis");
 * try (Jedis jedis = new Jedis(sockets)) { ... }
 * // pooled:
 * RedisClient redis = RedisClient.builder().connectionProvider(new PooledConnectionProvider(
 *         new ConnectionFactory(sockets, DefaultJedisClientConfig.builder().build()))).build();
 * </pre>
 *
 * <p>Jedis given a password keeps it as a {@code String} in its client
 * configuration and sends {@code AUTH} from a heap buffer at every connect.
 * Here Jedis is given no password at all: this factory opens the connection,
 * sends {@code AUTH [user] password} from a {@link SecretScope}, reads the
 * {@code +OK}, and hands Jedis the authenticated socket.
 *
 * <p>{@code rediss://} encrypts with seclume's own TLS 1.3 stack, checking the
 * certificate and the host name ({@code tlsRootCert=} or {@code tlsPin=} for
 * a CA the JVM does not know). Not the JDK's: {@code AUTH} would pass through
 * JSSE's record buffers, which are heap and never wiped. A server that does
 * not speak TLS 1.3 cannot be reached this way.
 *
 * <p>Options besides {@code user}, {@code tlsRootCert}, {@code tlsPin},
 * {@code connectTimeout} and {@code timeout} (milliseconds) are the secret
 * provider's, as in a seclume JDBC URL. A password in the URL is refused.
 */
public final class SeclumeRedisSocketFactory implements JedisSocketFactory {

    private final String host;
    private final int port;
    private final String user;
    private final boolean tls;
    private final TrustChoice.Choice trust;
    private final int connectTimeout;
    private final int timeout;
    private final SecretProvider secret;

    private SeclumeRedisSocketFactory(String host, int port, String user, boolean tls,
                                      TrustChoice.Choice trust, int connectTimeout, int timeout,
                                      SecretProvider secret) {
        this.host = host;
        this.port = port;
        this.user = user;
        this.tls = tls;
        this.trust = trust;
        this.connectTimeout = connectTimeout;
        this.timeout = timeout;
        this.secret = secret;
    }

    /** From a {@code redis://} or {@code rediss://} URL - see the class comment. */
    public static SeclumeRedisSocketFactory of(String url) {
        RedisUrl parsed = RedisUrl.parse(url);
        if (parsed.sentinelMasterId() != null || parsed.nodes().size() > 1) {
            throw new IllegalArgumentException("SeclumeRedisSocketFactory opens a single "
                    + "standalone socket; use SeclumeLettuce.client(url) for Sentinel or "
                    + "SeclumeLettuce.clusterClient(url) for a Redis Cluster");
        }
        return new SeclumeRedisSocketFactory(parsed.host(), parsed.port(), parsed.user(),
                parsed.tls(), parsed.trust(), parsed.connectTimeout(), parsed.timeout(),
                parsed.secret());
    }

    @Override
    public Socket createSocket() throws JedisConnectionException {
        space.seclume.jfr.SeclumeEvents.ConnectionOpen connecting =
                space.seclume.jfr.Observed.beginConnect();
        boolean connected = false;
        String encryption = null;
        try {
            TransportSocket socket = connect();
            connected = true;
            encryption = socket.encryption();
            return socket;
        } finally {
            space.seclume.jfr.Observed.endConnect(connecting, "redis", host + ":" + port, "",
                    encryption, connected);
        }
    }

    private TransportSocket connect() throws JedisConnectionException {
        SocketTransport transport = null;
        TlsLayer layer = null;
        try {
            transport = SocketTransport.connect(host, port, connectTimeout);
            // Before the handshake: set only after it, a server that took the
            // connection and said nothing held the handshake - and Jedis - for good.
            transport.networkTimeout(timeout);
            if (tls) {
                SocketTransport plain = transport;
                layer = TrustChoice.using(trust, () -> {
                    try {
                        return TlsLayers.start(TlsStack.SECLUME, plain, host, port, true);
                    } catch (IOException e) {
                        throw new SQLException(e.getMessage(), "08001", e);
                    }
                });
            }
            TransportSocket socket = new TransportSocket(transport, layer, host, port);
            socket.setSoTimeout(timeout);
            authenticate(socket);
            return socket;
        } catch (IOException | SQLException | RuntimeException e) {
            if (layer != null) {
                try {
                    layer.close();
                } catch (Exception ignored) {
                    // closing anyway
                }
            }
            if (transport != null) {
                transport.close();
            }
            if (e instanceof JedisConnectionException refused) {
                throw refused;
            }
            throw new JedisConnectionException("could not connect to Redis at " + host + ":"
                    + port + ": " + e.getMessage(), e);
        }
    }

    /**
     * {@code AUTH [user] password} as one RESP array, built and sent from
     * native memory, then the one-line answer.
     */
    private void authenticate(TransportSocket socket) throws IOException {
        space.seclume.jfr.SeclumeEvents.Authentication login =
                space.seclume.jfr.Observed.beginLogin();
        boolean loggedIn = false;
        try {
            send(socket);
            loggedIn = true;
        } finally {
            space.seclume.jfr.Observed.endLogin(login, "redis", host + ":" + port, "AUTH",
                    loggedIn);
        }
    }

    private void send(TransportSocket socket) throws IOException {
        try (SecretScope password = SecretScope.fromProvider(secret)) {
            int length = password.length();
            byte[] head = header(length);                         // no secret in it
            try (SecretScope command = SecretScope.allocate(head.length + length + 2)) {
                MemorySegment out = command.segment();
                MemorySegment.copy(head, 0, out, ValueLayout.JAVA_BYTE, 0, head.length);
                MemorySegment.copy(password.segment(), 0, out, head.length, length);
                out.set(ValueLayout.JAVA_BYTE, head.length + length, (byte) '\r');
                out.set(ValueLayout.JAVA_BYTE, head.length + length + 1, (byte) '\n');
                command.length(head.length + length + 2);
                socket.send(out.asSlice(0, command.length()).asByteBuffer());
            }
        }
        String answer = socket.readLine(secret);
        if (!answer.equals("+OK")) {
            // An error line names the reason (WRONGPASS, NOAUTH). A server that does
            // not know AUTH may name its arguments; readLine has masked the password.
            throw new JedisConnectionException("Redis refused the login"
                    + (user == null ? "" : " of " + user) + ": " + answer);
        }
    }

    /** Everything of the AUTH command before the password - public by construction. */
    private byte[] header(int passwordLength) {
        StringBuilder text = new StringBuilder(); // seclume-allow: the command head, the password is not in it
        if (user == null) {
            text.append("*2\r\n$4\r\nAUTH\r\n");
        } else {
            byte[] name = user.getBytes(StandardCharsets.UTF_8); // seclume-allow: the user name, which is public
            text.append("*3\r\n$4\r\nAUTH\r\n$").append(name.length).append("\r\n")
                    .append(user).append("\r\n");
        }
        text.append('$').append(passwordLength).append("\r\n");
        return text.toString().getBytes(StandardCharsets.UTF_8); // seclume-allow: the command head, no secret in it
    }

    /** For the tests: which way it is encrypted. */
    boolean encrypted() {
        return tls;
    }
}
