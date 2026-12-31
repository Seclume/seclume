package space.seclume.nats;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Map;
import java.util.WeakHashMap;

import io.nats.client.Options;
import io.nats.client.impl.SocketDataPort;
import space.seclume.internal.GuardedReplies;
import space.seclume.internal.KnownHosts;
import space.seclume.internal.TlsLayer;
import space.seclume.internal.TlsLayers;
import space.seclume.internal.Transport;
import space.seclume.internal.TrustChoice;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.jfr.Observed;
import space.seclume.secret.SecretScope;

/**
 * A NATS {@link io.nats.client.impl.DataPort} (extending {@link SocketDataPort})
 * backed by seclume's {@link TlsLayer}.
 *
 * <p>When the connection is configured for a password or token login, the
 * client is given {@link SeclumeNats#PLACEHOLDER}. This port intercepts the
 * initial {@code CONNECT {...}\r\n} command line on {@link #write(byte[], int)},
 * verifies that the client did not set a password or token of its own, and
 * replaces the placeholder in native memory with the JSON-escaped secret from
 * the {@link space.seclume.secret.SecretProvider} before handing the buffer to
 * seclume's TLS 1.3 cipher. Everything after that first line is passed through
 * unchanged.
 */
public final class SeclumeNatsDataPort extends SocketDataPort {

    private static final int MAX_HANDSHAKE_BYTES = 64 * 1024;
    private static final byte[] CONNECT_PREFIX =
            "CONNECT {".getBytes(StandardCharsets.US_ASCII); // seclume-allow: protocol prefix - public
    private static final byte[] PLACEHOLDER_BYTES =
            SeclumeNats.PLACEHOLDER.getBytes(StandardCharsets.US_ASCII); // seclume-allow: the placeholder - not a secret

    private static final Map<Options, NatsSettings> REGISTRY = new WeakHashMap<>();

    static void register(Options options, NatsSettings settings) {
        synchronized (REGISTRY) {
            REGISTRY.put(options, settings);
        }
    }

    private Options options;
    private NatsSettings settings;
    private volatile Transport transport;
    private volatile TlsLayer tls;
    /** The server's answers until the login is over, for a login with a secret in it. */
    private volatile GuardedReplies answers;

    private volatile boolean handshakeDone;
    private byte[] handshakeLine = new byte[512];
    private int handshakeLen;

    /** Instantiated reflectively by {@link Options#buildDataPort()}. */
    public SeclumeNatsDataPort() {
    }

    @Override
    public void afterConstruct(Options options) {
        this.options = options;
        synchronized (REGISTRY) {
            this.settings = REGISTRY.get(options);
        }
        if (this.settings == null) {
            // SeclumeNats.configure() names this port, and only build()
            // registers what it needs: without that the connection went out
            // with neither the pin nor the root CA, the login line unfilled.
            throw new IllegalStateException("these NATS Options name seclume's data port but "
                    + "were not built by SeclumeNats.build(builder, url) - builder.build() "
                    + "alone registers no TLS trust and no credentials; refused");
        }
        if (this.settings.mode != NatsSettings.AuthMode.PASSWORD
                && this.settings.mode != NatsSettings.AuthMode.TOKEN) {
            this.handshakeDone = true;
        } else {
            this.answers = new GuardedReplies(new Lines());
        }
    }

    private void ensureOpened() throws IOException {
        if (this.transport != null) {
            return;
        }
        if (this.socket == null || this.in == null || this.out == null) {
            throw new IOException("NATS socket was not opened");
        }
        if (closed) {
            throw new IOException("the NATS data port is closed");
        }
        this.transport = new SocketStreamTransport(this.socket, this.in, this.out, writeTimeout());
        this.handshakeDone = settings == null
                || (settings.mode != NatsSettings.AuthMode.PASSWORD
                    && settings.mode != NatsSettings.AuthMode.TOKEN);
    }

    /** jnats' {@code socketWriteTimeout}, which its own port has a watch for. */
    private int writeTimeout() {
        java.time.Duration wanted = options == null ? null : options.getSocketWriteTimeout();
        return (int) Math.min(Integer.MAX_VALUE,
                (wanted == null ? Options.DEFAULT_SOCKET_WRITE_TIMEOUT : wanted).toMillis());
    }

    /** INFO and what follows it: lines, of which PONG says that the login was taken. */
    private static final class Lines implements GuardedReplies.Units {

        @Override
        public int first(MemorySegment data, int length) {
            for (int i = 0; i < length; i++) {
                if (data.get(JAVA_BYTE, i) == '\n') {
                    return i + 1;
                }
            }
            return -1;
        }

        @Override
        public boolean last(MemorySegment line, int length) {
            return length >= 4 && letter(line, 0) == 'P' && letter(line, 1) == 'O'
                    && letter(line, 2) == 'N' && letter(line, 3) == 'G';
        }

        /** Not in PONG alone, PING, +OK and INFO, which is JSON the client reads. */
        @Override
        public boolean mayRepeat(MemorySegment line, int length) {
            return !(last(line, length) && length <= 6
                    || length <= 6 && (is(line, length, "PING") || is(line, length, "+OK"))
                    || is(line, length, "INFO"));
        }

        private static boolean is(MemorySegment line, int length, String word) {
            for (int i = 0; i < word.length(); i++) {
                if (i >= length || Character.toUpperCase(line.get(JAVA_BYTE, i))
                        != word.charAt(i)) {
                    return false;
                }
            }
            return true;
        }

        private static int letter(MemorySegment line, int at) {
            return line.get(JAVA_BYTE, at) & 0xdf;
        }
    }

    /**
     * Whom the certificate has to name. A server of the cluster that {@code cluster-hosts} lists
     * is checked by its own name, as jnats does it, and may have the credential; every other
     * one by the URL's, which it has where the nodes share a certificate, and is refused
     * where it has not. {@code tlsServerName} of the application's own options goes first.
     *
     * <p>jnats looks names up itself, and {@code host} is an address by then; {@code tlsHost}
     * is the name it was, or that of the server that told of an address. Only where there is
     * no name it is the address that counts: with {@code cluster-hosts=*} the URL's own
     * server was to have a certificate for its address.
     */
    private String nameToCheck() {
        if (settings == null) {
            return tlsHost != null ? tlsHost : host;
        }
        if (options != null && options.getTlsServerName() != null) {
            return tlsHost;
        }
        String server = tlsHost != null ? tlsHost : host;
        return server == null || KnownHosts.same(server, settings.host)
                || !KnownHosts.allowed(settings.clusterHosts, server) ? settings.host : server;
    }

    @Override
    public void upgradeToSecure() throws IOException {
        if (tls != null) {
            return;
        }
        ensureOpened();
        GuardedReplies clear = answers;
        if (clear != null && !clear.empty() || behindInfo) {
            throw new IOException("the server sent more than its INFO ahead of the TLS handshake - "
                    + "whoever is on the way can have written that");
        }
        Transport plain = this.transport;
        String peerHost = nameToCheck();
        TrustChoice.Choice trust = settings != null ? settings.trust : null;
        java.net.Socket connected = this.socket;
        int before = connected.getSoTimeout();
        if (settings != null) {
            // A read has no limit unless the URL sets one, and a handshake has to have one.
            connected.setSoTimeout(Math.max(settings.connectTimeout, 1));
        }
        try {
            this.tls = TrustChoice.using(trust, () -> {
                try {
                    return TlsLayers.start(TlsStack.SECLUME, plain, peerHost, this.port, true);
                } catch (IOException e) {
                    throw new SQLException(e.getMessage(), "08001", e);
                }
            });
            this.isSecure = true;
        } catch (SQLException e) {
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getMessage(), e);
        } finally {
            if (!connected.isClosed()) {
                connected.setSoTimeout(before);
            }
        }
    }

    @Override
    public int read(byte[] dst, int off, int len) throws IOException {
        if (len == 0) {
            return 0;
        }
        ensureOpened();
        Transport t = this.transport;
        if (closed || t == null) {
            throw new IOException("the NATS data port is closed");
        }
        try {
            GuardedReplies login = answers;
            if (login == null) {
                int count = receive(ByteBuffer.wrap(dst, off, len));
                if (tls == null) {
                    noteBehindInfo(dst, off, count);
                }
                return count;
            }
            int read = login.read(dst, off, len, this::receive);
            if (login.over()) {
                answers = null;
            }
            return read;
        } catch (IOException e) {
            if (!t.isOpen() && !closed) {
                throw new SocketTimeoutException("no answer from NATS at " + host + ":" + port);
            }
            throw e;
        }
    }

    /** In the clear, the server says one line, its INFO: whether one ended and whether more came. */
    private boolean infoEnded;
    private boolean behindInfo;

    /**
     * An NKey or credentials login has no guard on its answers - it sends no secret - but the
     * bytes behind the INFO are as much anybody's as with a password. The NATS client refuses
     * them itself in the version tested here; the application brings its own.
     */
    private void noteBehindInfo(byte[] read, int off, int count) {
        for (int i = off; i < off + count; i++) {
            if (infoEnded) {
                behindInfo = true;
                return;
            }
            infoEnded = read[i] == '\n';
        }
    }

    private int receive(ByteBuffer into) throws IOException {
        TlsLayer layer = this.tls;
        return layer != null ? layer.read(into) : this.transport.read(into);
    }

    @Override
    public synchronized void write(byte[] src, int toWrite) throws IOException {
        if (toWrite <= 0) {
            return;
        }
        ensureOpened();
        if (handshakeDone) {
            sendRaw(ByteBuffer.wrap(src, 0, toWrite));
            return;
        }
        int at = 0;
        while (at < toWrite && !handshakeDone) {
            byte b = src[at++];
            if (handshakeLen >= MAX_HANDSHAKE_BYTES) {
                throw new IOException("a NATS handshake line longer than "
                        + MAX_HANDSHAKE_BYTES + " bytes");
            }
            if (handshakeLen == handshakeLine.length) {
                handshakeLine = Arrays.copyOf(handshakeLine, handshakeLine.length * 2);
            }
            handshakeLine[handshakeLen++] = b;
            if (b == '\n') {
                byte[] line = Arrays.copyOf(handshakeLine, handshakeLen);
                handshakeLen = 0;
                if (startsWithConnect(line)) {
                    rewriteAndSendConnect(line);
                    handshakeDone = true;
                } else {
                    sendRaw(ByteBuffer.wrap(line));
                }
            }
        }
        if (at < toWrite) {
            sendRaw(ByteBuffer.wrap(src, at, toWrite - at));
        }
    }

    private void rewriteAndSendConnect(byte[] line) throws IOException {
        if (settings.tls && tls == null) {
            throw new IOException("refusing to send NATS credential before TLS is active");
        }
        if (options != null) {
            verifyPlaceholderUnchanged();
        }
        int at = ConnectLine.credentialSlot(line, settings.mode, SeclumeNats.PLACEHOLDER);
        if (at < 0) {
            throw new IOException("the NATS client's CONNECT has no " + (settings.mode
                    == NatsSettings.AuthMode.TOKEN ? "\"auth_token\"" : "\"pass\"")
                    + " that is the placeholder - it was given a password or token of its own, "
                    + "which is on the heap already and is not sent. Leave credentials to the "
                    + "seclume URL");
        }
        String mechanism = settings.mode == NatsSettings.AuthMode.PASSWORD ? "password" : "token";
        Observed.secretUse("nats", settings.target(), mechanism);
        try (SecretScope secret = SecretScope.fromProvider(settings.secret)) {
            MemorySegment seg = secret.segment();
            int rawLen = secret.length();
            int escapedLen = ConnectLine.jsonEscapedLength(seg, rawLen);
            int afterOffset = at + PLACEHOLDER_BYTES.length;
            int afterLen = line.length - afterOffset;
            int total = at + escapedLen + afterLen;
            try (SecretScope outScope = SecretScope.allocate(total)) {
                MemorySegment out = outScope.segment();
                MemorySegment.copy(line, 0, out, JAVA_BYTE, 0, at);
                int pos = ConnectLine.writeJsonEscaped(seg, rawLen, out, at);
                MemorySegment.copy(line, afterOffset, out, JAVA_BYTE, pos, afterLen);
                pos += afterLen;
                outScope.length(pos);
                GuardedReplies login = answers;
                if (login != null) {
                    login.sending(seg, rawLen);
                    if (escapedLen != rawLen) {
                        login.sending(out.asSlice(at, escapedLen), escapedLen);
                    }
                }
                sendRaw(out.asSlice(0, pos).asByteBuffer());
            }
        }
    }

    private void verifyPlaceholderUnchanged() throws IOException {
        if (settings.mode == NatsSettings.AuthMode.PASSWORD) {
            if (!matchesPlaceholder(options.getPasswordChars())) {
                throw new IOException("the NATS client was given a password of its own; "
                        + "that password is on the heap already and is not sent");
            }
        } else if (settings.mode == NatsSettings.AuthMode.TOKEN) {
            if (!matchesPlaceholder(options.getTokenChars())) {
                throw new IOException("the NATS client was given a token of its own; "
                        + "that token is on the heap already and is not sent");
            }
        }
    }

    private static boolean matchesPlaceholder(char[] actual) { // seclume-allow: checks that the placeholder was not replaced by a heap secret
        if (actual == null || actual.length != SeclumeNats.PLACEHOLDER.length()) {
            return false;
        }
        for (int i = 0; i < actual.length; i++) {
            if (actual[i] != SeclumeNats.PLACEHOLDER.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithConnect(byte[] line) {
        if (line.length < CONNECT_PREFIX.length) {
            return false;
        }
        for (int i = 0; i < CONNECT_PREFIX.length; i++) {
            if (line[i] != CONNECT_PREFIX[i]) {
                return false;
            }
        }
        return true;
    }

    private void sendRaw(ByteBuffer bytes) throws IOException {
        Transport t = this.transport;
        if (closed || t == null) {
            throw new IOException("the NATS data port is closed");
        }
        TlsLayer layer = this.tls;
        if (layer != null) {
            layer.write(bytes);
        } else {
            while (bytes.hasRemaining()) {
                t.write(bytes);
            }
        }
    }

    @Override
    public void shutdownInput() throws IOException {
        if (!isSecure && socket != null) {
            socket.shutdownInput();
        }
    }

    /**
     * Without the lock a write holds: closing is how jnats ends a write that hangs, for its
     * reconnect as well as for the application's close.
     */
    @Override
    public void close() throws IOException {
        closed = true;                           // the port's own, which a connect looks at, too
        GuardedReplies login = answers;
        if (login != null) {
            login.close();
        }
        TlsLayer layer = this.tls;
        if (layer != null) {
            try {
                layer.close();
            } catch (Exception ignored) {
                // closing transport next
            }
        }
        Transport t = this.transport;
        if (t != null) {
            t.close();
        }
        Socket s = this.socket;
        if (s != null && !s.isClosed()) {
            s.close();
        }
    }

    @Override
    public void flush() {
        // Every write goes directly to the socket or TLS record layer.
    }
}
