package space.seclume.rabbitmq;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Arrays;

import space.seclume.internal.GuardedReplies;
import space.seclume.internal.KnownHosts;
import space.seclume.internal.SocketTransport;
import space.seclume.internal.TlsLayer;
import space.seclume.internal.TlsLayers;
import space.seclume.internal.TrustChoice;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.secret.SecretScope;

/**
 * The socket the RabbitMQ client gets: connected and encrypted with seclume's
 * own TLS 1.3 when the client asks it to connect, and a pipe after that -
 * except for one frame.
 *
 * <p>The client logs in with SASL PLAIN in {@code Connection.Start-Ok}, the
 * second thing it sends. It was given a placeholder for the password, so the
 * response it builds is {@code \0user\0placeholder}. This socket takes that
 * frame apart and writes it again with the real response - {@code
 * \0user\0password}, from the secret provider, in native memory - and with the
 * lengths that follow from it, which are written there as well: a length is a
 * fact about the password. Everything else, before and after, goes through as
 * the client wrote it.
 *
 * <p>A response that is not the placeholder is refused rather than sent: the
 * application set a password on the client, and that one is a String already.
 */
final class AmqpSocket extends Socket {

    private static final byte FRAME_METHOD = 1;
    private static final byte FRAME_END = (byte) 0xCE;
    private static final int MAX_HANDSHAKE_FRAME = 128 * 1024;

    private final RabbitSettings settings;
    private final Object writing = new Object();
    private volatile SocketTransport transport;
    private volatile TlsLayer tls;
    private volatile boolean closed;
    private int timeout;
    private String host;
    private int port;

    // the handshake, before Start-Ok has gone
    private boolean rewritten;
    private int headerLeft = 8;                        // "AMQP" 0 0 9 1
    private final java.io.ByteArrayOutputStream frame = new java.io.ByteArrayOutputStream();
    private int frameLength = -1;                      // header, payload and end; -1 until known

    AmqpSocket(RabbitSettings settings) {
        this(settings, null);
    }

    /** One already connected over {@code connected}, for the tests of the handshake. */
    AmqpSocket(RabbitSettings settings, TlsLayer connected) {
        this.settings = settings;
        this.tls = connected;
        this.host = settings.host;
        this.port = settings.port;
    }

    @Override
    public void connect(SocketAddress asked, int connectTimeout) throws IOException {
        if (transport != null) {
            throw new SocketException("already connected");
        }
        choose(asked);
        SocketTransport opened = SocketTransport.connect(host, port,
                connectTimeout > 0 ? connectTimeout : settings.connectTimeout);
        try {
            opened.networkTimeout(settings.timeout);
            tls = TrustChoice.using(settings.trust, () -> {
                try {
                    return TlsLayers.start(TlsStack.SECLUME, opened, host, port, true);
                } catch (IOException e) {
                    throw new SQLException(e.getMessage(), "08001", e);
                }
            });
            // From here on as a java.net.Socket has it, whose timeout is the client's way of
            // looking at its heartbeats every quarter of their interval: nothing came, and the
            // connection goes on. A writer the broker holds back waits as long as it does.
            opened.networkTimeout(0);
            opened.readPatience(timeout);
            transport = opened;
        } catch (SQLException e) {
            opened.close();
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getMessage(), e);
        } catch (IOException | RuntimeException e) {
            opened.close();
            throw e;
        }
    }

    @Override
    public void connect(SocketAddress asked) throws IOException {
        connect(asked, 0);
    }

    /**
     * The broker the client asks for: the URL's, or another that {@code cluster-hosts} lists and
     * that is checked by a name of its own. Asked for one that is neither, this went to the
     * URL's broker all the same - a list of addresses to fail over to was none, and nobody was
     * told. An address by its digits, with the URL's port, is one a resolver made of the
     * URL's host.
     */
    private void choose(SocketAddress asked) throws IOException {
        if (!(asked instanceof InetSocketAddress wanted) || wanted.getHostString() == null) {
            return;
        }
        String name = wanted.getHostString();
        int at = wanted.getPort() > 0 ? wanted.getPort() : settings.port;
        if (KnownHosts.same(name, settings.host) && at == settings.port) {
            return;
        }
        if (KnownHosts.allowed(settings.clusterHosts, name)) {
            host = name;
            port = at;
        } else if (!KnownHosts.isAddress(name) || at != settings.port) {
            throw new IOException("the RabbitMQ client was given the address " + name + ":" + at
                    + ", which is not the seclume URL's broker " + settings.host + ":"
                    + settings.port + " - the password goes there and to those that "
                    + "cluster-hosts= lists");
        }
    }

    private final InputStream in = new InputStream() {
        private final byte[] one = new byte[1];

        @Override
        public int read() throws IOException {
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] target, int offset, int length) throws IOException {
            if (length == 0) {
                return 0;
            }
            GuardedReplies login = answers;
            if (login == null) {
                return open().read(ByteBuffer.wrap(target, offset, length));
            }
            int read = login.read(target, offset, length, into -> open().read(into));
            if (login.over()) {
                answers = null;
            }
            return read;
        }

        @Override
        public void close() {
            AmqpSocket.this.close();
        }
    };

    /** The broker's answers until the login is over; null from then on. */
    private volatile GuardedReplies answers = new GuardedReplies(new Frames());

    /** An AMQP frame is type, channel and size, the payload, and an octet that ends it. */
    private static final class Frames implements GuardedReplies.Units {

        @Override
        public int first(MemorySegment data, int length) throws IOException {
            if (data.get(ValueLayout.JAVA_BYTE, 0) == 'A') {
                return length;                       // "AMQP": another version, and the end
            }
            if (length < 7) {
                return -1;
            }
            long size = 0;
            for (int i = 3; i < 7; i++) {
                size = size << 8 | (data.get(ValueLayout.JAVA_BYTE, i) & 0xff);
            }
            if (size > MAX_HANDSHAKE_FRAME) {
                throw new IOException("a handshake frame of " + size + " bytes from the broker");
            }
            return length < 7 + size + 1 ? -1 : 7 + (int) size + 1;
        }

        /** Connection.Tune: the broker has taken the login. */
        @Override
        public boolean last(MemorySegment answer, int length) {
            return length > 10 && answer.get(ValueLayout.JAVA_BYTE, 0) == FRAME_METHOD
                    && answer.get(ValueLayout.JAVA_BYTE, 7) == 0
                    && answer.get(ValueLayout.JAVA_BYTE, 8) == 10
                    && answer.get(ValueLayout.JAVA_BYTE, 9) == 0
                    && answer.get(ValueLayout.JAVA_BYTE, 10) == 30;
        }
    }

    private final OutputStream out = new OutputStream() {
        @Override
        public void write(int value) throws IOException {
            write(new byte[] {(byte) value}, 0, 1);
        }

        @Override
        public void write(byte[] source, int offset, int length) throws IOException {
            synchronized (writing) {
                if (rewritten) {
                    open().write(ByteBuffer.wrap(source, offset, length));
                    return;
                }
                handshake(source, offset, length);
            }
        }

        @Override
        public void close() {
            AmqpSocket.this.close();
        }
    };

    /** Before Start-Ok: the protocol header through, frames collected and passed one by one. */
    private void handshake(byte[] source, int offset, int length) throws IOException {
        int at = offset;
        int end = offset + length;
        if (headerLeft > 0) {
            int n = Math.min(headerLeft, end - at);
            open().write(ByteBuffer.wrap(source, at, n));
            headerLeft -= n;
            at += n;
        }
        while (at < end && !rewritten) {
            // Collected in pieces as large as the write allows: the 7-byte
            // header first, then the rest of a frame whose length it gives.
            int wanted = (frameLength < 0 ? 7 : frameLength) - frame.size();
            int n = Math.min(wanted, end - at);
            frame.write(source, at, n);
            at += n;
            if (n < wanted) {
                continue;
            }
            byte[] bytes = frame.toByteArray();
            if (frameLength < 0) {
                long size = ((bytes[3] & 0xffL) << 24) | ((bytes[4] & 0xff) << 16)
                        | ((bytes[5] & 0xff) << 8) | (bytes[6] & 0xff);
                if (size > MAX_HANDSHAKE_FRAME) {
                    close();
                    throw new IOException("a handshake frame of " + size
                            + " bytes from the client");
                }
                frameLength = 7 + (int) size + 1;
                continue;
            }
            frame.reset();
            frameLength = -1;
            int size = bytes.length - 8;
            if (bytes[0] == FRAME_METHOD && bytes[1] == 0 && bytes[2] == 0 && size >= 4
                    && bytes[7] == 0 && bytes[8] == 10 && bytes[9] == 0 && bytes[10] == 11) {
                try {
                    startOk(bytes, size);
                } catch (IOException | RuntimeException refused) {
                    // Nothing of a refused login goes out, and nothing after it.
                    close();
                    throw refused;
                }
                rewritten = true;
            } else {
                open().write(ByteBuffer.wrap(bytes));
            }
        }
        if (at < end) {
            open().write(ByteBuffer.wrap(source, at, end - at));
        }
    }

    /** Connection.Start-Ok, written again with the real PLAIN response. */
    private void startOk(byte[] bytes, int size) throws IOException {
        int payload = 7;
        int payloadEnd = payload + size;
        if (bytes[payloadEnd] != FRAME_END) {
            throw malformed("does not end in the frame-end octet");
        }
        int at = payload + 4;                                        // class, method
        int table = field(bytes, at, payloadEnd, "client properties");
        at += 4 + table;
        if (at >= payloadEnd) {
            throw malformed("ends before its mechanism");
        }
        int mechanismLength = bytes[at] & 0xff;
        if (at + 1 + mechanismLength > payloadEnd) {
            throw malformed("has a mechanism that runs past its end");
        }
        String mechanism = new String(bytes, at + 1, mechanismLength, StandardCharsets.US_ASCII); // seclume-allow: AMQP handshake frame with the placeholder - no secret
        at += 1 + mechanismLength;
        if (!mechanism.equals("PLAIN")) {
            throw new IOException("the RabbitMQ client chose " + mechanism + " rather than PLAIN; "
                    + "SeclumeRabbit's connection factory sets PLAIN - it was changed");
        }
        int responseLength = field(bytes, at, payloadEnd, "response");
        byte[] response = Arrays.copyOfRange(bytes, at + 4, at + 4 + responseLength);
        byte[] expected = ("\0" + settings.user + "\0" + SeclumeRabbit.PLACEHOLDER)
                .getBytes(StandardCharsets.UTF_8); // seclume-allow: the user and the placeholder - no secret
        if (!Arrays.equals(response, expected)) {
            throw new IOException("the RabbitMQ client was given a user or password of its own; "
                    + "that password is a String on the heap already and is not sent. Leave "
                    + "user and password to the seclume URL");
        }
        int restFrom = at + 4 + responseLength;
        int restLength = payloadEnd - restFrom;
        byte[] user = settings.user.getBytes(StandardCharsets.UTF_8); // seclume-allow: the user name, which is public
        space.seclume.jfr.Observed.secretUse("rabbitmq", host + ":" + port,
                "plain");
        try (SecretScope password = SecretScope.fromProvider(settings.secret)) {
            MemorySegment secret = password.segment();
            for (int i = 0; i < password.length(); i++) {
                if (secret.get(ValueLayout.JAVA_BYTE, i) == 0) {
                    throw new IOException("the password holds a NUL, which SASL PLAIN cannot carry");
                }
            }
            int newResponse = 1 + user.length + 1 + password.length();
            int newSize = (at - payload) + 4 + newResponse + restLength;
            int total = 7 + newSize + 1;
            try (SecretScope rewrittenFrame = SecretScope.allocate(total)) {
                MemorySegment w = rewrittenFrame.segment();
                int p = 0;
                w.set(ValueLayout.JAVA_BYTE, p++, FRAME_METHOD);
                w.set(ValueLayout.JAVA_BYTE, p++, (byte) 0);
                w.set(ValueLayout.JAVA_BYTE, p++, (byte) 0);
                p = putInt(w, p, newSize);
                MemorySegment.copy(bytes, payload, w, ValueLayout.JAVA_BYTE, p, at - payload);
                p += at - payload;
                p = putInt(w, p, newResponse);
                w.set(ValueLayout.JAVA_BYTE, p++, (byte) 0);
                MemorySegment.copy(user, 0, w, ValueLayout.JAVA_BYTE, p, user.length);
                p += user.length;
                w.set(ValueLayout.JAVA_BYTE, p++, (byte) 0);
                MemorySegment.copy(secret, 0, w, p, password.length());
                p += password.length();
                MemorySegment.copy(bytes, restFrom, w, ValueLayout.JAVA_BYTE, p, restLength);
                p += restLength;
                w.set(ValueLayout.JAVA_BYTE, p++, FRAME_END);
                GuardedReplies login = answers;
                if (login != null) {
                    login.sending(secret, password.length());
                }
                open().write(w.asSlice(0, p).asByteBuffer());
            }
        }
    }

    /**
     * The length of the long string or field table at {@code at}, checked to
     * fit before {@code end}.
     */
    private static int field(byte[] b, int at, int end, String what) throws IOException {
        if (at + 4 > end) {
            throw malformed("ends before the length of its " + what);
        }
        long length = readInt(b, at) & 0xffff_ffffL;
        if (length > end - (at + 4)) {
            throw malformed("says its " + what + " is " + length + " bytes, more than are left");
        }
        return (int) length;
    }

    private static IOException malformed(String what) {
        return new IOException("the Connection.Start-Ok frame from the RabbitMQ client " + what
                + "; it is not sent");
    }

    private static int readInt(byte[] b, int at) {
        return ((b[at] & 0xff) << 24) | ((b[at + 1] & 0xff) << 16) | ((b[at + 2] & 0xff) << 8)
                | (b[at + 3] & 0xff);
    }

    /** Big-endian, byte by byte into native memory - a length derived from the password. */
    private static int putInt(MemorySegment w, int at, int value) {
        w.set(ValueLayout.JAVA_BYTE, at, (byte) (value >>> 24));
        w.set(ValueLayout.JAVA_BYTE, at + 1, (byte) (value >>> 16));
        w.set(ValueLayout.JAVA_BYTE, at + 2, (byte) (value >>> 8));
        w.set(ValueLayout.JAVA_BYTE, at + 3, (byte) value);
        return at + 4;
    }

    private TlsLayer open() throws IOException {
        TlsLayer current = tls;
        if (current == null || closed) {
            throw new SocketException(closed ? "closed" : "not connected");
        }
        return current;
    }

    // ---- what the RabbitMQ client asks of a socket ------------------------------

    @Override
    public InputStream getInputStream() throws IOException {
        open();
        return in;
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        open();
        return out;
    }

    @Override
    public void setSoTimeout(int millis) throws SocketException {
        timeout = millis;
        SocketTransport current = transport;
        if (current != null) {
            current.readPatience(millis);
        }
    }

    @Override
    public int getSoTimeout() {
        return timeout;
    }

    @Override
    public void setTcpNoDelay(boolean on) {
        // seclume's transport sets it itself
    }

    @Override
    public void setSoLinger(boolean on, int linger) {
        // the TLS close is seclume's
    }

    @Override
    public boolean isConnected() {
        return tls != null;
    }

    @Override
    public boolean isClosed() {
        return closed;
    }

    @Override
    public boolean isBound() {
        return tls != null;
    }

    @Override
    public int getPort() {
        return port;
    }

    @Override
    public InetAddress getInetAddress() {
        try {
            return InetAddress.getByName(host);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    @Override
    public void shutdownInput() {
        close();
    }

    @Override
    public void shutdownOutput() {
        close();
    }

    @Override
    public void close() {
        closed = true;
        GuardedReplies login = answers;
        if (login != null) {
            login.close();
        }
        TlsLayer current = tls;
        if (current != null) {
            try {
                current.close();
            } catch (Exception ignored) {
                // closing anyway
            }
        }
        SocketTransport raw = transport;
        if (raw != null) {
            raw.close();
        }
    }

    @Override
    public String toString() {
        return "AmqpSocket[" + settings + (closed ? ", closed" : "") + "]";
    }
}
