package space.seclume.aws;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.security.cert.Certificate;
import java.sql.SQLException;
import java.util.Locale;

import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;

import space.seclume.internal.SeclumeSslEngine;
import space.seclume.internal.TlsLayer;
import space.seclume.internal.TlsLayers;
import space.seclume.internal.Transport;
import space.seclume.internal.TrustChoice;
import space.seclume.internal.jdbc.TlsStack;
import space.seclume.secret.SecretScope;

/**
 * The TLS socket the SDK's HTTP client gets for an AWS endpoint: seclume's
 * TLS 1.3 over the TCP connection the client opened, and one change to what
 * the client writes.
 *
 * <p>With temporary credentials the SDK holds a placeholder where the session
 * token goes, and writes it into {@code X-Amz-Security-Token}. This socket
 * follows the HTTP/1.1 framing of what is written - request head, then a body
 * of {@code Content-Length} bytes or in chunks - and in each <b>head</b>
 * writes the real token, from native memory, where the placeholder stands.
 * Bodies go through untouched, whatever they contain.
 */
final class SessionTokenSocket extends SSLSocket {

    private static final byte[] PREFIX =
            TemporaryCredentials.TOKEN_PREFIX.getBytes(StandardCharsets.US_ASCII); // seclume-allow: the placeholder's prefix - no secret

    private enum State { HEAD, BODY, CHUNK_SIZE, CHUNK_DATA, CHUNK_END, TRAILER }

    private final Socket plain;
    private final String host;
    private final int port;
    private final TlsLayer tls;
    private final Object writing = new Object();
    private volatile boolean closed;
    // The synchronous SDK sends one request at a time on this HTTP/1.1 socket.
    private volatile boolean awaitingStatus;

    private State state = State.HEAD;
    private final ByteArrayOutputStream head = new ByteArrayOutputStream();
    private final ByteArrayOutputStream line = new ByteArrayOutputStream();
    private long remaining;
    /** The last four bytes of the head so far - CR LF CR LF ends it. */
    private int headTail;

    SessionTokenSocket(Socket plain, String host, int port, TlsLayer tls) {
        this.plain = plain;
        this.host = host;
        this.port = port;
        this.tls = tls;
    }

    /** TLS over {@code plain}, the server's certificate checked against {@code host}. */
    static SessionTokenSocket over(Socket plain, String host, int port, TrustChoice.Choice trust)
            throws IOException {
        Transport transport = new SocketStreams(plain);
        try {
            TlsLayer tls = TrustChoice.using(trust, () -> {
                try {
                    return TlsLayers.start(TlsStack.SECLUME, transport, host, port, true);
                } catch (IOException e) {
                    throw new SQLException(e.getMessage(), "08001", e);
                }
            });
            return new SessionTokenSocket(plain, host, port, tls);
        } catch (SQLException e) {
            plain.close();
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getMessage(), e);
        }
    }

    // ---- what is written ------------------------------------------------------------

    private final OutputStream out = new OutputStream() {
        @Override
        public void write(int value) throws IOException {
            write(new byte[] {(byte) value}, 0, 1);
        }

        @Override
        public void write(byte[] source, int offset, int length) throws IOException {
            synchronized (writing) {
                consume(source, offset, length);
            }
        }

        @Override
        public void close() throws IOException {
            SessionTokenSocket.this.close();
        }
    };

    private static final int BLANK_LINE = 0x0D0A0D0A;

    /** A head this long is not one an AWS SDK writes; refused rather than held. */
    static final int MAX_HEAD = 64 * 1024;

    /**
     * Follows what the client writes, a run of bytes at a time: a head is
     * kept until its blank line, everything else goes on to TLS as far as it
     * reaches in this write - the chunks written at once in one piece, and not
     * a record and a system call for each one's size, data and line end.
     */
    private void consume(byte[] source, int offset, int length) throws IOException {
        int at = offset;
        int end = offset + length;
        int run = offset;                       // written on as it is from here, at the next head
        while (at < end) {
            switch (state) {
                case HEAD -> {
                    pass(source, run, at);
                    int from = at;
                    boolean ended = false;
                    while (at < end && !ended) {
                        headTail = (headTail << 8) | (source[at++] & 0xff);
                        ended = headTail == BLANK_LINE;
                    }
                    head.write(source, from, at - from);
                    if (head.size() > MAX_HEAD) {
                        // Not a head an SDK writes - and held whole, it would
                        // grow for as long as the bytes keep coming.
                        throw new IOException("a request head of more than " + MAX_HEAD
                                + " bytes");
                    }
                    if (ended) {
                        headTail = 0;
                        sendHead();
                    }
                    run = at;
                }
                case BODY, CHUNK_DATA, CHUNK_END -> {
                    int n = (int) Math.min(remaining, end - at);
                    at += n;
                    remaining -= n;
                    if (remaining == 0) {
                        switch (state) {
                            case BODY -> state = State.HEAD;
                            case CHUNK_DATA -> {
                                state = State.CHUNK_END;
                                remaining = 2;
                            }
                            default -> state = State.CHUNK_SIZE;
                        }
                    }
                }
                case CHUNK_SIZE, TRAILER -> {
                    boolean ended = false;
                    while (at < end && !ended) {
                        byte b = source[at++];
                        line.write(b);
                        ended = b == '\n';
                    }
                    if (ended) {
                        String text = line.toString(StandardCharsets.US_ASCII).trim();
                        line.reset();
                        if (state == State.TRAILER) {
                            if (text.isEmpty()) {
                                state = State.HEAD;
                            }
                        } else {
                            int semicolon = text.indexOf(';');
                            long size = number(semicolon < 0 ? text
                                    : text.substring(0, semicolon).trim(), 16);
                            if (size == 0) {
                                state = State.TRAILER;
                            } else {
                                state = State.CHUNK_DATA;
                                remaining = size;
                            }
                        }
                    }
                }
                default -> throw new IllegalStateException(state.name());
            }
        }
        pass(source, run, end);
    }

    /** Writes from {@code from} to {@code to}, where that is anything at all. */
    private void pass(byte[] source, int from, int to) throws IOException {
        ByteBuffer bytes = ByteBuffer.wrap(source, from, to - from);
        while (bytes.hasRemaining()) {
            tls.write(bytes);
        }
    }

    /** The request head, with the token written where its placeholder is. */
    private void sendHead() throws IOException {
        byte[] bytes = head.toByteArray();
        head.reset();
        String text = new String(bytes, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT); // seclume-allow: a request head with the placeholder - no secret
        long length = bodyOf(text);
        if (length == CHUNKED) {
            state = State.CHUNK_SIZE;
        } else if (length > 0) {
            state = State.BODY;
            remaining = length;
        } else {
            state = State.HEAD;
        }
        try (SecretScope rewritten = withToken(bytes, text, placeholder -> {
            TemporaryCredentials.Generation generation =
                    TemporaryCredentials.byPlaceholder(placeholder);
            return generation == null ? null : generation.token;
        })) {
            if (rewritten == null) {
                tls.write(ByteBuffer.wrap(bytes));
                return;
            }
            awaitingStatus = true;
            space.seclume.jfr.Observed.secretUse("aws", host + ":" + port, "session-token");
            ByteBuffer buffer = rewritten.segment().asSlice(0, rewritten.length()).asByteBuffer();
            while (buffer.hasRemaining()) {
                tls.write(buffer);
            }
        }
    }

    private static final String TOKEN_HEADER = "\r\nx-amz-security-token:";

    /**
     * The head with the session token written into its
     * {@code X-Amz-Security-Token} header, in native memory - or null when
     * that header is not there or holds no placeholder of ours.
     *
     * <p>Only that header's value. The placeholder is not a secret - the SDK
     * holds it, on the heap - and found anywhere in the head, as it once was,
     * one in the request target or in another header (an {@code x-amz-meta-}
     * value an application took from its user, say) would have had the token
     * written there: signed as the placeholder, refused by AWS, and the token
     * sent back in the error's canonical request. Anywhere else it stays what
     * it is. Two token headers are refused before anything is written.
     *
     * @param text  the head in lower case, byte for byte (ISO-8859-1)
     * @param token the token for a placeholder, or null for one whose credentials are gone
     */
    static SecretScope withToken(byte[] bytes, String text,
            java.util.function.Function<String, SecretScope> token) throws IOException {
        int header = text.indexOf(TOKEN_HEADER);
        if (header < 0) {
            return null;
        }
        if (text.indexOf(TOKEN_HEADER, header + 2) >= 0) {
            throw new IOException("two X-Amz-Security-Token headers in one request");
        }
        int lineEnd = text.indexOf("\r\n", header + TOKEN_HEADER.length());
        int from = header + TOKEN_HEADER.length();
        while (from < lineEnd && (bytes[from] == ' ' || bytes[from] == '\t')) {
            from++;
        }
        int to = lineEnd;
        while (to > from && (bytes[to - 1] == ' ' || bytes[to - 1] == '\t')) {
            to--;
        }
        if (to - from <= PREFIX.length || indexOf(bytes, PREFIX, from) != from) {
            return null;
        }
        // seclume-allow: the placeholder - no secret
        String placeholder = new String(bytes, from, to - from, StandardCharsets.US_ASCII);
        SecretScope secret = token.apply(placeholder);
        if (secret == null) {
            throw new IOException("a session token placeholder whose credentials are gone - the "
                    + "request was signed too long ago");
        }
        int tail = bytes.length - to;
        int total = from + secret.length() + tail;
        SecretScope rewritten = SecretScope.allocate(total);
        try {
            MemorySegment w = rewritten.segment();
            MemorySegment.copy(bytes, 0, w, ValueLayout.JAVA_BYTE, 0, from);
            MemorySegment.copy(secret.segment(), 0, w, from, secret.length());
            MemorySegment.copy(bytes, to, w, ValueLayout.JAVA_BYTE, from + secret.length(), tail);
            rewritten.length(total);
            return rewritten;
        } catch (RuntimeException e) {
            rewritten.close();
            throw e;
        }
    }

    /** What {@link #bodyOf} answers for a body in chunks. */
    static final long CHUNKED = -1;

    /**
     * Where the body of the request whose head is {@code text} - in lower
     * case - ends, as the server will see it (RFC 9112 section 6):
     * {@link #CHUNKED}, or the length of the body, 0 for none.
     *
     * <p>A body the socket took for a head would have the token written into
     * it - into an object S3 stores, a message SQS keeps. So it is the same
     * rule as {@code seclume-http}'s framing, which the third review round
     * made strict: {@code Transfer-Encoding} however it is spelled -
     * {@code transfer-encoding:chunked} without a space, after a tab,
     * {@code gzip, chunked}, over two header lines - and whatever the server
     * could read another way than this is refused rather than guessed: a
     * folded line, a space before a colon, a coding after {@code chunked},
     * two lengths that differ, a length that is not digits. Only
     * {@code "transfer-encoding: chunked"} with exactly one space was
     * recognised here before, and a chunked body written any other way was
     * taken for no body - its chunks, and a request-like text in them, for
     * the next head.
     */
    static long bodyOf(String text) throws IOException {
        String[] lines = text.split("\r\n", -1);
        StringBuilder codings = new StringBuilder();
        String length = null;
        for (int i = 1; i < lines.length && !lines[i].isEmpty(); i++) {
            String line = lines[i];
            if (line.charAt(0) == ' ' || line.charAt(0) == '\t') {
                throw new IOException("the HTTP client folded a header line - the framing "
                        + "of the request cannot be followed");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon);
            if (name.endsWith(" ") || name.endsWith("\t")) {
                throw new IOException("the HTTP client wrote a space before a header's colon");
            }
            String value = line.substring(colon + 1).strip();
            if (name.equals("transfer-encoding")) {
                codings.append(codings.isEmpty() ? "" : ",").append(value);
            } else if (name.equals("content-length")) {
                if (!value.matches("[0-9]{1,18}")) {
                    throw new IOException("the HTTP client wrote a length that is not a number: '"
                            + value + "'");
                }
                if (length != null && !length.equals(value)) {
                    throw new IOException("the HTTP client wrote two lengths, " + length
                            + " and " + value);
                }
                length = value;
            }
        }
        if (!codings.isEmpty()) {
            java.util.List<String> each = new java.util.ArrayList<>();
            for (String coding : codings.toString().split(",")) {
                if (!coding.isBlank()) {
                    each.add(coding.strip());
                }
            }
            if (each.isEmpty() || !each.get(each.size() - 1).equals("chunked")
                    || each.indexOf("chunked") != each.size() - 1) {
                throw new IOException("the HTTP client wrote Transfer-Encoding: " + codings
                        + " - a request body whose last coding is not chunked, once, has no end "
                        + "a server can find");
            }
            return CHUNKED;                       // over any Content-Length (RFC 9112, 6.3)
        }
        return length == null ? 0 : number(length, 10);
    }

    /** A length the client wrote - not one, and the framing cannot be followed. */
    private static long number(String text, int radix) throws IOException {
        // Digits only: Long.parseLong takes a sign too, and "+5" is no length a
        // server reads the same way.
        if (!text.matches(radix == 16 ? "[0-9a-fA-F]{1,15}" : "[0-9]{1,18}")) {
            throw new IOException("the HTTP client wrote a length that is not a number: '"
                    + text + "'");
        }
        try {
            return Long.parseLong(text, radix);
        } catch (NumberFormatException e) {
            throw new IOException("the HTTP client wrote a length that is not a number: '"
                    + text + "'", e);
        }
    }

    private static int indexOf(byte[] data, byte[] pattern, int from) {
        outer:
        for (int i = from; i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    // ---- what is read ---------------------------------------------------------------

    private final InputStream in = new InputStream() {
        private final byte[] one = new byte[1];
        private ByteBuffer prefix;
        private boolean ended;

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
            java.util.Objects.checkFromIndexSize(offset, length, target.length);
            if (prefix == null && !ended && awaitingStatus) {
                try {
                    status();
                } catch (IOException failure) {
                    ended = true;
                    close();
                    throw failure;
                }
            }
            if (prefix != null) {
                int n = Math.min(length, prefix.remaining());
                prefix.get(target, offset, n);
                if (!prefix.hasRemaining()) {
                    prefix = null;
                }
                return n;
            }
            return ended ? -1 : tls.read(ByteBuffer.wrap(target, offset, length));
        }

        /**
         * An AWS error can quote the signed request, including the token, in
         * headers or in a body that may itself be chunked or compressed. Give
         * the SDK the status and no server text. A success streams as before.
         * An interim response leaves the final status still to be checked.
         */
        private void status() throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                ByteBuffer start = arena.allocate(13).asByteBuffer();
                while (start.hasRemaining()) {
                    if (tls.read(start) < 0) {
                        throw new IOException("incomplete HTTP status from AWS");
                    }
                }
                start.flip();
                if (start.getLong(0) != 0x485454502f312e31L // HTTP/1.1
                        && start.getLong(0) != 0x485454502f312e30L // HTTP/1.0
                        || start.get(8) != ' ' || start.get(12) != ' ') {
                    throw new IOException("invalid HTTP status from AWS");
                }
                int code = 0;
                for (int i = 9; i < 12; i++) {
                    int digit = start.get(i) - '0';
                    if (digit < 0 || digit > 9) {
                        throw new IOException("invalid HTTP status from AWS");
                    }
                    code = code * 10 + digit;
                }
                if (code < 100 || code > 599 || code == 101) {
                    throw new IOException("unexpected HTTP status from AWS");
                }
                if (code < 200) {
                    skipInterim(start);
                    String line = "HTTP/1.1 " + code + (code == 100 ? " Continue" : " Interim") + "\r\n\r\n";
                    prefix = ByteBuffer.wrap(line.getBytes(StandardCharsets.US_ASCII)); // seclume-allow: a status line built here - no secret
                    return;
                }
                awaitingStatus = false;
                if (code >= 400) {
                    ended = true;
                    close();
                    String line = "HTTP/1.1 " + code + " AWS error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    prefix = ByteBuffer.wrap(line.getBytes(StandardCharsets.US_ASCII)); // seclume-allow: a status line built here - no secret
                } else {
                    prefix = ByteBuffer.allocate(13).put(start).flip(); // seclume-allow: the checked status of a success - no secret
                }
            }
        }

        private void skipInterim(ByteBuffer scratch) throws IOException {
            int tail = 0;
            for (int i = 13; i < MAX_HEAD; i++) {
                scratch.clear().limit(1);
                if (tls.read(scratch) != 1) {
                    throw new IOException("incomplete interim HTTP response from AWS");
                }
                tail = (tail << 8) | (scratch.get(0) & 0xff);
                if (tail == BLANK_LINE) {
                    return;
                }
            }
            throw new IOException("oversized interim HTTP response from AWS");
        }

        @Override
        public void close() throws IOException {
            SessionTokenSocket.this.close();
        }
    };

    @Override
    public InputStream getInputStream() throws IOException {
        if (closed) {
            throw new SocketException("this AWS connection has been closed");
        }
        return in;
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        if (closed) {
            throw new SocketException("this AWS connection has been closed");
        }
        return out;
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        try {
            tls.close();
        } catch (Exception ignored) {
            // closing anyway
        }
        plain.close();
    }

    @Override
    public boolean isClosed() {
        return closed || plain.isClosed();
    }

    @Override
    public boolean isConnected() {
        return plain.isConnected();
    }

    @Override
    public boolean isBound() {
        return plain.isBound();
    }

    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        plain.setSoTimeout(timeout);
    }

    @Override
    public int getSoTimeout() throws SocketException {
        return plain.getSoTimeout();
    }

    @Override
    public void setTcpNoDelay(boolean on) throws SocketException {
        plain.setTcpNoDelay(on);
    }

    @Override
    public boolean getTcpNoDelay() throws SocketException {
        return plain.getTcpNoDelay();
    }

    @Override
    public void setKeepAlive(boolean on) throws SocketException {
        plain.setKeepAlive(on);
    }

    @Override
    public void setSoLinger(boolean on, int linger) throws SocketException {
        plain.setSoLinger(on, linger);
    }

    @Override
    public InetAddress getInetAddress() {
        return plain.getInetAddress();
    }

    @Override
    public InetAddress getLocalAddress() {
        return plain.getLocalAddress();
    }

    @Override
    public int getPort() {
        return plain.getPort();
    }

    @Override
    public int getLocalPort() {
        return plain.getLocalPort();
    }

    @Override
    public java.net.SocketAddress getRemoteSocketAddress() {
        return plain.getRemoteSocketAddress();
    }

    @Override
    public java.net.SocketAddress getLocalSocketAddress() {
        return plain.getLocalSocketAddress();
    }

    @Override
    public void shutdownInput() throws IOException {
        close();
    }

    @Override
    public void shutdownOutput() throws IOException {
        close();
    }

    // ---- what SSLSocket asks; the TLS is seclume's and already done ---------------

    @Override
    public String[] getSupportedCipherSuites() {
        return SeclumeSslEngine.suites(true);
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return SeclumeSslEngine.suites(!only13);
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        // seclume's TLS chooses
    }

    @Override
    public String[] getSupportedProtocols() {
        return new String[] {TLS_13, TLS_12};
    }

    @Override
    public String[] getEnabledProtocols() {
        return only13 ? new String[] {TLS_13} : getSupportedProtocols();
    }

    /**
     * TLS 1.3 is always offered. The handshake is over by now: with TLS 1.2 left out, a
     * connection that is one is closed, and {@link #startHandshake} says so.
     */
    @Override
    public void setEnabledProtocols(String[] protocols) {
        only13 = !java.util.List.of(protocols).contains(TLS_12);
        if (only13 && TLS_12.equals(session.getProtocol())) {
            refused = true;
            try {
                close();
            } catch (IOException closing) {
                // it is of no more use either way
            }
        }
    }

    private static final String TLS_13 = "TLSv1.3";
    private static final String TLS_12 = "TLSv1.2";
    private volatile boolean only13;
    private volatile boolean refused;

    @Override
    public SSLSession getSession() {
        return session;
    }

    @Override
    public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        // the handshake is over before the socket is handed out
    }

    @Override
    public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        // nothing was added
    }

    @Override
    public void startHandshake() throws IOException {
        // Done in over().
        if (refused) {
            throw new javax.net.ssl.SSLHandshakeException(host + ":" + port + " speaks TLS 1.2 "
                    + "at most, and only TLS 1.3 is enabled");
        }
    }

    @Override
    public void setUseClientMode(boolean mode) {
        // always a client
    }

    @Override
    public boolean getUseClientMode() {
        return true;
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        // a client
    }

    @Override
    public boolean getNeedClientAuth() {
        return false;
    }

    @Override
    public void setWantClientAuth(boolean want) {
        // a client
    }

    @Override
    public boolean getWantClientAuth() {
        return false;
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        // one connection, one session
    }

    @Override
    public boolean getEnableSessionCreation() {
        return true;
    }

    /** What little a caller may ask about the session - the certificate was checked by seclume. */
    private final SSLSession session = new SSLSession() {
        private final long created = System.currentTimeMillis(); // seclume-allow: SSLSession.getCreationTime is wall-clock time by contract

        @Override
        public byte[] getId() {
            return new byte[0];
        }

        @Override
        public SSLSessionContext getSessionContext() {
            return null;
        }

        @Override
        public long getCreationTime() {
            return created;
        }

        @Override
        public long getLastAccessedTime() {
            return created;
        }

        @Override
        public void invalidate() {
            // one connection
        }

        @Override
        public boolean isValid() {
            return !closed;
        }

        @Override
        public void putValue(String name, Object value) {
            // nothing kept
        }

        @Override
        public Object getValue(String name) {
            return null;
        }

        @Override
        public void removeValue(String name) {
            // nothing kept
        }

        @Override
        public String[] getValueNames() {
            return new String[0];
        }

        @Override
        public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
            throw new SSLPeerUnverifiedException("checked by seclume's TLS, not handed out");
        }

        @Override
        public Certificate[] getLocalCertificates() {
            return null;
        }

        @Override
        public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
            throw new SSLPeerUnverifiedException("checked by seclume's TLS, not handed out");
        }

        @Override
        public Principal getLocalPrincipal() {
            return null;
        }

        @Override
        public String getCipherSuite() {
            return SeclumeSslEngine.suiteOf(tls);
        }

        @Override
        public String getProtocol() {
            return SeclumeSslEngine.versionOf(tls);
        }

        @Override
        public String getPeerHost() {
            return host;
        }

        @Override
        public int getPeerPort() {
            return port;
        }

        @Override
        public int getPacketBufferSize() {
            return 16 * 1024 + 256;
        }

        @Override
        public int getApplicationBufferSize() {
            return 16 * 1024;
        }
    };

    /** The client's TCP connection as a seclume transport. */
    private static final class SocketStreams implements Transport {

        private final Socket socket;
        private final InputStream input;
        private final OutputStream output;
        private final byte[] buffer = new byte[16 * 1024 + 256];

        SocketStreams(Socket socket) throws IOException {
            this.socket = socket;
            this.input = socket.getInputStream();
            this.output = socket.getOutputStream();
        }

        @Override
        public int read(ByteBuffer into) throws IOException {
            int n = input.read(buffer, 0, Math.min(buffer.length, into.remaining()));
            if (n > 0) {
                into.put(buffer, 0, n);
            }
            return n;
        }

        @Override
        public int write(ByteBuffer from) throws IOException {
            int n = Math.min(buffer.length, from.remaining());
            byte[] chunk = new byte[n];
            from.get(chunk);
            output.write(chunk);
            output.flush();
            return n;
        }

        @Override
        public void networkTimeout(int millis) throws IOException {
            socket.setSoTimeout(millis);
        }

        @Override
        public boolean isOpen() {
            return !socket.isClosed();
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }
}
