package space.seclume.internal;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * One HTTP request whose answer is allowed to contain a secret.
 *
 * <p>Every secret manager worth connecting to speaks HTTPS and answers in
 * JSON, and every HTTP client in the JDK hands that answer over as a
 * {@code String} or a {@code byte[]}. {@code HttpClient} does it three times
 * over - once in its own buffers, once in the {@code BodyHandler}, once in
 * whatever JSON library reads it - and none of those copies can be wiped. For
 * a Vault or a Key Vault response, which contains the password in clear text,
 * that is the whole guarantee gone before the secret has even been looked at.
 *
 * <p>So this exists: as much HTTP/1.1 as a secret manager needs and no more.
 * One request, one response, the body landing <b>directly in a caller-owned
 * segment</b> of native memory. No connection reuse, no redirects, no
 * compression, no cookies - a credential fetch is rare, small and must be
 * simple enough to read in one sitting.
 *
 * <p>The request line and headers are ordinary text. They carry a path and a
 * token header - and the token, which <i>is</i> secret, is written into the
 * request buffer from a segment rather than being concatenated into a
 * {@code String}. That request buffer is the caller's to wipe.
 *
 * <h2>What it does not do</h2>
 *
 * <p>No proxy support, no HTTP/2, no keep-alive, and only {@code Content-Length}
 * or {@code chunked} bodies. A secret manager that needs more than that is one
 * seclume should talk to through a different provider rather than growing a
 * browser in here.
 */
public final class SecretFetch {

    /** As much of an answer as any credential response has a right to be. */
    public static final int MAX_RESPONSE = 256 * 1024;
    private static final int FIRST_RESPONSE = 16 * 1024;

    private SecretFetch() {
    }

    /**
     * The system property that picks the TLS stack a secret is fetched over.
     *
     * <p>{@code seclume}, the default, is this project's own TLS 1.3 client:
     * the response - which holds the password in clear text - is decrypted
     * into native memory and nowhere else. {@code jsse} is the JDK's
     * {@code SSLEngine}, for a secret manager that cannot do TLS 1.3 with
     * P-256.
     *
     * <p>Why that is not the default any more: the JDK's AES-GCM decrypts a
     * <em>direct</em> buffer by copying it through short-lived {@code byte[]}
     * on the heap ({@code com.sun.crypto.provider.GCTR} and
     * {@code GaloisCounterMode}, JDK 21 to 25), and the plaintext stays in
     * those arrays until the next collection reclaims them. A heap dump
     * taken with {@code live=false} before that collection - what
     * {@code jmap -dump:format=b} and {@code HeapDumpOnOutOfMemoryError}
     * write - held the whole password from a Vault answer. Found in an
     * external audit, 28.09.2026; see {@code SecretFetchTlsStackTest}.
     */
    public static final String TLS_STACK_PROPERTY = "seclume.secretFetch.tlsStack";

    /**
     * The handshake, on the stack {@link #TLS_STACK_PROPERTY} names. Not
     * through {@link TlsLayers}: that applies a database connection's
     * {@code tlsPin}, and a secret manager is a different server. The CA is
     * the connection's {@code tlsRootCert}, for both stacks, unless
     * {@link TrustChoice#SECRET_ROOT_CERT} or {@link TrustChoice#SECRET_PIN}
     * say whom to trust here.
     */
    private static TlsLayer startTls(Transport socket, String host, int port, boolean verify)
            throws IOException {
        TrustChoice.Choice trust = TrustChoice.forSecrets();
        if (trust == null) {
            return handshake(socket, host, port, verify);
        }
        try {
            return TrustChoice.during(trust, () -> trust.pin() == null
                    ? handshake(socket, host, port, verify) : pinned(socket, host, port));
        } catch (IOException refused) {
            if (trust.pin() != null || !trust.namesAnchors() || !overCertificate(refused)) {
                throw refused;
            }
            throw new IOException(refused.getMessage() + " - the secret manager " + host
                    + " was checked against the CA " + trust.rootCert() + ". If its certificate "
                    + "comes from another one than the server's, name that: "
                    + TrustChoice.SECRET_ROOT_CERT + "=/path/ca.pem, or " + TrustChoice.JVM
                    + " for the JVM's trust store", refused);
        }
    }

    /** The key is the trust, as with the connection's pin; compared before the token goes out. */
    private static TlsLayer pinned(Transport socket, String host, int port) throws IOException {
        TlsLayer tls = handshake(socket, host, port, false);
        try {
            TrustChoice.checkPin(tls);
            return tls;
        } catch (IOException another) {
            tls.close();
            throw new IOException("the secret manager " + host + " against "
                    + TrustChoice.SECRET_PIN + ": " + another.getMessage(), another);
        }
    }

    private static boolean overCertificate(Throwable refused) {
        for (Throwable cause = refused; cause != null; cause = cause.getCause()) {
            if (cause instanceof java.security.GeneralSecurityException) {
                return true;
            }
        }
        return false;
    }

    private static TlsLayer handshake(Transport socket, String host, int port, boolean verify)
            throws IOException {
        // AUTO as well: no fallback for a secret manager, whose answer is the secret.
        if (stack() != space.seclume.internal.jdbc.TlsStack.JSSE) {
            return SeclumeTls.start(socket, host, verify, null);
        }
        TlsChannel jsse = TlsChannel.create(socket, host, port, verify);
        try {
            jsse.handshake();
            return jsse;
        } catch (IOException | RuntimeException failed) {
            jsse.close();
            throw failed;
        }
    }

    static space.seclume.internal.jdbc.TlsStack stack() throws IOException {
        String value = System.getProperty(TLS_STACK_PROPERTY, "seclume");
        try {
            return space.seclume.internal.jdbc.TlsStack.of(value);
        } catch (java.sql.SQLException unknown) {
            throw new IOException(TLS_STACK_PROPERTY + ": " + unknown.getMessage(), unknown);
        }
    }

    /**
     * What the server said, with the body already in the caller's segment -
     * and for a 401 its {@code WWW-Authenticate}, which Azure Arc's identity
     * endpoint uses to name the file its challenge is in.
     */
    public record Response(int status, int bodyLength, String challenge) {

        public Response(int status, int bodyLength) {
            this(status, bodyLength, null);
        }

        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    /**
     * Sends a request and writes the response body into {@code body}.
     *
     * @param host    the name to dial and to check the certificate against
     * @param port    usually 443
     * @param verify  whether to check the certificate; {@code false} only for
     *                a development Vault, and the caller has to say so
     * @param method  {@code GET} or {@code POST}
     * @param path    the request target, already encoded
     * @param headers header names and values, none of them secret
     * @param secretHeaders headers whose <b>value</b> is a secret and comes
     *                from native memory - a Vault token, typically
     * @param requestBody the request body, or {@code null}
     * @param body    where the response body goes; the caller wipes it
     */
    public static Response send(String host, int port, boolean verify, int timeoutMillis,
            String method, String path, Map<String, String> headers,
            List<SecretHeader> secretHeaders, String requestBody, MemorySegment body)
            throws IOException {
        return send(host, port, verify, timeoutMillis, method, path, headers, secretHeaders,
                requestBody, null, body);
    }

    /**
     * The same with a request body that is a secret - a web identity token in
     * a form, say - written from native memory. Its {@code Content-Type} is
     * the caller's, among {@code headers}.
     */
    public static Response sendSecretBody(String host, int port, boolean verify, int timeoutMillis,
            String method, String path, Map<String, String> headers,
            List<SecretHeader> secretHeaders, SecretBody requestBody, MemorySegment body)
            throws IOException {
        return send(host, port, verify, timeoutMillis, method, path, headers, secretHeaders,
                null, requestBody, body);
    }

    /** A request body from native memory, {@code length} bytes of {@code value}. */
    public record SecretBody(MemorySegment value, int length) {
    }

    /**
     * verify=false sends the token and the secret to whoever answers. That
     * is a test setup's choice for a server on this machine; anywhere else it
     * takes -Dseclume.allowUnverifiedSecretSources=true, which a URL cannot
     * set.
     */
    static void unverifiedOnlyWhereAllowed(String host, boolean verify) throws IOException {
        if (verify || Boolean.getBoolean("seclume.allowUnverifiedSecretSources")) {
            return;
        }
        String bare = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1) : host;
        if (bare.equals("localhost") || bare.equals("::1") || bare.startsWith("127.")) {
            return;
        }
        throw new IOException("verify=false for " + host + " would send the credential to an "
                + "unchecked server - refused off this machine unless "
                + "-Dseclume.allowUnverifiedSecretSources=true");
    }

    private static Response send(String host, int port, boolean verify, int timeoutMillis,
            String method, String path, Map<String, String> headers,
            List<SecretHeader> secretHeaders, String requestBody, SecretBody secretBody,
            MemorySegment body) throws IOException {
        unverifiedOnlyWhereAllowed(host, verify);

        try (Arena arena = SecretMemoryArena.ofConfined();
             SocketTransport socket = timed(SocketTransport.connect(host, port, timeoutMillis)
                     .forSecrets(), timeoutMillis);
             space.seclume.internal.jdbc.Deadline whole = space.seclume.internal.jdbc.Deadline.of(
                     budget(timeoutMillis), socket::close);
             TlsLayer tls = late(whole, host, port, timeoutMillis,
                     () -> startTls(socket, host, port, verify))) {

            ByteBuffer request = arena.allocate(room(host, path, headers, secretHeaders,
                    requestBody) + (secretBody == null ? 0 : secretBody.length())).asByteBuffer();
            try {
                // Inside the try: a request that outgrows the buffer fails
                // with the secret header already copied in, and that copy
                // needs the wipe as much as a sent one.
                writeRequest(request, host, method, path, headers, secretHeaders, requestBody);
                if (secretBody != null) {
                    request.position(request.position() - 2);       // the blank line, again below
                    ascii(request, "Content-Length: " + secretBody.length() + "\r\n\r\n");
                    for (int i = 0; i < secretBody.length(); i++) {
                        request.put(secretBody.value().get(ValueLayout.JAVA_BYTE, i));
                    }
                }
                request.flip();
                while (request.hasRemaining()) {
                    tls.write(request);
                }
            } finally {
                // The token was in here. Direct memory, not the heap, but it
                // is still a copy of a secret and it is finished with.
                wipe(request);
            }
            return late(whole, host, port, timeoutMillis, () -> readResponse(tls::read, body));
        }
    }

    /**
     * The read timeout on a connection that has just been made: the timeout
     * given was the connect's only, and a server that took the connection and
     * then said nothing - a secret manager that hangs, a balancer that black-
     * holes - held the handshake and the answer, and every login waiting for
     * this secret, for good.
     */
    private static SocketTransport timed(SocketTransport socket, int timeoutMillis)
            throws IOException {
        try {
            socket.networkTimeout(Math.max(0, timeoutMillis));
            return socket;
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    /**
     * The seconds the whole exchange has - handshake, request, answer:
     * {@code seclume.loginBudgetFactor} (3) times the timeout, at least one,
     * none without a timeout. The timeout is per read, and a server sending a
     * byte just before each one ran out kept the exchange going without end.
     */
    static int budget(int timeoutMillis) {
        if (timeoutMillis <= 0) {
            return 0;
        }
        long factor = Math.max(1, Integer.getInteger("seclume.loginBudgetFactor", 3));
        return (int) Math.min(Integer.MAX_VALUE, Math.max(1, (timeoutMillis * factor + 999) / 1000));
    }

    @FunctionalInterface
    private interface Exchange<T> {
        T run() throws IOException;
    }

    /** {@code step}, and a failure that came from the deadline said as such. */
    private static <T> T late(space.seclume.internal.jdbc.Deadline whole, String host, int port,
            int timeoutMillis, Exchange<T> step) throws IOException {
        try {
            return step.run();
        } catch (IOException e) {
            if (!whole.expired()) {
                throw e;
            }
            java.net.SocketTimeoutException late = new java.net.SocketTimeoutException(host + ":"
                    + port + " did not answer within " + budget(timeoutMillis) + " s");
            late.initCause(e);
            throw late;
        }
    }

    /**
     * The same over plain HTTP - for the one kind of server that has no TLS
     * and is right not to.
     *
     * <p>A cloud's instance metadata service answers on a link-local address,
     * {@code 169.254.169.254}, and on nothing else: the packet never leaves
     * the host it is running on, and there is no certificate to check because
     * there is no network to be attacked across. Azure's IMDS and Google's
     * metadata server both speak plain HTTP there, and both hand out the
     * workload's access token.
     *
     * <p><b>Refused for any other address.</b> The address the name resolves
     * to is checked, not the name, and it has to be link-local - or loopback,
     * which is the same machine and is what a test uses. A token fetched over
     * plain HTTP from anywhere else is a token given away, and a
     * configuration that points this at a real host by mistake must fail
     * rather than work.
     */
    public static Response sendLinkLocal(String host, int port, int timeoutMillis,
            String method, String path, Map<String, String> headers, MemorySegment body)
            throws IOException {
        return sendLinkLocal(host, port, timeoutMillis, method, path, headers, List.of(), body);
    }

    /**
     * EKS Pod Identity on an IPv6 cluster (fd00:ec2::23) and IMDS over IPv6
     * (fd00:ec2::254) are unique-local addresses, not link-local ones, and
     * were refused. Exactly these two are taken; no other unique-local one.
     */
    static boolean awsIpv6MetadataAddress(java.net.InetAddress address) {
        if (!(address instanceof java.net.Inet6Address)) {
            return false;
        }
        byte[] bytes = address.getAddress();
        byte[] prefix = {(byte) 0xfd, 0, 0x0e, (byte) 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[i] != prefix[i]) {
                return false;
            }
        }
        int last = (bytes[14] & 0xff) << 8 | (bytes[15] & 0xff);
        return last == 0x0023 || last == 0x0254;
    }

    /** The same, with headers whose values must not become a {@code String}. */
    public static Response sendLinkLocal(String host, int port, int timeoutMillis,
            String method, String path, Map<String, String> headers,
            List<SecretHeader> secretHeaders, MemorySegment body) throws IOException {
        java.net.InetAddress address = java.net.InetAddress.getByName(host);
        if (!address.isLinkLocalAddress() && !address.isLoopbackAddress()
                && !awsIpv6MetadataAddress(address)) {
            throw new IOException("refusing plain HTTP to " + host + " (" + address.getHostAddress()
                    + "): only a link-local metadata service may be asked without TLS");
        }
        try (Arena arena = SecretMemoryArena.ofConfined();
             SocketTransport socket = timed(SocketTransport.connect(address.getHostAddress(),
                     port, timeoutMillis), timeoutMillis);
             space.seclume.internal.jdbc.Deadline whole = space.seclume.internal.jdbc.Deadline.of(
                     budget(timeoutMillis), socket::close)) {
            ByteBuffer request = arena.allocate(room(host, path, headers, secretHeaders, null))
                    .asByteBuffer();
            try {
                writeRequest(request, host, method, path, headers, secretHeaders, null);
                request.flip();
                while (request.hasRemaining()) {
                    socket.write(request);
                }
            } finally {
                // The metadata session token travels in here - wiped exactly
                // as on the TLS path above.
                wipe(request);
            }
            return late(whole, host, port, timeoutMillis, () -> readResponse(socket::read, body));
        }
    }

    /** Where a response is read from - a TLS channel or, for metadata, the bare socket. */
    @FunctionalInterface
    interface Source {
        int read(ByteBuffer into) throws IOException;
    }

    /** A header whose value must not become a {@code String}. */
    public record SecretHeader(String name, MemorySegment value, int length) {
    }

    /** What a request needs at most: with 8 KiB for all of them, a long token overran it. */
    static int room(String host, String path, Map<String, String> headers,
            List<SecretHeader> secretHeaders, String body) {
        int room = 1024 + host.length() + path.length();
        for (Map.Entry<String, String> header : headers.entrySet()) {
            room += header.getKey().length() + header.getValue().length() + 4;
        }
        for (SecretHeader header : secretHeaders) {
            room += header.name().length() + header.length() + 4;
        }
        return room + (body == null ? 0 : 3 * body.length());       // UTF-8 at its widest
    }

    private static void writeRequest(ByteBuffer request, String host, String method, String path,
            Map<String, String> headers, List<SecretHeader> secretHeaders, String body) {
        // Nothing of what goes into a line may end it: a line break in a
        // path, a header or a token - a token file with a second line, say -
        // would start a header or a request of its own.
        requireOneLine("the path", path);
        requireOneLine("the host", host);
        for (Map.Entry<String, String> header : headers.entrySet()) {
            requireOneLine("a header name", header.getKey());
            requireOneLine("the value of " + header.getKey(), header.getValue());
        }
        for (SecretHeader header : secretHeaders) {
            requireOneLine("a header name", header.name());
            for (int i = 0; i < header.length(); i++) {
                byte b = header.value().get(ValueLayout.JAVA_BYTE, i);
                if (b == '\r' || b == '\n' || b == 0) {
                    // Which header, never what is in it.
                    throw new IllegalArgumentException("the secret for " + header.name()
                            + " has a line break or a NUL in it - one line is expected");
                }
            }
        }
        ascii(request, method + " " + path + " HTTP/1.1\r\n");
        ascii(request, "Host: " + host + "\r\n");
        ascii(request, "Connection: close\r\n");
        if (headers.keySet().stream().noneMatch(name -> name.equalsIgnoreCase("Accept"))) {
            ascii(request, "Accept: application/json\r\n");
        }
        for (Map.Entry<String, String> header : headers.entrySet()) {
            ascii(request, header.getKey() + ": " + header.getValue() + "\r\n");
        }
        for (SecretHeader header : secretHeaders) {
            ascii(request, header.name() + ": ");
            for (int i = 0; i < header.length(); i++) {
                request.put(header.value().get(ValueLayout.JAVA_BYTE, i));
            }
            ascii(request, "\r\n");
        }
        if (body != null) {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8); // seclume-allow: request bodies here carry no secret - tokens travel as secret headers
            // The caller's own Content-Type wins, and only one is sent: AWS
            // joins repeated headers into one value, so an added
            // "application/json" beside the signed "application/x-amz-json-1.1"
            // broke every Secrets Manager signature (found live, 26.09.2026).
            boolean typed = headers.keySet().stream()
                    .anyMatch(name -> name.equalsIgnoreCase("Content-Type"));
            if (!typed) {
                ascii(request, "Content-Type: application/json\r\n");
            }
            ascii(request, "Content-Length: " + bytes.length + "\r\n\r\n");
            request.put(bytes);
        } else {
            ascii(request, "\r\n");
        }
    }

    /**
     * Reads status line, headers and body.
     *
     * <p>Headers are parsed byte by byte out of a direct buffer rather than
     * split out of a {@code String}, because the boundary between "headers" and
     * "body" is exactly where a secret starts and a parser that materialised
     * the whole response first would have defeated the point before reaching
     * this comment.
     *
     * <p>Package-private for {@code SecretFetchFuzzTest}: the parser alone, fed any bytes.
     */
    static Response readResponse(Source tls, MemorySegment body) throws IOException {
        try (Arena arena = SecretMemoryArena.ofConfined()) {
            // Grown as the answer does: nearly all of them are a few kilobytes, and each page of
            // secret memory is a call to the kernel.
            ByteBuffer buffer = arena.allocate(FIRST_RESPONSE).asByteBuffer();
            // Where the search for the end of the headers goes on from: each
            // read looks at what it brought, not again at everything before -
            // a head sent a byte at a time cost a scan of the whole buffer per
            // byte, and a quarter of a mebibyte of it took a CPU for minutes.
            int[] scan = {0, -1};
            while (!complete(buffer, scan)) {
                if (!buffer.hasRemaining()) {
                    if (buffer.capacity() == MAX_RESPONSE) {
                        break;
                    }
                    ByteBuffer larger = arena.allocate(4L * buffer.capacity()).asByteBuffer();
                    larger.put(buffer.flip());
                    buffer = larger;
                }
                if (tls.read(buffer) < 0) {
                    break;                      // the server closed; parse what came
                }
            }
            buffer.flip();
            int headerEnd = headerEnd(buffer);
            if (headerEnd < 0) {
                throw new IOException("the secret manager sent no complete HTTP response");
            }
            int status = status(buffer);
            String challenge = status == 401
                    ? headerValue(buffer, headerEnd, "www-authenticate") : null;
            int length = chunked(buffer, headerEnd)
                    ? dechunk(buffer, headerEnd, body)
                    : copyBody(buffer, headerEnd, body);
            return new Response(status, length, challenge);
        }
    }

    /**
     * Whether everything promised has arrived; a short read just loops again.
     *
     * <p>Takes the buffer as it is being filled and looks at a flipped
     * duplicate, so that every other method here can assume a flipped buffer
     * and read absolutely up to {@code limit()}. Mixing the two conventions in
     * one parser is how an off-by-one gets into a security-relevant path.
     */
    private static boolean complete(ByteBuffer filling, int[] scan) throws IOException {
        ByteBuffer view = filling.duplicate();
        view.flip();
        int headerEnd = scan[1];
        if (headerEnd < 0) {
            headerEnd = headerEnd(view, scan[0]);
            if (headerEnd < 0) {
                scan[0] = Math.max(0, view.limit() - 3);
                return false;
            }
            scan[1] = headerEnd;
        }
        if (chunked(view, headerEnd)) {
            return endsWithTerminalChunk(view);
        }
        int declared = contentLength(view, headerEnd);
        return declared >= 0 && view.limit() - headerEnd >= declared;
    }

    private static int status(ByteBuffer buffer) throws IOException {
        // "HTTP/1.1 200 OK" - the three digits after the first space.
        int space = indexOf(buffer, (byte) ' ', 0, Math.min(buffer.limit(), 64));
        if (space < 0 || space + 4 > buffer.limit()) {
            throw new IOException("the secret manager sent no HTTP status line");
        }
        int status = 0;
        for (int i = space + 1; i < space + 4; i++) {
            int digit = buffer.get(i) - '0';
            if (digit < 0 || digit > 9) {
                throw new IOException("the secret manager sent a malformed HTTP status line");
            }
            status = status * 10 + digit;
        }
        return status;
    }

    private static int copyBody(ByteBuffer buffer, int from, MemorySegment body)
            throws IOException {
        int length = buffer.limit() - from;
        int declared = contentLength(buffer, from);
        if (declared >= 0) {
            if (length < declared) {
                // The connection ended before the body did. A cut-off token
                // or document is refused here, not handed on to fail later
                // somewhere less clear.
                throw new IOException("the response ended after " + length + " of "
                        + declared + " bytes");
            }
            length = declared;
        }
        if (length > body.byteSize()) {
            throw new IOException("the response is " + length + " bytes and does not fit into "
                    + body.byteSize());
        }
        for (int i = 0; i < length; i++) {
            body.set(ValueLayout.JAVA_BYTE, i, buffer.get(from + i));
        }
        return length;
    }

    /** {@code Transfer-Encoding: chunked} - Vault uses it for larger answers. */
    private static int dechunk(ByteBuffer buffer, int from, MemorySegment body)
            throws IOException {
        int at = from;
        int written = 0;
        while (at < buffer.limit()) {
            int lineEnd = indexOfCrLf(buffer, at);
            if (lineEnd < 0) {
                throw new IOException("a chunk header never ended");
            }
            int size = chunkSize(buffer, at, lineEnd, body.byteSize());
            at = lineEnd + 2;
            if (size == 0) {
                return written;
            }
            if (written + size > body.byteSize() || at + size > buffer.limit()) {
                throw new IOException("a chunked response does not fit or is truncated");
            }
            // The chunk's data ends with CRLF, or the size did not say where it
            // ends: the next header would be read from the middle of the data.
            if (at + size + 2 > buffer.limit() || buffer.get(at + size) != '\r'
                    || buffer.get(at + size + 1) != '\n') {
                throw new IOException("a chunk is not as long as its size says");
            }
            for (int i = 0; i < size; i++) {
                body.set(ValueLayout.JAVA_BYTE, written + i, buffer.get(at + i));
            }
            written += size;
            at += size + 2;                     // past the chunk and its CRLF
        }
        throw new IOException("a chunked response ended without its terminal chunk");
    }

    /**
     * The hexadecimal size at the start of a chunk header.
     *
     * <p>At least one digit, and never more than fits: without the bound,
     * {@code fffffff4} wrapped to -12, the body length went negative and the
     * parser stepped backwards over the same header until the count wrapped
     * again - a CPU loop driven by whoever writes the response.
     */
    private static int chunkSize(ByteBuffer buffer, int from, int lineEnd, long room)
            throws IOException {
        long size = 0;
        int digits = 0;
        for (int i = from; i < lineEnd; i++) {
            int digit = Character.digit(buffer.get(i), 16);
            if (digit < 0) {
                byte b = buffer.get(i);
                if (b != ';' && b != ' ' && b != '\t') {
                    throw new IOException("a chunk size is not hexadecimal");
                }
                break;                          // chunk extension after the size
            }
            size = size * 16 + digit;
            if (++digits > 8 || size > Math.min(room, MAX_RESPONSE)) {
                throw new IOException("a chunk is larger than the response may be");
            }
        }
        if (digits == 0) {
            throw new IOException("a chunk header has no size");
        }
        return (int) size;
    }

    private static boolean endsWithTerminalChunk(ByteBuffer buffer) {
        int limit = buffer.limit();
        if (limit < 5) {
            return false;
        }
        return buffer.get(limit - 5) == '0' && buffer.get(limit - 4) == '\r'
                && buffer.get(limit - 3) == '\n' && buffer.get(limit - 2) == '\r'
                && buffer.get(limit - 1) == '\n';
    }

    /**
     * Whether the body is chunked - the only transfer coding read here. Any
     * other, or chunked under another (gzip, then chunked), is refused rather
     * than read as if it were plain: a compressed token is not a token.
     */
    private static boolean chunked(ByteBuffer buffer, int headerEnd) throws IOException {
        String value = headerValue(buffer, headerEnd, "transfer-encoding");
        if (value == null) {
            return false;
        }
        String coding = value.trim().toLowerCase(java.util.Locale.ROOT);
        if (!coding.equals("chunked")) {
            throw new IOException("the response has Transfer-Encoding " + value.trim()
                    + " - only chunked is read");
        }
        return true;
    }

    private static int contentLength(ByteBuffer buffer, int headerEnd) {
        String value = headerValue(buffer, headerEnd, "content-length");
        if (value == null) {
            return -1;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException notANumber) {
            return -1;
        }
    }

    /**
     * A header's value, lower-cased name, searched in the header block only.
     *
     * <p>Header names and the values ever asked for here - a length, an
     * encoding, and the name of Azure Arc's challenge file - are not secrets,
     * so they may be {@code String}s. The body never passes through this
     * method.
     */
    private static String headerValue(ByteBuffer buffer, int headerEnd, String name) {
        for (int at = 0; at < headerEnd; ) {
            int lineEnd = indexOfCrLf(buffer, at);
            if (lineEnd < 0 || lineEnd > headerEnd) {
                return null;
            }
            int colon = indexOf(buffer, (byte) ':', at, lineEnd);
            if (colon > 0 && matchesIgnoringCase(buffer, at, colon, name)) {
                StringBuilder value = new StringBuilder(lineEnd - colon);
                for (int i = colon + 1; i < lineEnd; i++) {
                    value.append((char) (buffer.get(i) & 0xff));
                }
                return value.toString();
            }
            at = lineEnd + 2;
        }
        return null;
    }

    private static boolean matchesIgnoringCase(ByteBuffer buffer, int from, int to, String name) {
        if (to - from != name.length()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            if (Character.toLowerCase((char) (buffer.get(from + i) & 0xff)) != name.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    /** The position just after the blank line that ends the headers, in a flipped buffer. */
    private static int headerEnd(ByteBuffer buffer) {
        return headerEnd(buffer, 0);
    }

    private static int headerEnd(ByteBuffer buffer, int from) {
        int limit = buffer.limit();
        for (int i = from; i + 3 < limit; i++) {
            if (buffer.get(i) == '\r' && buffer.get(i + 1) == '\n'
                    && buffer.get(i + 2) == '\r' && buffer.get(i + 3) == '\n') {
                return i + 4;
            }
        }
        return -1;
    }

    private static int indexOfCrLf(ByteBuffer buffer, int from) {
        for (int i = from; i + 1 < buffer.limit(); i++) {
            if (buffer.get(i) == '\r' && buffer.get(i + 1) == '\n') {
                return i;
            }
        }
        return -1;
    }

    private static int indexOf(ByteBuffer buffer, byte value, int from, int to) {
        for (int i = from; i < to; i++) {
            if (buffer.get(i) == value) {
                return i;
            }
        }
        return -1;
    }

    private static void requireOneLine(String what, String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r' || c == '\n' || c == 0) {
                throw new IllegalArgumentException(what + " has a line break or a NUL in it");
            }
            // One byte goes out for each character, the lower one: U+010A was a line feed.
            if (c > 0xff) {
                throw new IllegalArgumentException(what + " has a character in it that is no "
                        + "part of a request line or a header");
            }
        }
    }

    private static void ascii(ByteBuffer buffer, String text) {
        for (int i = 0; i < text.length(); i++) {
            buffer.put((byte) text.charAt(i));
        }
    }

    /** Direct memory is not the heap, but a copy of a secret is still a copy. */
    private static void wipe(ByteBuffer buffer) {
        buffer.clear();
        while (buffer.hasRemaining()) {
            buffer.put((byte) 0);
        }
    }
}
