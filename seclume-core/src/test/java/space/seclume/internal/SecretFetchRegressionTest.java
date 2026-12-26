package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * SecretFetch's HTTP response reading against a server that lies: chunk sizes
 * that overflow, bodies shorter than announced. Driven through the plain
 * loopback path, which reads responses exactly as the TLS path does.
 *
 * <p>The bodies are public filler; nothing here is a secret.
 */
@Timeout(30)
class SecretFetchRegressionTest {

    /** Answers one request with {@code response}, then closes. */
    private static int serveOnce(String response) throws IOException {
        ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(() -> {
            try (server; Socket socket = server.accept()) {
                InputStream in = socket.getInputStream();
                byte[] buffer = new byte[8192];
                int seen = 0;
                // Read up to the end of the request head.
                while (true) {
                    int read = in.read(buffer, seen, buffer.length - seen);
                    if (read < 0) {
                        return;
                    }
                    seen += read;
                    if (new String(buffer, 0, seen, StandardCharsets.ISO_8859_1)
                            .contains("\r\n\r\n")) {
                        break;
                    }
                }
                OutputStream out = socket.getOutputStream();
                out.write(response.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (IOException ignored) {
                // the test decides from the client's side
            }
        });
        return server.getLocalPort();
    }

    private static SecretFetch.Response fetch(String response) throws IOException {
        int port = serveOnce(response);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment body = arena.allocate(1024);
            return SecretFetch.sendLinkLocal("127.0.0.1", port, 5000, "GET", "/", Map.of(), body);
        }
    }

    @Test
    void aWellFormedChunkedBodyIsRead() throws IOException {
        SecretFetch.Response response = fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        assertEquals(200, response.status());
        assertEquals(11, response.bodyLength());
    }

    /**
     * {@code fffffff4} is -12 as an int. The parser used to step backwards
     * over the same header and loop, with a negative body length.
     */
    @Test
    void aChunkSizeThatOverflowsIsRefused() {
        IOException refused = assertThrows(IOException.class, () -> fetch(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "fffffff4\r\nx\r\n0\r\n\r\n"));
        assertTrue(refused.getMessage().contains("chunk"), refused.getMessage());
    }

    @Test
    void aChunkSizeWithoutDigitsIsRefused() {
        assertThrows(IOException.class, () -> fetch(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "zz\r\nx\r\n0\r\n\r\n"));
    }

    @Test
    void aChunkLargerThanTheBodyMayBeIsRefused() {
        assertThrows(IOException.class, () -> fetch(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "7fffffff\r\nx\r\n0\r\n\r\n"));
    }

    @Test
    void aBodyShorterThanItsContentLengthIsRefused() {
        IOException refused = assertThrows(IOException.class, () -> fetch(
                "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + "0123456789"));
        assertTrue(refused.getMessage().contains("100"), refused.getMessage());
    }

    @Test
    void aBodyLongerThanItsContentLengthIsCutToIt() throws IOException {
        SecretFetch.Response response = fetch(
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n" + "0123456789");
        assertEquals(4, response.bodyLength());
    }

    @Test
    void aMalformedContentLengthReadsToTheEnd() throws IOException {
        SecretFetch.Response response = fetch(
                "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n" + "abc");
        assertEquals(3, response.bodyLength());
    }

    @Test
    void aResponseWithoutAHeadIsRefused() {
        assertThrows(IOException.class, () -> fetch("HTTP/1.1 200 OK\r\nContent-Len"));
    }

    /** Every part counts, a body with the three bytes a character can take. */
    @Test
    void thereIsRoomForAllOfARequest() {
        SecretFetch.SecretHeader token = new SecretFetch.SecretHeader("X-Token",
                MemorySegment.NULL, 5_000);
        assertEquals(1024 + 4 + 5, SecretFetch.room("host", "/path", Map.of(), java.util.List.of(),
                null));
        assertEquals(1024 + 4 + 5 + (1 + 2 + 4) + (7 + 5_000 + 4) + 3 * 3, SecretFetch.room("host",
                "/path", Map.of("A", "bc"), java.util.List.of(token), "\u20ac12"));
    }

    /**
     * A token with many groups is longer than 8 KiB, which was all there was for a request: the
     * login ended in a BufferOverflowException.
     */
    @Test
    void aLongTokenIsSent() throws Exception {
        ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        try (server; Arena arena = Arena.ofConfined()) {
            int length = 16 * 1024;
            var asked = new java.util.concurrent.FutureTask<>(() -> {
                try (java.net.Socket socket = server.accept()) {
                    // 38 KB: read one at a time from the socket, and searched from the start for
                    // each, they took a busy runner longer than the client waits.
                    java.io.InputStream in = new java.io.BufferedInputStream(
                            socket.getInputStream());
                    StringBuilder text = new StringBuilder();
                    while (text.indexOf("\r\n\r\n", text.length() - 4) < 0) {
                        int next = in.read();
                        if (next < 0) {
                            return "ended after " + text.length();
                        }
                        text.append((char) next);
                    }
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                    return text.toString();
                }
            });
            Thread.ofPlatform().daemon().start(asked);
            MemorySegment value = arena.allocate(length).fill((byte) 'z');
            String path = "/" + "p".repeat(3000);
            String header = "h".repeat(3000);
            assertEquals(200, SecretFetch.sendLinkLocal("127.0.0.1", server.getLocalPort(), 5000,
                    "GET", path, Map.of("X-Long", header), java.util.List.of(
                            new SecretFetch.SecretHeader("X-Token", value, length),
                            new SecretFetch.SecretHeader("X-Second", value, length)),
                    arena.allocate(64)).status());
            String request = asked.get(10, java.util.concurrent.TimeUnit.SECONDS);
            org.junit.jupiter.api.Assertions.assertTrue(request.startsWith("GET " + path + " ")
                    && request.contains("X-Long: " + header + "\r\n")
                    && request.contains("X-Token: " + "z".repeat(length) + "\r\n")
                    && request.endsWith("X-Second: " + "z".repeat(length) + "\r\n\r\n"));
        }
    }

    /**
     * A token with a line break in it - a token file with a second line -
     * would start a header of its own. Refused before anything is sent, and
     * the message names the header, not the token.
     */
    @Test
    void aSecretHeaderWithALineBreakIsRefusedBeforeAnythingIsSent() throws IOException {
        ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        try (server; Arena arena = Arena.ofConfined()) {
            byte[] token = "abc\r\nX-Evil: 1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            MemorySegment value = arena.allocate(token.length);
            MemorySegment.copy(MemorySegment.ofArray(token), 0, value, 0, token.length);
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SecretFetch.sendLinkLocal("127.0.0.1", server.getLocalPort(), 2000,
                            "GET", "/", Map.of(), java.util.List.of(
                                    new SecretFetch.SecretHeader("X-Token", value, token.length)),
                            arena.allocate(64)));
            org.junit.jupiter.api.Assertions.assertFalse(refused.getMessage().contains("abc"),
                    "the message shows the token: " + refused.getMessage());
        }
    }

    @Test
    void aPathWithALineBreakIsRefused() throws IOException {
        ServerSocket server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        try (server; Arena arena = Arena.ofConfined()) {
            assertThrows(IllegalArgumentException.class, () -> SecretFetch.sendLinkLocal(
                    "127.0.0.1", server.getLocalPort(), 2000, "GET",
                    "/x HTTP/1.1\r\nHost: elsewhere\r\n\r\nGET /y", Map.of(),
                    java.util.List.of(), arena.allocate(64)));
            // Two characters whose lower byte is a CR and an LF: only that byte goes out.
            for (Map<String, String> headers : java.util.List.of(Map.of("X-Vault-Namespace",
                    "a\u010d\u010aX-Evil: 1"), Map.<String, String>of())) {
                String path = headers.isEmpty() ? "/x\u010d\u010aX-Evil: 1" : "/x";
                assertThrows(IllegalArgumentException.class, () -> SecretFetch.sendLinkLocal(
                        "127.0.0.1", server.getLocalPort(), 2000, "GET", path, headers,
                        java.util.List.of(), arena.allocate(64)));
            }
            // U+0100 is the first character that does not fit; U+00FF goes out as it is.
            assertThrows(IllegalArgumentException.class, () -> SecretFetch.sendLinkLocal(
                    "127.0.0.1", server.getLocalPort(), 2000, "GET", "/\u0100", Map.of(),
                    java.util.List.of(), arena.allocate(64)));
            Exception noAnswer = assertThrows(Exception.class, () -> SecretFetch.sendLinkLocal(
                    "127.0.0.1", server.getLocalPort(), 200, "GET", "/\u00ff", Map.of(),
                    java.util.List.of(), arena.allocate(64)));
            org.junit.jupiter.api.Assertions.assertFalse(
                    noAnswer instanceof IllegalArgumentException, noAnswer.toString());
        }
    }
}
