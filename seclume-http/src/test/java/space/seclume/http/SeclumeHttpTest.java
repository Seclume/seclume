package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The client against a real TLS 1.3 server: every way of sending the
 * credential, every way a response body ends, connection reuse - and the
 * refusals that keep the credential where it belongs.
 */
@Timeout(60)
class SeclumeHttpTest {

    private static TestPki pki;
    private static Path tokenFile;

    @BeforeAll
    static void certificateAndSecret() throws Exception {
        pki = TestPki.generate();
        tokenFile = Files.createTempFile("http", ".token");
        Files.writeString(tokenFile, "ya29.test-token\n");        // the newline is dropped
    }

    @AfterAll
    static void cleanUp() throws IOException {
        Files.deleteIfExists(tokenFile);
    }

    private static String url(FakeHttpsServer server, String path, String extra) {
        return "https://localhost:" + server.port() + path + "?tlsPin=" + pki.pin() + extra
                + "&provider=file&path=" + tokenFile.toString().replace('\\', '/');
    }

    private static String text(SeclumeHttp.Response response) throws IOException {
        try (response) {
            return new String(response.body().readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * The server's status line goes into messages and into Response.reason(),
     * which applications log: an ESC sequence or a bare control character in
     * it arrives escaped, never as the server wrote it.
     */
    @Test
    void theServersStatusLineReachesNoLogRaw() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            try (SeclumeHttp.Response response = http.send("GET", "/escape", Map.of(), null)) {
                assertEquals(500, response.status());
                assertTrue(response.reason().indexOf('\u001b') < 0, response.reason());
                assertTrue(response.reason().contains("\\x1b[31mRED"), response.reason());
                assertTrue(response.toString().indexOf('\u001b') < 0, response.toString());
            }
            IOException garbled = assertThrows(IOException.class,
                    () -> http.send("GET", "/garbled", Map.of(), null).close());
            String message = String.valueOf(garbled.getMessage());
            for (char c : message.toCharArray()) {
                assertTrue(c >= 0x20 && c != 0x7f, "a control character in: " + message);
            }
            assertTrue(message.contains("\\x1b]0;owned\\x07"), message);
        }
    }

    /** Each request that carries the token is a SecretUse event - without the token. */
    @Test
    void eachRequestWithTheTokenIsRecorded() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            var events = space.seclume.tck.Recorded.during(() -> {
                text(http.send("GET", "/a", Map.of(), null));
                text(http.send("GET", "/b", Map.of(), null));
            }, "space.seclume.SecretUse");
            assertEquals(2, events.size(), events.toString());
            assertEquals("http", events.get(0).getString("kind"));
            assertEquals("bearer", events.get(0).getString("mechanism"));
            assertEquals("localhost:" + server.port(), events.get(0).getString("target"));
            assertTrue(!events.toString().contains("ya29"), "the token is in the event");
        }
    }

    @Test
    void bearerByDefaultAndPathsResolvedAgainstTheBase() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "/v1/", ""))) {
            SeclumeHttp.Response response = http.send("GET", "/orders?status=open&page=2",
                    Map.of("Accept", List.of("text/plain")), null);
            assertEquals(200, response.status());
            assertEquals("text/plain", response.header("content-type"));
            assertEquals("GET /v1/orders?status=open&page=2", text(response));
            assertEquals("GET /v1/items", text(http.send("GET", "items", Map.of(), null)));
            assertEquals("POST /v1/orders {\"n\":1}", text(http.send("POST", "/orders",
                    Map.of("Content-Type", List.of("application/json")),
                    "{\"n\":1}".getBytes(StandardCharsets.UTF_8))));
            assertEquals("GET /v1/x", text(http.send("GET",
                    "https://localhost:" + server.port() + "/v1/x", Map.of(), null)));
            for (FakeHttpsServer.Received request : server.received) {
                assertTrue(request.authorized(), request.toString());
                assertEquals("seclume-http", request.headers().get("User-Agent").get(0));
                assertEquals("localhost:" + server.port(), request.headers().get("Host").get(0));
            }
            assertEquals("text/plain", server.received.get(0).headers().get("Accept").get(0));
            assertEquals(1, server.connections.get(), "one connection, kept alive");
        }
    }

    @Test
    void basicAndAHeaderOfTheApisOwn() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext())) {
            server.expected = ("Basic " + Base64.getEncoder().encodeToString(
                    "deploy:ya29.test-token".getBytes(StandardCharsets.UTF_8)))
                    .getBytes(StandardCharsets.UTF_8);
            try (SeclumeHttp http = SeclumeHttp.of(url(server, "", "&auth=basic&user=deploy"))) {
                assertEquals(200, http.send("GET", "/", Map.of(), null).status());
            }
            server.headerName = "X-Api-Key";
            server.expected = "ya29.test-token".getBytes(StandardCharsets.UTF_8);
            try (SeclumeHttp http = SeclumeHttp.of(url(server, "", "&auth=header&header=X-Api-Key"))) {
                assertEquals(200, http.send("GET", "/", Map.of(), null).status());
            }
            server.headerName = "Authorization";
            server.expected = "ApiKey ya29.test-token".getBytes(StandardCharsets.UTF_8);
            try (SeclumeHttp http = SeclumeHttp.of(url(server, "",
                    "&auth=header&header=Authorization&prefix=ApiKey%20"))) {
                assertEquals(200, http.send("GET", "/", Map.of(), null).status());
            }
            assertTrue(server.received.stream().allMatch(FakeHttpsServer.Received::authorized));
        }
    }

    @Test
    void everyWayABodyEnds() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            assertEquals("hello world", text(http.send("GET", "/chunked", Map.of(), null)));
            assertEquals(200_000, http.send("GET", "/big", Map.of(), null).body()
                    .readAllBytes().length);
            SeclumeHttp.Response empty = http.send("DELETE", "/empty", Map.of(), null);
            assertEquals(204, empty.status());
            assertEquals(-1, empty.body().read());
            SeclumeHttp.Response head = http.send("HEAD", "/", Map.of(), null);
            assertEquals("6", head.header("Content-Length"));      // "HEAD /"
            assertEquals(-1, head.body().read());
            assertEquals("after", text(http.send("GET", "/continue", Map.of(), null)));
            assertEquals(1, server.connections.get(), "all on one kept connection");
            assertEquals("until the end", text(http.send("GET", "/close", Map.of(), null)));
            assertEquals("GET /", text(http.send("GET", "/", Map.of(), null)));
            assertEquals(2, server.connections.get(), "a new one after Connection: close");
        }
    }

    /**
     * A body that ended with the server's close_notify leaves a wire nothing
     * more comes on. It went back to the pool, and the next request - a POST,
     * which is not sent twice - failed on it.
     */
    @Test
    void aConnectionTheServerClosedIsNotPooled() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            assertEquals("hello", text(http.send("GET", "/chunked-then-close", Map.of(), null)));
            assertEquals("POST /after once", text(http.send("POST", "/after", Map.of(),
                    "once".getBytes(StandardCharsets.UTF_8))));
            assertEquals(2, server.connections.get(), "the closed connection was taken again");
        }
    }

    @Test
    void anUnreadBodyClosesItsConnection() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            SeclumeHttp.Response big = http.send("GET", "/big", Map.of(), null);
            big.body().readNBytes(10);
            big.close();
            assertEquals("GET /", text(http.send("GET", "/", Map.of(), null)));
            assertEquals(2, server.connections.get());
        }
    }

    @Test
    void aConnectionTheServerDroppedIsRetriedForIdempotentMethodsOnly() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            server.dropSilently = true;
            assertEquals("GET /a", text(http.send("GET", "/a", Map.of(), null)));
            Thread.sleep(200);
            assertEquals("GET /b", text(http.send("GET", "/b", Map.of(), null)));
            assertEquals(2, server.connections.get());
            Thread.sleep(200);
            // Seen before it is used: a POST, which is not sent twice, failed on it.
            assertEquals("POST /c once", text(http.send("POST", "/c", Map.of(),
                    "once".getBytes(StandardCharsets.UTF_8))));
            server.dropSilently = false;
            assertEquals("GET /d", text(http.send("GET", "/d", Map.of(), null)));
            assertThrows(IOException.class, () -> http.send("POST", "/drop", Map.of(),
                    "once".getBytes(StandardCharsets.UTF_8)));
            assertEquals(1, server.received.stream().filter(r -> r.target().equals("/drop"))
                    .count(), "a POST is not sent twice");
        }
    }

    @Test
    void theCredentialStaysWithItsOrigin() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            IllegalArgumentException elsewhere = assertThrows(IllegalArgumentException.class,
                    () -> http.send("GET", "https://evil.example/steal", Map.of(), null));
            assertTrue(elsewhere.getMessage().contains("is not sent to https://evil.example"),
                    elsewhere.getMessage());
            assertThrows(IllegalArgumentException.class, () -> http.send("GET",
                    "https://localhost:" + (server.port() + 1) + "/", Map.of(), null));
            assertThrows(IllegalArgumentException.class,
                    () -> http.send("GET", "//evil.example/", Map.of(), null));

            SeclumeHttp.Response redirect = http.send("GET", "/redirect", Map.of(), null);
            assertEquals(302, redirect.status(), "not followed");
            assertEquals("https://elsewhere.example/", redirect.header("Location"));
            redirect.close();

            IllegalArgumentException own = assertThrows(IllegalArgumentException.class,
                    () -> http.send("GET", "/", Map.of("authorization", List.of("Bearer x")),
                            null));
            assertTrue(own.getMessage().contains("a value set by the application"),
                    own.getMessage());
            assertThrows(IllegalArgumentException.class, () -> http.send("GET", "/",
                    Map.of("X-Note", List.of("a\r\nAuthorization: Bearer x")), null));
            assertThrows(IllegalArgumentException.class,
                    () -> http.send("GET", "/", Map.of("Host", List.of("evil.example")), null));
            assertThrows(IllegalArgumentException.class,
                    () -> http.send("GET\r\n", "/", Map.of(), null));
            assertTrue(server.received.stream().noneMatch(r -> r.target().contains("steal")));
        }
    }

    @Test
    void aWrongSecretIsTheServersRefusalNotAnError() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            server.expected = "Bearer something-else".getBytes(StandardCharsets.UTF_8);
            SeclumeHttp.Response refused = http.send("GET", "/", Map.of(), null);
            assertEquals(401, refused.status());
            assertNull(refused.header("X-Absent"));
            refused.close();
        }
    }

    @Test
    void aSecretWithALineBreakIsNotSent() throws Exception {
        Path broken = Files.createTempFile("http", ".token");
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of("https://localhost:" + server.port()
                     + "?tlsPin=" + pki.pin() + "&provider=file&path="
                     + broken.toString().replace('\\', '/'))) {
            Files.writeString(broken, "token\r\nX-Injected: 1");
            IOException e = assertThrows(IOException.class,
                    () -> http.send("GET", "/", Map.of(), null));
            assertTrue(e.getMessage().contains("line break"), e.getMessage());
            assertTrue(server.received.isEmpty());
        } finally {
            Files.deleteIfExists(broken);
        }
    }

    @Test
    void aServerWithTheWrongCertificateIsRefused() throws Exception {
        TestPki other = TestPki.generate();
        try (FakeHttpsServer server = new FakeHttpsServer(other.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            assertThrows(IOException.class, () -> http.send("GET", "/", Map.of(), null));
            assertTrue(server.received.isEmpty());
        }
    }

    /**
     * An answer nobody asked for was taken for the one to the next request, and from then on
     * every request got the answer to the one before - somebody else's data.
     */
    @Test
    void anAnswerNobodyAskedForIsNobodys() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", ""))) {
            assertEquals("one", text(http.send("GET", "/twice", Map.of(), null)));
            Thread.sleep(200);
            assertEquals("GET /mine", text(http.send("GET", "/mine", Map.of(), null)));
            assertEquals("GET /next", text(http.send("GET", "/next", Map.of(), null)));
            assertEquals(2, server.connections.get());
        }
    }

    /**
     * The timeout was one of silence alone: a server that sends one interim answer after the
     * other held its caller for good. The head has to be there within it; a body takes as
     * long as it is long.
     */
    @Test
    void theHeadComesWithinTheTimeoutWhateverComesBefore() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", "&timeout=1000"))) {
            java.net.SocketTimeoutException late = assertThrows(
                    java.net.SocketTimeoutException.class, () -> org.junit.jupiter.api.Assertions
                            .assertTimeoutPreemptively(java.time.Duration.ofSeconds(20),
                                    () -> http.send("POST", "/hints", Map.of(), null)));
            assertTrue(late.getMessage().contains("within 1000 ms"), late.getMessage());
            assertEquals("xxxxxxxx", text(http.send("GET", "/slow-body", Map.of(), null)));
        }
    }

    /**
     * What is left of the timeout, and not the whole again for each read; and a server that is
     * slow has the request: on a kept connection it got a DELETE twice, and the caller waited
     * twice as long again.
     */
    @Test
    void theTimeoutIsOneAndTheRequestGoesOnce() throws Exception {
        try (FakeHttpsServer server = new FakeHttpsServer(pki.serverContext());
             SeclumeHttp http = SeclumeHttp.of(url(server, "", "&timeout=1400"))) {
            for (boolean kept : new boolean[] {false, true}) {
                if (kept) {
                    assertEquals("GET /a", text(http.send("GET", "/a", Map.of(), null)));
                }
                int before = server.received.size();
                long start = System.nanoTime();
                java.net.SocketTimeoutException late = assertThrows(
                        java.net.SocketTimeoutException.class,
                        () -> http.send("DELETE", "/late", Map.of(), null));
                long millis = (System.nanoTime() - start) / 1_000_000;
                assertTrue(late.getMessage().contains("within 1400 ms"), late.getMessage());
                assertTrue(millis >= 1300 && millis < 2300, "kept " + kept + ": " + millis);
                assertEquals(1, server.received.size() - before, "kept " + kept);
            }
            // Behind the head the timeout is one of silence again.
            assertEquals("xxxxxxxx", text(http.send("GET", "/slow-body", Map.of(), null)));
        }
    }
}
