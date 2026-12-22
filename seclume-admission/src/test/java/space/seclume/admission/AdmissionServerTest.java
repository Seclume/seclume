package space.seclume.admission;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.crypto.PrivateSigningKey;
import space.seclume.keys.SeclumeKeys;

/**
 * The webhook over HTTPS, as the API server calls it: an AdmissionReview in,
 * the same uid out, allowed, with the patch for the pod base64-encoded -
 * served with a key seclume-keys holds in native memory.
 */
@Timeout(120)
class AdmissionServerTest {

    @TempDir
    Path directory;

    private static final String REVIEW = """
            {"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview",
             "request":{"uid":"705ab4f5-6393-11e8-b7cc-42010a800002",
              "kind":{"group":"","version":"v1","kind":"Pod"},"namespace":"shop",
              "object":{"metadata":{"generateName":"orders-",
                "annotations":{"seclume.space/redact-dumps":"true"}},
               "spec":{"securityContext":{"runAsUser":1000},
                "containers":[{"name":"app","image":"orders",
                 "env":[{"name":"DB_PASSWORD","value":"literal-password-in-spec"}]}]}}}}""";

    @Test
    void theApiServerGetsThePatchForThePod() throws Exception {
        assumeTrue(PrivateSigningKey.available(), "OpenSSL 3 on 64-bit Linux or CNG on Windows");
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", "/CN=seclume-admission.seclume-system.svc",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout", "tls.key", "-out", "tls.crt");
        SSLContext serving = SeclumeKeys.sslContext(directory.resolve("tls.crt"),
                "provider=file&path=" + directory.resolve("tls.key"));
        Injection.Settings settings = Injection.Settings.of("img");
        try (AdmissionServer server = AdmissionServer.start(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), serving, settings)) {
            HttpClient client = HttpClient.newBuilder().sslContext(trusting()).build();
            String base = "https://127.0.0.1:" + server.port();

            HttpResponse<String> health = client.send(HttpRequest.newBuilder(
                    URI.create(base + "/healthz")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());

            HttpResponse<String> answer = client.send(HttpRequest.newBuilder(
                    URI.create(base + "/mutate")).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(REVIEW)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, answer.statusCode(), answer.body());
            Map<String, Object> review = Json.asObject(Json.parse(answer.body()));
            assertEquals("admission.k8s.io/v1", review.get("apiVersion"));
            assertEquals("AdmissionReview", review.get("kind"));
            Map<String, Object> response = Json.asObject(review.get("response"));
            assertEquals("705ab4f5-6393-11e8-b7cc-42010a800002", response.get("uid"));
            assertEquals(Boolean.TRUE, response.get("allowed"));
            assertEquals("JSONPatch", response.get("patchType"));
            String patch = StandardCharsets.UTF_8.decode(java.nio.ByteBuffer.wrap(
                    Base64.getDecoder().decode((String) response.get("patch")))).toString();
            Map<String, Object> pod = Json.asObject(Json.asObject(Json.asObject(
                    Json.parse(REVIEW)).get("request")).get("object"));
            assertEquals(Json.write(Injection.mutate(pod, settings).patch()), patch);
            assertFalse(answer.body().contains("literal-password-in-spec"),
                    "the answer repeats a value of the pod's");

            HttpResponse<String> broken = client.send(HttpRequest.newBuilder(
                    URI.create(base + "/mutate"))
                    .POST(HttpRequest.BodyPublishers.ofString("{\"request\":")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(400, broken.statusCode());
        }
    }

    /**
     * The webhook's failure policy is {@code Ignore}: when it does not answer
     * within five seconds, the API server admits the pod without what it would
     * have added. So a few connections that open and then say nothing - from
     * any pod that can reach the service - must not hold every thread the
     * server has and let pods through unprotected for as long as they stay.
     */
    @Test
    void connectionsThatSayNothingDoNotStopTheWebhook() throws Exception {
        assumeTrue(PrivateSigningKey.available(), "OpenSSL 3 on 64-bit Linux or CNG on Windows");
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", "/CN=seclume-admission.seclume-system.svc",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout", "tls.key", "-out", "tls.crt");
        SSLContext serving = SeclumeKeys.sslContext(directory.resolve("tls.crt"),
                "provider=file&path=" + directory.resolve("tls.key"));
        try (AdmissionServer server = AdmissionServer.start(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), serving,
                Injection.Settings.of("img"))) {
            java.util.List<java.net.Socket> silent = new java.util.ArrayList<>();
            try {
                // Twice the threads it has: some open TCP and send nothing, some
                // finish TLS and then send half a request head.
                for (int i = 0; i < 16; i++) {
                    java.net.Socket socket = new java.net.Socket(InetAddress.getLoopbackAddress(),
                            server.port());
                    if (i % 2 == 1) {
                        javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) trusting()
                                .getSocketFactory().createSocket(socket, "127.0.0.1",
                                        server.port(), true);
                        tls.startHandshake();
                        tls.getOutputStream().write("POST /mutate HTTP/1.1\r\nHost: x\r\n"
                                .getBytes(StandardCharsets.US_ASCII));
                        tls.getOutputStream().flush();
                        socket = tls;
                    }
                    silent.add(socket);
                }
                HttpClient client = HttpClient.newBuilder().sslContext(trusting())
                        .connectTimeout(java.time.Duration.ofSeconds(5)).build();
                long start = System.nanoTime();
                HttpResponse<String> answer = client.send(HttpRequest.newBuilder(
                        URI.create("https://127.0.0.1:" + server.port() + "/mutate"))
                        .timeout(java.time.Duration.ofSeconds(30))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(REVIEW)).build(),
                        HttpResponse.BodyHandlers.ofString());
                long seconds = (System.nanoTime() - start) / 1_000_000_000L;
                assertEquals(200, answer.statusCode(), answer.body());
                org.junit.jupiter.api.Assertions.assertTrue(seconds <= AdmissionServer.SLOWEST_REQUEST_SECONDS + 5,
                        "the review waited " + seconds + " s behind connections that said nothing");
                // And a connection that says nothing is not kept for ever.
                java.net.Socket quiet = silent.get(0);
                quiet.setSoTimeout((AdmissionServer.SLOWEST_REQUEST_SECONDS + 20) * 1000);
                long waited = System.nanoTime();
                int read;
                try {
                    read = quiet.getInputStream().read();
                } catch (java.net.SocketException reset) {
                    read = -1;
                }
                assertEquals(-1, read, "the silent connection got an answer");
                long held = (System.nanoTime() - waited) / 1_000_000_000L;
                org.junit.jupiter.api.Assertions.assertTrue(
                        held <= AdmissionServer.SLOWEST_REQUEST_SECONDS + 15,
                        "a silent connection was held " + held + " s");
            } finally {
                for (java.net.Socket socket : silent) {
                    socket.close();
                }
            }
        }
    }

    /** A body larger than any pod's review is refused before it is held. */
    @Test
    void aRequestLargerThanAnyPodIsNotRead() throws Exception {
        assumeTrue(PrivateSigningKey.available(), "OpenSSL 3 on 64-bit Linux or CNG on Windows");
        try (AdmissionServer server = AdmissionServer.start(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), serving(),
                Injection.Settings.of("img"))) {
            // Said to be larger, and the body not sent at all: refused unread.
            try (java.net.Socket raw = new java.net.Socket(InetAddress.getLoopbackAddress(),
                    server.port());
                 javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) trusting()
                    .getSocketFactory().createSocket(raw, "127.0.0.1", server.port(), true)) {
                tls.setSoTimeout(30_000);
                tls.getOutputStream().write(("POST /mutate HTTP/1.1\r\nHost: x\r\n"
                        + "Content-Length: " + (3 << 20) + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                try (java.io.BufferedReader reply = new java.io.BufferedReader(
                        new java.io.InputStreamReader(tls.getInputStream(), StandardCharsets.US_ASCII))) {
                    assertEquals("HTTP/1.1 413 Request Entity Too Large", reply.readLine());
                }
            }
        }
    }

    /**
     * A body sent without its length, in chunks, is counted as it arrives and
     * refused once it is larger than any review; a body that is not UTF-8, or
     * no AdmissionReview, is answered 400 - and none of them stops the next.
     */
    @Test
    void whatIsNotAReviewIsRefusedAndTheNextIsAnswered() throws Exception {
        assumeTrue(PrivateSigningKey.available(), "OpenSSL 3 on 64-bit Linux or CNG on Windows");
        AdmissionServer.Limits limits = new AdmissionServer.Limits(4 << 10, 1 << 20, 2,
                java.time.Duration.ofSeconds(1));
        try (AdmissionServer server = AdmissionServer.start(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), serving(),
                Injection.Settings.of("img"), limits)) {
            HttpClient client = HttpClient.newBuilder().sslContext(trusting()).build();
            URI mutate = URI.create("https://127.0.0.1:" + server.port() + "/mutate");
            byte[] large = " ".repeat(64 << 10).getBytes(StandardCharsets.US_ASCII);
            HttpRequest chunked = HttpRequest.newBuilder(mutate)
                    .timeout(java.time.Duration.ofSeconds(30))
                    .POST(HttpRequest.BodyPublishers.ofInputStream(
                            () -> new java.io.ByteArrayInputStream(large)))
                    .build();
            assertEquals(413, client.send(chunked, HttpResponse.BodyHandlers.ofString())
                    .statusCode());

            HttpRequest notUtf8 = HttpRequest.newBuilder(mutate)
                    .timeout(java.time.Duration.ofSeconds(30))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[] {'{', '"',
                            (byte) 0xC3, (byte) 0x28, '"', ':', '1', '}'}))
                    .build();
            HttpResponse<String> refused = client.send(notUtf8, HttpResponse.BodyHandlers.ofString());
            assertEquals(400, refused.statusCode());
            assertEquals("the request is not UTF-8\n", refused.body());

            HttpRequest notAReview = HttpRequest.newBuilder(mutate)
                    .timeout(java.time.Duration.ofSeconds(30))
                    .POST(HttpRequest.BodyPublishers.ofString("{\"kind\":"))
                    .build();
            assertEquals(400, client.send(notAReview, HttpResponse.BodyHandlers.ofString())
                    .statusCode());

            HttpRequest review = HttpRequest.newBuilder(mutate)
                    .timeout(java.time.Duration.ofSeconds(30))
                    .POST(HttpRequest.BodyPublishers.ofString(REVIEW))
                    .build();
            assertEquals(200, client.send(review, HttpResponse.BodyHandlers.ofString())
                    .statusCode());
        }
    }

    /** Limits of nothing are a mistake, not a webhook that refuses everything. */
    @Test
    void limitsMustBePositive() {
        java.time.Duration second = java.time.Duration.ofSeconds(1);
        for (Runnable wrong : List.<Runnable>of(
                () -> new AdmissionServer.Limits(0, 1, 1, second),
                () -> new AdmissionServer.Limits(1, 0, 1, second),
                () -> new AdmissionServer.Limits(1, 1, 0, second),
                () -> new AdmissionServer.Limits(1, 1, 1, second.negated()))) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    wrong::run);
        }
        assertEquals(1, new AdmissionServer.Limits(1, 1, 1, java.time.Duration.ZERO).parses());
    }

    /**
     * Bodies being read count against one budget, so that many large
     * requests at once - from any pod that can reach the service - are
     * refused instead of running the webhook out of heap; and what they held
     * is free again once they are gone.
     */
    @Test
    void whatAllRequestsHoldTogetherIsBounded() throws Exception {
        assumeTrue(PrivateSigningKey.available(), "OpenSSL 3 on 64-bit Linux or CNG on Windows");
        AdmissionServer.Limits limits = new AdmissionServer.Limits(1 << 20, 400 << 10, 2,
                java.time.Duration.ofSeconds(1));
        try (AdmissionServer server = AdmissionServer.start(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), serving(),
                Injection.Settings.of("img"), limits)) {
            HttpClient client = HttpClient.newBuilder().sslContext(trusting()).build();
            HttpRequest review = HttpRequest.newBuilder(
                    URI.create("https://127.0.0.1:" + server.port() + "/mutate"))
                    .timeout(java.time.Duration.ofSeconds(30))
                    .POST(HttpRequest.BodyPublishers.ofString(REVIEW + " ".repeat(100 << 10)))
                    .build();
            assertEquals(200, client.send(review, HttpResponse.BodyHandlers.ofString())
                    .statusCode());

            // One sender says it has a megabyte, sends 200 KiB of it, and waits.
            java.net.Socket raw = new java.net.Socket(InetAddress.getLoopbackAddress(),
                    server.port());
            javax.net.ssl.SSLSocket held = (javax.net.ssl.SSLSocket) trusting()
                    .getSocketFactory().createSocket(raw, "127.0.0.1", server.port(), true);
            try (held) {
                held.startHandshake();
                java.io.OutputStream out = held.getOutputStream();
                out.write(("POST /mutate HTTP/1.1\r\nHost: x\r\nContent-Length: "
                        + (1 << 20) + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(" ".repeat(200 << 10).getBytes(StandardCharsets.US_ASCII));
                out.flush();
                int status = 0;
                for (int i = 0; i < 50 && status != 503; i++) {
                    Thread.sleep(100);
                    status = client.send(review, HttpResponse.BodyHandlers.ofString())
                            .statusCode();
                }
                assertEquals(503, status, "a review was read beyond what all may hold");
            }
            int status = 0;
            for (int i = 0; i < 100 && status != 200; i++) {
                Thread.sleep(100);
                status = client.send(review, HttpResponse.BodyHandlers.ofString()).statusCode();
            }
            assertEquals(200, status, "what the closed connection held was not given back");
        }
    }

    @Test
    void whatIsNotAPodIsLetThroughUnchanged() {
        String answer = AdmissionServer.review("""
                {"apiVersion":"admission.k8s.io/v1","request":{"uid":"u1",
                 "kind":{"kind":"Deployment"},"object":{"metadata":{"annotations":
                 {"seclume.space/redact-dumps":"true"}}}}}""", Injection.Settings.of("img"));
        Map<String, Object> response = Json.asObject(Json.asObject(Json.parse(answer))
                .get("response"));
        assertEquals("u1", response.get("uid"));
        assertEquals(Boolean.TRUE, response.get("allowed"));
        assertNull(response.get("patch"));
    }

    /**
     * The warnings quote what the pod's author wrote - an annotation's names -
     * and go to the log with the pod's name: a line break in either forged a
     * log line of its own. They are escaped, in the log and in the answer.
     */
    @Test
    void whatThePodsAuthorWroteIsEscapedInTheWarnings() {
        String answer = AdmissionServer.review("""
                {"apiVersion":"admission.k8s.io/v1","request":{"uid":"u2","namespace":"shop",
                 "kind":{"kind":"Pod"},"object":{"metadata":{"name":"p\\nFORGED","annotations":
                 {"seclume.space/redact-dumps":"true",
                  "seclume.space/containers":"app\\nINFO forged line"}},
                 "spec":{"securityContext":{"runAsUser":1000},
                  "containers":[{"name":"app","image":"app"}]}}}}""", Injection.Settings.of("img"));
        Map<String, Object> response = Json.asObject(Json.asObject(Json.parse(answer))
                .get("response"));
        List<Object> warnings = Json.asArray(response.get("warnings"));
        assertFalse(warnings.isEmpty(), answer);
        for (Object warning : warnings) {
            assertFalse(String.valueOf(warning).contains("\n"), String.valueOf(warning));
        }
        assertTrue(warnings.stream().anyMatch(w -> String.valueOf(w).contains("\\x0a")),
                warnings.toString());
    }

    @Test
    void aReviewWithoutAUidIsNoReview() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> AdmissionServer.review("{\"request\":{}}", Injection.Settings.of("img")));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> AdmissionServer.review("[]", Injection.Settings.of("img")));
    }

    private SSLContext serving() throws Exception {
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", "/CN=seclume-admission.seclume-system.svc",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout", "tls.key", "-out", "tls.crt");
        return SeclumeKeys.sslContext(directory.resolve("tls.crt"),
                "provider=file&path=" + directory.resolve("tls.key"));
    }

    private SSLContext trusting() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("webhook",
                java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(
                        java.nio.file.Files.newInputStream(directory.resolve("tls.crt"))));
        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, factory.getTrustManagers(), null);
        return context;
    }

    private void openssl(String... arguments) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of("-c", "exec openssl \"$@\"", "openssl"));
        command.addAll(List.of(arguments));
        Process process = space.seclume.tck.Shell.builder(command.toArray(String[]::new))
                .directory(directory.toFile()).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        if (!process.waitFor(60, TimeUnit.SECONDS) || process.exitValue() != 0) {
            throw new IOException("openssl " + arguments[0] + " failed: " + output);
        }
    }
}
