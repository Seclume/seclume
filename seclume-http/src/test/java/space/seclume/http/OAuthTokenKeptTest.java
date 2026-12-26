package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** The access token is renewed ahead of its end, and kept until the next one is there. */
@Timeout(60)
class OAuthTokenKeptTest {

    private static TestPki pki;
    private static Path secretFile;

    @BeforeAll
    static void certificateAndSecret() throws Exception {
        pki = TestPki.generate();
        secretFile = Files.createTempFile("oauth", ".secret");
        Files.writeString(secretFile, "s3cr:t/+&=ü");
    }

    @AfterAll
    static void cleanUp() throws IOException {
        Files.deleteIfExists(secretFile);
    }

    private static String url(FakeHttpsServer api, FakeTokenServer tokens, String extra) {
        return "https://localhost:" + api.port() + "/v1?auth=oauth2&tlsPin=" + pki.pin()
                + "&token-url=https://localhost:" + tokens.port() + "/tenant/oauth2/v2.0/token"
                + "&token-tlsPin=" + pki.pin() + "&client-id=app-1" + extra
                + "&provider=file&path=" + secretFile.toString().replace('\\', '/');
    }

    private static FakeHttpsServer api(FakeTokenServer tokens) throws Exception {
        FakeHttpsServer api = new FakeHttpsServer(pki.serverContext());
        api.accepts = tokens.valid::contains;
        return api;
    }

    private static void past(SeclumeHttp http, String... times) throws Exception {
        java.lang.reflect.Field token = SeclumeHttp.class.getDeclaredField("token");
        token.setAccessible(true);
        for (String time : times) {
            java.lang.reflect.Field at = OAuthToken.class.getDeclaredField(time);
            at.setAccessible(true);
            at.setLong(token.get(http), System.nanoTime() - 1);
        }
    }

    /** A token is renewed ahead of its end; until then it is good, whatever the endpoint does. */
    @Test
    void theTokenInHandIsUsedWhileTheEndpointDoesNotAnswer() throws Exception {
        try (FakeTokenServer tokens = new FakeTokenServer(pki.serverContext());
             FakeHttpsServer api = api(tokens);
             SeclumeHttp http = SeclumeHttp.of(url(api, tokens, ""))) {
            assertEquals(200, http.send("GET", "/a", Map.of(), null).status());
            tokens.status = 503;
            past(http, "refreshAt");
            for (int i = 0; i < 3; i++) {
                assertEquals(200, http.send("GET", "/b", Map.of(), null).status());
                assertEquals(2, tokens.grants.size(), "asked again a few seconds later only");
            }
            tokens.status = 400;
            past(http, "refreshAt");
            IOException refused = assertThrows(IOException.class,
                    () -> http.send("GET", "/c", Map.of(), null));
            assertTrue(refused.getMessage().contains("refused the client"), refused.getMessage());
            tokens.status = 200;
            assertEquals(200, http.send("GET", "/d", Map.of(), null).status());
            assertEquals(2, tokens.issued.get());
            tokens.status = 503;
            past(http, "refreshAt", "endsAt");
            assertThrows(IOException.class, () -> http.send("GET", "/e", Map.of(), null));
        }
    }

    /**
     * The endpoint is left alone for some seconds after it did not answer - but not for longer
     * than the token is good: past its end it was sent for the rest of them, a 401 each.
     */
    @Test
    void aTokenIsNotUsedPastItsEndBecauseTheEndpointWasAskedJustNow() throws Exception {
        try (FakeTokenServer tokens = new FakeTokenServer(pki.serverContext());
             FakeHttpsServer api = api(tokens);
             SeclumeHttp http = SeclumeHttp.of(url(api, tokens, ""))) {
            assertEquals(200, http.send("GET", "/a", Map.of(), null).status());
            tokens.status = 503;
            past(http, "refreshAt");
            end(http, 1_000_000_000L);
            assertEquals(200, http.send("GET", "/b", Map.of(), null).status());
            tokens.status = 200;
            Thread.sleep(1_100);
            assertEquals(200, http.send("GET", "/c", Map.of(), null).status());
            assertEquals(2, tokens.issued.get(), "the one that ended was sent once more");
        }
    }

    private static void end(SeclumeHttp http, long nanosFromNow) throws Exception {
        java.lang.reflect.Field token = SeclumeHttp.class.getDeclaredField("token");
        token.setAccessible(true);
        java.lang.reflect.Field at = OAuthToken.class.getDeclaredField("endsAt");
        at.setAccessible(true);
        at.setLong(token.get(http), System.nanoTime() + nanosFromNow);
    }

    /** {@code n} requests at the same time; how long each took, and what the failed ones said. */
    private static List<String> together(SeclumeHttp http, int n, java.util.Collection<Long> took)
            throws Exception {
        List<String> failed = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        List<Thread> all = new java.util.ArrayList<>();
        for (int i = 0; i < n; i++) {
            Thread one = Thread.ofVirtual().start(() -> {
                try {
                    go.await();
                    long begun = System.nanoTime();
                    try {
                        assertEquals(200, http.send("GET", "/t", Map.of(), null).status());
                    } catch (IOException e) {
                        failed.add(String.valueOf(e.getMessage()));
                    } finally {
                        took.add((System.nanoTime() - begun) / 1_000_000);
                    }
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            });
            all.add(one);
        }
        go.countDown();
        for (Thread one : all) {
            one.join();
        }
        return failed;
    }

    /**
     * An endpoint that takes connections and says nothing: one request asks it and waits, no
     * longer than it must, and the others go on with the token in hand. When that has ended
     * all of them wait once, not one behind the other.
     */
    @Test
    void aSilentEndpointHoldsUpOneRequestAndNotAll() throws Exception {
        try (FakeTokenServer tokens = new FakeTokenServer(pki.serverContext());
             FakeHttpsServer api = api(tokens);
             SeclumeHttp http = SeclumeHttp.of(url(api, tokens, "&timeout=1500"))) {
            assertEquals(200, http.send("GET", "/a", Map.of(), null).status());
            tokens.silent = true;
            past(http, "refreshAt");
            List<Long> took = new java.util.concurrent.CopyOnWriteArrayList<>();
            assertEquals(List.of(), together(http, 8, took));
            assertEquals(1, tokens.unanswered.get());
            assertEquals(1, took.stream().filter(ms -> ms >= 1400).count(), "waited: " + took);
            took.clear();
            assertEquals(List.of(), together(http, 8, took));
            assertTrue(took.stream().allMatch(ms -> ms < 1400), "asked again at once: " + took);

            past(http, "refreshAt", "endsAt");
            took.clear();
            long begun = System.nanoTime();
            assertEquals(8, together(http, 8, took).size());
            long all = (System.nanoTime() - begun) / 1_000_000;
            assertTrue(all < 2 * 1500, "one behind the other: " + all + " ms, " + took);
            assertEquals(2, tokens.unanswered.get());

            tokens.silent = false;
            assertEquals(200, http.send("GET", "/b", Map.of(), null).status());
        }
    }

    /** With a token still good a request waits five seconds for the next one, whatever is configured. */
    @Test
    void aRequestThatHasATokenDoesNotWaitTheWholeTimeout() throws Exception {
        java.lang.reflect.Method hurried = OAuthToken.class.getDeclaredMethod("hurried",
                HttpSettings.Endpoint.class, long.class);
        hurried.setAccessible(true);
        for (long[] of : new long[][] {{60_000, 60_000, 5_000}, {60_000, 6_000, 3_000},
            {60_000, 100, 1_000}, {0, 60_000, 5_000}, {700, 60_000, 700}}) {
            HttpSettings.Endpoint asked = new HttpSettings.Endpoint("h", 443, null, (int) of[0],
                    (int) of[0]);
            HttpSettings.Endpoint got = (HttpSettings.Endpoint) hurried.invoke(null, asked, of[1]);
            assertEquals(of[2], got.timeout());
            assertEquals(of[2], got.connectTimeout());
        }
    }

    /** Closed while it asks, it closes the client secret's provider when it is done, once. */
    @Test
    void aClientClosedWhileItAsksEndsQuietly() throws Exception {
        try (FakeTokenServer tokens = new FakeTokenServer(pki.serverContext());
             FakeHttpsServer api = api(tokens)) {
            SeclumeHttp http = SeclumeHttp.of(url(api, tokens, "&timeout=1000"));
            tokens.silent = true;
            List<Long> took = new java.util.concurrent.CopyOnWriteArrayList<>();
            java.util.concurrent.atomic.AtomicReference<List<String>> failed =
                    new java.util.concurrent.atomic.AtomicReference<>();
            Thread asking = Thread.ofVirtual().start(() -> {
                try {
                    failed.set(together(http, 1, took));
                } catch (Exception e) {
                    failed.set(List.of(e.toString()));
                }
            });
            while (tokens.unanswered.get() == 0) {
                Thread.sleep(5);
            }
            java.lang.reflect.Field field = SeclumeHttp.class.getDeclaredField("token");
            field.setAccessible(true);
            Object token = field.get(http);
            java.lang.reflect.Field sources = OAuthToken.class.getDeclaredField("sourcesClosed");
            sources.setAccessible(true);
            long begun = System.nanoTime();
            http.close();
            assertTrue((System.nanoTime() - begun) / 1_000_000 < 900, "the close waited");
            assertEquals(false, sources.get(token), "it is being read from");
            asking.join();
            assertEquals(true, sources.get(token));
            assertEquals(1, took.size());
        }
    }
}
