package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
}
