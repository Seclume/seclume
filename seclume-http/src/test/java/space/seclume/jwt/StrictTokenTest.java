package space.seclume.jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tokens signed with the right key, whose JSON says one thing to a verifier that skims it and
 * another to the application's parser behind it.
 */
class StrictTokenTest {

    @TempDir
    Path dir;
    private String spec;
    private SeclumeJwt jwt;

    @BeforeEach
    void aKey() throws Exception {
        Path key = dir.resolve("hs");
        Files.writeString(key, "a-32-byte-hmac-key-for-hs256-ok!");
        spec = "HS256?provider=file&path=" + key.toString().replace('\\', '/');
        jwt = SeclumeJwt.of(spec);
        jwt.clock(Clock.fixed(Instant.ofEpochSecond(1000), ZoneOffset.UTC));
    }

    @AfterEach
    void close() {
        jwt.close();
    }

    private String refusal(String claims) {
        return refusal(jwt, jwt.sign(claims));
    }

    private static String refusal(SeclumeJwt by, String token) {
        return assertThrows(InvalidTokenException.class, () -> by.verify(token)).getMessage();
    }

    @Test
    void whatIsNotOneObjectReadToItsEndIsRefused() {
        String ok = "{\"exp\":2000}";
        for (String[] of : new String[][] {
            {"{\"exp\":2000,\"exp\":990}", "twice"}, {"{\"exp\":990,\"exp\":2000}", "twice"},
            {"{\"exp\":2000,\"\\u0065xp\":990}", "twice"},
            {"{\"exp\":2000,\"a\":{\"b\":1,\"b\":2}}", "twice"},
            {ok + "x", "follows"}, {ok + ok, "follows"}, {ok + "\0", "follows"},
            {"[" + ok + "]", "no object"}, {"", "no object"}, {"null", "no object"},
            {"{\"exp\":2000", "a comma or the end of an object"},
            {"{\"exp\":2000,}", "a name is missing"}, {"{exp:2000}", "a name is missing"},
            {"{\"exp\" 2000}", "a colon"}, {"{\"exp\":}", "a value is missing"},
            {"{\"exp\":02000}", "leading zero"}, {"{\"exp\":2000,\"a\":-01}", "leading zero"},
            {"{\"exp\":2000,\"a\":1.}", "a value is missing"},
            {"{\"exp\":2000,\"a\":1e}", "a value is missing"},
            {"{\"exp\":2000,\"a\":-}", "a value is missing"},
            {"{\"exp\":2000,\"a\":+1}", "a value is missing"},
            {"{\"exp\":2000,\"a\":NaN}", "a value is missing"},
            {"{\"exp\":2000,\"a\":nul}", "unknown word"},
            {"{\"exp\":2000,\"a\":[1,]}", "a value is missing"},
            {"{\"exp\":2000,\"a\":[1 2]}", "the end of a list"},
            {"{\"exp\":2000,\"a\":\"x}", "without an end"},
            {"{\"exp\":2000,\"a\":\"\n\"}", "control character"},
            {"{\"exp\":2000,\"a\":\"\\x\"}", "an escape"},
            {"{\"exp\":2000,\"a\":\"\\u00g0\"}", "an escape"},
            {"{\"exp\":2000,\"a\":\"\\u00\u0660\u0660\"}", "an escape"},
            {"{\"exp\":2000,\"a\":" + "[".repeat(300) + "]".repeat(300) + "}", "nested"},
            {"{\"exp\":2000,\"a\":" + "{\"b\":".repeat(300) + "1" + "}".repeat(301), "nested"}}) {
            assertTrue(refusal(of[0]).contains(of[1]), of[0] + " -> " + refusal(of[0]));
        }
        assertTrue(refusal(jwt, crafted("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8),
                new byte[] {'{', '"', (byte) 0xff, '"', ':', '1', '}'})).contains("UTF-8"));
    }

    @Test
    void whatIsOneIsAccepted() {
        for (String claims : new String[] {"{\"exp\":2000}", " { \"exp\" : 2000 } \r\n\t",
            "{\"\\u0065xp\":2000}", "{\"a\":[],\"b\":{},\"c\":[{\"exp\":1},{\"exp\":1}],\"exp\":2000}",
            "{\"exp\":2000,\"a\":[0,-0,-1.5,0.25,1e5,1E+5,1.5e-7,99999999999999999999999]}",
            "{\"exp\":2000,\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\uD83D\\uDE00 \u00e9\"}",
            "{\"exp\":2000,\"a\":[true,false,null]}",
            "{\"exp\":2000,\"a\":" + "[".repeat(150) + "]".repeat(150) + "}"}) {
            assertEquals(claims, jwt.verify(jwt.sign(claims)));
        }
    }

    /** Escaped, a name is the same name: this expiry was none, and the token valid for ever. */
    @Test
    void anEscapedNameIsTheName() throws Exception {
        assertTrue(refusal("{\"\\u0065xp\":900}").contains("expired"));
        assertTrue(refusal("{\"exp\":2000,\"n\\u0062f\":1500}").contains("not valid before"));
        assertTrue(refusal(jwt, crafted("{\"alg\":\"HS256\",\"cr\\u0069t\":[\"x\"]}"
                .getBytes(StandardCharsets.UTF_8), "{\"exp\":2000}".getBytes(StandardCharsets.UTF_8)))
                .contains("crit"));
    }

    @Test
    void timesAreWholeNumbers() {
        for (String exp : new String[] {"\"2000\"", "2000.5", "2e3", "true", "null", "[2000]",
            "99999999999999999999"}) {
            assertTrue(refusal("{\"exp\":" + exp + "}").contains("exp is not a whole number"), exp);
        }
        assertTrue(refusal("{\"exp\":-1}").contains("expired"));
        assertTrue(refusal(jwt, crafted("{\"alg\":5}".getBytes(StandardCharsets.UTF_8),
                "{\"exp\":2000}".getBytes(StandardCharsets.UTF_8))).contains("alg is not a string"));
    }

    /** A token over {@code header} and {@code claims} with the right signature. */
    private String crafted(byte[] header, byte[] claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String input = encoder.encodeToString(header) + "." + encoder.encodeToString(claims);
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec("a-32-byte-hmac-key-for-hs256-ok!"
                    .getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
            return input + "." + encoder.encodeToString(mac.doFinal(
                    input.getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    /** Whoever checks the token would look for the key the caller named, and it is of this one. */
    @Test
    void theKidIsTheKeys() {
        try (SeclumeJwt named = SeclumeJwt.of(spec + "&kid=mine")) {
            assertThrows(IllegalArgumentException.class,
                    () -> named.sign(Map.of("kid", "other"), Map.of("exp", 2000)));
            String token = named.sign(Map.of("kid", "mine", "x5t", "a"), Map.of("exp", 2000));
            assertTrue(header(token).contains("\"kid\":\"mine\",\"x5t\":\"a\""), header(token));
        }
        assertTrue(header(jwt.sign(Map.of("kid", "theirs"), Map.of("exp", 2000)))
                .contains("\"kid\":\"theirs\""), "this key has none of its own");
    }

    private static String header(String token) {
        return new String(Base64.getUrlDecoder().decode(token.substring(0, token.indexOf('.'))),
                StandardCharsets.UTF_8);
    }

    @Test
    void aNumberThatJsonHasNotIsRefused() {
        for (Number none : new Number[] {Double.NaN, Double.POSITIVE_INFINITY, Float.NaN,
            Float.NEGATIVE_INFINITY}) {
            Map<String, Object> claims = new HashMap<>(Map.of("n", none));
            assertThrows(IllegalArgumentException.class, () -> jwt.sign(claims));
        }
        jwt.verify(jwt.sign(Map.of("exp", 2000, "d", 1.5, "f", 2.5f)));
    }

    /** {@code max-lifetme=5} was no limit, and {@code require-exp} without a value no demand. */
    @Test
    void anOptionNobodyReadsIsRefused() {
        for (String wrong : new String[] {"&max-lifetme=5", "&leway=0", "&require-exp",
            "&leeway=5&leeway=6"}) {
            assertThrows(IllegalArgumentException.class, () -> SeclumeJwt.of(spec + wrong), wrong);
        }
        SeclumeJwt.of(spec + "&max-lifetime=5&leeway=0&require-exp=true").close();
    }
}
