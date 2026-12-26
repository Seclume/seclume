package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import space.seclume.secret.SecretProviders;

/** An option that nobody reads is no option: a pin without a value checks nothing. */
class UrlOptionsTest {

    private static String refusal(String query) {
        return assertThrows(IllegalArgumentException.class, () -> UrlOptions.of(query)).getMessage();
    }

    private static String unknown(Map<String, String> options) {
        return assertThrows(IllegalArgumentException.class,
                () -> UrlOptions.refuseUnknown(options)).getMessage();
    }

    @Test
    void theOptionsOfAQuery() {
        assertTrue(UrlOptions.of(null).isEmpty());
        assertTrue(UrlOptions.of("").isEmpty());
        assertEquals(Map.of("a", "1", "path", "/run/a b=c&d", "empty", ""),
                UrlOptions.of("?a=1&path=%2Frun%2Fa+b=c%26d&&empty=&"));
        assertEquals("app+x@host y", UrlOptions.keepingPlus("user=app+x@host%20y").get("user"));
        assertEquals("app x", UrlOptions.of("user=app+x").get("user"));
        assertEquals("1", UrlOptions.of(" a =1").get("a"), "a line break in a text block");
    }

    @Test
    void anOptionWithoutAValueIsRefused() {
        assertEquals("option 2 of the URL (is it tlsPin?) has no value - write name=value",
                refusal("user=app&tlsPin"));
        assertEquals("option 1 of the URL is without a name - write name=value", refusal("=5&a=1"));
        assertEquals("option 1 of the URL is without a name - write name=value", refusal("%20=5"));
    }

    @Test
    void anOptionGivenTwiceIsRefused() {
        assertEquals("option 3 of the URL (is it tlsPin?) has the name of option 1 - one of them "
                + "would go unread", refusal("tlsPin=sha256/a&b=2&tlsPin=sha256/b"));
    }

    /** What stands behind an unescaped {@code &} is the rest of a value, and may be a secret's. */
    @Test
    void whatWasWrittenIsNeverRepeated() {
        UrlOptions options = UrlOptions.of("user=a&Zqsecret=1&Hunter.two=x");
        options.get("user");
        assertEquals("option 2 of the URL is none that is known here or to the secret provider "
                + "- what is written there does nothing", unknown(options));
        for (String query : new String[] {"a=1&Zqsecret", "Zqsecret=1&Zqsecret=2"}) {
            assertFalse(refusal(query).contains("Zq"), refusal(query));
        }
    }

    @Test
    void anOptionNobodyAskedForIsRefused() {
        UrlOptions options = UrlOptions.of("timout=5&provider=file&path=/p&mode=x&connectTimeot=3");
        assertEquals("file", options.get("provider"));
        assertEquals("/p", options.getOrDefault("path", ""));
        assertTrue(options.containsKey("mode"));
        assertFalse(options.containsKey("sslmode"));
        assertNull(options.get("timeout"));
        assertTrue(unknown(options).startsWith("option 1 of the URL (is it timeout?) is none"),
                unknown(options));
        options.remove("timout");
        assertTrue(unknown(options).startsWith("option 5 of the URL (is it connectTimeout?)"),
                unknown(options));
        assertNull(options.remove("heartbeat"));
        options.put("hartbeat", "9");
        options.remove("connectTimeot");
        assertTrue(unknown(options).startsWith("one option (is it heartbeat?) is none"),
                unknown(options));
        assertEquals("9", options.remove("hartbeat"));
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(options));
        UrlOptions role = UrlOptions.of("Credentials=static");
        assertNull(space.seclume.secret.AwsInstanceRole.of(role), "no role, but the option is one");
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(role));
    }

    /** The parts of an option group are watched by their own names. */
    @Test
    void theOptionsUnderAPrefixAreWatchedToo() {
        UrlOptions options = UrlOptions.of("a=1&token-provider=file&token-pth=/p");
        options.get("a");
        assertThrows(IllegalArgumentException.class, () -> UrlOptions.refuseUnknown(options));
        Map<String, String> inner = UrlOptions.nested(options, "token-");
        assertEquals("{provider=file, pth=/p}", inner.toString());
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(options), "the part answers for them");
        inner.get("provider");
        assertTrue(unknown(inner).startsWith("option 3 of the URL is none"), unknown(inner));
        UrlOptions.asked(inner, "pth");
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(inner));

        Map<String, String> copy = UrlOptions.copy(inner);
        assertInstanceOf(UrlOptions.class, copy);
        copy.put("max-length", "16384");
        assertThrows(IllegalArgumentException.class, () -> UrlOptions.refuseUnknown(copy));
    }

    /** A JAAS configuration has no places to count, and is watched the same. */
    @Test
    void optionsWrittenElsewhereCanBeWatched() {
        Map<String, String> watched = UrlOptions.watching(Map.of("provider", "file", "token-ulr", "x"));
        watched.get("provider");
        watched.containsKey("token-url");
        assertTrue(unknown(watched).startsWith("one option (is it token-url?) is none"),
                unknown(watched));
    }

    /** A map of a program's own, or a JDBC URL's Properties: nobody wrote an URL there. */
    @Test
    void anotherMapIsNotWatched() {
        Map<String, String> plain = new HashMap<>(Map.of("x-a", "1", "b", "2"));
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(plain));
        assertDoesNotThrow(() -> UrlOptions.asked(plain, "b"));
        assertEquals(Map.of("a", "1"), UrlOptions.nested(plain, "x-"));
        Map<String, String> copy = UrlOptions.copy(plain);
        copy.put("c", "3");
        assertFalse(plain.containsKey("c"));
        assertEquals(3, copy.size());
        assertFalse(copy instanceof UrlOptions);
    }

    /** Settings with one more beside them: what one part reads there, the other need not. */
    @Test
    void aMapWithOneMoreSharesWhatWasAskedFor() {
        UrlOptions options = UrlOptions.of("address=a&auth-role=r&verfy=x");
        Map<String, String> more = UrlOptions.with(options, "auth-method", "aws");
        assertEquals("aws", more.get("auth-method"));
        assertNull(options.get("auth-method"));
        more.get("address");
        assertThrows(IllegalArgumentException.class, () -> UrlOptions.refuseUnknown(options));
        more.get("auth-role");
        assertTrue(unknown(options).startsWith("option 3 of the URL"), unknown(options));
        more.get("verfy");
        assertDoesNotThrow(() -> UrlOptions.refuseUnknown(options));
        Map<String, String> plain = UrlOptions.with(Map.of("a", "1"), "b", "2");
        assertEquals(Map.of("a", "1", "b", "2"), plain);
        assertFalse(plain instanceof UrlOptions);
    }

    /** The secret provider is the last to take something, and says what is left. */
    @Test
    void aSecretProviderRefusesWhatNobodyTook() {
        String file = "provider=file&path=/run/secrets/db";
        assertDoesNotThrow(() -> SecretProviders.of(UrlOptions.of(file)).close());
        assertDoesNotThrow(() -> SecretProviders.of(UrlOptions.of(file + "&max-length=64")).close());
        assertDoesNotThrow(() -> SecretProviders.of(UrlOptions.of(file + "&maxLength=64")).close(),
                "the spelling of a JDBC URL");
        assertThrows(IllegalArgumentException.class,
                () -> SecretProviders.of(UrlOptions.of(file + "&max-lenght=64")));
        assertThrows(IllegalArgumentException.class,
                () -> SecretProviders.of(UrlOptions.of(file + "&role=reader")),
                "Vault's, and no file has one");
        Map<String, String> plain = new HashMap<>(Map.of("provider", "file", "path", "/p", "x", "1"));
        assertDoesNotThrow(() -> SecretProviders.of(plain).close());
    }

    /**
     * The login of a Vault whose transit engine decrypts is read from settings with one more in
     * them, and every client URL with it was refused for the token's own options.
     */
    @Test
    void theLoginOfADecryptingProviderIsKnown() {
        String key = "&address=https://127.0.0.1:1&key-name=k&ciphertext=vault:v1:8SDd3WHDOjf7mq69"
                + "CyCqYjBXAiQQAVZRkFM13ok481zoCmHnSeDX9vyf7w%3D%3D";
        for (String provider : new String[] {"provider=vault-transit",
            "provider=kms-decrypt&kms=vault-transit"}) {
            for (String login : new String[] {"&token-provider=file&token-path=/p",
                "&auth-method=jwt&auth-role=r&jwt-provider=file&jwt-path=/p"}) {
                String spec = provider + key + login;
                assertDoesNotThrow(() -> SecretProviders.of(UrlOptions.of(spec)).close(), spec);
                assertThrows(IllegalArgumentException.class,
                        () -> SecretProviders.of(UrlOptions.of(spec + "&key-nmae=x")), spec);
            }
        }
    }
}
