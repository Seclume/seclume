package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import space.seclume.secret.SecretProviders;

/**
 * A URL that cannot be read, and an option that is none, are refused without what was written
 * there: it is where a password stands that somebody left in the URL.
 */
class ClientUrlTest {

    private static final String CANARY = "GEHEIM";

    @Test
    void aUrlThatCannotBeReadIsNotQuoted() {
        for (String password : List.of("%GEHEIM", "GEHEIM^", "GEH%EIM", "GEHEIM x", "GEHEIM|")) {
            for (String url : List.of("amqps://app:" + password + "@mq.example.com",
                    "amqps://mq.example.com?user=app&password=" + password,
                    "amqps://mq.example.com;password=" + password)) {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> ClientUrl.of(url, "RabbitMQ"), url);
                assertFalse(refused.getMessage().contains("GEH"), refused.getMessage());
                assertNull(refused.getCause(), "the JDK's exception quotes the URL");
                assertTrue(refused.getMessage().startsWith("the RabbitMQ URL cannot be read: "),
                        refused.getMessage());
            }
        }
        assertEquals("the RabbitMQ URL is missing: it is null, and names no server",
                assertThrows(IllegalArgumentException.class,
                        () -> ClientUrl.of(null, "RabbitMQ")).getMessage());
    }

    @Test
    void whatIsBehindAHashIsNotPassedOver() {
        assertEquals("path=/run/a%23b", ClientUrl.of("tls://h?path=/run/a%23b", "NATS")
                .getRawQuery());
        for (String url : List.of("tls://h?path=/run/a#b&tlsPin=sha256/x", "tls://h?user=a#")) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> ClientUrl.of(url, "NATS"), url);
            assertTrue(refused.getMessage().contains("%23"), refused.getMessage());
            assertFalse(refused.getMessage().contains("sha256"), refused.getMessage());
        }
    }

    @Test
    void aNumberIsZeroOrMore() {
        assertEquals(7, ClientUrl.number(null, 7, "timeout"));
        assertEquals(0, ClientUrl.number("0", 7, "timeout"));
        assertEquals(250, ClientUrl.number(" 250 ", 7, "timeout"));
        for (String wrong : List.of("-1", "soon", "3000000000", "")) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> ClientUrl.number(wrong, 7, "timeout"), wrong);
            assertTrue(refused.getMessage().startsWith("timeout is a number of 0 or more, not "),
                    refused.getMessage());
            assertNull(refused.getCause(), "it quotes the text");
        }
        assertFalse(assertThrows(IllegalArgumentException.class, () -> ClientUrl.number(
                "5000;password=" + CANARY, 7, "timeout")).getMessage().contains(CANARY));
    }

    @Test
    void onlyAWordIsShown() {
        for (String word : List.of("kerberos", "TLSv1_2", "client-secret-basic", "-1", "5000")) {
            assertEquals("'" + word + "'", ClientUrl.shown(word));
        }
        for (String other : new String[] {"file;password=x", "a b", "a&b", "a=b", "a:b", "", null,
            "abcdefghijklmnopqrstu"}) {
            assertEquals("what is written there", ClientUrl.shown(other), other);
        }
    }

    /** {@code ...?provider=file;password=...}: in the message of every driver and client. */
    @Test
    void anUnknownProviderIsNotNamed() {
        for (String wrong : List.of("file;password=" + CANARY, CANARY)) {
            String refusal = refusal(wrong);
            assertFalse(refusal.contains(CANARY), refusal);
            assertTrue(refusal.startsWith("unknown secret provider - known are file, "), refusal);
        }
    }

    /** {@code secret-uri: ${DB_PASSWORD}}: the secret, where the URI says where it is. */
    @Test
    void aSecretInThePlaceOfItsUriIsNotQuoted() {
        for (String wrong : List.of(":" + CANARY, "?" + CANARY, "x?" + CANARY, "x?a=1&" + CANARY,
                CANARY)) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SecretProviders.of(SecretProviders.settingsOf(wrong)), wrong);
            assertFalse(refused.getMessage().contains(CANARY), refused.getMessage());
        }
    }

    private static String refusal(String provider) {
        return assertThrows(IllegalArgumentException.class,
                () -> SecretProviders.of(Map.of("provider", provider))).getMessage();
    }

    /** The JDK quotes the two characters behind the sign. */
    @Test
    void aPercentSignThatStandsForNothingIsNotQuoted() {
        for (String query : List.of("password=x%GEHEIM", "x%GEHEIM=1")) {
            for (boolean plus : new boolean[] {true, false}) {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> {
                            if (plus) {
                                UrlOptions.keepingPlus(query);
                            } else {
                                UrlOptions.of(query);
                            }
                        }, query);
                assertFalse(refused.getMessage().contains("GE"), refused.getMessage());
                assertTrue(refused.getMessage().contains("%25"), refused.getMessage());
                assertNull(refused.getCause(), "it quotes them");
            }
        }
    }
}
