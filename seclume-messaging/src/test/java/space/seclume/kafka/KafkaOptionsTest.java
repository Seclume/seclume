package space.seclume.kafka;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.security.auth.Subject;
import javax.security.auth.spi.LoginModule;
import org.junit.jupiter.api.Test;

/** What is written into {@code sasl.jaas.config} and {@code ssl.*} counts, or is refused. */
class KafkaOptionsTest {

    private static Map<String, String> options(String... namesAndValues) {
        Map<String, String> options = new HashMap<>(Map.of("provider", "file", "path",
                "/run/secrets/kafka"));
        for (int i = 0; i < namesAndValues.length; i += 2) {
            options.put(namesAndValues[i], namesAndValues[i + 1]);
        }
        return options;
    }

    private static Subject login(LoginModule module, Map<String, String> options) {
        Subject subject = new Subject();
        module.initialize(subject, null, Map.of(), options);
        return subject;
    }

    private static String refusal(LoginModule module, Map<String, String> options) {
        return assertThrows(IllegalArgumentException.class, () -> login(module, options))
                .getMessage();
    }

    /**
     * With {@code token-url} spelt wrong the client's secret was taken for the token itself, and
     * went to the broker as one.
     */
    @Test
    void aClientSecretIsNotSentAsAToken() {
        assertTrue(refusal(new SeclumeOAuthBearerLoginModule(), options("token-ulr",
                "https://login.example.com/token", "client-id", "orders", "scope", "kafka"))
                .contains("there is no token-url"));
        assertTrue(refusal(new SeclumeOAuthBearerLoginModule(), options("token-ulr",
                "https://login.example.com/token")).contains("(is it token-url?)"));
        for (String grant : new String[] {"client-id", "client-auth", "scope"}) {
            assertTrue(refusal(new SeclumeOAuthBearerLoginModule(), options(grant, "x"))
                    .startsWith(grant), grant);
        }
        assertEquals(1, login(new SeclumeOAuthBearerLoginModule(), options())
                .getPublicCredentials().size());
        assertEquals(1, login(new SeclumeOAuthBearerLoginModule(), options("token-url",
                "https://login.example.com/token", "client-id", "orders", "scope", "kafka",
                "extension_logicalCluster", "lkc-1")).getPublicCredentials().size());
    }

    @Test
    void anOptionNobodyKnowsIsRefusedAndNotRepeated() {
        for (String name : new String[] {"client_secret", "token", "sasl.password", "Zqx"}) {
            for (LoginModule module : new LoginModule[] {new SeclumeOAuthBearerLoginModule(),
                new SeclumePlainLoginModule(), new SeclumeScramLoginModule()}) {
                String refused = refusal(module, options("username", "orders", name, "Zqx-value"));
                assertFalse(refused.contains("Zq"), refused);
            }
        }
        assertThrows(IllegalArgumentException.class, () -> login(
                new SeclumeOAuthBearerLoginModule(), options("token-url", "https://l.example/t",
                        "client-id", "orders", "scpe", "kafka")));
        assertDoesNotThrow(() -> login(new SeclumePlainLoginModule(), options("username", "o")));
        assertDoesNotThrow(() -> login(new SeclumeScramLoginModule(), options("username", "o")));
    }

    private static String[] enabled(Object protocols, Object suites) {
        SeclumeSslEngineFactory factory = new SeclumeSslEngineFactory();
        Map<String, Object> configs = new HashMap<>();
        configs.put("bootstrap.servers", List.of("b1.example.com:9093"));
        configs.put("ssl.enabled.protocols", protocols);
        configs.put("ssl.cipher.suites", suites);
        factory.configure(configs);
        return factory.createClientSslEngine("b1.example.com", 9093, "https")
                .getEnabledProtocols();
    }

    /** Set to TLS 1.3 alone, a broker with TLS 1.2 at most was logged in to all the same. */
    @Test
    void theProtocolsAndSuitesAreKeptTo() {
        String[] both = {"TLSv1.3", "TLSv1.2"};
        assertArrayEquals(both, enabled(null, null));
        assertArrayEquals(both, enabled(List.of("TLSv1.2", "TLSv1.3"), List.of()));
        assertArrayEquals(both, enabled(null, ""));
        assertArrayEquals(both, enabled(null, "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,"
                + "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,"
                + "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        String[] only = {"TLSv1.3"};
        assertArrayEquals(only, enabled(List.of("TLSv1.3"), null));
        assertArrayEquals(only, enabled(" TLSv1.3 ", "TLS_AES_128_GCM_SHA256, "
                + "TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256"));
        assertThrows(IllegalArgumentException.class, () -> enabled(List.of("TLSv1.2"), null));
        for (String few : new String[] {"TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384"}) {
            assertTrue(assertThrows(IllegalArgumentException.class, () -> enabled(null, few))
                    .getMessage().contains("leaves out one of"), few);
        }
    }
}
