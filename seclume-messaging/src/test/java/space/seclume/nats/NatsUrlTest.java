package space.seclume.nats;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A URL that is refused is one somebody just wrote, with the password he had: no message, and no
 * cause of one, says it.
 */
class NatsUrlTest {

    private static final String OPTIONS = "user=app&provider=file&path=/run/secrets/x";

    @Test
    void aPasswordInAUrlThatIsRefusedIsNotInTheMessage() {
        for (String password : List.of("%GEHEIM", "GEHEIM^", "GEHEIM x", "GEHEIM/x", "GEHEIM?x=y",
                "GEHEIM")) {
            for (String url : List.of(
                    "tls://app:" + password + "@h.example.com?" + OPTIONS,
                    "tls://h.example.com:1234?" + OPTIONS + "&password=" + password,
                    "tls://h.example.com:1234?user=app&path=/x&provider=file;password="
                            + password,
                    "tls://h.example.com:1234;password=" + password + "?" + OPTIONS,
                    "tls://h.example.com:1234?timeout=5000;password=" + password + "&" + OPTIONS,
                    "tls://h.example.com:1234?auth=plain;password=" + password + "&" + OPTIONS)) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> NatsSettings.of(url), url);
                for (Throwable at = refused; at != null; at = at.getCause()) {
                    assertFalse(String.valueOf(at.getMessage()).contains("GEHEIM"),
                            url + " -> " + at);
                }
            }
        }
    }

    /** Everything behind the sign was dropped without a word, the pin too. */
    @Test
    void aHashInAValueIsRefusedAndNotTheEndOfTheUrl() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> NatsSettings.of("tls://h.example.com?" + OPTIONS + "#1&tlsPin=sha256/x"));
        assertTrue(refused.getMessage().contains("%23"), refused.getMessage());
    }
}
