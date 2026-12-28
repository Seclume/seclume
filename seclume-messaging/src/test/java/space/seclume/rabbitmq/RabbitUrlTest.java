package space.seclume.rabbitmq;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A URL that is refused is one somebody just wrote, with the password he had: no message, and no
 * cause of one, says it.
 */
class RabbitUrlTest {

    private static final String OPTIONS = "user=app&provider=file&path=/run/secrets/x";

    @Test
    void aPasswordInAUrlThatIsRefusedIsNotInTheMessage() {
        for (String password : List.of("%GEHEIM", "GEHEIM^", "GEHEIM x", "GEHEIM/x", "GEHEIM?x=y",
                "GEHEIM")) {
            for (String url : List.of(
                    "amqps://app:" + password + "@h.example.com?" + OPTIONS,
                    "amqps://h.example.com:1234?" + OPTIONS + "&password=" + password,
                    "amqps://h.example.com:1234?user=app&path=/x&provider=file;password="
                            + password,
                    "amqps://h.example.com:1234;password=" + password + "?" + OPTIONS,
                    "amqps://h.example.com:1234?timeout=5000;password=" + password + "&" + OPTIONS)) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> RabbitSettings.of(url), url);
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
                () -> RabbitSettings.of("amqps://h.example.com?" + OPTIONS + "#1&tlsPin=sha256/x"));
        assertTrue(refused.getMessage().contains("%23"), refused.getMessage());
    }
}
