package space.seclume.http;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A URL that is refused is one somebody just wrote, with the password he had: no message, and no
 * cause of one, says it.
 */
class ApiUrlTest {

    private static final String OPTIONS = "auth=basic&user=app&provider=file&path=/run/secrets/x";

    @Test
    void aPasswordInAUrlThatIsRefusedIsNotInTheMessage() {
        for (String password : List.of("%GEHEIM", "GEHEIM^", "GEHEIM x", "GEHEIM/x", "GEHEIM?x=y",
                "GEHEIM")) {
            for (String url : List.of(
                    "https://app:" + password + "@h.example.com?" + OPTIONS,
                    "https://h.example.com:1234?" + OPTIONS + "&password=" + password,
                    "https://h.example.com:1234?user=app&path=/x&provider=file;password="
                            + password,
                    "https://h.example.com:1234;password=" + password + "?" + OPTIONS,
                    "https://h.example.com:1234?timeout=5000;password=" + password + "&" + OPTIONS,
                    "https://h.example.com:1234?auth=plain;password=" + password + "&" + OPTIONS,
                    "https://h.example.com?auth=oauth2&client-id=a&token-url=https://app:" + password
                            + "@login.example.com",
                    "https://h.example.com?auth=oauth2&client-id=a&client-auth=post;password="
                            + password + "&token-url=https://login.example.com",
                    "https://h.example.com?auth=jwt&jwt-iss=a&jwt-ttl=60;password=" + password
                            + "&provider=file&path=/run/secrets/x")) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> HttpSettings.of(url), url);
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
                () -> HttpSettings.of("https://h.example.com?" + OPTIONS + "#1&tlsPin=sha256/x"));
        assertTrue(refused.getMessage().contains("%23"), refused.getMessage());
    }
}
