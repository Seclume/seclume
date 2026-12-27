package space.seclume.elasticsearch;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A URL that is refused is one somebody just wrote, with the password he had: no message, and no
 * cause of one, says it.
 */
class SearchUrlWordsTest {

    private static final String OPTIONS = "auth=basic&provider=file&path=/run/secrets/x";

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
                    "https://h.example.com:" + password + "?" + OPTIONS)) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> SearchUrl.parse(url), url);
                for (Throwable at = refused; at != null; at = at.getCause()) {
                    assertFalse(String.valueOf(at.getMessage()).contains("GEHEIM"),
                            url + " -> " + at);
                }
            }
        }
    }
}
