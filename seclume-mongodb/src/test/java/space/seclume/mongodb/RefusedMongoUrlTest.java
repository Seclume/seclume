package space.seclume.mongodb;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * A URL that is refused is one somebody just wrote, with the password he had: no message, and no
 * cause of one, says it.
 */
class RefusedMongoUrlTest {

    private static final String OPTIONS = "user=app&provider=file&path=/run/secrets/x";

    @Test
    void aPasswordInAUrlThatIsRefusedIsNotInTheMessage() {
        for (String password : List.of("%GEHEIM", "GEHEIM^", "GEHEIM x", "GEHEIM/x", "GEHEIM?x=y",
                "GEHEIM")) {
            for (String url : List.of(
                    "mongodb://app:" + password + "@h.example.com?" + OPTIONS,
                    "mongodb://h.example.com:1234?" + OPTIONS + "&password=" + password,
                    "mongodb://h.example.com:1234?user=app&path=/x&provider=file;password="
                            + password,
                    "mongodb://h.example.com:1234;password=" + password + "?" + OPTIONS,
                    "mongodb://h.example.com:1234?timeout=5000;password=" + password + "&" + OPTIONS,
                    "mongodb://h.example.com:1234?connectTimeout=5000;password=" + password + "&"
                            + OPTIONS)) {
                RuntimeException refused = assertThrows(RuntimeException.class,
                        () -> MongoUrl.parse(url), url);
                for (Throwable at = refused; at != null; at = at.getCause()) {
                    assertFalse(String.valueOf(at.getMessage()).contains("GEHEIM"),
                            url + " -> " + at);
                }
            }
        }
    }

    /** The official driver got it in its connection string, and seclume's own kept it there. */
    @Test
    void aPasswordIsRefusedHoweverTheOptionIsSpelt() {
        for (String name : List.of("password", "Password", "PASSWORD", "pwd", "Passwd", "pass",
                "secret", "value", "token")) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> MongoUrl.parse("mongodb://app@h.example.com?provider=none&" + name
                            + "=GEHEIM"), name);
            assertTrue(refused.getMessage().contains("a password in the URL is refused"),
                    refused.getMessage());
        }
        assertTrue(MongoUrl.parse("mongodb://app@h.example.com?provider=none&appName=orders")
                .driverConnectionString().contains("appName=orders"), "what is the driver's stays");
    }
}
