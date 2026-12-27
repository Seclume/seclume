package space.seclume.kubernetes;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** An API server's URL that is refused is not quoted: it is where somebody leaves a password. */
class ApiServerUrlTest {

    @Test
    void whatWasWrittenIsNotInTheMessage() {
        for (String url : List.of("https://admin:%GEHEIM@k8s.example.com?provider=file&path=/t",
                "https://k8s.example.com:6443;password=GEHEIM?provider=file&path=/t",
                "https://k8s.example.com:6443?provider=file&path=/t&password=GEHEIM^")) {
            RuntimeException refused = assertThrows(RuntimeException.class,
                    () -> SeclumeKubernetes.client(url), url);
            for (Throwable at = refused; at != null; at = at.getCause()) {
                assertFalse(String.valueOf(at.getMessage()).contains("GEHEIM"), url + " -> " + at);
            }
        }
    }

    @Test
    void aHashInAValueIsRefusedAndNotTheEndOfTheUrl() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> SeclumeKubernetes.client("https://k8s.example.com?provider=file&path=/a#b"
                        + "&tlsPin=sha256/x"));
        assertTrue(refused.getMessage().contains("%23"), refused.getMessage());
    }
}
