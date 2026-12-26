package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/** Where a key service is: an address with colons of its own has no port for that. */
class KmsEndpointTest {

    @Test
    void theHostAndThePort() {
        for (String[] of : new String[][] {
            {null, "kms.example.com", "443"}, {" ", "kms.example.com", "443"},
            {"https://a.example.com/", "a.example.com", "443"},
            {"a.example.com:8443", "a.example.com", "8443"},
            {"https://[::1]", "[::1]", "443"}, {"https://[2001:db8::1]:8443", "[2001:db8::1]", "8443"},
            {"2001:db8::1", "2001:db8::1", "443"}, {"10.0.0.7:1", "10.0.0.7", "1"}}) {
            assertArrayEquals(new String[] {of[1], of[2]},
                    KmsSigningKey.endpoint(of[0], "kms.example.com"), of[0]);
        }
        assertThrows(IllegalArgumentException.class,
                () -> KmsSigningKey.endpoint("http://a.example.com", "x"));
    }
}
