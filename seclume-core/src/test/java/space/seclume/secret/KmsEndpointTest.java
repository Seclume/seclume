package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    /** What no part of it reads is refused before anybody is asked; the documented options are read. */
    @Test
    void anOptionNobodyReadsIsRefused(@org.junit.jupiter.api.io.TempDir java.nio.file.Path directory)
            throws Exception {
        String token = "&token-provider=file&token-path="
                + java.nio.file.Files.writeString(directory.resolve("token"), "hvs.none")
                        .toString().replace('\\', '/');
        for (String spec : new String[] {
            "kms=vault-transit&address=https://127.0.0.1:1&key-name=k&transit-mount=t&key-version=1"
                    + "&namespace=n&secret-tlsPin=sha256/47DEQpj8HBSa%2B/TImW%2B5JCeuQeRkm5NMpJWZG3hSuFU=",
            "kms=azure-key-vault&vault-uri=https://127.0.0.1:1&key-name=k&key-version=1",
            "kms=gcp-kms&endpoint=https://127.0.0.1:1&key=projects/p/locations/l/keyRings/r/cryptoKeys/k"
                    + "/cryptoKeyVersions/1",
            "kms=aws-kms&key=alias/k&region=eu-central-1&endpoint=https://127.0.0.1:1&access-key-id=AK"}) {
            String near = "&timeout-millis=300&verify=true"
                    + (spec.contains("aws") ? token.replace("token-", "key-") : token);
            String unreachable = refusal(spec + near);
            assertTrue(unreachable.contains("cannot be used"), unreachable);
            assertTrue(refusal(spec + near + "&key-verison=1").contains("is none that is known"), spec);
        }
    }

    private static String refusal(String spec) {
        return assertThrows(IllegalArgumentException.class, () -> KmsSigningKey.of(
                space.seclume.internal.UrlOptions.of(spec)), spec).getMessage();
    }
}
