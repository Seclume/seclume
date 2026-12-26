package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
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

    private static KmsSigningKey.Service service(String kind, java.util.Map<String, String> more) {
        java.util.Map<String, String> settings = new java.util.HashMap<>(java.util.Map.of(
                "token-provider", "file", "token-path", "/run/secrets/none",
                "key-provider", "file", "key-path", "/run/secrets/none",
                "region", "eu-central-1", "access-key-id", "AK", "key-name", "k",
                "address", "https://vault.example.com", "vault-uri", "https://v.example.com"));
        settings.put("key", kind.equals("gcp") ? CLOUD_KEY : "alias/k");
        settings.putAll(more);
        return switch (kind) {
            case "vault" -> new VaultTransitKey(settings);
            case "aws" -> new AwsKmsKey(settings);
            case "gcp" -> new GcpKmsKey(settings);
            default -> new AzureKeyVaultKey(settings);
        };
    }

    private static final String CLOUD_KEY =
            "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";

    private static Object field(Object of, String name) throws Exception {
        java.lang.reflect.Field field = of.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(of);
    }

    /** The certificate is checked unless "false" is written, and a time limit is one or refused. */
    @Test
    void howAKeyServiceIsAskedIsWhatIsWritten() throws Exception {
        for (String kind : new String[] {"vault", "aws", "gcp", "azure"}) {
            for (String[] of : new String[][] {{null, "true"}, {"true", "true"}, {"no", "true"},
                {"false", "false"}, {"FALSE", "false"}}) {
                try (KmsSigningKey.Service one = service(kind, of[0] == null ? java.util.Map.of()
                        : java.util.Map.of("verify", of[0], "timeout-millis", " 1 "))) {
                    Object asks = kind.equals("aws") ? field(one, "call") : one;
                    assertEquals(of[1], field(asks, "verify").toString(), kind + " " + of[0]);
                    assertEquals(of[0] == null ? 10_000 : 1, field(asks, "timeoutMillis"), kind);
                    assertEquals(443, field(asks, "port"), kind);
                }
            }
            for (String wrong : new String[] {"0", "-1", "soon"}) {
                assertTrue(assertThrows(IllegalArgumentException.class, () -> service(kind,
                        java.util.Map.of("timeout-millis", wrong))).getMessage()
                        .equals("timeout-millis is a positive whole number, not " + wrong), kind);
            }
        }
    }

    /** What an error names: the key, its version where one is pinned, and where it is. */
    @Test
    void aKeySaysWhichOneItIs() {
        for (String[] of : new String[][] {
            {"vault", "", "Vault transit key k at https://vault.example.com/v1/transit"},
            {"vault", "3", "Vault transit key k v3 at https://vault.example.com/v1/transit"},
            {"aws", "", "AWS KMS key alias/k in eu-central-1"},
            {"gcp", "", "Cloud KMS key " + CLOUD_KEY},
            {"azure", " ", "Key Vault key k in https://v.example.com"},
            {"azure", "9f", "Key Vault key k version 9f in https://v.example.com"}}) {
            try (KmsSigningKey.Service one = service(of[0], java.util.Map.of("key-version", of[1]))) {
                assertEquals(of[2], one.describe());
            }
        }
    }

    private static String refusal(String spec) {
        return assertThrows(IllegalArgumentException.class, () -> KmsSigningKey.of(
                space.seclume.internal.UrlOptions.of(spec)), spec).getMessage();
    }
}
