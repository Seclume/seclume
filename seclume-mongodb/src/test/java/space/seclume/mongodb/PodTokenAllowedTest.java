package space.seclume.mongodb;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretProviders;

/**
 * {@code ENVIRONMENT:k8s} sends the pod's service account token to the host the URL names: only
 * where the JVM allows {@code file} from there, as for the same token by {@code token-path}.
 */
// Alone: the system property is the whole JVM's.
@Isolated
class PodTokenAllowedTest {

    @Test
    void aUrlSendsThePodsTokenOnlyWhereTheJvmAllowsIt() throws Exception {
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        try {
            String url = "mongodb://db.example/?authMechanism=MONGODB-OIDC"
                    + "&authMechanismProperties=ENVIRONMENT:k8s";
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "azure-managed-identity");
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> MongoUrl.parse(url));
            assertTrue(refused.getMessage().contains("-Dseclume.secret.providers=file"),
                    refused.getMessage());
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "file");
            MongoUrl.parse(url);
        } finally {
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before == null ? "" : before);
        }
    }
}
