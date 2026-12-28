package space.seclume.mongodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MongoUrlTest {

    @TempDir
    Path tempDir;

    @Test
    void misspeltTrustOptionsAreRefusedBeforeDriverHandoff() throws Exception {
        Path file = Files.createFile(tempDir.resolve("empty"));
        String base = "mongodb://orders@localhost/?provider=file&path="
                + file.toString().replace('\\', '/');
        Files.writeString(file, "example");
        for (String typo : new String[] {"tlsPinn", "TLSRootCrt", "sslPin"}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> MongoUrl.parse(base + "&" + typo + "=test-value"));
            assertTrue(!refused.getMessage().contains("test-value"));
        }
        MongoUrl valid = MongoUrl.parse(base + "&tls=true&tlsAllowInvalidHostnames=false&appName=test");
        assertTrue(valid.driverConnectionString().endsWith("?tls=true&tlsAllowInvalidHostnames=false&appName=test"));
    }

    @Test
    void validUrlWithUserInfo() throws Exception {
        Path pw = tempDir.resolve("pw.txt");
        Files.writeString(pw, "secret123");

        String url = "mongodb://orders@localhost:27017/?authSource=admin&provider=file&path="
                + pw.toString().replace('\\', '/');
        MongoUrl parsed = MongoUrl.parse(url);

        assertEquals("localhost", parsed.host());
        assertEquals(27017, parsed.port());
        assertEquals("orders", parsed.user());
        assertEquals("admin", parsed.authSource());
        assertEquals(10_000, parsed.connectTimeout());
        assertNotNull(parsed.secret());
        assertEquals("mongodb://localhost:27017/", parsed.driverConnectionString());
    }

    @Test
    void validUrlWithQueryUserAndCustomSettings() throws Exception {
        Path pw = tempDir.resolve("pw.txt");
        Files.writeString(pw, "secret123");

        String url = "mongodb://cluster.example.invalid/?user=billing&authSource=billing_db"
                + "&connectTimeout=5000&timeout=2500&provider=file&path="
                + pw.toString().replace('\\', '/');
        MongoUrl parsed = MongoUrl.parse(url);

        assertEquals("cluster.example.invalid", parsed.host());
        assertEquals(27017, parsed.port());
        assertEquals("billing", parsed.user());
        assertEquals("billing_db", parsed.authSource());
        assertEquals(5000, parsed.connectTimeout());
        assertEquals(2500, parsed.timeout());
    }

    @Test
    void multiHostUrlPreservesDriverOptions() throws Exception {
        Path pw = tempDir.resolve("pw.txt");
        Files.writeString(pw, "secret123");

        String url = "mongodb://orders@host1:27017,host2:27018/orders_db?replicaSet=rs0"
                + "&readPreference=secondary&appName=billingApp&connectTimeoutMS=6000"
                + "&provider=file&path=" + pw.toString().replace('\\', '/')
                + "&tlsRootCert=/tmp/ca.pem";
        MongoUrl parsed = MongoUrl.parse(url);

        assertEquals("host1", parsed.host());
        assertEquals(27017, parsed.port());
        assertEquals("orders", parsed.user());
        assertEquals(6000, parsed.connectTimeout());
        assertTrue(parsed.driverConnectionString().startsWith("mongodb://host1:27017,host2:27018/orders_db?"));
        assertTrue(parsed.driverConnectionString().contains("replicaSet=rs0"));
        assertTrue(parsed.driverConnectionString().contains("readPreference=secondary"));
        assertTrue(parsed.driverConnectionString().contains("appName=billingApp"));
        assertTrue(parsed.driverConnectionString().contains("connectTimeoutMS=6000"));
        // Seclume options must not be in driver connection string
        assertTrue(!parsed.driverConnectionString().contains("provider="));
        assertTrue(!parsed.driverConnectionString().contains("orders@"));
        assertTrue(!parsed.driverConnectionString().contains("tlsRootCert="));
    }

    /**
     * The secret manager's CA goes to the providers - the password's, a client key's, a
     * token's - and never to the MongoDB driver, which refuses options it does not know.
     */
    @Test
    void whomTheSecretManagerIsCheckedAgainstReachesEveryProvider() throws Exception {
        Path pw = tempDir.resolve("pw.txt");
        Files.writeString(pw, "secret123");
        String file = "provider=file&path=" + pw.toString().replace('\\', '/');
        String pin = "&secret-tlsPin=sha256/"
                + java.util.Base64.getEncoder().encodeToString(new byte[32]);
        MongoUrl plain = MongoUrl.parse("mongodb://orders@host1/?" + file
                + "&tlsRootCert=/tmp/ca.pem");
        MongoUrl pinned = MongoUrl.parse("mongodb://orders@host1/?" + file + pin);
        assertEquals(space.seclume.secret.FileSecretProvider.class, plain.secret().getClass(),
                "the server's CA was taken for the secret manager's");
        assertTrue(pinned.secret() instanceof space.seclume.secret.ExpiringCredentials);
        assertTrue(!pinned.driverConnectionString().contains("secret-tls"),
                pinned.driverConnectionString());

        String token = "mongodb://host1/?authMechanism=MONGODB-OIDC&token-" + file.replace("&",
                "&token-");
        assertEquals(space.seclume.secret.FileSecretProvider.class,
                MongoUrl.parse(token).secret().getClass());
        assertTrue(MongoUrl.parse(token + pin).secret()
                instanceof space.seclume.secret.ExpiringCredentials);
        String key = "mongodb://host1/?authMechanism=MONGODB-X509&clientCert=" + pw
                + "&clientKey-" + file.replace("&", "&clientKey-");
        IllegalArgumentException wrong = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse(key + "&secret-tlsPin=md5"));
        assertTrue(wrong.getMessage().contains("secret-tlsPin"), wrong.getMessage());
    }

    @Test
    void tlsFalseIsRefused() throws Exception {
        Path pw = tempDir.resolve("pw.txt");
        Files.writeString(pw, "secret123");

        IllegalArgumentException ex1 = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("mongodb://orders@localhost:27017/?tls=false&provider=file&path="
                        + pw.toString().replace('\\', '/')));
        assertTrue(ex1.getMessage().contains("tls=false / ssl=false is refused"), ex1.getMessage());

        IllegalArgumentException ex2 = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("mongodb://orders@localhost:27017/?ssl=false&provider=file&path="
                        + pw.toString().replace('\\', '/')));
        assertTrue(ex2.getMessage().contains("tls=false / ssl=false is refused"), ex2.getMessage());
    }

    @Test
    void passwordInUserInfoIsRefused() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("mongodb://user:pass@localhost:27017/"));
        assertTrue(ex.getMessage().contains("password in the URL is refused"), ex.getMessage());
    }

    @Test
    void passwordInQueryIsRefused() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("mongodb://localhost:27017/?user=alice&password=secret"));
        assertTrue(ex.getMessage().contains("password in the URL is refused"), ex.getMessage());
    }

    @Test
    void missingUserIsRefused() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("mongodb://localhost:27017/?authSource=admin"));
        assertTrue(ex.getMessage().contains("requires a user name"), ex.getMessage());
    }

    @Test
    void invalidSchemeIsRefused() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> MongoUrl.parse("http://localhost:27017/"));
        assertTrue(ex.getMessage().contains("begins with mongodb://"), ex.getMessage());
    }

    /** A refused URL is not repeated in the message: it may carry a password. */
    @org.junit.jupiter.api.Test
    void aRefusedSchemeDoesNotRepeatTheUrl() {
        IllegalArgumentException refused = org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> MongoUrl.parse("http://orders:hunter2secret@db.example.invalid/"));
        org.junit.jupiter.api.Assertions.assertFalse(
                refused.getMessage().contains("hunter2secret"), refused.getMessage());
    }

    /**
     * MONGODB-OIDC with the workload's own identity: Azure's managed identity
     * (the user is its client id) and Google's identity token, both for the
     * TOKEN_RESOURCE the cluster names - read by the metadata providers into
     * native memory, not by the driver into a String.
     */
    @Test
    void oidcTakesTheAzureAndGoogleIdentities() {
        String oidc = "mongodb://%sdb.example:27017/?authMechanism=MONGODB-OIDC"
                + "&authMechanismProperties=ENVIRONMENT:%s,TOKEN_RESOURCE:api%%3A%%2F%%2Fmongo-app";
        MongoUrl azure = MongoUrl.parse(String.format(oidc, "3f1c-client@", "azure"));
        assertEquals(space.seclume.secret.AzureManagedIdentitySecretProvider.class,
                azure.secret().getClass());
        MongoUrl gcp = MongoUrl.parse(String.format(oidc, "", "gcp"));
        assertEquals(space.seclume.secret.GcpMetadataSecretProvider.class,
                gcp.secret().getClass());
        assertEquals(16384, gcp.secret().maxSecretLength());

        for (String refusedUrl : new String[] {
            // no TOKEN_RESOURCE
            "mongodb://db.example/?authMechanism=MONGODB-OIDC&authMechanismProperties=ENVIRONMENT:azure",
            // Google's identity has no user
            String.format(oidc, "someone@", "gcp"),
            // an environment nobody knows
            String.format(oidc, "", "elsewhere")}) {
            assertThrows(IllegalArgumentException.class, () -> MongoUrl.parse(refusedUrl),
                    refusedUrl);
        }
    }

    /** A builder that brings its own credential is refused, not cleared behind its back. */
    @org.junit.jupiter.api.Test
    void aBuilderWithACredentialOfItsOwnIsRefused() {
        com.mongodb.MongoClientSettings.Builder builder = com.mongodb.MongoClientSettings.builder()
                .credential(com.mongodb.MongoCredential.createScramSha256Credential(
                        "orders", "admin", "on-the-heap".toCharArray()));
        IllegalArgumentException refused = org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> SeclumeMongo.configure(builder,
                        "mongodb://orders@db.example.invalid/?provider=none"));
        org.junit.jupiter.api.Assertions.assertTrue(
                refused.getMessage().contains("credential of its own"), refused.getMessage());
    }
}
