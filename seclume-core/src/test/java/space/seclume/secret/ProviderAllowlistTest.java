package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;

/**
 * Settings come from JDBC URLs and Properties, and whoever writes a URL also
 * picks the host the secret goes to: {@code provider=file&path=/etc/...} had
 * the machine read any file it could and send it there as the password. The
 * providers that read something of this machine are chosen from settings only
 * where the JVM names them in {@code -Dseclume.secret.providers}.
 */
// Alone: the system property is the whole JVM's.
@Isolated
class ProviderAllowlistTest {

    @TempDir
    Path directory;

    @Test
    void aProviderWithALocalResourceNeedsToBeNamed() {
        for (String kind : new String[] {"file", "env-file", "envfile", "unix-socket", "process",
                "dpapi", "credential-manager", "libsecret", "secret-service", "keychain",
                "shamir", "spiffe-jwt", "azure-managed-identity", "gcp-metadata",
                "aws-instance", "aws-container", "aws-web-identity"}) {
            assertFalse(SecretProviders.chosenFromSettings(kind, null), kind);
            assertFalse(SecretProviders.chosenFromSettings(kind, ""), kind);
            assertFalse(SecretProviders.chosenFromSettings(kind, "vault"), kind);
        }
        assertTrue(SecretProviders.chosenFromSettings("file", "file"));
        assertTrue(SecretProviders.chosenFromSettings("envfile", "env-file"), "by its alias");
        assertTrue(SecretProviders.chosenFromSettings("env-file", " envfile , file "));
        assertTrue(SecretProviders.chosenFromSettings("secret-service", "libsecret"));
        assertFalse(SecretProviders.chosenFromSettings("file", "files"));
    }

    @Test
    void aRemoteProviderIsChosenAsBefore() {
        for (String kind : new String[] {"vault", "vault-transit", "aws-secrets-manager",
                "azure-key-vault", "gcp-secret-manager", "kms-decrypt", "rds-iam", "encrypted",
                "none"}) {
            assertTrue(SecretProviders.chosenFromSettings(kind, null), kind);
        }
    }

    @Test
    void withoutThePropertyAFileFromTheUrlIsRefused() throws Exception {
        Path secret = Files.writeString(directory.resolve("secret"), "s3cret-for-the-test");
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        System.clearProperty(SecretProviders.PROVIDERS_PROPERTY);
        try {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SecretProviders.of(Map.of("provider", "file",
                            "path", secret.toString())));
            assertTrue(refused.getMessage().contains("-Dseclume.secret.providers=file"),
                    refused.getMessage());

            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "file");
            SecretProvider allowed = SecretProviders.of(Map.of("provider", "file",
                    "path", secret.toString()));
            assertEquals(FileSecretProvider.class, allowed.getClass());
        } finally {
            if (before == null) {
                System.clearProperty(SecretProviders.PROVIDERS_PROPERTY);
            } else {
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before);
            }
        }
    }

    /** Runs {@code body} with the property set to {@code value}, or cleared for null. */
    private static void with(String value, Runnable body) {
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        if (value == null) {
            System.clearProperty(SecretProviders.PROVIDERS_PROPERTY);
        } else {
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, value);
        }
        try {
            body.run();
        } finally {
            if (before == null) {
                System.clearProperty(SecretProviders.PROVIDERS_PROPERTY);
            } else {
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before);
            }
        }
    }

    private static void refusedNaming(String name,
            org.junit.jupiter.api.function.Executable choice) {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, choice);
        assertTrue(refused.getMessage().contains("-Dseclume.secret.providers=" + name),
                refused.getMessage());
    }

    /** An RDS token is one database's password: neither a Vault's token nor a part of a key. */
    @Test
    void anRdsTokenIsNoPartOfAnotherProvider() {
        for (Map<String, String> settings : java.util.List.of(
                Map.of("provider", "vault", "address", "https://vault.example:8200",
                        "path", "secret/data/db", "token-provider", "rds-iam", "token-host", "db.example"),
                Map.of("provider", "encrypted", "cipher-provider", "RDS-IAM", "key-provider", "vault"),
                Map.of("provider", "shamir", "threshold", "2", "share.1.provider", "rdsiam"))) {
            with("shamir", () -> {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> SecretProviders.of(settings), settings.toString());
                assertTrue(refused.getMessage().contains("the password of a database"),
                        refused.getMessage());
            });
        }
    }

    /** What is no provider and the process's or machine's own all the same: a login, a certificate. */
    @Test
    void anIdentityOfTheProcessIsChosenFromSettingsOnlyWhereNamed() {
        with("file", () -> {
            refusedNaming("kerberos", () -> SecretProviders.requireAllowed("kerberos", "x"));
            refusedNaming("kerberos", () -> NoSecretProvider.requireKerberosAllowed(
                    SecretProviders.of(Map.of("provider", "none"))));
            // Set up in code it is the application's own decision.
            NoSecretProvider.requireKerberosAllowed(NoSecretProvider.INSTANCE);
            refusedNaming("spiffe-x509", () -> space.seclume.tls.ClientIdentities.of(Map.of(
                    "clientCertSpiffe", "unix:///nowhere/agent.sock")));
            refusedNaming("windows-store", () -> space.seclume.tls.ClientIdentities.of(Map.of(
                    "clientCertThumbprint", "00".repeat(20))));
            refusedNaming("windows-store", () -> space.seclume.tls.ClientIdentities.of(Map.of(
                    "clientCertSubject", "CN=app")));
        });
        with(" Kerberos , nts", () -> {
            SecretProviders.requireAllowed("kerberos", "x");
            SecretProviders.requireAllowed("nts", "x");
            NoSecretProvider.requireKerberosAllowed(SecretProviders.of(Map.of("provider", "none")));
            assertThrows(IllegalArgumentException.class,
                    () -> SecretProviders.requireAllowed("nt", "x"));
        });
        assertTrue(NoSecretProvider.isNone(SecretProviders.of(Map.of("provider", "none"))));
        assertTrue(NoSecretProvider.isNone(NoSecretProvider.INSTANCE));
        assertFalse(NoSecretProvider.isNone(null));
    }

    /**
     * The identity of the machine from a URL: the metadata service hands its
     * token to whatever asks, and the URL chose the host it went to as the
     * password, and the resource or audience it was for - an ARM token, say.
     */
    @Test
    void theMachineIdentityIsChosenFromSettingsOnlyWhereNamed() {
        with(null, () -> {
            refusedNaming("azure-managed-identity", () -> SecretProviders.of(Map.of(
                    "provider", "azure-managed-identity",
                    "resource", "https://management.azure.com/")));
            refusedNaming("gcp-metadata", () -> SecretProviders.of(Map.of(
                    "provider", "gcp-metadata")));
            refusedNaming("aws-instance", () -> SecretProviders.of(Map.of(
                    "provider", "rds-iam", "credentials", "instance", "region", "eu-central-1",
                    "host", "db.example", "port", "5432", "db-user", "app")));
            refusedNaming("aws-web-identity", () -> AwsInstanceRole.of(Map.of(
                    "credentials", "web-identity", "role-arn", "arn:aws:iam::1:role/r",
                    "web-identity-token-file", "/var/run/token")));
            refusedNaming("aws-container", () -> AwsInstanceRole.of(Map.of(
                    "credentials", "container")));
            // As the token of something else, too.
            refusedNaming("azure-managed-identity", () -> SecretProviders.of(Map.of(
                    "provider", "azure-key-vault", "vault-uri", "https://v.vault.azure.net",
                    "name", "db", "token-provider", "azure-managed-identity",
                    "token-resource", "https://vault.azure.net")));
            // And a Vault login that asks the metadata service.
            refusedNaming("gcp-metadata", () -> SecretProviders.of(Map.of(
                    "provider", "vault", "address", "https://vault.example:8200",
                    "path", "secret/data/db", "auth-method", "gcp", "auth-role", "app")));
            refusedNaming("azure-managed-identity", () -> SecretProviders.of(Map.of(
                    "provider", "vault", "address", "https://vault.example:8200",
                    "path", "secret/data/db", "auth-method", "azure", "auth-role", "app")));
            // Static keys are no identity of the machine: chosen as before.
            assertEquals(null, AwsInstanceRole.of(Map.of("credentials", "static")));
        });
        with("azure-managed-identity,gcp-metadata,aws-instance", () -> {
            assertEquals(AzureManagedIdentitySecretProvider.class, SecretProviders.of(Map.of(
                    "provider", "azure-managed-identity",
                    "resource", "https://ossrdbms-aad.database.windows.net")).getClass());
            assertEquals(GcpMetadataSecretProvider.class, SecretProviders.of(Map.of(
                    "provider", "gcp-metadata")).getClass());
            assertTrue(AwsInstanceRole.of(Map.of("credentials", "instance")) != null);
        });
    }

    /**
     * An RDS token is the password for one host. A URL connecting to a host
     * of its own with {@code host=} the real database had the machine make
     * the real database's token and send it there.
     */
    @Test
    void anRdsTokenIsMadeForTheHostTheConnectionGoesTo() {
        String before = System.getProperty(SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY);
        System.clearProperty(SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY);
        try {
            with("aws-instance", () -> {
                java.util.function.BiFunction<String, String, Map<String, String>> url =
                        (host, port) -> new java.util.HashMap<>(Map.of("provider", "rds-iam",
                                "credentials", "instance", "region", "eu-central-1",
                                "host", host, "port", port, "db-user", "app",
                                SecretProviders.CONNECTION_HOST, "attacker.example",
                                SecretProviders.CONNECTION_PORT, "5432"));
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> SecretProviders.of(url.apply("prod.abc.rds.amazonaws.com", "5432")));
                assertTrue(refused.getMessage().contains(
                        SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY), refused.getMessage());
                assertThrows(IllegalArgumentException.class,
                        () -> SecretProviders.of(url.apply("attacker.example", "5433")),
                        "another port is another database");
                assertEquals(RdsIamSecretProvider.class,
                        SecretProviders.of(url.apply("ATTACKER.example", "5432")).getClass(),
                        "the same host, whatever its case");
                var failover = url.apply("first.example", "5432");
                failover.put(SecretProviders.OTHER_TARGETS, "false");
                parsed("first.example,other.example/db").bindSecretTarget(failover);
                assertEquals("first.example", failover.get(SecretProviders.CONNECTION_HOST));
                assertThrows(IllegalArgumentException.class, () -> SecretProviders.of(failover));
                System.setProperty(SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY, "true");
                assertEquals(RdsIamSecretProvider.class, SecretProviders.of(failover).getClass());
                assertEquals(RdsIamSecretProvider.class,
                        SecretProviders.of(url.apply("prod.abc.rds.amazonaws.com", "5432"))
                                .getClass(), "a tunnel, allowed at start-up");
            });
        } finally {
            if (before == null) {
                System.clearProperty(SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY);
            } else {
                System.setProperty(SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY, before);
            }
        }
    }

    @Test
    void onlyTargetsWithinTheFirstEndpointsScopeCanShareItsToken() {
        String domain = "abc.eu-central-1.rds.amazonaws.com";
        String cluster = "db.cluster-" + domain;
        var settings = new java.util.HashMap<String, String>();
        for (String route : java.util.List.of("db,DB:5432/app", cluster + "/app?aurora=true",
                cluster + "/app?aurora=true&auroraInstanceHost=?." + domain + ":5432")) {
            settings.clear();
            settings.put(SecretProviders.OTHER_TARGETS, "true");
            parsed(route).bindSecretTarget(settings);
            assertEquals("false", settings.get(SecretProviders.OTHER_TARGETS), route);
            assertEquals("5432", settings.get(SecretProviders.CONNECTION_PORT));
        }
        for (String route : java.util.List.of("db,db:5433/app", "db,other/app",
                "db/app?patroni-hosts=192.0.2.0/24", "db/app?aurora=true&auroraInstanceHost=?.example",
                cluster + "/app?aurora=true&auroraInstanceHost=?.other.example",
                cluster + "/app?aurora=true&auroraInstanceHost=?." + domain + ":5433")) {
            settings.put(SecretProviders.OTHER_TARGETS, "false");
            parsed(route).bindSecretTarget(settings);
            assertEquals("true", settings.get(SecretProviders.OTHER_TARGETS), route);
        }
    }

    private static space.seclume.internal.JdbcUrl.Parsed parsed(String route) {
        String prefix = "jdbc:seclume:postgresql:";
        return space.seclume.internal.JdbcUrl.parse(prefix + "//" + route, null, prefix, 5432);
    }

    @Test
    void inlineCredentialsAreRefusedRegardlessOfCaseAndHyphens() {
        for (String key : java.util.List.of("PassWord", "pass-word", "S-eCrEt", "VaLUE")) {
            assertThrows(IllegalArgumentException.class,
                    () -> SecretProviders.rejectInlineSecrets(Map.of(key, "inline")), key);
        }
        SecretProviders.rejectInlineSecrets(Map.of("secret-name", "reference"));
    }

    @Test
    void aFileNestedInAnotherProviderIsCheckedToo() {
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        System.clearProperty(SecretProviders.PROVIDERS_PROPERTY);
        try {
            // encrypted is no local resource itself; its key, read from a file, is.
            assertThrows(IllegalArgumentException.class, () -> SecretProviders.of(Map.of(
                    "provider", "encrypted", "cipher-provider", "file", "cipher-path", "/x",
                    "key-provider", "file", "key-path", "/y")));
        } finally {
            if (before != null) {
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before);
            }
        }
    }
}
