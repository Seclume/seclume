package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.internal.TrustChoice;
import space.seclume.tls.TestCertificates;

/**
 * Whom a secret manager is checked against: the connection's {@code tlsRootCert} as long as
 * nothing else is said, and {@code secret-tlsRootCert} or {@code secret-tlsPin} where the two
 * are to be kept apart - so that the database's CA cannot vouch for a Vault. Two CAs, a Vault
 * with a certificate of each, on both TLS stacks.
 *
 * <p>{@code @Isolated}: the stack is chosen by a system property.
 */
@Isolated
@Timeout(60)
class SecretManagerTrustTest {

    private static final String STACK = "seclume.secretFetch.tlsStack";
    private static final String PATH = "/v1/secret/data/db";

    @TempDir
    static Path directory;

    private static TestCertificates databaseCa;
    private static TestCertificates vaultCa;
    private static String databaseCaFile;
    private static String vaultCaFile;
    private static SSLContext byDatabaseCa;
    private static SSLContext byVaultCa;
    private static X509Certificate vaultCertificate;
    private static String token;

    @BeforeAll
    static void twoAuthorities() throws Exception {
        Assumptions.assumeTrue(TestCertificates.available(), "no keytool in this JDK");
        databaseCa = TestCertificates.generate();
        vaultCa = TestCertificates.generate();
        databaseCaFile = Files.writeString(directory.resolve("db-ca.pem"), databaseCa.caPem())
                .toString();
        vaultCaFile = Files.writeString(directory.resolve("vault-ca.pem"), vaultCa.caPem())
                .toString();
        byDatabaseCa = FakeVaultServer.context(databaseCa);
        TestCertificates.Issued issued = vaultCa.issue("server",
                "san=dns:vault.example.com,ip:127.0.0.1", "eku=serverAuth");
        vaultCertificate = issued.certificate();
        byVaultCa = context(issued);
        token = Files.writeString(directory.resolve("token"), "hvs.trust").toString();
    }

    private static SSLContext context(TestCertificates.Issued issued) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(issued.keystore())) {
            store.load(in, TestCertificates.PASSWORD.toCharArray());
        }
        KeyManagerFactory keys =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestCertificates.PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keys.getKeyManagers(), null, null);
        return context;
    }

    @AfterAll
    static void removeThem() throws IOException {
        for (TestCertificates ca : new TestCertificates[] {databaseCa, vaultCa}) {
            if (ca != null) {
                ca.close();
            }
        }
    }

    @AfterEach
    void theDefaultStack() {
        System.clearProperty(STACK);
    }

    private static FakeVaultServer vault(SSLContext certificate) throws IOException {
        return new FakeVaultServer(certificate, new FakeVaultServer.Script().on("GET", PATH, 200,
                "{\"lease_duration\":0,\"data\":{\"data\":{\"password\":\"C3c3l!\"}}}"));
    }

    private static Map<String, String> settings(FakeVaultServer vault, String... more) {
        Map<String, String> settings = new LinkedHashMap<>();
        settings.put("provider", "vault");
        settings.put("address", vault.address());
        settings.put("path", "secret/data/db");
        settings.put("token-provider", "file");
        settings.put("token-path", token);
        for (int i = 0; i + 1 < more.length; i += 2) {
            settings.put(more[i], more[i + 1]);
        }
        return settings;
    }

    private static String read(Map<String, String> settings) {
        try (SecretProvider provider = SecretProviders.of(settings)) {
            return read(provider);
        }
    }

    private static String read(SecretProvider provider) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(provider.maxSecretLength());
            int length = provider.writeSecret(target);
            return new String(target.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE),
                    StandardCharsets.UTF_8);
        }
    }

    /** The read as a driver has it: in the middle of a login that trusts the database's CA. */
    private static String readWithinALogin(Map<String, String> settings) throws SQLException {
        return TrustChoice.using(TrustChoice.of(Map.of("tlsRootCert", databaseCaFile)),
                () -> read(settings));
    }

    private static String refusal(Map<String, String> settings) {
        RuntimeException refused = assertThrows(SecretUnavailableException.class,
                () -> readWithinALogin(settings));
        StringBuilder said = new StringBuilder();
        for (Throwable cause = refused; cause != null; cause = cause.getCause()) {
            said.append(cause.getMessage()).append('\n');
        }
        return said.toString();
    }

    @ParameterizedTest
    @ValueSource(strings = {"seclume", "jsse"})
    void withoutAChoiceOfItsOwnTheConnectionsCaHolds(String stack) throws Exception {
        System.setProperty(STACK, stack);
        try (FakeVaultServer vault = vault(byDatabaseCa)) {
            assertEquals("C3c3l!", readWithinALogin(settings(vault)), "in a login");
            assertEquals("C3c3l!", read(settings(vault, "tlsRootCert", databaseCaFile)),
                    "and outside one, as the watch for a rotated secret reads");
        }
        try (FakeVaultServer vault = vault(byVaultCa)) {
            String said = refusal(settings(vault, "tlsRootCert", databaseCaFile));
            assertTrue(said.contains("secret-tlsRootCert=") && said.contains(databaseCaFile)
                    && said.contains("jvm"), said);
            assertEquals(List.of(), vault.requests(), "a token went to it");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"seclume", "jsse"})
    void aCaOfItsOwnReplacesTheConnections(String stack) throws Exception {
        System.setProperty(STACK, stack);
        try (FakeVaultServer vault = vault(byVaultCa)) {
            Map<String, String> settings = settings(vault, "tlsRootCert", databaseCaFile,
                    "secret-tlsRootCert", vaultCaFile);
            assertEquals("C3c3l!", readWithinALogin(settings));
            assertEquals("C3c3l!", read(settings));
        }
        try (FakeVaultServer impostor = vault(byDatabaseCa)) {
            String said = refusal(settings(impostor, "secret-tls-root-cert", vaultCaFile));
            assertTrue(said.contains(vaultCaFile), said);
            assertEquals(List.of(), impostor.requests(), "the database's CA vouched for a Vault");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"seclume", "jsse"})
    void theJvmsTrustStoreIsAChoiceToo(String stack) throws Exception {
        System.setProperty(STACK, stack);
        try (FakeVaultServer vault = vault(byDatabaseCa)) {
            String said = refusal(settings(vault, "tlsRootCert", databaseCaFile,
                    "secret-tlsRootCert", "JVM"));
            assertFalse(said.contains("secret-tlsRootCert="), "the JVM's store was asked for: "
                    + said);
            assertEquals(List.of(), vault.requests());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"seclume", "jsse"})
    void aPinnedSecretManagerIsTrustedByItsKeyAlone(String stack) throws Exception {
        System.setProperty(STACK, stack);
        String pin = TrustChoice.pinOf(vaultCertificate);
        try (FakeVaultServer vault = vault(byVaultCa)) {
            assertEquals("C3c3l!", readWithinALogin(settings(vault, "secret-tlsPin", pin)));
        }
        try (FakeVaultServer impostor = vault(byDatabaseCa)) {
            for (String verify : List.of("true", "false")) {
                String said = refusal(settings(impostor, "secret-tlsPin", pin, "tlsRootCert",
                        databaseCaFile, "verify", verify));
                assertTrue(said.contains("secret-tlsPin") && said.contains(pin), said);
            }
            assertEquals(List.of(), impostor.requests(), "a token went to another key");
        }
    }

    /** The server's pin is the server's: a Vault has another key, and is not measured by it. */
    @Test
    void theConnectionsPinIsNotTheSecretManagers() throws Exception {
        String pin = TrustChoice.pinOf(vaultCertificate);
        try (FakeVaultServer vault = vault(byDatabaseCa)) {
            Map<String, String> settings = settings(vault, "tlsRootCert", databaseCaFile,
                    "tlsPin", pin);
            assertEquals("C3c3l!", TrustChoice.using(TrustChoice.of(settings),
                    () -> read(settings)));
            assertNull(TrustChoice.ofSecrets(Map.of("tlsPin", pin)));
        }
    }

    @Test
    void aPinThatIsNoneIsRefusedWhereItIsConfigured() throws Exception {
        try (FakeVaultServer vault = vault(byVaultCa)) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SecretProviders.of(settings(vault, "secret-tlsPin", "sha1/abc")));
            assertTrue(refused.getMessage().contains("secret-tlsPin"), refused.getMessage());
        }
    }

    /**
     * A key in Vault's transit engine is asked while it is opened and for every signature, on
     * whichever thread the handshake runs - against its own CA each time.
     */
    @Test
    void aKeyServiceIsCheckedAgainstItsOwnCaForEverySignature() throws Exception {
        java.security.KeyPairGenerator generator =
                java.security.KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        java.security.KeyPair pair = generator.generateKeyPair();
        String pem = "-----BEGIN PUBLIC KEY-----\\n" + java.util.Base64.getEncoder()
                .encodeToString(pair.getPublic().getEncoded()) + "\\n-----END PUBLIC KEY-----";
        FakeVaultServer.Handler transit = request -> {
            if (request.path().endsWith("/login")) {
                return new FakeVaultServer.Answer(200, "{\"auth\":{\"client_token\":"
                        + "\"hvs.login\",\"lease_duration\":3600,\"renewable\":true}}");
            }
            if (request.path().endsWith("/revoke-self")) {
                return new FakeVaultServer.Answer(204, "");
            }
            if (request.method().equals("GET")) {
                return new FakeVaultServer.Answer(200, "{\"data\":{\"type\":\"ecdsa-p256\","
                        + "\"latest_version\":1,\"keys\":{\"1\":{\"public_key\":\"" + pem
                        + "\"}}}}");
            }
            try {
                String body = request.body();
                int from = body.indexOf(":\"") + 2;
                java.security.Signature signer =
                        java.security.Signature.getInstance("NONEwithECDSA");
                signer.initSign(pair.getPrivate());
                signer.update(java.util.Base64.getDecoder().decode(
                        body.substring(from, body.indexOf('"', from))));
                return new FakeVaultServer.Answer(200, "{\"data\":{\"signature\":\"vault:v1:"
                        + java.util.Base64.getEncoder().encodeToString(signer.sign()) + "\"}}");
            } catch (java.security.GeneralSecurityException e) {
                return new FakeVaultServer.Answer(500, "{\"errors\":[\"" + e + "\"]}");
            }
        };
        try (FakeVaultServer vault = new FakeVaultServer(byVaultCa, transit)) {
            Map<String, String> settings = settings(vault);
            settings.put("kms", "vault-transit");
            settings.put("key-name", "tls");
            assertThrows(IllegalArgumentException.class, () -> KmsSigningKey.of(settings));
            assertEquals(List.of(), vault.requests());
            settings.put("secret-tlsRootCert", vaultCaFile);
            try (KmsSigningKey key = KmsSigningKey.of(settings); Arena arena = Arena.ofConfined()) {
                int written = key.sign("SHA256", false, arena.allocate(8), 8, arena.allocate(256));
                assertTrue(written > 0);
            }
            assertEquals(3, vault.requests().size(), "opened, tested and signed");
            Map<String, String> loggedIn = approle(vault, "secret-tlsRootCert");
            loggedIn.put("kms", "vault-transit");
            loggedIn.put("key-name", "tls");
            KmsSigningKey.of(loggedIn).close();
            assertEquals("/v1/auth/token/revoke-self", paths(vault).getLast(),
                    "a key that is closed gives its login back");
        }
    }

    @Test
    void vaultsPkiIsCheckedAgainstItsOwnKey() throws Exception {
        try (FakeVaultServer impostor = vault(byDatabaseCa)) {
            Map<String, String> settings = settings(impostor, "pki-role", "db", "common-name",
                    "app", "verify", "false", "secret-tlsPin",
                    TrustChoice.pinOf(vaultCertificate));
            VaultPkiIssuer issuer = new VaultPkiIssuer(settings);
            IOException refused = assertThrows(IOException.class, issuer::issue);
            assertTrue(refused.getMessage().contains("secret-tlsPin"), refused.getMessage());
            assertEquals(List.of(), impostor.requests());
        }
    }

    /** The client key's provider has its settings under a prefix, and the choice beside them. */
    @Test
    void aClientKeysProviderHearsOfTheChoice() {
        Map<String, String> url = new LinkedHashMap<>();
        url.put("clientCert", token);
        url.put("clientKey-provider", "file");
        url.put("clientKey-path", token);
        url.put("secret-tlsPin", "md5");
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> space.seclume.tls.ClientIdentities.of(url));
        assertTrue(refused.getMessage().contains("secret-tlsPin"), refused.getMessage());
    }

    /** A refused key is a handshake that was finished: its traffic keys are to be freed. */
    @Test
    void aRefusedKeyLeavesNoSecretOpen() throws Exception {
        String pin = TrustChoice.pinOf(vaultCertificate);
        try (FakeVaultServer impostor = vault(byDatabaseCa)) {
            Map<String, String> settings = settings(impostor, "secret-tlsPin", pin);
            long before = SecretScope.open();
            for (int i = 0; i < 3; i++) {
                refusal(settings);
            }
            assertEquals(before, SecretScope.open());
        }
    }

    /** A Vault that is not there has nothing to do with its certificate. */
    @Test
    void anUnreachableVaultIsNotToldAboutCertificates() throws Exception {
        // Port 1, where nobody listens: one that had just been closed was another test's a
        // moment later, and that one's certificate was refused.
        Map<String, String> settings = new LinkedHashMap<>(Map.of("provider", "vault", "address",
                "https://127.0.0.1:1", "path", "secret/data/db", "token-provider", "file",
                "token-path", token, "tlsRootCert", databaseCaFile));
        String said = refusal(settings);
        assertFalse(said.contains("secret-tlsRootCert"), said);
    }

    /** A handshake that breaks off for another reason is not put down to the CA either. */
    @ParameterizedTest
    @ValueSource(strings = {"jsse", "seclume"})
    void aVaultThatHangsUpIsNotToldAboutCertificates(String stack) throws Exception {
        System.setProperty(STACK, stack);
        try (java.net.ServerSocket hangsUp = new java.net.ServerSocket(0, 4,
                java.net.InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        hangsUp.accept().close();
                    }
                } catch (IOException closed) {
                    // the end of the test
                }
            });
            Map<String, String> settings = new LinkedHashMap<>(Map.of("provider", "vault",
                    "address", "https://127.0.0.1:" + hangsUp.getLocalPort(), "path",
                    "secret/data/db", "token-provider", "file", "token-path", token,
                    "tlsRootCert", databaseCaFile));
            String said = refusal(settings);
            assertFalse(said.contains("secret-tlsRootCert"), said);
        }
    }

    /** What a pool asks a provider beside the secret is asked through the wrapper as well. */
    @Test
    void theLeasedUserAndTheExpiryComeThrough() throws Exception {
        FakeVaultServer.Script script = new FakeVaultServer.Script().on("GET",
                "/v1/database/creds/app", 200, "{\"lease_id\":\"database/creds/app/x\","
                        + "\"renewable\":true,\"lease_duration\":3600,\"data\":{\"username\":"
                        + "\"v-app-1\",\"password\":\"leased\"}}");
        try (FakeVaultServer vault = new FakeVaultServer(byVaultCa, script)) {
            Map<String, String> settings = settings(vault, "secret-tlsRootCert", vaultCaFile);
            settings.put("path", "database/creds/app");
            try (SecretProvider provider = SecretProviders.of(settings);
                 SecretProvider plain = SecretProviders.of(settings(vault, "verify", "false"))) {
                assertEquals("leased", read(provider));
                assertEquals("v-app-1", assertInstanceOf(DynamicUser.class, provider)
                        .currentUser());
                assertNotNull(assertInstanceOf(ExpiringCredentials.class, provider)
                        .credentialsValidUntil());
                assertEquals(plain.maxSecretLength(), provider.maxSecretLength());
            }
        }
    }

    /** The token of a login and a leased user are given back over a connection that is trusted. */
    @ParameterizedTest
    @ValueSource(strings = {"tlsRootCert", "secret-tlsRootCert"})
    void closingRevokesWhereReadingWasAllowed(String option) throws Exception {
        FakeVaultServer.Script script = new FakeVaultServer.Script()
                .on("POST", "/v1/auth/approle/login", 200, "{\"auth\":{\"client_token\":"
                        + "\"hvs.login\",\"lease_duration\":3600,\"renewable\":true}}")
                .on("GET", "/v1/database/creds/app", 200, "{\"lease_id\":"
                        + "\"database/creds/app/x\",\"renewable\":true,\"lease_duration\":3600,"
                        + "\"data\":{\"username\":\"v-app-1\",\"password\":\"leased\"}}")
                .on("PUT", "/v1/sys/leases/revoke", 204, "")
                .on("POST", "/v1/auth/token/revoke-self", 204, "");
        try (FakeVaultServer vault = new FakeVaultServer(byVaultCa, script)) {
            try (SecretProvider provider = SecretProviders.of(approle(vault, option))) {
                assertEquals("leased", read(provider));
            }
            assertEquals(List.of("/v1/auth/approle/login", "/v1/database/creds/app",
                    "/v1/sys/leases/revoke", "/v1/auth/token/revoke-self"), paths(vault));
        }
    }

    private static Map<String, String> approle(FakeVaultServer vault, String option) {
        return new LinkedHashMap<>(Map.of("provider", "vault", "address", vault.address(),
                "path", "database/creds/app", "auth-method", "approle", "auth-role-id", "r",
                "secret-id-provider", "file", "secret-id-path", token, option, vaultCaFile));
    }

    private static List<String> paths(FakeVaultServer vault) {
        return vault.requests().stream().map(FakeVaultServer.Request::path).toList();
    }

    /** Vault's PKI and its transit keys log in as well, and give that login back. */
    @Test
    void theIssuerAndAKeyGiveTheirLoginBack() throws Exception {
        FakeVaultServer.Script script = new FakeVaultServer.Script()
                .on("POST", "/v1/auth/approle/login", 200, "{\"auth\":{\"client_token\":"
                        + "\"hvs.login\",\"lease_duration\":3600,\"renewable\":true}}")
                .on("POST", "/v1/auth/token/revoke-self", 204, "");
        try (FakeVaultServer vault = new FakeVaultServer(byVaultCa, script)) {
            Map<String, String> settings = approle(vault, "secret-tlsRootCert");
            settings.put("pki-role", "db");
            settings.put("common-name", "app");
            try (VaultPkiIssuer issuer = new VaultPkiIssuer(settings)) {
                assertThrows(IOException.class, issuer::issue);   // it knows no such role
            }
            assertEquals("/v1/auth/token/revoke-self", paths(vault).getLast());
            int before = vault.requests().size();
            settings.put("kms", "vault-transit");
            settings.put("key-name", "tls");
            assertThrows(IllegalArgumentException.class, () -> KmsSigningKey.of(settings));
            assertTrue(vault.requests().size() > before);
            assertEquals("/v1/auth/token/revoke-self", paths(vault).getLast());
        }
    }

    /** A policy against passwords in files sees a file, whatever stands in front of it. */
    @Test
    void theProviderBehindIsTheOneThatIsNamed() {
        try (SecretProvider file = SecretProviders.of(Map.of("provider", "file", "path", token,
                "tlsRootCert", databaseCaFile));
                SecretProvider plain = SecretProviders.of(Map.of("provider", "file", "path",
                        token))) {
            assertEquals("file", space.seclume.inventory.CryptoInventory.kindOf(file));
            assertEquals(plain.toString(), file.toString());
            assertSame(plain, space.seclume.internal.ProviderFront.behind(plain));
            assertInstanceOf(FileSecretProvider.class,
                    space.seclume.internal.ProviderFront.behind(file));
        }
    }

    /** A provider that neither expires nor names a user is not made to by the wrapper. */
    @Test
    void aFilesPasswordHasNoUserAndNoEnd() throws Exception {
        try (SecretProvider file = SecretProviders.of(Map.of("provider", "file", "path", token,
                "tlsRootCert", databaseCaFile))) {
            assertEquals("hvs.trust", read(file));
            assertNull(assertInstanceOf(DynamicUser.class, file).currentUser());
            assertNull(assertInstanceOf(ExpiringCredentials.class, file).credentialsValidUntil());
        }
        assertSame(NoSecretProvider.INSTANCE, SecretProviders.of(Map.of("provider", "none",
                "tlsRootCert", databaseCaFile)));
    }

    @Test
    void whatIsHandedDownIsTheChoiceAndNothingElse() {
        Map<String, String> inner = new LinkedHashMap<>(Map.of("provider", "vault"));
        TrustChoice.handDown("jdbc:seclume:postgresql://db/app?tlsPin=sha256/db"
                + "&tlsRootCert=%2Fetc%2Fdb.pem&secret-tlsPin=sha256/a+b", inner);
        assertEquals(Map.of("provider", "vault", "tlsRootCert", "/etc/db.pem", "secret-tlsPin",
                "sha256/a+b"), inner);

        Map<String, String> said = new LinkedHashMap<>(Map.of("secret-tls-root-cert", "jvm"));
        TrustChoice.handDown(Map.of("tlsRootCert", "/etc/db.pem"), said);
        assertEquals(Map.of("secret-tls-root-cert", "jvm"), said, "its own choice was replaced");

        Map<String, String> none = new LinkedHashMap<>();
        TrustChoice.handDown(Map.of("tlsRootCert", "/etc/db.pem"), none);
        assertEquals(Map.of(), none, "a part that is not configured came into being");
    }
}
