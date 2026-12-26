package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

/**
 * {@code seclume.server.ssl.client-auth=want|need} lets in the clients whose
 * certificate the bundle's trust vouches for. A bundle of files or from
 * Vault's PKI had none of its own, and the JVM's took its place: every public
 * CA in {@code cacerts} could issue a certificate that got through. Now such
 * a bundle names the CAs of its clients, or the start stops.
 */
class ClientAuthTrustTest {

    @TempDir
    Path directory;

    private static AnnotationConfigApplicationContext tomcat(Map<String, Object> properties) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        context.register(SeclumeSslAutoConfiguration.TomcatHttps.class);
        context.refresh();
        return context;
    }

    private static String messages(Throwable thrown) {
        StringBuilder messages = new StringBuilder();
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            messages.append(t.getMessage()).append(" | ");
        }
        return messages.toString();
    }

    @Test
    void clientAuthWithoutTheBundlesOwnTrustStopsTheStart() {
        for (String auth : new String[] {"need", "want"}) {
            Map<String, Object> files = new HashMap<>();
            files.put("seclume.ssl.bundles.web.certificate", directory.resolve("chain.pem")
                    .toString());
            files.put("seclume.ssl.bundles.web.key", "provider=file&path="
                    + directory.resolve("key.pem"));
            files.put("seclume.server.ssl.bundle", "web");
            files.put("seclume.server.ssl.client-auth", auth);
            Exception refused = assertThrows(Exception.class, () -> tomcat(files).close(),
                    "client-auth=" + auth + " started with the JVM's trust");
            assertTrue(messages(refused).contains("trust-certificates"), messages(refused));

            Map<String, Object> vault = new HashMap<>();
            vault.put("seclume.ssl.bundles.web.vault-pki",
                    "address=https://127.0.0.1:1&pki-role=web&common-name=orders.svc");
            vault.put("seclume.server.ssl.bundle", "web");
            vault.put("seclume.server.ssl.client-auth", auth);
            Exception vaultRefused = assertThrows(Exception.class, () -> tomcat(vault).close());
            assertTrue(messages(vaultRefused).contains("trust-certificates"),
                    messages(vaultRefused));
        }
    }

    /** Boot's own {@code server.ssl.client-auth} over a seclume bundle: the same rule. */
    @Test
    void bootsClientAuthOverASeclumeBundleNeedsItsTrustToo() {
        bundleWithoutTrust("server.ssl");
    }

    /** The actuator's own port let in a client certificate of any public CA. */
    @Test
    void theManagementServersClientAuthNeedsItToo() {
        bundleWithoutTrust("management.server.ssl");
    }

    private void bundleWithoutTrust(String server) {
        Map<String, Object> properties = new HashMap<>();
        properties.put("seclume.ssl.bundles.web.certificate", directory.resolve("chain.pem")
                .toString());
        properties.put("seclume.ssl.bundles.web.key", "provider=file&path="
                + directory.resolve("key.pem"));
        properties.put(server + ".bundle", "web");
        properties.put(server + ".client-auth", "need");
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        context.register(org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration.class,
                SeclumeSslAutoConfiguration.class);
        Exception refused = assertThrows(Exception.class, () -> {
            context.refresh();
            context.getBean(org.springframework.boot.ssl.SslBundles.class).getBundle("web");
        });
        context.close();
        assertTrue(messages(refused).contains("trust-certificates"), messages(refused));
    }

    /**
     * The bundle's {@code trust-certificates} are its clients' CAs: a client
     * certificate of another CA - one the JVM's store would hold - is refused.
     */
    @Test
    void theBundlesTrustAcceptsItsOwnClientsAndNoOtherCa() throws Exception {
        TestPki own = TestPki.generate();
        TestPki publicCa = TestPki.generate();
        Path pem = directory.resolve("clients-ca.pem");
        Files.writeString(pem, "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(own.certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n");
        SeclumeSslAutoConfiguration.BundleProperties properties =
                new SeclumeSslAutoConfiguration.BundleProperties();
        properties.setTrustCertificates(pem.toString());
        TrustManagerFactory factory = SeclumeSslAutoConfiguration.trust("web", properties);
        X509TrustManager trust = (X509TrustManager) factory.getTrustManagers()[0];
        assertArrayEquals(new X509Certificate[] {own.certificate}, trust.getAcceptedIssuers());
        trust.checkClientTrusted(new X509Certificate[] {own.certificate}, "RSA");
        assertThrows(CertificateException.class, () -> trust.checkClientTrusted(
                new X509Certificate[] {publicCa.certificate}, "RSA"));

        // A file with no certificate in it is no trust at all.
        Path empty = Files.writeString(directory.resolve("empty.pem"), "no certificate\n");
        properties.setTrustCertificates(empty.toString());
        Exception none = assertThrows(Exception.class,
                () -> SeclumeSslAutoConfiguration.trust("web", properties));
        assertTrue(messages(none).contains("trust-certificates"), messages(none));

        // With it, Tomcat's connector is set up as asked.
        Map<String, Object> files = new HashMap<>();
        files.put("seclume.ssl.bundles.web.certificate", directory.resolve("chain.pem")
                .toString());
        files.put("seclume.ssl.bundles.web.key", "provider=file&path="
                + directory.resolve("key.pem"));
        files.put("seclume.ssl.bundles.web.trust-certificates", pem.toString());
        files.put("seclume.server.ssl.bundle", "web");
        files.put("seclume.server.ssl.client-auth", "need");
        try (AnnotationConfigApplicationContext context = tomcat(files)) {
            assertTrue(context.getBeansOfType(
                    org.springframework.boot.tomcat.TomcatConnectorCustomizer.class).size() == 1);
        }
    }
}
