package space.seclume.spring;

import java.nio.file.Path;
import java.security.KeyStore;
import java.security.GeneralSecurityException;
import java.util.Map;

import javax.net.ssl.TrustManagerFactory;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.ssl.SslBundleRegistrar;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslManagerBundle;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.boot.tomcat.TomcatConnectorCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import space.seclume.keys.SeclumeKeys;
import space.seclume.keys.SeclumeTomcat;

/**
 * TLS keys from {@code application.properties} that stay in OpenSSL:
 *
 * <pre>
 * seclume.ssl.bundles.web.certificate=/etc/tls/chain.pem
 * seclume.ssl.bundles.web.key=provider=file&amp;path=/run/secrets/tls.key
 * seclume.ssl.bundles.web.reload-interval=1m   (a renewed pair, without a restart)
 *
 * seclume.ssl.bundles.client.vault-pki=address=https://vault:8200&amp;pki-role=client\
 *     &amp;common-name=orders.svc&amp;auth-method=kubernetes&amp;auth-role=orders
 *                                        (a key made in OpenSSL, its certificate
 *                                         from Vault's PKI, renewed by itself)
 *
 * seclume.ssl.bundles.web.trust-certificates=/etc/tls/clients-ca.pem
 *                                        (the CAs of the clients' certificates,
 *                                         for client-auth=want or need)
 * seclume.server.ssl.bundle=web          (Tomcat: HTTPS with it)
 * server.ssl.bundle=web                  (Reactor Netty: the same, the Boot way)
 * </pre>
 *
 * <p>Each {@code seclume.ssl.bundles.<name>} becomes a Spring SSL bundle of
 * that name, whose key manager holds the key in OpenSSL (see
 * {@link SeclumeKeys}) and whose trust is the JVM's - or, with
 * {@code trust-certificates}, the CAs that PEM file holds. Whatever takes a bundle
 * by its managers takes this one: Reactor Netty's server, a {@code RestClient}
 * or {@code WebClient} presenting a client certificate.
 *
 * <p>Tomcat is the exception - Boot hands it the bundle's keystore, and there
 * is none here to hand over. {@code seclume.server.ssl.bundle} sets up HTTPS
 * on Tomcat's connector with the bundle instead ({@link SeclumeTomcat});
 * {@code server.ssl.*} stays unset.
 */
@AutoConfiguration
@ConditionalOnClass(name = {"space.seclume.keys.SeclumeKeys",
        "org.springframework.boot.ssl.SslBundle"})
public class SeclumeSslAutoConfiguration {

    static final String PREFIX = "seclume.ssl.bundles";

    /** One {@code seclume.ssl.bundles.<name>} entry. */
    public static class BundleProperties {

        /** The certificate chain, PEM, the own certificate first. */
        private String certificate;

        /**
         * The private key's secret provider, e.g. provider=file&amp;path=... - or
         * a key that stays in a key management service,
         * kms=vault-transit&amp;address=...&amp;key-name=...
         */
        private String key;

        /**
         * Instead of certificate and key: a key generated in OpenSSL and its
         * certificate from Vault's PKI engine, renewed with a new key before it
         * ends - the settings of {@code SeclumeKeys.vaultPkiKeyManager}.
         */
        private String vaultPki;

        /**
         * Instead of certificate and key: the workload's X.509-SVID from the
         * SPIFFE Workload API, its key off the heap, and the trust domain's
         * bundle as the trust - {@code socket=unix:///run/spire/agent.sock
         * &peer-ids=spiffe://...} (both optional).
         */
        private String spiffe;

        /**
         * A PEM file of the certificate authorities this bundle trusts - the
         * ones that issue its clients' certificates, which a server that asks
         * for one ({@code client-auth=want} or {@code need}) must name: the
         * JVM's trust store would let in a certificate from any public CA.
         */
        private String trustCertificates;

        public String getTrustCertificates() {
            return trustCertificates;
        }

        public void setTrustCertificates(String trustCertificates) {
            this.trustCertificates = trustCertificates;
        }

        public String getSpiffe() {
            return spiffe;
        }

        public void setSpiffe(String spiffe) {
            this.spiffe = spiffe;
        }

        public String getVaultPki() {
            return vaultPki;
        }

        public void setVaultPki(String vaultPki) {
            this.vaultPki = vaultPki;
        }

        /**
         * How often to look whether the key or the certificate was renewed on
         * disk, and serve the new pair from the next handshake on; unset or
         * zero does not look.
         */
        private java.time.Duration reloadInterval;

        public java.time.Duration getReloadInterval() {
            return reloadInterval;
        }

        public void setReloadInterval(java.time.Duration reloadInterval) {
            this.reloadInterval = reloadInterval;
        }

        boolean reloads() {
            return reloadInterval != null && !reloadInterval.isZero();
        }

        public String getCertificate() {
            return certificate;
        }

        public void setCertificate(String certificate) {
            this.certificate = certificate;
        }

        public String getKey() {
            return key;
        }

        public void setKey(String key) {
            this.key = key;
        }
    }

    static Map<String, BundleProperties> bundles(Environment environment) {
        return Binder.get(environment)
                .bind(PREFIX, Bindable.mapOf(String.class, BundleProperties.class))
                .orElse(Map.of());
    }

    static BundleProperties bundle(Environment environment, String name) {
        BundleProperties bundle = bundles(environment).get(name);
        if (bundle != null && bundle.getSpiffe() != null) {
            if (bundle.getCertificate() != null || bundle.getKey() != null
                    || bundle.getVaultPki() != null || bundle.reloads()) {
                throw new IllegalStateException(PREFIX + "." + name + " has spiffe= and "
                        + "certificate=, key=, vault-pki= or reload-interval=: an SVID comes "
                        + "from the Workload API alone and renews itself");
            }
            if (bundle.getTrustCertificates() != null) {
                throw new IllegalStateException(PREFIX + "." + name + " has spiffe= and "
                        + "trust-certificates=: a SPIFFE bundle trusts its trust domain's "
                        + "bundle from the Workload API");
            }
            return bundle;
        }
        if (bundle != null && bundle.getVaultPki() != null) {
            if (bundle.getCertificate() != null || bundle.getKey() != null) {
                throw new IllegalStateException(PREFIX + "." + name + " has vault-pki= and "
                        + "certificate= or key=: the certificate comes from one of the two");
            }
            if (bundle.reloads()) {
                throw new IllegalStateException(PREFIX + "." + name + " has vault-pki= and "
                        + "reload-interval=: a certificate from Vault renews itself");
            }
            return bundle;
        }
        if (bundle == null || bundle.getCertificate() == null || bundle.getKey() == null) {
            throw new IllegalStateException("there is no " + PREFIX + "." + name
                    + " with certificate= and key=, or vault-pki=");
        }
        return bundle;
    }

    private static javax.net.ssl.KeyManagerFactory keys(String name,
            BundleProperties properties) {
        if (properties.getVaultPki() != null) {
            return SeclumeKeys.vaultPkiKeyManagerFactory(vaultPkiSpec(name, properties));
        }
        return properties.reloads()
                ? SeclumeKeys.keyManagerFactory(Path.of(properties.getCertificate()),
                        properties.getKey(), properties.getReloadInterval())
                : SeclumeKeys.keyManagerFactory(Path.of(properties.getCertificate()),
                        properties.getKey());
    }

    @Bean
    public SslBundleRegistrar seclumeSslBundles(Environment environment) {
        String ours = "seclume.server.ssl.client-auth";
        if (asksForClientCertificates(environment.getProperty(ours))
                && environment.getProperty("seclume.server.ssl.bundle") == null) {
            throw new IllegalStateException(ours + " asks clients for a certificate on the "
                    + "connector of seclume.server.ssl.bundle, and there is none: nobody would be "
                    + "asked. Beside Boot's server.ssl.bundle set server.ssl.client-auth");
        }
        return registry -> bundles(environment).forEach((name, properties) -> {
            bundle(environment, name);                     // the parts fit together
            if (properties.getSpiffe() != null) {
                SeclumeKeys.Spiffe spiffe = SeclumeKeys.spiffe(named(name,
                        properties.getSpiffe()));
                registry.registerBundle(name, SslBundle.of(SslStoreBundle.NONE, null, null,
                        SslBundle.DEFAULT_PROTOCOL, SslManagerBundle.of(spiffe.keys(),
                                spiffe.trust())));
                return;
            }
            // The actuator on a port of its own has its own TLS, and its own clients.
            for (String server : new String[] {"server.ssl", "management.server.ssl"}) {
                if (name.equals(environment.getProperty(server + ".bundle"))
                        && asksForClientCertificates(environment.getProperty(
                                server + ".client-auth"))
                        && properties.getTrustCertificates() == null) {
                    throw noClientTrust(name, server + ".client-auth");
                }
            }
            registry.registerBundle(name, SslBundle.of(SslStoreBundle.NONE, null, null,
                    SslBundle.DEFAULT_PROTOCOL, SslManagerBundle.of(keys(name, properties),
                            trust(name, properties))));
        });
    }

    /** Whether Boot's {@code server.ssl.client-auth} asks clients for a certificate. */
    private static boolean asksForClientCertificates(String clientAuth) {
        return clientAuth != null && !clientAuth.isBlank()
                && !clientAuth.strip().equalsIgnoreCase("none");
    }

    private static IllegalStateException noClientTrust(String bundle, String setting) {
        return new IllegalStateException(setting + " asks clients for a certificate, and "
                + PREFIX + "." + bundle + " names no trust for them. Set " + PREFIX + "." + bundle
                + ".trust-certificates to a PEM file of the CAs that issue the clients' "
                + "certificates: the JVM's trust store would let in a certificate from any "
                + "public CA, so it is not taken for client authentication.");
    }

    /**
     * The bundle's trust: the CAs of {@code trust-certificates}, or the JVM's
     * when it names none.
     */
    static TrustManagerFactory trust(String name, BundleProperties properties) {
        if (properties.getTrustCertificates() == null) {
            return jvmTrust();
        }
        Path file = Path.of(properties.getTrustCertificates());
        try (java.io.InputStream in = java.nio.file.Files.newInputStream(file)) {
            java.util.Collection<? extends java.security.cert.Certificate> certificates =
                    java.security.cert.CertificateFactory.getInstance("X.509")
                            .generateCertificates(in);
            if (certificates.isEmpty()) {
                throw new IllegalStateException(PREFIX + "." + name + ".trust-certificates: "
                        + file + " holds no certificate");
            }
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            int i = 0;
            for (java.security.cert.Certificate certificate : certificates) {
                store.setCertificateEntry("ca-" + i++, certificate);
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
            factory.init(store);
            return factory;
        } catch (java.io.IOException | GeneralSecurityException e) {
            throw new IllegalStateException(PREFIX + "." + name + ".trust-certificates: "
                    + file + " could not be read as PEM certificates - " + e.getMessage(), e);
        }
    }

    private static final java.util.regex.Pattern NAME =
            java.util.regex.Pattern.compile("(?:^|&)name=([^&]*)");

    /** The bundle's settings, named after the bundle unless they name themselves. */
    static String vaultPkiSpec(String bundle, BundleProperties properties) {
        return named(bundle, properties.getVaultPki());
    }

    private static String named(String bundle, String spec) {
        return NAME.matcher(spec).find() ? spec
                : spec + (spec.isEmpty() ? "" : "&") + "name=" + java.net.URLEncoder.encode(
                        bundle, java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * What {@code SeclumeKeys.managedCertificates()} calls each bundle that
     * keeps its certificate current: the bundle - or its own name - for
     * Vault's PKI, the chain file for one reloaded from disk.
     */
    static Map<String, String> managedNames(Environment environment) {
        Map<String, String> names = new java.util.TreeMap<>();
        bundles(environment).forEach((bundle, properties) -> {
            String spec = properties.getVaultPki() != null ? properties.getVaultPki()
                    : properties.getSpiffe();
            if (spec != null) {
                java.util.regex.Matcher named = NAME.matcher(named(bundle, spec));
                named.find();
                names.put(bundle, java.net.URLDecoder.decode(named.group(1),
                        java.nio.charset.StandardCharsets.UTF_8));
            } else if (properties.reloads() && properties.getCertificate() != null) {
                names.put(bundle, Path.of(properties.getCertificate()).toString());
            }
        });
        return names;
    }

    /** {@code seclume.certificate.*} meters for those bundles, where Micrometer is. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    static class CertificateMetrics {

        @Bean
        SeclumeCertificateMetrics seclumeCertificateMetrics(Environment environment) {
            return new SeclumeCertificateMetrics(managedNames(environment));
        }
    }

    /**
     * The same two numbers as OpenTelemetry gauges, with
     * {@code seclume.metrics.opentelemetry=true}, seclume-opentelemetry on the
     * class path and an {@code OpenTelemetry} bean - looked up when the bean is
     * made, so that the order of the auto-configurations does not matter.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"io.opentelemetry.api.OpenTelemetry",
        "space.seclume.opentelemetry.SeclumeCertificateInstruments"})
    @ConditionalOnProperty(name = "seclume.metrics.opentelemetry", havingValue = "true")
    static class CertificateOpenTelemetry {

        @Bean(destroyMethod = "close")
        SeclumeCertificateOpenTelemetry seclumeCertificateOpenTelemetry(
                org.springframework.beans.factory.ObjectProvider<
                        io.opentelemetry.api.OpenTelemetry> openTelemetry,
                Environment environment) {
            io.opentelemetry.api.OpenTelemetry chosen = openTelemetry.getIfAvailable();
            return new SeclumeCertificateOpenTelemetry(chosen != null ? chosen
                    : io.opentelemetry.api.OpenTelemetry.noop(), managedNames(environment));
        }
    }

    private static TrustManagerFactory jvmTrust() {
        try {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);
            return factory;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the JVM's trust could not be read", e);
        }
    }

    /**
     * Tomcat's connector, when {@code seclume.server.ssl.bundle} names a bundle -
     * one of files, or one that keeps its certificate current itself
     * ({@code vault-pki=}, {@code spiffe=}), whose key manager the connector
     * then shares with the bundle: one key, one certificate, renewed for both.
     * {@code seclume.server.ssl.client-auth} ({@code none}, {@code want},
     * {@code need}) asks clients for a certificate - checked by the trust
     * domain's bundle for a SPIFFE bundle, by the CAs of the bundle's
     * {@code trust-certificates} otherwise; without them the start stops, as
     * the JVM's trust store would let in any public CA's certificate.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"org.apache.catalina.connector.Connector",
            "org.springframework.boot.tomcat.TomcatConnectorCustomizer"})
    @ConditionalOnProperty("seclume.server.ssl.bundle")
    static class TomcatHttps {

        @Bean
        TomcatConnectorCustomizer seclumeTomcatHttps(Environment environment,
                org.springframework.beans.factory.ObjectProvider<
                        org.springframework.boot.ssl.SslBundles> bundles) {
            String name = environment.getRequiredProperty("seclume.server.ssl.bundle");
            BundleProperties bundle = bundle(environment, name);
            SeclumeTomcat.ClientAuth clientAuth = clientAuth(environment);
            // Clients' certificates are checked by the bundle's own trust, never the JVM's.
            javax.net.ssl.X509TrustManager clientTrust = null;
            if (clientAuth != SeclumeTomcat.ClientAuth.NONE && bundle.getSpiffe() == null) {
                if (bundle.getTrustCertificates() == null) {
                    throw noClientTrust(name, "seclume.server.ssl.client-auth");
                }
                clientTrust = (javax.net.ssl.X509TrustManager) trust(name, bundle)
                        .getTrustManagers()[0];
            }
            if (bundle.getVaultPki() != null || bundle.getSpiffe() != null) {
                SslManagerBundle managers = bundles.getObject().getBundle(name).getManagers();
                javax.net.ssl.X509ExtendedKeyManager keys =
                        (javax.net.ssl.X509ExtendedKeyManager) managers.getKeyManagers()[0];
                javax.net.ssl.X509TrustManager trust = bundle.getSpiffe() != null
                        ? (javax.net.ssl.X509TrustManager) managers.getTrustManagers()[0]
                        : clientTrust;
                return connector -> SeclumeTomcat.enableHttps(connector, keys, trust,
                        clientAuth);
            }
            if (clientAuth != SeclumeTomcat.ClientAuth.NONE) {
                javax.net.ssl.X509TrustManager trust = clientTrust;
                return connector -> SeclumeTomcat.enableHttps(connector, bundle.reloads()
                        ? SeclumeKeys.keyManager(Path.of(bundle.getCertificate()),
                                bundle.getKey(), bundle.getReloadInterval())
                        : SeclumeKeys.keyManager(Path.of(bundle.getCertificate()),
                                bundle.getKey()), trust, clientAuth);
            }
            return connector -> {
                if (bundle.reloads()) {
                    SeclumeTomcat.enableHttps(connector, Path.of(bundle.getCertificate()),
                            bundle.getKey(), bundle.getReloadInterval());
                } else {
                    SeclumeTomcat.enableHttps(connector, Path.of(bundle.getCertificate()),
                            bundle.getKey());
                }
            };
        }

        private static SeclumeTomcat.ClientAuth clientAuth(Environment environment) {
            String value = environment.getProperty("seclume.server.ssl.client-auth", "none");
            try {
                return SeclumeTomcat.ClientAuth.valueOf(value.trim()
                        .toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("seclume.server.ssl.client-auth is none, want "
                        + "or need, not " + value, e);
            }
        }
    }
}
