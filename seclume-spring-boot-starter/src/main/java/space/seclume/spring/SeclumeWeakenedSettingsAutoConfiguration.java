package space.seclume.spring;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * One line at start that names every setting weakening what seclume does -
 * each of them reasonable on its own somewhere, none of them said anywhere:
 * a data source without a checked server certificate, the secret guard or the
 * crypto policy off, checkpoint secrets not held, an unverified secret
 * source, a lowered SCRAM floor, the debug switches.
 *
 * <pre>
 * seclume: weakened settings: datasource orders: tls not verify-full (prefer), seclume.secret-guard=off
 * </pre>
 */
@AutoConfiguration
public class SeclumeWeakenedSettingsAutoConfiguration {

    private static final System.Logger LOG =
            System.getLogger(SeclumeWeakenedSettingsAutoConfiguration.class.getName());

    /** What the last start found - for {@code /actuator/seclume}; null before any start. */
    private static volatile List<String> found;

    /**
     * The weakened settings the application started with, as the start-up
     * line named them; empty when none, null when this auto-configuration did
     * not run.
     */
    static List<String> found() {
        return found;
    }

    @Bean
    SmartInitializingSingleton seclumeWeakenedSettings(Environment environment,
            org.springframework.beans.factory.ObjectProvider<ConnectionDetailsUrl> details) {
        return () -> {
            Map<String, String> urls = new java.util.TreeMap<>(Binder.get(environment)
                    .bind("seclume.datasources", Bindable.mapOf(String.class, Object.class))
                    .map(SeclumeWeakenedSettingsAutoConfiguration::urls)
                    .orElse(Map.of()));
            // The pool made from connection details - a container's relaxes its TLS.
            details.ifAvailable(made -> urls.put("main (from "
                    + (made.container() ? "a container's" : "the application's")
                    + " connection details)", made.url()));
            // The detectors left out, however they are written - a list in YAML too.
            String ignored = String.join(",", Binder.get(environment)
                    .bind("seclume.heapdump.ignore", Bindable.listOf(String.class))
                    .orElse(List.of()));
            List<String> weakened = weakened(name -> name.equals("seclume.heapdump.ignore")
                    ? ignored : environment.getProperty(name), System::getProperty, urls);
            found = List.copyOf(weakened);
            if (!weakened.isEmpty()) {
                LOG.log(System.Logger.Level.WARNING,
                        "seclume: weakened settings: " + String.join(", ", weakened));
            }
            // What the JVM's own start-up opens up (ProcessExposure): another machine
            // reaching in is a warning; what is the JVM's default is said quietly.
            List<space.seclume.ProcessExposure.Finding> exposure =
                    space.seclume.ProcessExposure.check();
            for (space.seclume.ProcessExposure.Finding finding : exposure) {
                System.Logger.Level level = switch (finding.severity()) {
                    case HIGH -> System.Logger.Level.WARNING;
                    case MEDIUM -> System.Logger.Level.INFO;
                    case INFO -> System.Logger.Level.DEBUG;
                };
                LOG.log(level, "seclume: process exposure: " + finding);
            }
        };
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> urls(Map<String, Object> sources) {
        Map<String, String> urls = new java.util.TreeMap<>();
        for (Map.Entry<String, Object> source : sources.entrySet()) {
            if (source.getValue() instanceof Map<?, ?> settings
                    && ((Map<String, Object>) settings).get("url") instanceof String url) {
                urls.put(source.getKey(), url);
            }
        }
        return urls;
    }

    /**
     * What weakens the defaults, from the application's settings, the JVM's
     * system properties and the data sources' URLs - in a fixed order.
     */
    static List<String> weakened(Function<String, String> setting,
            Function<String, String> systemProperty, Map<String, String> urls) {
        List<String> found = new ArrayList<>();
        for (Map.Entry<String, String> source : urls.entrySet()) {
            // Not given is verify-full, the drivers' default; anything else
            // the URL says is weaker - every spelling of it.
            String tls = option(source.getValue(), "tls");
            boolean verified;
            try {
                verified = space.seclume.internal.jdbc.TlsMode.of(tls).verifies();
            } catch (java.sql.SQLException unknown) {
                verified = false;               // the driver refuses it; said here as well
            }
            if (!verified) {
                found.add("datasource " + source.getKey() + ": tls not verify-full (" + tls + ")");
            }
            if ("true".equalsIgnoreCase(option(source.getValue(), "trustServerCertificate"))) {
                found.add("datasource " + source.getKey() + ": trustServerCertificate=true");
            }
            for (String allow : new String[] {"allowLegacyHashOverUnverifiedTls",
                    "allowCleartextOverUnverifiedTls", "allowPublicKeyRetrieval"}) {
                if ("true".equalsIgnoreCase(option(source.getValue(), allow))) {
                    found.add("datasource " + source.getKey() + ": " + allow + "=true");
                }
            }
        }
        flag(found, setting, "seclume.heapdump.redact", "false");
        flag(found, setting, "seclume.heapdump.oom.redact", "false");
        String ignore = setting.apply("seclume.heapdump.ignore");
        if (ignore != null && !ignore.isBlank()) {
            found.add("seclume.heapdump.ignore=" + ignore.strip());
        }
        // YAML reads an off without quotes as the boolean, and it arrives here as "false".
        flag(found, setting, "seclume.secret-guard", "off");
        flag(found, setting, "seclume.secret-guard", "false");
        flag(found, setting, "seclume.crypto-policy.enabled", "false");
        flag(found, setting, "seclume.crypto-policy.on-start", "off");
        flag(found, setting, "seclume.crypto-policy.on-start", "false");
        flag(found, setting, "seclume.ssh.allow-unknown-hosts", "true");
        flag(found, systemProperty, "seclume.crac.holdSecrets", "false");
        flag(found, systemProperty, "seclume.crac.holdExpiry", "release");
        flag(found, systemProperty, "seclume.allowUnverifiedSecretSources", "true");
        flag(found, systemProperty, "seclume.secret.process.allowed", "true");
        flag(found, systemProperty, "seclume.shamir.allowUnprotected", "true");
        flag(found, systemProperty, "seclume.debug.unsafe", "true");
        flag(found, systemProperty, "seclume.secretmem", "false");
        flag(found, systemProperty, "seclume.dumpable", "true");
        flag(found, systemProperty, "seclume.startsProcesses", "true");
        flag(found, systemProperty, "seclume.crypto.aesGcm", "auto");
        flag(found, systemProperty, "seclume.crypto.aesGcm", "java");
        flag(found, systemProperty, "seclume.postgresql.allowLegacyHashOverUnverifiedTls", "true");
        flag(found, systemProperty, "seclume.mysql.allowLegacyHashOverUnverifiedTls", "true");
        flag(found, systemProperty, "seclume.mysql.allowCleartextOverUnverifiedTls", "true");
        flag(found, systemProperty, "seclume.sqlserver.allowCleartextOverUnverifiedTls", "true");
        String rounds = systemProperty.apply("seclume.oracle.minVerifierRounds");
        if (below(rounds, 4096)) {
            found.add("seclume.oracle.minVerifierRounds=" + rounds.strip());
        }
        String scram = systemProperty.apply("seclume.scram.minIterations");
        if (below(scram, 4096)) {
            found.add("seclume.scram.minIterations=" + scram.strip());
        }
        return found;
    }

    /** Whether {@code value} is a plain number of at most eight digits, below {@code limit}. */
    private static boolean below(String value, int limit) {
        if (value == null || !value.strip().matches("[0-9]{1,8}")) {
            return false;
        }
        try {
            return Integer.parseInt(value.strip()) < limit;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static void flag(List<String> found, Function<String, String> source, String name,
            String weak) {
        String value = source.apply(name);
        if (value != null && weak.equalsIgnoreCase(value.strip())) {
            found.add(name + "=" + value.strip());
        }
    }

    /** The URL's tls option, or null when it sets none. */
    static String tlsOf(String url) {
        return option(url, "tls");
    }

    /**
     * A query option of a URL, decoded and lower-cased; null when it is not there. Its name
     * is compared as the drivers compare it: {@code trust-server-certificate} is one of its
     * spellings, and a check switched off in that one was not named here.
     */
    static String option(String url, String name) {
        int question = url.indexOf('?');
        if (question < 0) {
            return null;
        }
        // Behind the last option alone: one before it is a part of that value for the drivers, and
        // a tls=off behind a user "app#1" was not named.
        int hash = url.indexOf('#', Math.max(question, url.lastIndexOf('&')));
        String query = hash < 0 ? url.substring(question + 1) : url.substring(question + 1, hash);
        for (String pair : query.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0 && normalized(name).equals(normalized(java.net.URLDecoder.decode(
                    pair.substring(0, equals), java.nio.charset.StandardCharsets.UTF_8)))) {
                return java.net.URLDecoder.decode(pair.substring(equals + 1),
                        java.nio.charset.StandardCharsets.UTF_8).strip().toLowerCase(java.util.Locale.ROOT);
            }
        }
        return null;
    }

    private static String normalized(String option) {
        return space.seclume.internal.JdbcUrl.normalize(option);
    }
}
