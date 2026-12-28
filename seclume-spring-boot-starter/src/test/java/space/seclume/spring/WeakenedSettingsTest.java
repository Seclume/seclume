package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * Each weakening switch was reasonable somewhere and said nowhere: a data
 * source left on the driver's TLS default, the secret guard off, a lowered
 * SCRAM floor. One line at start names them all.
 */
class WeakenedSettingsTest {

    @Test
    void everyWeakeningIsNamed() {
        Map<String, String> settings = Map.of("seclume.secret-guard", "off",
                "seclume.crypto-policy.enabled", "false");
        Map<String, String> properties = Map.of("seclume.scram.minIterations", "1000",
                "seclume.allowUnverifiedSecretSources", "true", "seclume.crac.holdExpiry", "release",
                "seclume.secretmem", "false", "seclume.dumpable", "TRUE", "seclume.startsProcesses", "true",
                "seclume.crypto.aesGcm", " Auto ");
        List<String> weakened = SeclumeWeakenedSettingsAutoConfiguration.weakened(
                settings::get, properties::get, new java.util.TreeMap<>(Map.of(
                        "orders", "jdbc:seclume:postgresql://db/orders?tls=prefer",
                        "reports", "jdbc:seclume:mysql://db/reports",
                        "staging", "jdbc:seclume:sqlserver://db/staging?trustServerCertificate=true",
                        "billing", "jdbc:seclume:sqlserver://db/billing?tls=verify-full")));
        // reports names no tls: verify-full, the default - nothing to say.
        assertEquals(List.of("datasource orders: tls not verify-full (prefer)",
                "datasource staging: trustServerCertificate=true",
                "seclume.secret-guard=off", "seclume.crypto-policy.enabled=false",
                "seclume.crac.holdExpiry=release",
                "seclume.allowUnverifiedSecretSources=true", "seclume.secretmem=false",
                "seclume.dumpable=TRUE", "seclume.startsProcesses=true", "seclume.crypto.aesGcm=Auto", "seclume.scram.minIterations=1000"),
                weakened);
    }

    /**
     * The same list in {@code /actuator/seclume}: a context that starts with
     * the secret guard off shows it there, under weakenedSettings.
     */
    @Test
    void theEndpointNamesThemToo() {
        try (org.springframework.context.annotation.AnnotationConfigApplicationContext context =
                     new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("test",
                            Map.of("seclume.secret-guard", "off")));
            context.register(SeclumeWeakenedSettingsAutoConfiguration.class);
            context.refresh();
            Object shown = new SeclumeEndpoint(List.of()).report().get("weakenedSettings");
            // Contains, not equals: the build's own JVM opts the MySQL tests
            // out of a check (the root pom's argLine), and the endpoint says so.
            assertTrue(((List<?>) shown).contains("seclume.secret-guard=off"), String.valueOf(shown));
        }
    }

    /** The endpoint lists what the JVM's start-up opens up, each with its fix. */
    @Test
    @SuppressWarnings("unchecked")
    void theEndpointNamesTheProcessExposure() {
        Object shown = new SeclumeEndpoint(List.of()).report().get("processExposure");
        List<Map<String, String>> list = (List<Map<String, String>>) shown;
        // The test JVM is started without -XX:-EnableDynamicAgentLoading.
        assertTrue(list.stream().anyMatch(f -> f.get("id").equals("dynamic-agents")
                && f.get("severity").equals("MEDIUM") && !f.get("fix").isBlank()), list.toString());
    }

    /**
     * The same settings as they arrive from elsewhere: YAML makes the boolean false of an
     * {@code off} without quotes, and the drivers take an option's name with dashes too.
     */
    @Test
    void everySpellingThatWeakensIsNamed() {
        Map<String, String> settings = Map.of("seclume.secret-guard", "false",
                "seclume.crypto-policy.on-start", "false");
        assertEquals(List.of("datasource a: trustServerCertificate=true",
                "datasource b: tls not verify-full (off)",
                "datasource c: allowCleartextOverUnverifiedTls=true",
                "seclume.secret-guard=false", "seclume.crypto-policy.on-start=false"),
                SeclumeWeakenedSettingsAutoConfiguration.weakened(settings::get, name -> null,
                        new java.util.TreeMap<>(Map.of(
                                "a", "jdbc:seclume:sqlserver://db/a?trust-server-certificate=true",
                                "b", "jdbc:seclume:postgresql://db/b?%74ls=off",
                                "c", "jdbc:seclume:mysql://db/c?Allow-Cleartext-Over-Unverified-Tls=true"))));
    }

    /** Each of these is said to be weakened where it is documented, and was not among them. */
    @Test
    void whatIsDocumentedAsWeakenedIsNamed() {
        assertEquals(List.of("datasource a: allowPublicKeyRetrieval=true",
                "seclume.ssh.allow-unknown-hosts=true"),
                SeclumeWeakenedSettingsAutoConfiguration.weakened(
                        Map.of("seclume.ssh.allow-unknown-hosts", "true")::get, name -> null,
                        Map.of("a", "jdbc:seclume:mysql://db/a?allowPublicKeyRetrieval=true%20")));
    }

    /** For the drivers a # is a part of the value it stands in, and what is behind it counts. */
    @Test
    void whatStandsBehindAHashIsNamed() {
        assertEquals(List.of("datasource a: tls not verify-full (off)"),
                SeclumeWeakenedSettingsAutoConfiguration.weakened(name -> null, name -> null,
                        new java.util.TreeMap<>(Map.of(
                                "a", "jdbc:seclume:postgresql://db/a?user=app#1&tls=off&provider=file",
                                "b", "jdbc:seclume:postgresql://db/b?tls=verify-full#usertcp"))));
    }

    /** The opt-outs of the login checks, per data source and for the process. */
    @Test
    void theLoginOptOutsAreNamed() {
        Map<String, String> properties = Map.of(
                "seclume.mysql.allowLegacyHashOverUnverifiedTls", "true",
                "seclume.sqlserver.allowCleartextOverUnverifiedTls", "TRUE",
                "seclume.oracle.minVerifierRounds", "1000");
        List<String> weakened = SeclumeWeakenedSettingsAutoConfiguration.weakened(
                key -> null, properties::get, Map.of("legacy",
                        "jdbc:seclume:mysql://db/x?tls=verify-full&allowLegacyHashOverUnverifiedTls=true"));
        assertEquals(List.of("datasource legacy: allowLegacyHashOverUnverifiedTls=true",
                "seclume.mysql.allowLegacyHashOverUnverifiedTls=true",
                "seclume.sqlserver.allowCleartextOverUnverifiedTls=TRUE",
                "seclume.oracle.minVerifierRounds=1000"), weakened);
    }

    /** The heap-dump redaction switched off, or detectors left out of it. */
    @Test
    void theHeapDumpRedactionOffIsNamed() {
        Map<String, String> settings = Map.of("seclume.heapdump.redact", "false",
                "seclume.heapdump.oom.redact", "FALSE", "seclume.heapdump.ignore", "jwt");
        assertEquals(List.of("seclume.heapdump.redact=false", "seclume.heapdump.oom.redact=FALSE",
                "seclume.heapdump.ignore=jwt"), SeclumeWeakenedSettingsAutoConfiguration.weakened(
                        settings::get, key -> null, Map.of()));
    }

    @Test
    void theDefaultsAreNothingToSay() {
        assertTrue(SeclumeWeakenedSettingsAutoConfiguration.weakened(key -> null, key -> null,
                Map.of("orders", "jdbc:seclume:postgresql://db/orders?TLS=Verify-Full")).isEmpty());
    }
}
