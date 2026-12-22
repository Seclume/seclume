package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.springframework.boot.actuate.management.HeapDumpWebEndpoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.Resource;

import space.seclume.logging.SecretMasker;
import space.seclume.secret.SecretProvider;

/**
 * The application's own secrets - every data source's password and
 * {@code seclume.heapdump.secrets.*} - are looked for by
 * {@code /actuator/heapdump} and by the log masker whether or not the
 * {@code OutOfMemoryError} dumps are watched. Turning that watch off once
 * left both searching for known shapes only.
 */
@Isolated
@Timeout(300)
class RedactionSecretsWiringTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The secret the application leaked into a String, as applications do. */
    static String leaked;

    @TempDir
    Path directory;

    /** The starter's heap-dump and log configurations, as its imports list them. */
    private static AnnotationConfigApplicationContext context(Map<String, Object> properties)
            throws ClassNotFoundException {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        ClassLoader loader = RedactionSecretsWiringTest.class.getClassLoader();
        for (String name : ImportCandidates.load(AutoConfiguration.class, loader)) {
            if (name.startsWith("space.seclume.spring.") && (name.contains("HeapDump")
                    || name.contains("OomDump") || name.contains("LogRedaction")
                    || name.contains("RedactionSecrets"))) {
                context.register(Class.forName(name, false, loader));
            }
        }
        context.refresh();
        return context;
    }

    private static String hex(int bytes) {
        byte[] random = new byte[bytes];
        RANDOM.nextBytes(random);
        return java.util.HexFormat.of().formatHex(random);
    }

    private static SecretProvider fixed(String value) {
        return new SecretProvider() {
            @Override
            public int writeSecret(MemorySegment target) {
                byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
                MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
                return bytes.length;
            }

            @Override
            public int maxSecretLength() {
                return 64;
            }
        };
    }

    @Test
    void theServedDumpLosesTheNamedSecretWithTheOomWatchOff() throws Exception {
        String value = hex(20);
        Path secretFile = Files.writeString(directory.resolve("api-key"), value);
        Map<String, Object> properties = new HashMap<>();
        properties.put("seclume.heapdump.secrets.api.provider", "file");
        properties.put("seclume.heapdump.secrets.api.path", secretFile.toString());
        properties.put("seclume.heapdump.oom.redact", "false");
        leaked = new String(value.toCharArray());
        try (AnnotationConfigApplicationContext context = context(properties)) {
            HeapDumpWebEndpoint endpoint = context.getBean(HeapDumpWebEndpoint.class);
            assertTrue(endpoint instanceof SeclumeHeapDumpWebEndpoint, endpoint.toString());
            WebEndpointResponse<Resource> response = endpoint.heapDump(true);
            assertEquals(WebEndpointResponse.STATUS_OK, response.getStatus());
            Path served = directory.resolve("served.hprof");
            try (InputStream in = response.getBody().getInputStream()) {
                Files.copy(in, served);
            }
            assertFalse(contains(served, value.getBytes(StandardCharsets.US_ASCII)),
                    "the named secret is in the served dump");
            assertFalse(contains(served, value.getBytes(StandardCharsets.UTF_16BE)));
        }
        assertEquals(value, leaked);
    }

    @Test
    void theLogMaskerKeepsEverySecretWithTheOomWatchOff() throws Exception {
        String api = "api-" + hex(10);
        String database = "db-" + hex(10);
        Path secretFile = Files.writeString(directory.resolve("api-key"), api);
        SecretProvider dataSource = fixed(database);
        RedactionSecrets.register("seclume.datasources.main", dataSource);
        try {
            Map<String, Object> properties = new HashMap<>();
            properties.put("seclume.heapdump.secrets.api.provider", "file");
            properties.put("seclume.heapdump.secrets.api.path", secretFile.toString());
            properties.put("seclume.heapdump.oom.redact", "false");
            properties.put("seclume.logging.redact", "true");
            try (AnnotationConfigApplicationContext context = context(properties)) {
                assertTrue(context.isActive());
                String masked = SecretMasker.maskInstalled("key " + api + " password "
                        + database);
                assertFalse(masked.contains(api), masked);
                assertFalse(masked.contains(database), masked);
            }
        } finally {
            RedactionSecrets.unregister(dataSource);
        }
    }

    private static boolean contains(Path file, byte[] pattern) throws IOException {
        byte[] window = new byte[(8 << 20) + pattern.length];
        try (InputStream in = Files.newInputStream(file)) {
            int kept = 0;
            while (true) {
                int n = in.readNBytes(window, kept, window.length - kept);
                int length = kept + n;
                outer:
                for (int i = 0; i + pattern.length <= length; i++) {
                    for (int j = 0; j < pattern.length; j++) {
                        if (window[i + j] != pattern[j]) {
                            continue outer;
                        }
                    }
                    return true;
                }
                if (n == 0 || length < window.length) {
                    return false;
                }
                kept = pattern.length - 1;
                System.arraycopy(window, length - kept, window, 0, kept);
            }
        }
    }
}
