package space.seclume.spring;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretProviders;

/**
 * The application's own secrets ({@link RedactionSecrets}) for every
 * redaction of its heap and its log: {@code /actuator/heapdump}, the
 * {@code OutOfMemoryError} dumps and the log masker. Each data source's, and
 * {@code seclume.heapdump.secrets.<label>.*} as a secret provider's settings.
 *
 * <p>No switch turns it off: turning one of the redactions off leaves the
 * others searching for every secret.
 */
@AutoConfiguration(before = {SeclumeHeapDumpAutoConfiguration.class,
    SeclumeOomDumpAutoConfiguration.class, SeclumeLogRedactionAutoConfiguration.class})
@ConditionalOnClass(name = "space.seclume.heapdump.OffHeapSecrets")
public class SeclumeRedactionSecretsAutoConfiguration {

    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean
    RedactionSecrets seclumeRedactionSecrets(Environment environment) {
        // Flat, as spring.mail.properties is bound: "api.provider" -> "file".
        Map<String, String> flat = Binder.get(environment)
                .bind("seclume.heapdump.secrets", Bindable.mapOf(String.class, String.class))
                .orElse(Map.of());
        Map<String, Map<String, String>> byLabel = new TreeMap<>();
        flat.forEach((key, value) -> {
            int dot = key.indexOf('.');
            if (dot <= 0) {
                throw new IllegalArgumentException("seclume.heapdump.secrets." + key
                        + ": a secret is seclume.heapdump.secrets.<label>.<provider setting>");
            }
            byLabel.computeIfAbsent(key.substring(0, dot), label -> new LinkedHashMap<>())
                    .put(key.substring(dot + 1), value);
        });
        Map<String, SecretProvider> providers = new LinkedHashMap<>();
        byLabel.forEach((label, settings) -> providers.put("seclume.heapdump.secrets."
                + label, SecretProviders.of(settings)));
        return new RedactionSecrets(providers);
    }
}
