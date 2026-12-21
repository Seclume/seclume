package space.seclume.spring;

import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * A redaction switch: on unless it says {@code false}, and nothing but
 * {@code true} or {@code false} (in any case). {@code on}, {@code 1} or a typo
 * turned the redaction off without a word, and Spring Boot's own endpoint
 * served the raw heap; such a value stops the start instead.
 */
abstract class RedactSwitch implements Condition {

    private final String name;

    RedactSwitch(String name) {
        this.name = name;
    }

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        return on(name, context.getEnvironment().getProperty(name));
    }

    /** Whether {@code value} of the switch {@code name} leaves the redaction on. */
    static boolean on(String name, String value) {
        if (value == null || value.equalsIgnoreCase("true")) {
            return true;
        }
        if (value.equalsIgnoreCase("false")) {
            return false;
        }
        // The value is a switch's, not a secret.
        throw new IllegalStateException(name + " is true or false, not '" + value + "'. "
                + "Anything else would have left the heap dumps unredacted.");
    }

    /** {@code seclume.heapdump.redact}: {@code /actuator/heapdump}. */
    static final class Endpoint extends RedactSwitch {
        Endpoint() {
            super("seclume.heapdump.redact");
        }
    }

    /** {@code seclume.heapdump.oom.redact}: the dumps of an {@code OutOfMemoryError}. */
    static final class OnOutOfMemory extends RedactSwitch {
        OnOutOfMemory() {
            super("seclume.heapdump.oom.redact");
        }
    }
}
