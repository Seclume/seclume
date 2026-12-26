package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;

import org.apache.logging.log4j.core.LoggerContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

import space.seclume.logging.SecretMasker;
import space.seclume.logging.jul.RedactingFormatter;
import space.seclume.logging.log4j2.Log4j2Masking;

/**
 * Under -Dseclume.strict=true, log masking that is switched on must work: the
 * start is refused where it masks nothing, as with
 * seclume.logging.redact.strict=true, and a redact.strict=false that says
 * otherwise contradicts strict. Log4j 2 and java.util.logging outputs are
 * checked as Logback's are.
 *
 * <p>Isolated: the java.util.logging root handlers and the installed masker are the JVM's.
 */
@Isolated
class StrictLogRedactionTest {

    @TempDir
    Path directory;

    private AnnotationConfigApplicationContext strictContext() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                "seclume.heapdump.oom.folder", directory.toString(),
                "seclume.logging.redact", "true",
                "seclume.logging.redact.strict", "true")));
        context.register(SeclumeRedactionSecretsAutoConfiguration.class, SeclumeOomDumpAutoConfiguration.class,
                SeclumeLogRedactionAutoConfiguration.class);
        context.refresh();
        return context;
    }

    /**
     * Here SLF4J has no binding, so what is written goes through
     * java.util.logging: a root handler without a RedactingFormatter masks
     * nothing, and strict started anyway.
     */
    @Test
    void underStrictAJavaUtilLoggingHandlerThatDoesNotMaskStopsTheStart() {
        Logger root = Logger.getLogger("");
        Handler[] before = root.getHandlers();
        for (Handler handler : before) {
            root.removeHandler(handler);
        }
        StreamHandler plain = new StreamHandler(new java.io.ByteArrayOutputStream(), new SimpleFormatter());
        try {
            root.addHandler(plain);
            Exception refused = assertThrows(Exception.class, () -> strictContext().close());
            Throwable cause = refused;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            assertTrue(cause.getMessage().contains("java.util.logging handler"), cause.getMessage());
            RedactingFormatter.wrap(plain);
            strictContext().close();
        } finally {
            root.removeHandler(plain);
            for (Handler handler : before) {
                root.addHandler(handler);
            }
            SecretMasker.install(null);
        }
    }

    /** A Log4j 2 layout without %redact is refused under strict. */
    @Test
    void underStrictALog4jLayoutThatDoesNotMaskIsRefused() throws Exception {
        Path xml = Files.writeString(directory.resolve("log4j2.xml"), """
                <Configuration status="warn">
                  <Appenders>
                    <File name="file" fileName="%s"><PatternLayout pattern="%%d %%p %%c - %%m%%n%%ex"/></File>
                  </Appenders>
                  <Loggers><Root level="info"><AppenderRef ref="file"/></Root></Loggers>
                </Configuration>
                """.formatted(directory.resolve("app.log")));
        LoggerContext log4j = new LoggerContext("strict-check", null, xml.toUri());
        log4j.start();
        try {
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> SeclumeLogRedactionAutoConfiguration.checkOutputs(Log4j2Masking.unmasked(log4j), true));
            assertTrue(refused.getMessage().contains("Log4j 2 appender file"), refused.getMessage());
            assertTrue(SeclumeLogRedactionAutoConfiguration.checkOutputs(Log4j2Masking.unmasked(log4j), false)
                    .contains("no %redact"));
        } finally {
            log4j.stop();
        }
    }

    @Test
    void underStrictMaskingThatDoesNotWorkStopsTheStart() {
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(null, true));
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(true, true));
    }

    @Test
    void strictAndALenientRedactionContradict() {
        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> SeclumeLogRedactionAutoConfiguration.redactStrict(false, true));
        assertTrue(refused.getMessage().contains("contradict"), refused.getMessage());
    }

    @Test
    void withoutStrictTheSettingIsAsItWas() {
        assertFalse(SeclumeLogRedactionAutoConfiguration.redactStrict(null, false));
        assertFalse(SeclumeLogRedactionAutoConfiguration.redactStrict(false, false));
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(true, false));
    }

    /** {@code on} and {@code yes} were a quiet {@code false}, and strict alone was nothing. */
    @Test
    void theSwitchIsTrueOrFalseAndStrictNeedsIt() {
        assertEquals(true, RedactSwitch.Logging.on("true", null));
        assertEquals(true, RedactSwitch.Logging.on("TRUE", "true"));
        assertEquals(false, RedactSwitch.Logging.on(null, null));
        assertEquals(false, RedactSwitch.Logging.on("false", "false"));
        for (String[] wrong : new String[][] {{"on", null}, {"yes", "true"}, {null, "true"},
            {"false", "TRUE"}}) {
            assertThrows(IllegalStateException.class,
                    () -> RedactSwitch.Logging.on(wrong[0], wrong[1]), String.join(",",
                            String.valueOf(wrong[0]), String.valueOf(wrong[1])));
        }
    }
}
