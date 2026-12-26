package space.seclume.logging.log4j2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A Log4j 2 configuration whose layouts do not mask - no %redact{...}, the
 * message or the stack trace outside it, another layout - had nothing that
 * said so; seclume.logging.redact.strict=true started with masking off.
 * Each appender's layout is checked.
 */
class Log4j2MaskingTest {

    @TempDir
    Path directory;

    private LoggerContext context(String name, String appenders) throws Exception {
        Path xml = directory.resolve(name + ".xml");
        Files.writeString(xml, """
                <Configuration status="warn">
                  <Appenders>%s</Appenders>
                  <Loggers><Root level="info"><AppenderRef ref="first"/></Root></Loggers>
                </Configuration>
                """.formatted(appenders));
        return Configurator.initialize(name, null, xml.toUri());
    }

    private String file(String name, String layout) {
        return "<File name=\"" + name + "\" fileName=\"" + directory.resolve(name + ".log") + "\">" + layout
                + "</File>";
    }

    @Test
    void aPatternWithoutRedactIsReported() throws Exception {
        LoggerContext context = context("plain", file("first", "<PatternLayout pattern=\"%d %p %c - %m%n%ex\"/>"));
        try {
            List<String> unmasked = Log4j2Masking.unmasked(context);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("appender first") && unmasked.get(0).contains("no %redact"),
                    unmasked.toString());
        } finally {
            Configurator.shutdown(context);
        }
    }

    @Test
    void anHtmlLayoutBesideAMaskingPatternIsReported() throws Exception {
        LoggerContext context = context("html",
                file("first", "<PatternLayout pattern=\"%d %redact{%m%n%throwable}\"/>")
                        + file("second", "<HtmlLayout/>"));
        try {
            List<String> unmasked = Log4j2Masking.unmasked(context);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("appender second") && unmasked.get(0).contains("HtmlLayout"),
                    unmasked.toString());
        } finally {
            Configurator.shutdown(context);
        }
    }

    @Test
    void anAppenderWithoutALayoutIsNotOneThatWrites() throws Exception {
        LoggerContext context = context("nolayout",
                file("first", "<PatternLayout pattern=\"%d %redact{%m%n%throwable}\"/>")
                        + "<Null name=\"nothing\"/>");
        try {
            assertEquals(List.of(), Log4j2Masking.unmasked(context));
        } finally {
            Configurator.shutdown(context);
        }
        assertEquals("it has no pattern to check", Log4j2Masking.patternProblem(null));
    }

    @Test
    void patternsAreReadForWhatStandsOutsideRedact() {
        assertNull(Log4j2Masking.patternProblem("%d %-5level %logger - %redact{%msg%n%throwable}"));
        assertNull(Log4j2Masking.patternProblem("%d %marker %redact{%m}%n%redact{%xEx{short}} 100%%"));
        assertNotNull(Log4j2Masking.patternProblem("%d %redact{%msg}%n"), "the layout appends the stack trace");
        assertNotNull(Log4j2Masking.patternProblem("%d %redact{%msg%n} %ex"));
        assertNotNull(Log4j2Masking.patternProblem("%highlight{%msg} %redact{%throwable}"));
        // Spring Boot's words, which end the pattern it sets when nobody sets one.
        for (String word : new String[] {"xwEx", "wEx", "xwThrowable", "wThrowable", "xwException",
            "wException"}) {
            assertNotNull(Log4j2Masking.patternProblem("%d %redact{%msg%n%throwable}%" + word), word);
            assertNull(Log4j2Masking.patternProblem("%d %redact{%msg%n%" + word + "}"), word);
        }
        assertNotNull(Log4j2Masking.patternProblem("%-30.30message %redact{%ex}"));
        assertNotNull(Log4j2Masking.patternProblem("%d %m%n"));
    }
}
