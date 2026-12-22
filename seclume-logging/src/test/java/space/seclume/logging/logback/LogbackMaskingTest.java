package space.seclume.logging.logback;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.joran.JoranConfigurator;
import ch.qos.logback.classic.util.LogbackMDCAdapter;

/**
 * seclume.logging.redact=true without seclume's converters in Logback's
 * configuration masked nothing, and nothing said so. A converter or encoder
 * of seclume's marks its context when it starts; the starter asks for the mark.
 * One converter in the context says nothing about the other appenders, so
 * each appender is checked as well.
 */
class LogbackMaskingTest {

    private static final String RULES =
            "<include resource=\"space/seclume/logging/logback/redact-rules.xml\"/>";

    private static LoggerContext configured(String appenders, String refs) throws Exception {
        String xml = "<configuration>" + RULES + appenders + "<root level=\"INFO\">" + refs
                + "</root></configuration>";
        LoggerContext context = new LoggerContext();
        context.setMDCAdapter(new LogbackMDCAdapter());
        JoranConfigurator configurator = new JoranConfigurator();
        configurator.setContext(context);
        configurator.doConfigure(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return context;
    }

    private static String console(String name, String encoder) {
        return "<appender name=\"" + name + "\" class=\"ch.qos.logback.core.ConsoleAppender\">" + encoder
                + "</appender>";
    }

    private static String pattern(String pattern) {
        return "<encoder><pattern>" + pattern + "</pattern></encoder>";
    }

    @Test
    void aContextWithoutSeclumesConvertersIsNotMarked() {
        LoggerContext plain = new LoggerContext();
        assertFalse(LogbackMasking.marked(plain));
    }

    @Test
    void theEncoderMarksItsContext() {
        LoggerContext context = new LoggerContext();
        RedactingEncoder encoder = new RedactingEncoder();
        encoder.setContext(context);
        encoder.setPattern("%msg%n");
        encoder.start();
        assertTrue(encoder.isStarted());
        assertTrue(LogbackMasking.marked(context));
    }

    @Test
    void theMessageConverterMarksItsContext() {
        LoggerContext context = new LoggerContext();
        RedactingMessageConverter converter = new RedactingMessageConverter();
        converter.setContext(context);
        converter.start();
        assertTrue(LogbackMasking.marked(context));
    }

    @Test
    void aPatternWithoutStackTraceWordIsReported() throws Exception {
        LoggerContext context = configured(console("A", pattern("A| %d %-5level %logger - %msg%n")),
                "<appender-ref ref=\"A\"/>");
        try {
            assertTrue(LogbackMasking.marked(context), "the message converter started");
            List<String> unmasked = LogbackMasking.unmasked(context);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("appender A") && unmasked.get(0).contains("no stack trace word"),
                    unmasked.toString());
        } finally {
            context.stop();
        }
    }

    @Test
    void aJsonAppenderBesideAPatternAppenderIsReported() throws Exception {
        LoggerContext context = configured(console("A", pattern("%d %msg%n%ex"))
                + console("J", "<encoder class=\"ch.qos.logback.classic.encoder.JsonEncoder\"/>"),
                "<appender-ref ref=\"A\"/><appender-ref ref=\"J\"/>");
        try {
            List<String> unmasked = LogbackMasking.unmasked(context);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("appender J") && unmasked.get(0).contains("JsonEncoder"),
                    unmasked.toString());
        } finally {
            context.stop();
        }
    }

    @Test
    void maskingAppendersAreNotReported() throws Exception {
        LoggerContext context = configured(console("A", pattern("%d %replace(%msg){'x','y'}%n%wEx"))
                + console("J", "<encoder class=\"space.seclume.logging.logback.RedactingEncoder\">"
                        + "<encoder class=\"ch.qos.logback.classic.encoder.JsonEncoder\"/></encoder>")
                + "<appender name=\"ASYNC\" class=\"ch.qos.logback.classic.AsyncAppender\">"
                + "<appender-ref ref=\"A\"/></appender>",
                "<appender-ref ref=\"ASYNC\"/><appender-ref ref=\"J\"/>");
        try {
            assertEquals(List.of(), LogbackMasking.unmasked(context));
        } finally {
            context.stop();
        }
    }

    @Test
    void anAppenderWithoutAnOutputOrAnEncoderIsReported() throws Exception {
        LoggerContext context = configured(console("A", pattern("%d %msg%n%ex"))
                + "<appender name=\"L\" class=\"ch.qos.logback.core.read.ListAppender\"/>"
                + "<appender name=\"E\" class=\"ch.qos.logback.core.ConsoleAppender\">"
                + "<encoder class=\"ch.qos.logback.core.encoder.EchoEncoder\"/></appender>",
                "<appender-ref ref=\"A\"/><appender-ref ref=\"L\"/><appender-ref ref=\"E\"/>");
        try {
            ch.qos.logback.classic.Logger root = context.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
            ch.qos.logback.core.ConsoleAppender<ch.qos.logback.classic.spi.ILoggingEvent> bare =
                    new ch.qos.logback.core.ConsoleAppender<>();
            bare.setName("N");
            bare.setContext(context);
            root.addAppender(bare);
            // The same appender on two loggers is checked once.
            context.getLogger("seclume.test.twice").addAppender(root.getAppender("L"));
            List<String> unmasked = LogbackMasking.unmasked(context);
            assertEquals(3, unmasked.size(), unmasked.toString());
            String all = String.join("\n", unmasked);
            assertTrue(all.contains("appender L") && all.contains("ListAppender"), all);
            assertTrue(all.contains("appender E") && all.contains("EchoEncoder is not masked"), all);
            assertTrue(all.contains("appender N: its encoder is missing"), all);
        } finally {
            context.stop();
        }
    }

    @Test
    void aPatternThatCannotBeReadIsReported() {
        LoggerContext context = new LoggerContext();
        ch.qos.logback.classic.PatternLayout layout = new ch.qos.logback.classic.PatternLayout();
        layout.setContext(context);
        layout.setPattern("%d %msg%n%ex %(");
        String problem = LogbackMasking.patternProblem(layout, context);
        assertTrue(problem != null && problem.contains("could not be read"), String.valueOf(problem));
    }

    @Test
    void aMessageWithoutSeclumesRuleIsReported() throws Exception {
        String xml = "<configuration>" + console("P", pattern("%msg%n%ex"))
                + "<root level=\"INFO\"><appender-ref ref=\"P\"/></root></configuration>";
        LoggerContext context = new LoggerContext();
        context.setMDCAdapter(new LogbackMDCAdapter());
        JoranConfigurator configurator = new JoranConfigurator();
        configurator.setContext(context);
        configurator.doConfigure(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        try {
            List<String> unmasked = LogbackMasking.unmasked(context);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("message"), unmasked.toString());
        } finally {
            context.stop();
        }
    }
}
