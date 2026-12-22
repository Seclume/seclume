package space.seclume.logging;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.core.read.ListAppender;

import space.seclume.logging.logback.LogbackMasking;

/**
 * The check at start asks the logging system SLF4J writes through - here
 * Logback - about every one of its outputs.
 */
class LogOutputsTest {

    @Test
    void theOutputsOfTheLoggingSystemSlf4jWritesThroughAreChecked() {
        LoggerContext context = (LoggerContext) org.slf4j.LoggerFactory.getILoggerFactory();
        assertEquals(LogbackMasking.unmasked(context), LogOutputs.unmasked());

        ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> kept = new ListAppender<>();
        kept.setName("kept-for-the-test");
        kept.setContext(context);
        ch.qos.logback.classic.Logger logger = context.getLogger("seclume.test.outputs");
        logger.addAppender(kept);
        try {
            List<String> unmasked = LogOutputs.unmasked();
            assertTrue(unmasked.stream().anyMatch(line -> line.contains("kept-for-the-test")),
                    unmasked.toString());
        } finally {
            logger.detachAppender(kept);
        }
    }
}
