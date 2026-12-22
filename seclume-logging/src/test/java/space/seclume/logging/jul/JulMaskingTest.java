package space.seclume.logging.jul;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.List;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;

import org.junit.jupiter.api.Test;

/**
 * A java.util.logging handler without a RedactingFormatter - one never
 * configured, or one whose formatter the LogManager could not load and
 * silently replaced - writes unmasked; each handler is checked.
 */
class JulMaskingTest {

    @Test
    void aHandlerWithoutRedactingFormatterIsReported() {
        Logger logger = Logger.getLogger("seclume.test.julmasking");
        logger.setUseParentHandlers(false);
        StreamHandler plain = new StreamHandler(new ByteArrayOutputStream(), new SimpleFormatter());
        StreamHandler masked = RedactingFormatter.wrap(
                new StreamHandler(new ByteArrayOutputStream(), new SimpleFormatter()));
        logger.addHandler(plain);
        logger.addHandler(masked);
        try {
            List<String> unmasked = JulMasking.unmasked(logger);
            assertEquals(1, unmasked.size(), unmasked.toString());
            assertTrue(unmasked.get(0).contains("SimpleFormatter"), unmasked.toString());
            logger.removeHandler(plain);
            assertEquals(List.of(), JulMasking.unmasked(logger));

            java.util.logging.Handler without = new java.util.logging.Handler() {
                @Override public void publish(java.util.logging.LogRecord record) { }
                @Override public void flush() { }
                @Override public void close() { }
            };
            logger.addHandler(without);
            try {
                List<String> missing = JulMasking.unmasked(logger);
                assertEquals(1, missing.size(), missing.toString());
                assertTrue(missing.get(0).contains("is missing"), missing.toString());
            } finally {
                logger.removeHandler(without);
            }
        } finally {
            logger.removeHandler(plain);
            logger.removeHandler(masked);
        }
    }
}
