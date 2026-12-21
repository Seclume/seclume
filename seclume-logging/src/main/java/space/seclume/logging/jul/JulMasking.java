package space.seclume.logging.jul;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Logger;

/**
 * Which handlers of a {@code java.util.logging} logger - the root logger,
 * where its lines are written - do not mask: a handler masks when its
 * formatter is a {@link RedactingFormatter}. A handler that hands each record
 * to another logging system (SLF4J's or Log4j's bridge) is left to that one.
 * A formatter the LogManager could not make - {@code seclume-logging} not
 * visible to the system class loader - leaves the handler its default
 * formatter, and the handler is reported.
 */
public final class JulMasking {

    private static final Set<String> BRIDGES = Set.of("org.slf4j.bridge.SLF4JBridgeHandler",
            "org.apache.logging.log4j.jul.Log4jBridgeHandler");

    private JulMasking() {
    }

    /** The handlers of {@code logger} that write unmasked, each with the reason. */
    public static List<String> unmasked(Logger logger) {
        List<String> found = new ArrayList<>();
        for (Handler handler : logger.getHandlers()) {
            if (BRIDGES.contains(handler.getClass().getName())
                    || handler.getFormatter() instanceof RedactingFormatter) {
                continue;
            }
            found.add("java.util.logging handler " + handler.getClass().getName() + ": its formatter "
                    + (handler.getFormatter() == null ? "is missing"
                    : handler.getFormatter().getClass().getName() + " is not a RedactingFormatter")
                    + " - set " + handler.getClass().getName()
                    + ".formatter=space.seclume.logging.jul.RedactingFormatter");
        }
        return found;
    }
}
