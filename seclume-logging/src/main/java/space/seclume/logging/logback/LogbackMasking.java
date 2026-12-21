package space.seclume.logging.logback;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.PatternLayout;
import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.pattern.ThrowableHandlingConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import ch.qos.logback.core.Context;
import ch.qos.logback.core.OutputStreamAppender;
import ch.qos.logback.core.encoder.Encoder;
import ch.qos.logback.core.encoder.LayoutWrappingEncoder;
import ch.qos.logback.core.pattern.CompositeConverter;
import ch.qos.logback.core.pattern.Converter;
import ch.qos.logback.core.pattern.parser.Parser;
import ch.qos.logback.core.spi.AppenderAttachable;

/**
 * Whether Logback masks anything at all. {@code seclume.logging.redact=true}
 * installs the masker; the lines are masked only where a converter or encoder
 * of seclume's is in Logback's configuration - {@code redact-rules.xml} in a
 * {@code logback-spring.xml}, or a {@code RedactingEncoder}. Without either,
 * the switch looked like protection and did nothing, and nothing said so.
 */
public final class LogbackMasking {

    private static final String IN_USE = LogbackMasking.class.getName() + ".inUse";

    private LogbackMasking() {
    }

    /** Called by seclume's converters and encoder when they start in {@code context}. */
    static void inUse(Context context) {
        if (context != null) {
            context.putObject(IN_USE, Boolean.TRUE);
        }
    }

    /** Whether a converter or encoder of seclume's started in {@code context}. */
    static boolean marked(Context context) {
        return context.getObject(IN_USE) != null;
    }

    /**
     * Whether a converter or encoder of seclume's started in the Logback
     * context SLF4J logs through; {@code null} when SLF4J does not log through
     * Logback.
     */
    public static Boolean active() {
        Object factory = org.slf4j.LoggerFactory.getILoggerFactory();
        if (!(factory instanceof Context context)) {
            return null;
        }
        return context.getObject(IN_USE) != null;
    }

    /**
     * The appenders of {@code context} that write a message or a stack trace
     * unmasked, each with the reason; empty when every one masks. One
     * converter of seclume's in the context says nothing about the others: a
     * pattern without a stack trace word gets one appended by Logback, which
     * no conversion rule reaches, and a structured encoder or an appender of
     * another kind uses no rule at all.
     *
     * <p>An appender masks when it is an {@code OutputStreamAppender} (console,
     * file) whose encoder is a {@link RedactingEncoder}, or a pattern whose
     * message and stack trace words are all seclume's converters; an
     * {@code AsyncAppender} when every appender it feeds does. The MDC and
     * key-value pairs are not looked at - only a {@code RedactingEncoder} masks them.
     */
    public static List<String> unmasked(LoggerContext context) {
        List<String> found = new ArrayList<>();
        Set<Appender<ILoggingEvent>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Logger logger : context.getLoggerList()) {
            for (Iterator<Appender<ILoggingEvent>> it = logger.iteratorForAppenders(); it.hasNext(); ) {
                check(it.next(), context, found, seen);
            }
        }
        return found;
    }

    private static void check(Appender<ILoggingEvent> appender, LoggerContext context, List<String> found,
            Set<Appender<ILoggingEvent>> seen) {
        if (!seen.add(appender)) {
            return;
        }
        String name = "Logback appender " + appender.getName();
        if (appender instanceof AppenderAttachable<?>) {
            @SuppressWarnings("unchecked")
            AppenderAttachable<ILoggingEvent> feeds = (AppenderAttachable<ILoggingEvent>) appender;
            for (Iterator<Appender<ILoggingEvent>> it = feeds.iteratorForAppenders(); it.hasNext(); ) {
                check(it.next(), context, found, seen);
            }
            return;
        }
        if (!(appender instanceof OutputStreamAppender<ILoggingEvent> stream)) {
            found.add(name + " (" + appender.getClass().getName() + ") is not one whose output seclume "
                    + "can mask - use a console or file appender with a RedactingEncoder");
            return;
        }
        Encoder<ILoggingEvent> encoder = stream.getEncoder();
        if (encoder instanceof RedactingEncoder) {
            return;
        }
        if (encoder instanceof LayoutWrappingEncoder<ILoggingEvent> wrapping
                && wrapping.getLayout() instanceof PatternLayout layout) {
            String problem = patternProblem(layout, context);
            if (problem != null) {
                found.add(name + ": " + problem);
            }
            return;
        }
        found.add(name + ": its encoder " + (encoder == null ? "is missing" : encoder.getClass().getName()
                + " is not masked") + " - wrap it in a space.seclume.logging.logback.RedactingEncoder");
    }

    /** What a pattern writes unmasked, read as its layout compiled it - or null. */
    static String patternProblem(PatternLayout layout, Context context) {
        String pattern = layout.getPattern();
        Converter<ILoggingEvent> head;
        try {
            Parser<ILoggingEvent> parser = new Parser<>(pattern);
            parser.setContext(context);
            head = parser.compile(parser.parse(), layout.getEffectiveConverterMap());
        } catch (Exception | LinkageError cannot) {
            return "its pattern " + pattern + " could not be read to check it";
        }
        boolean[] seen = new boolean[3];      // unmasked message, unmasked stack trace, a stack trace word
        walk(head, seen);
        if (seen[0]) {
            return "the message in " + pattern + " is not masked - include "
                    + "space/seclume/logging/logback/redact-rules.xml after Spring Boot's defaults.xml";
        }
        if (seen[1]) {
            return "the stack trace in " + pattern + " is not masked - a rule registered after "
                    + "redact-rules.xml replaced seclume's converter";
        }
        if (!seen[2]) {
            return pattern + " has no stack trace word, so Logback appends a stack trace of its own, "
                    + "unmasked - end the pattern with %ex (or %wEx, %xEx)";
        }
        return null;
    }

    private static void walk(Converter<ILoggingEvent> converter, boolean[] seen) {
        for (Converter<ILoggingEvent> c = converter; c != null; c = c.getNext()) {
            if (c instanceof MessageConverter && !(c instanceof RedactingMessageConverter)) {
                seen[0] = true;
            }
            if (c instanceof ThrowableHandlingConverter) {
                seen[2] = true;
                if (!c.getClass().getPackageName().equals(LogbackMasking.class.getPackageName())) {
                    seen[1] = true;
                }
            }
            if (c instanceof CompositeConverter<ILoggingEvent> composite) {
                walk(composite.getChildConverter(), seen);
            }
        }
    }
}
