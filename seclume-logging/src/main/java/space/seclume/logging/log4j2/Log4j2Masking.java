package space.seclume.logging.log4j2;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.logging.log4j.core.Appender;
import org.apache.logging.log4j.core.Layout;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.layout.PatternLayout;

/**
 * Which of a Log4j 2 configuration's appenders write a message or a stack
 * trace unmasked: an appender masks when its layout is a
 * {@code PatternLayout} whose message and stack trace words all stand inside
 * {@code %redact{...}}, with a stack trace word among them - without one, the
 * layout appends the stack trace after the line, unmasked. Any other layout
 * (JSON, XML, a template layout) is reported. An appender without a layout
 * of its own - an async or routing one - is not: it hands each event to
 * others, which are checked.
 */
public final class Log4j2Masking {

    /** The stack trace words: Log4j's own, and with a w Spring Boot's, which end its pattern. */
    private static final String TRACE = "ex|exception|throwable|xEx|xException|xThrowable|rEx"
            + "|rException|rThrowable|wEx|wException|wThrowable|xwEx|xwException|xwThrowable";
    /** A message or stack trace word, with its format modifiers. */
    private static final Pattern WORD =
            Pattern.compile("%[-.0-9]*(m|msg|message|" + TRACE + ")(?![A-Za-z])");
    private static final Pattern THROWABLE =
            Pattern.compile("%[-.0-9]*(" + TRACE + ")(?![A-Za-z])");
    private static final Pattern REDACT = Pattern.compile("%[-.0-9]*redact\\{");

    private Log4j2Masking() {
    }

    /** The appenders of {@code context}'s configuration that do not mask, each with the reason. */
    public static List<String> unmasked(LoggerContext context) {
        List<String> found = new ArrayList<>();
        for (Appender appender : context.getConfiguration().getAppenders().values()) {
            Layout<?> layout = appender.getLayout();
            if (layout == null) {
                continue;
            }
            String name = "Log4j 2 appender " + appender.getName();
            if (!(layout instanceof PatternLayout pattern)) {
                found.add(name + ": its layout " + layout.getClass().getName() + " is not masked - use a "
                        + "PatternLayout with %redact{%msg%n%throwable}");
                continue;
            }
            String problem = patternProblem(pattern.getConversionPattern());
            if (problem != null) {
                found.add(name + ": " + problem);
            }
        }
        return found;
    }

    /** What {@code pattern} writes unmasked, or null. */
    static String patternProblem(String pattern) {
        if (pattern == null) {
            return "it has no pattern to check";
        }
        StringBuilder outside = new StringBuilder();
        StringBuilder inside = new StringBuilder();
        String text = pattern.replace("%%", "");
        int at = 0;
        Matcher redact = REDACT.matcher(text);
        while (redact.find(at)) {
            outside.append(text, at, redact.start());
            int depth = 1;
            int i = redact.end();
            while (i < text.length() && depth > 0) {
                char c = text.charAt(i);
                depth += c == '{' ? 1 : c == '}' ? -1 : 0;
                i++;
            }
            inside.append(text, redact.end(), Math.max(redact.end(), i - 1)).append(' ');
            at = i;
        }
        outside.append(text, Math.min(at, text.length()), text.length());
        if (inside.isEmpty()) {
            return "its pattern " + pattern + " has no %redact{...}";
        }
        Matcher word = WORD.matcher(outside);
        if (word.find()) {
            return "its pattern " + pattern + " writes " + word.group() + " outside %redact{...}";
        }
        if (!THROWABLE.matcher(inside).find()) {
            return "its pattern " + pattern + " has no stack trace word inside %redact{...}, so the "
                    + "layout appends the stack trace after it, unmasked";
        }
        return null;
    }
}
