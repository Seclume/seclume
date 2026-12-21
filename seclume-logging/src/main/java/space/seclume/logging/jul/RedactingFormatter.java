package space.seclume.logging.jul;

import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.LogManager;
import java.util.logging.LogRecord;
import java.util.logging.SimpleFormatter;

import space.seclume.logging.SecretMasker;

/**
 * {@code java.util.logging} - and {@code System.Logger}, which goes there by
 * default - with the application's secrets masked by the installed
 * {@link SecretMasker}: whatever another formatter makes of a record, message,
 * parameters and stack trace alike, is masked before a handler writes it.
 *
 * <pre>
 * # logging.properties
 * java.util.logging.ConsoleHandler.formatter=space.seclume.logging.jul.RedactingFormatter
 * # optional, the formatter whose output is masked: SimpleFormatter (the default) or XMLFormatter
 * space.seclume.logging.jul.RedactingFormatter.delegate=java.util.logging.XMLFormatter
 * </pre>
 *
 * <p>Or in code: {@code handler.setFormatter(new RedactingFormatter(new MyFormatter()))},
 * or {@link #wrap(Handler)} for a handler that has its formatter already.
 * {@code getHead} and {@code getTail} - an XML document's frame - are masked
 * too.
 *
 * <p>A {@code delegate} other than those two is not loaded by name. The
 * formatter is still made - the LogManager would otherwise give the handler
 * its default formatter, which masks nothing, without a word - and writes
 * every line as a notice that it was withheld, naming the setting; the reason
 * is printed once to {@code System.err} as well.
 */
public class RedactingFormatter extends Formatter {

    private final Formatter delegate;
    /** Why every line is withheld - a delegate that cannot be made - or null. */
    private final String refused;

    /**
     * The formatter that {@code space.seclume.logging.jul.RedactingFormatter.delegate}
     * names in the logging configuration - {@code SimpleFormatter} or
     * {@code XMLFormatter}, as no class is loaded by name here - or
     * {@link SimpleFormatter}. Any other name withholds every line, see the class.
     */
    public RedactingFormatter() {
        String name = LogManager.getLogManager().getProperty(RedactingFormatter.class.getName() + ".delegate");
        Formatter formatter = configured(name);
        if (formatter == null) {
            this.delegate = new SimpleFormatter();
            this.refused = "[seclume: line withheld - " + RedactingFormatter.class.getName() + ".delegate="
                    + name.strip() + " is not supported: only java.util.logging.SimpleFormatter or "
                    + "XMLFormatter can be named there - for another, call new RedactingFormatter(formatter) "
                    + "in code]" + System.lineSeparator();
            System.err.print(refused);
        } else {
            this.delegate = formatter;
            this.refused = null;
        }
    }

    /** Masks what {@code delegate} makes of each record. */
    public RedactingFormatter(Formatter delegate) {
        if (delegate == null) {
            throw new IllegalArgumentException("a formatter to mask the output of");
        }
        this.delegate = delegate;
        this.refused = null;
    }

    /** Gives {@code handler} this formatter around the one it has; returns the handler. */
    public static <H extends Handler> H wrap(H handler) {
        Formatter current = handler.getFormatter();
        if (!(current instanceof RedactingFormatter)) {
            handler.setFormatter(new RedactingFormatter(current == null ? new SimpleFormatter() : current));
        }
        return handler;
    }

    /** The formatter whose output is masked. */
    public Formatter delegate() {
        return delegate;
    }

    @Override
    public String format(LogRecord record) {
        return refused != null ? refused : SecretMasker.maskInstalled(delegate.format(record));
    }

    @Override
    public String getHead(Handler handler) {
        return refused != null ? "" : SecretMasker.maskInstalled(delegate.getHead(handler));
    }

    @Override
    public String getTail(Handler handler) {
        return refused != null ? "" : SecretMasker.maskInstalled(delegate.getTail(handler));
    }

    @Override
    public String formatMessage(LogRecord record) {
        return refused != null ? refused.strip() : SecretMasker.maskInstalled(delegate.formatMessage(record));
    }

    /** The delegate {@code name} stands for, {@link SimpleFormatter} for none, or null for one not supported. */
    private static Formatter configured(String name) {
        if (name == null || name.isBlank()) {
            return new SimpleFormatter();
        }
        return switch (name.strip()) {
            case "java.util.logging.SimpleFormatter" -> new SimpleFormatter();
            case "java.util.logging.XMLFormatter" -> new java.util.logging.XMLFormatter();
            default -> null;
        };
    }
}
