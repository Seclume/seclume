package space.seclume.logging;

import java.util.List;

/**
 * Which of the application's log outputs write lines unmasked, for a check at
 * start: installing a {@link SecretMasker} masks nothing by itself - only the
 * outputs configured with seclume's converters, encoder or formatter do.
 *
 * <p>The logging system checked is the one SLF4J writes through: Logback
 * (every appender, see {@code LogbackMasking.unmasked}), Log4j 2 (every
 * appender's layout, see {@code Log4j2Masking.unmasked}), or - with SLF4J's
 * java.util.logging binding, none, or no SLF4J at all - the root handlers of
 * java.util.logging ({@code JulMasking.unmasked}). Any other is reported as
 * one seclume cannot check.
 */
public final class LogOutputs {

    private LogOutputs() {
    }

    /** Each output that writes unmasked, with the reason; empty when every one masks. */
    public static List<String> unmasked() {
        String factory = slf4j();
        if (factory == null || factory.equals("org.slf4j.jul.JDK14LoggerFactory")
                || factory.equals("org.slf4j.helpers.NOPLoggerFactory")) {
            return space.seclume.logging.jul.JulMasking.unmasked(java.util.logging.Logger.getLogger(""));
        }
        if (factory.equals("ch.qos.logback.classic.LoggerContext")) {
            return Logback.unmasked();
        }
        if (factory.equals("org.apache.logging.slf4j.Log4jLoggerFactory")) {
            return Log4j.unmasked();
        }
        return List.of("SLF4J writes through " + factory + ", which seclume cannot check: "
                + "only Logback, Log4j 2 and java.util.logging are");
    }

    /** The class of SLF4J's logger factory, or null without SLF4J. */
    private static String slf4j() {
        try {
            Class.forName("org.slf4j.LoggerFactory", false, LogOutputs.class.getClassLoader());
        } catch (ClassNotFoundException | LinkageError absent) {
            return null;
        }
        return org.slf4j.LoggerFactory.getILoggerFactory().getClass().getName();
    }

    /** Loaded only when SLF4J writes through Logback. */
    private static final class Logback {
        static List<String> unmasked() {
            return space.seclume.logging.logback.LogbackMasking.unmasked(
                    (ch.qos.logback.classic.LoggerContext) org.slf4j.LoggerFactory.getILoggerFactory());
        }
    }

    /** Loaded only when SLF4J writes through Log4j 2. */
    private static final class Log4j {
        static List<String> unmasked() {
            try {
                Class.forName("org.apache.logging.log4j.core.LoggerContext", false,
                        LogOutputs.class.getClassLoader());
            } catch (ClassNotFoundException | LinkageError absent) {
                return List.of("SLF4J writes through Log4j 2 without log4j-core, which seclume cannot check");
            }
            return Core.unmasked();
        }
    }

    /** Loaded only with log4j-core. */
    private static final class Core {
        static List<String> unmasked() {
            Object context = org.apache.logging.log4j.LogManager.getContext(false);
            if (context instanceof org.apache.logging.log4j.core.LoggerContext core) {
                return space.seclume.logging.log4j2.Log4j2Masking.unmasked(core);
            }
            return List.of("Log4j 2 writes through " + context.getClass().getName()
                    + ", which seclume cannot check");
        }
    }
}
