package space.seclume.internal;

import java.util.Locale;

/**
 * {@code -Dseclume.strict=true}: the heap promise held, not only described.
 *
 * <p>Every way out of it that is a setting today becomes a refusal. With
 * strict on:
 * <ul>
 *   <li>{@code tlsStack=jsse} is refused - the JDK's TLS keeps the session
 *       keys, and briefly what it decrypts, on the heap;</li>
 *   <li>a secret page that cannot be both locked into RAM and kept out of
 *       crash dumps is refused, as with {@code -Dseclume.mlock.required=true};
 *       on macOS, which cannot exclude a page from a core dump, that is every
 *       secret page;</li>
 *   <li>the process is closed to other processes of its user before the first
 *       secret, or no secret is made, as with {@code -Dseclume.dumpable=false};</li>
 *   <li>secret pages from {@code memfd_secret} are used where the kernel has
 *       them, as by default; where it has not, the locked, excluded pages
 *       above hold the secret.</li>
 * </ul>
 * A setting that would weaken one of these - {@code seclume.mlock=false},
 * {@code seclume.mlock.required=false}, {@code seclume.dumpable=true},
 * {@code seclume.startsProcesses=true}, {@code seclume.secretmem=false} - is
 * not overridden in silence: the first secret is refused, naming it. Two
 * settings that contradict each other are a mistake in the deployment, and
 * the deployment is where it is fixed.
 *
 * <p>Not covered, because no setting of seclume's opens it: rows and bound
 * parameters (use {@code Sensitive}), secrets of the application itself, and
 * a reader with root or the kernel.
 */
public final class Strict {

    /** The property. */
    public static final String PROPERTY = "seclume.strict";

    static final String SETTING = System.getProperty(PROPERTY);

    /** True, false, or null for a value that is neither (refused at the first secret). */
    private static final Boolean ON = parse(SETTING);

    private Strict() {
    }

    static Boolean parse(String setting) {
        if (setting == null || setting.isBlank()) {
            return Boolean.FALSE;
        }
        return switch (setting.strip().toLowerCase(Locale.ROOT)) {
            case "true" -> Boolean.TRUE;
            case "false" -> Boolean.FALSE;
            default -> null;
        };
    }

    /**
     * Whether strict was asked for. A value that is neither true nor false
     * counts as asked for: whoever wrote {@code -Dseclume.strict=yes} wanted
     * it, and {@link #check()} refuses the value before any secret.
     */
    public static boolean requested() {
        return requested(SETTING); // mutation-equivalent: a test JVM has no seclume.strict, so this is false there; ProcessHardeningTest's child JVMs set it, which mutation testing does not see
    }

    static boolean requested(String setting) {
        return !Boolean.FALSE.equals(parse(setting));
    }

    /**
     * Throws if {@code seclume.strict} is set to something other than true or
     * false. Called before the first secret.
     */
    public static void check() {
        if (ON == null) {
            throw new IllegalStateException(INVALID);
        }
    }

    /** The value itself is not repeated: it is a setting, but nobody needs it echoed. */
    static final String INVALID = PROPERTY + " is true or false, or not set - this value is "
            + "neither, and no secret is made";

    /** Whether the setting is true, false or not set - anything else refuses every secret. */
    public static boolean valid() {
        return ON != null;
    }

    /** Whether strict is on; throws for a value that is neither true nor false. */
    public static boolean on() {
        check();
        return ON;
    }

    /** The settings that weaken what strict holds, each with its weakening value. */
    static final String[][] WEAKENING = {
        {"seclume.mlock", "false"},
        {"seclume.mlock.required", "false"},
        {"seclume.dumpable", "true"},
        {"seclume.startsProcesses", "true"},
        {"seclume.secretmem", "false"},
    };

    /**
     * Before the first secret: throws if {@code seclume.strict} has no valid
     * value, or if strict is on and a setting weakens it. Called by
     * {@link ProcessHardening#apply()}, which every secret passes.
     */
    public static void checkSettings() {
        check(); // mutation-equivalent: a test JVM has a valid (unset) seclume.strict; ProcessHardeningTest's child JVM with strict=yes shows the refusal
        for (String[] weakening : WEAKENING) {
            String refused = refusal(weakening[0], System.getProperty(weakening[0]), weakening[1],
                    ON);
            if (refused != null) {
                space.seclume.jfr.Observed.protectionRefused("strict-setting", weakening[0]);
                throw new IllegalStateException(refused);
            }
        }
    }

    /**
     * What {@link #checkSettings()} would refuse in this process now, or null:
     * names of settings only, never a value of a secret. For diagnostics.
     */
    public static String refusalNow() {
        if (ON == null) {
            return INVALID;
        }
        return refusals(System::getProperty, ON);
    }

    /** The first refusal among the weakening settings, or null. */
    static String refusals(java.util.function.UnaryOperator<String> properties, boolean strict) {
        for (String[] weakening : WEAKENING) {
            String refused = refusal(weakening[0], properties.apply(weakening[0]), weakening[1],
                    strict);
            if (refused != null) {
                return refused;
            }
        }
        return null;
    }

    /**
     * The refusal of a setting that weakens what strict holds, or null.
     *
     * @param property the property, for the message
     * @param setting  its value, or null if not set
     * @param weak     the value, compared without case or spaces, that weakens
     * @param strict   whether strict is asked for
     */
    static String refusal(String property, String setting, String weak, boolean strict) {
        if (!strict || setting == null || !setting.strip().equalsIgnoreCase(weak)) {
            return null;
        }
        return PROPERTY + "=true and " + property + "=" + setting.strip()
                + " contradict each other - no secret is made. Remove one of them.";
    }
}
