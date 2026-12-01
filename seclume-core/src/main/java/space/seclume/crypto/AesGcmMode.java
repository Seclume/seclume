package space.seclume.crypto;

import java.util.Locale;

/**
 * {@code seclume.crypto.aesGcm}: which AES-GCM the TLS records may use.
 *
 * <ul>
 *   <li>{@code native} (the default) - OpenSSL or CNG, or the connection is refused;</li>
 *   <li>{@code auto} - native where there is a library, the Java implementation
 *       elsewhere (what seclume did before 0.16, a weakened setting);</li>
 *   <li>{@code java} - always the Java implementation (a weakened setting).</li>
 * </ul>
 */
final class AesGcmMode {

    static final String PROPERTY = "seclume.crypto.aesGcm";

    private AesGcmMode() {
    }

    /** The setting, checked: a typo must not quietly mean one of the three. */
    static String of(String value) {
        String mode = value == null || value.isBlank() ? "native"
                : value.strip().toLowerCase(Locale.ROOT);
        if (!mode.equals("native") && !mode.equals("auto") && !mode.equals("java")) {
            throw new IllegalStateException(PROPERTY + " is native, auto or java, not '"
                    + value.strip() + "'");
        }
        return mode;
    }
}
