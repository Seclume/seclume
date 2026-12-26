package space.seclume.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

/** The key among what else a PEM file holds. No key is one here: the labels are what counts. */
class PemKeysTest {

    private static final String KEY = "-----BEGIN EC PRIVATE KEY-----\nAAAA\nBBBB\n" // gitleaks:allow - AAAA is no key
            + "-----END EC PRIVATE KEY-----";
    private static final String CURVE = "-----BEGIN EC PARAMETERS-----\nCCCC\n"
            + "-----END EC PARAMETERS-----\n";
    private static final String CERTIFICATE = "-----BEGIN CERTIFICATE-----\nDDDD\n"
            + "-----END CERTIFICATE-----\n";

    private static String found(String file) {
        return found(file, file.length());
    }

    private static String found(String file, int length) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment encoded = arena.allocateFrom(file, StandardCharsets.US_ASCII)
                    .asSlice(0, length);               // nothing behind it may be read
            return new String(PemKeys.privateKey(encoded, length).toArray(ValueLayout.JAVA_BYTE),
                    StandardCharsets.US_ASCII);
        }
    }

    @Test
    void theKeyIsFoundAmongOtherBlocks() {
        for (String before : new String[] {"", CURVE, CERTIFICATE + CERTIFICATE, "a comment\n",
            CERTIFICATE + "Bag Attributes\n  friendlyName: db\n" + CURVE}) {
            for (String after : new String[] {"", "\n", "\n" + CERTIFICATE, "\n" + KEY + "\n"}) {
                assertEquals(KEY, found(before + KEY + after), before + "|" + after);
            }
        }
        String windows = (CURVE + KEY + "\n").replace("\n", "\r\n");
        assertEquals(KEY.replace("\n", "\r\n"), found(windows));
        String plain = KEY.replace("EC PRIVATE", "PRIVATE");
        assertEquals(plain, found(CERTIFICATE + plain));
    }

    @Test
    void blanksBehindALabelAreNoneOfIt() {
        assertEquals(KEY.replace("KEY-----\nA", "KEY----- \t\nA"),
                found(CURVE + KEY.replace("KEY-----\nA", "KEY----- \t\nA") + " \n"));
    }

    /** The end of the block is where it says END, though the file ends there too. */
    @Test
    void aFileThatEndsInTheLastLabel() {
        String cut = KEY.substring(0, KEY.indexOf("EC PRIVATE KEY", 20));
        assertEquals(cut.strip(), found(CURVE + cut));
    }

    /** Without one it is for the decoder to say what is wrong. */
    @Test
    void whatHoldsNoKeyIsLeftAsItIs() {
        for (String none : new String[] {"", "0\u0003der", CERTIFICATE, CURVE + "-----BEGIN ",
            "-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----\n", "-----END PRIVATE KEY-----",
            KEY.substring(0, KEY.indexOf("-----END")), "PRIVATE KEY-----",
            "-----BEGIN \n", "\n-----BEGIN \n"}) {
            assertEquals(none, found(none), none);
        }
        assertEquals(CURVE + KEY.substring(0, 40), found(CURVE + KEY, CURVE.length() + 40),
                "no further than what is given");
    }
}
