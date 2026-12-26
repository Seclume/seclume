package space.seclume.kafka;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat; // seclume-allow: a random nonce for placeholders - public
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import space.seclume.secret.SecretScope;

/**
 * The secrets waiting to go out, each under the placeholder that stands for
 * it in what Kafka was given: {@code seclume-kafka-<nonce>}, random for each
 * login - nobody can guess one and have a secret written into a request of
 * their making.
 *
 * <p>A secret is taken once, by the engine that encrypts the request, and
 * closed there; the login that registered it closes it too, should the
 * request never have gone.
 */
final class SaslPlaceholders {

    static final byte[] PREFIX = "seclume-kafka-".getBytes(StandardCharsets.US_ASCII); // seclume-allow: the placeholder prefix, no secret
    private static final int NONCE = 16;
    /** A placeholder's: the prefix and the nonce's digits. */
    static final int LENGTH = PREFIX.length + 2 * NONCE;
    private static final Map<String, SecretScope> WAITING = new ConcurrentHashMap<>();

    private SaslPlaceholders() {
    }

    /** Puts {@code secret} under a new placeholder, which is returned. */
    static String register(SecretScope secret) {
        // Random each, not a process nonce and a count: one placeholder seen
        // in a log named every one after it, and whoever could put text where
        // the rewriter looks could have prepared the next login's.
        String placeholder;
        do {
            placeholder = new String(PREFIX, StandardCharsets.US_ASCII) // seclume-allow: the placeholder, not the secret
                    + HexFormat.of().formatHex(nonce());
        } while (WAITING.putIfAbsent(placeholder, secret) != null);
        return placeholder;
    }

    /** The secret under {@code placeholder}, taken out; null when there is none. */
    static SecretScope take(String placeholder) {
        return WAITING.remove(placeholder);
    }

    /** Where in {@code in} the first whole placeholder begins, or -1. */
    static int find(ByteBuffer in, int from, int to) {
        next:
        for (int i = from; i <= to - LENGTH; i++) {
            for (int j = 0; j < LENGTH; j++) {
                byte b = in.get(i + j);
                if (j < PREFIX.length ? b != PREFIX[j]
                        : !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f')) {
                    continue next;
                }
            }
            return i;
        }
        return -1;
    }

    private static byte[] nonce() {
        byte[] bytes = new byte[NONCE];
        space.seclume.internal.Entropy.fill(bytes);
        return bytes;
    }
}
