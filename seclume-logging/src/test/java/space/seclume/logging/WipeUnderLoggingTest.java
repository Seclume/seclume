package space.seclume.logging;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.secret.SecretProvider;

/**
 * Wipes, restores and a close while other threads log.
 *
 * <p>A line's scan read the key after the index: a wipe that closed the key
 * in between ended the line with "Already closed" on the logging thread, and a
 * restore's new key under an index made with the old one would find nothing.
 * Every line comes back masked or withheld - never as it was, never as an
 * exception - and the failures of the logging threads reach the test.
 */
@Timeout(60)
class WipeUnderLoggingTest {

    private static final byte[] SECRET = "wiped-Pa55word-under-load".getBytes(StandardCharsets.UTF_8);
    private static final String LINE = "connecting with wiped-Pa55word-under-load to the database";
    private static final String MASKED = "connecting with [redacted:db] to the database";

    private static final SecretProvider PROVIDER = new SecretProvider() {
        @Override
        public int writeSecret(MemorySegment target) {
            MemorySegment.copy(SECRET, 0, target, ValueLayout.JAVA_BYTE, 0, SECRET.length);
            return SECRET.length;
        }

        @Override
        public int maxSecretLength() {
            return 64;
        }
    };

    @Test
    void everyLineIsMaskedOrWithheldWhileTheKeyIsWiped() throws Exception {
        SecretMasker masker = new SecretMasker(Map.of("db", PROVIDER));
        AtomicBoolean stop = new AtomicBoolean();
        Set<String> seen = ConcurrentHashMap.newKeySet();
        ExecutorService loggers = Executors.newFixedThreadPool(4);
        List<Future<Long>> lines = new ArrayList<>();
        try {
            for (int t = 0; t < 4; t++) {
                lines.add(loggers.submit(() -> {
                    long n = 0;
                    while (!stop.get()) {
                        String written = masker.mask(LINE);
                        seen.add(written);
                        if (!written.equals(MASKED) && !written.equals(SecretMasker.WITHHELD)
                                && !written.equals(SecretMasker.CLOSED)) {
                            throw new AssertionError("written as: " + written);
                        }
                        n++;
                    }
                    return n;
                }));
            }
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(4);
            int wipes = 0;
            while (System.nanoTime() < until) {
                space.seclume.internal.Checkpoint.wipeAll();
                wipes++;
                Thread.sleep(wipes % 3);       // now and then a restore gets through
            }
            masker.close();
            Thread.sleep(50);
            stop.set(true);
            long total = 0;
            for (Future<Long> line : lines) {
                total += line.get(10, TimeUnit.SECONDS);   // a logging thread's failure surfaces here
            }
            assertTrue(total > 1000, "only " + total + " lines");
            assertTrue(seen.contains(MASKED), "no line was masked at all: " + seen);
            assertTrue(!seen.contains(LINE));
        } finally {
            stop.set(true);
            loggers.shutdownNow();
            masker.close();
        }
    }
}
