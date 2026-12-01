package space.seclume.crypto;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.Random;
import java.util.SplittableRandom;
import java.util.function.IntConsumer;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Whether the running time of the code that handles secrets depends on them -
 * measured, the way dudect does it ("Dude, is my code constant time?",
 * Reparaz, Balasch, Verbauwhede, 2017).
 *
 * <p>Two classes of input, interleaved at random so that whatever else the
 * machine does falls on both alike; each sample is the time of a batch of
 * calls; the slowest samples are cropped, because what interrupts a
 * measurement is noise and not the code; and Welch's t-test asks whether the
 * two classes differ. |t| above {@value #LEAK} is dudect's threshold for a
 * leak.
 *
 * <p>The negative control comes first in importance: a comparison that
 * returns at the first differing byte has to be found, or a quiet result
 * means only that the measurement cannot see.
 *
 * <p>A JVM is a noisy place to time anything - JIT, GC, safepoints - so this
 * runs when asked ({@code -Dseclume.constantTime=true}, as the nightly fuzz
 * job does) and not in every build. A finding is reported with its t value.
 *
 * <p>And a shared CI runner is a noisy place to run a JVM: a neighbour's burst
 * that lands on one class more than the other is a t beyond the threshold too.
 * So a measurement is made in up to {@value #ROUNDS} rounds, each with its own
 * order of the classes. Code is found to leak when every round says so - a
 * leak is in the code and shows each time, a burst does not come back on
 * cue - and the negative control has to be seen in one round at least. Every
 * round's t is in the message.
 */
@Timeout(600)
class ConstantTimeLeakageTest {

    /** dudect's threshold: beyond this the two classes are told apart. */
    private static final double LEAK = 4.5;
    private static final int SAMPLES = Integer.getInteger("seclume.constantTime.samples", 200_000);
    /** Rounds of a measurement before a verdict. */
    static final int ROUNDS = 3;

    /** A measurement of one round: its t. */
    @FunctionalInterface
    interface Round {
        double t(int round);
    }

    /**
     * Quiet if one round of {@code rounds} is below the threshold; otherwise a
     * failure with every round's t. {@code rounds} must be at least 1.
     */
    static double quiet(String what, int rounds, Round measurement) {
        StringBuilder seen = new StringBuilder();
        for (int round = 0; round < rounds; round++) {
            double t = measurement.t(round);
            if (Math.abs(t) < LEAK) {
                return t;
            }
            seen.append(seen.isEmpty() ? "" : ", ").append(String.format(java.util.Locale.ROOT, "%.2f", t));
        }
        throw new AssertionError(what + " leaks: |t| above " + LEAK + " in all " + rounds + " rounds (t = " + seen
                + ") on " + machine());
    }

    /** Seen if one round of {@code rounds} is beyond the threshold; otherwise a failure with every t. */
    static double seen(String what, int rounds, Round measurement) {
        StringBuilder quiet = new StringBuilder();
        for (int round = 0; round < rounds; round++) {
            double t = measurement.t(round);
            if (Math.abs(t) > LEAK) {
                return t;
            }
            quiet.append(quiet.isEmpty() ? "" : ", ").append(String.format(java.util.Locale.ROOT, "%.2f", t));
        }
        throw new AssertionError(what + " was not seen in " + rounds + " rounds (t = " + quiet
                + ") on " + machine() + " - the measurement cannot tell a leak from none");
    }

    /**
     * The processor, for the message: the nightly run fails on some nights
     * and not on others, and a leak that is the hardware's - a store
     * forwarded on one model and not on another - shows only as the same
     * model on every red night.
     */
    static String machine() {
        try {
            for (String line : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/cpuinfo"))) {
                if (line.startsWith("model name")) {
                    return line.substring(line.indexOf(':') + 1).strip() + ", "
                            + Runtime.getRuntime().availableProcessors() + " processors, "
                            + System.getProperty("java.vm.version");
                }
            }
        } catch (java.io.IOException | RuntimeException notLinux) {
            // the architecture is all there is to say then
        }
        return System.getProperty("os.arch") + ", " + Runtime.getRuntime().availableProcessors()
                + " processors, " + System.getProperty("java.vm.version");
    }

    @BeforeAll
    static void onlyWhenAsked() {
        Assumptions.assumeTrue(Boolean.getBoolean("seclume.constantTime"),
                "timing measurements run with -Dseclume.constantTime=true");
    }

    // ---- the control -------------------------------------------------------

    /** A comparison that returns at the first difference - what must be found. */
    private static boolean earlyExit(MemorySegment a, MemorySegment b, long length) {
        for (long i = 0; i < length; i++) {
            if (a.get(ValueLayout.JAVA_BYTE, i) != b.get(ValueLayout.JAVA_BYTE, i)) {
                return false;
            }
        }
        return true;
    }

    @Test
    void theNegativeControlLeaks() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment a = random(arena, 64, 1);
            MemorySegment b = line(arena, 64);
            MemorySegment[] inputs = differingAt(arena, a, 0, 63);
            seen("an early exit", ROUNDS, round -> measure(round, 16, klass -> install(inputs, klass, b),
                    klass -> sink ^= earlyExit(a, b, 64) ? 1 : 0));
        }
    }

    /**
     * The preparation alone: the same two inputs installed as for the
     * comparison, and an operation that does not read them. Two classes that
     * this tells apart would be told apart by the setup, whatever ran after
     * it - which is what the setup before this one did (see
     * {@link #install}).
     */
    @Test
    void thePreparationAloneIsQuiet() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment a = random(arena, 64, 2);
            MemorySegment b = line(arena, 64);
            MemorySegment[] inputs = differingAt(arena, a, 0, 63);
            quiet("installing the inputs", ROUNDS, round -> measure(round, 16,
                    klass -> install(inputs, klass, b), klass -> sink ^= 1));
        }
    }

    // ---- what is measured --------------------------------------------------

    /** The comparison behind the SCRAM server proof and TLS Finished. */
    @Test
    void comparingDoesNotDependOnWhereTheBytesDiffer() {
        try (Arena arena = Arena.ofConfined()) {
            // Both unequal, so the result is the same; only where they differ
            // is not - which is exactly what an early exit gives away.
            MemorySegment a = random(arena, 64, 2);
            MemorySegment b = line(arena, 64);
            MemorySegment[] inputs = differingAt(arena, a, 0, 63);
            quiet("ConstantTime.equals (" + ConstantTime.implementation() + ")", ROUNDS,
                    round -> measure(round, 16,
                    klass -> install(inputs, klass, b),
                    klass -> sink ^= ConstantTime.equals(a, 0, b, 0, 64) ? 1 : 0));
        }
    }

    /**
     * The Java loop on its own: what heap memory and a platform without
     * OpenSSL get, measured as well as the native path above.
     */
    @Test
    void theJavaComparisonDoesNotDependOnWhereTheBytesDiffer() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment a = random(arena, 64, 3);
            MemorySegment b = line(arena, 64);
            MemorySegment[] inputs = differingAt(arena, a, 0, 63);
            quiet("ConstantTime.javaEquals", ROUNDS, round -> measure(round, 16,
                    klass -> install(inputs, klass, b),
                    klass -> sink ^= ConstantTime.javaEquals(a, 0, b, 0, 64) ? 1 : 0));
        }
    }

    /**
     * The Java AES-GCM refuses a forged tag in the same time wherever the
     * forgery differs - first byte or last.
     */
    @Test
    void aForgedTagIsRefusedInTheSameTimeWhereverItDiffers() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = random(arena, 16, 3);
            MemorySegment nonce = random(arena, 12, 4);
            MemorySegment plain = random(arena, 64, 5);
            MemorySegment sealed = line(arena, 64 + 16);
            MemorySegment out = line(arena, 64);
            try (AesKey aes = new AesKey(key)) {
                AesGcm.encrypt(aes, nonce, 0, MemorySegment.NULL, 0, 0, plain, 0, 64, sealed, 0);
                MemorySegment forged = line(arena, 64 + 16);
                MemorySegment[] forgeries = differingAt(arena, sealed, 64, 79);
                quiet("the GCM tag check", ROUNDS, round -> measure(round, 2,
                        klass -> install(forgeries, klass, forged),
                        klass -> sink ^= AesGcm.decrypt(aes, nonce, 0, MemorySegment.NULL, 0, 0,
                                forged, 0, 64, out, 0) ? 1 : 0));
            }
        }
    }

    /** One AES block in the Java fallback: a fixed plaintext against random ones. */
    @Test
    void anAesBlockTakesTheSameTimeWhateverItHolds() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = random(arena, 32, 6);
            MemorySegment fixed = line(arena, 16);
            // The random inputs made beforehand, not while the clock runs:
            // making them in the measured time was what the first version
            // of this test measured (t = -220, all of it the generator).
            MemorySegment randoms = random(arena, 16 * 4096, 7);
            // And both classes read them from the same memory: the fixed block
            // and a random one side by side in one cache line, the pair moving
            // on every sample whichever class is drawn. With the fixed block in
            // a buffer of its own, only the random class streamed 64 KiB through
            // the cache - and the nightly run saw t = -8, the fixed class 2 ns
            // faster in 4.7 us, which is what that layout predicts.
            MemorySegment pairs = arena.allocate(32L * 4096, 64);
            for (int i = 0; i < 4096; i++) {
                MemorySegment.copy(fixed, 0, pairs, 32L * i, 16);
                MemorySegment.copy(randoms, 16L * i, pairs, 32L * i + 16, 16);
            }
            MemorySegment state = line(arena, 16);
            int[] next = {0};
            try (AesKey aes = new AesKey(key)) {
                // One block per sample: the next would encrypt the ciphertext.
                quiet("the Java AES", ROUNDS, round -> measure(round, 1, klass -> MemorySegment.copy(pairs,
                                32L * (next[0]++ & 4095) + 16L * klass, state, 0, 16),
                        klass -> Aes.encryptBlock(aes, state)));
            }
        }
    }

    // ---- dudect ------------------------------------------------------------

    /** Keeps the JIT from removing what is measured. */
    private static volatile int sink;

    /**
     * Welch's t between the two classes: {@code batch} calls of
     * {@code operation} per sample, the class of each sample drawn at random,
     * the slowest tenth of all samples cropped. Each round draws the classes
     * in an order of its own.
     */
    private static double measure(int round, int batch, IntConsumer prepare, IntConsumer operation) {
        Random choice = new Random(42 + 7919L * round);
        for (int i = 0; i < 20_000; i++) {            // warm the JIT on both classes
            prepare.accept(i & 1);
            operation.accept(i & 1);
        }
        long[] times = new long[SAMPLES];
        byte[] classes = new byte[SAMPLES];
        for (int s = 0; s < SAMPLES; s++) {
            int klass = choice.nextInt(2);
            // The input made outside the clock, into the same memory for both
            // classes: two buffers at two addresses differ in cache and
            // alignment, and at 200 000 samples that alone is significant.
            prepare.accept(klass);
            // And finished before the clock starts: the clock is read without
            // waiting for stores, so the copy's would drain inside the measured
            // time - into memory that is the same for both classes, but only
            // where it lies is, not how the stores go out.
            VarHandle.fullFence();
            long start = System.nanoTime();
            for (int i = 0; i < batch; i++) {
                operation.accept(klass);
            }
            times[s] = System.nanoTime() - start;
            classes[s] = (byte) klass;
        }
        long[] sorted = times.clone();
        Arrays.sort(sorted);
        long crop = sorted[(int) (SAMPLES * 0.9)];
        double[] n = new double[2];
        double[] mean = new double[2];
        double[] m2 = new double[2];
        for (int s = 0; s < SAMPLES; s++) {
            if (times[s] > crop) {
                continue;
            }
            int k = classes[s];
            n[k]++;
            double delta = times[s] - mean[k];
            mean[k] += delta / n[k];
            m2[k] += delta * (times[s] - mean[k]);
        }
        double variance0 = m2[0] / (n[0] - 1);
        double variance1 = m2[1] / (n[1] - 1);
        double t = (mean[0] - mean[1]) / Math.sqrt(variance0 / n[0] + variance1 / n[1]);
        System.out.printf("round %d: t = %.2f (means %.1f / %.1f ns per batch, %d / %d samples)%n",
                round, t, mean[0], mean[1], (long) n[0], (long) n[1]);
        return t;
    }

    private static MemorySegment random(Arena arena, int length, long seed) {
        byte[] bytes = new byte[length];
        new SplittableRandom(seed).nextBytes(bytes);
        MemorySegment segment = line(arena, length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, length);
        return segment;
    }

    /**
     * Two copies of {@code from}, the first with the byte at {@code first}
     * changed and the second with the byte at {@code second}: the inputs of
     * the two classes, made once, before anything is measured.
     */
    private static MemorySegment[] differingAt(Arena arena, MemorySegment from, long first, long second) {
        MemorySegment[] inputs = {copy(arena, from), copy(arena, from)};
        inputs[0].set(ValueLayout.JAVA_BYTE, first, (byte) ~from.get(ValueLayout.JAVA_BYTE, first));
        inputs[1].set(ValueLayout.JAVA_BYTE, second, (byte) ~from.get(ValueLayout.JAVA_BYTE, second));
        return inputs;
    }

    /**
     * {@code into} becomes the input of {@code klass}, written whole: the same
     * stores to the same memory in both classes, only the bytes they carry
     * differ.
     *
     * <p>The setup before this copied {@code from} and then wrote the two
     * bytes that may differ, one changed and one as it was - and which of the
     * two stores changed something told the classes apart by itself. Measured
     * on eight runners of 14 November 2026 (Xeon Platinum 8573C, EPYC 7763,
     * EPYC 9V74), five rounds each: an operation that does not read the input
     * at all had |t| up to 85 after that setup and at most 8.9 in one round
     * of 80 after this one; ConstantTime.equals had |t| up to 98 after that
     * setup and below 2.7 in every round after this one. So the nightly
     * failures of 7 and 13 November (t = 6.8 to 45.7) were the setup's.
     */
    private static void install(MemorySegment[] inputs, int klass, MemorySegment into) {
        MemorySegment.copy(inputs[klass], 0, into, 0, into.byteSize());
    }

    /**
     * Memory of its own, from the start of a cache line, for every buffer here. An arena
     * hands out 64 bytes 16-aligned and 80 bytes apart, so the input of one class could
     * share a line with the buffer it is copied into and the other not, and the two be
     * read in lines split at different places - the classes told apart by where they lie.
     * The nightly run of 1 December 2026 (EPYC 7763) timed an operation that does not
     * read the input at all at t = 57, 62 and 35, class 0 three nanoseconds slower in
     * eighty: the input that comes right after {@code b} in the arena was class 0's.
     * Each buffer starting a line of its own, no two share one.
     */
    private static MemorySegment line(Arena arena, long length) {
        return arena.allocate(length, 64);
    }

    private static MemorySegment copy(Arena arena, MemorySegment from) {
        MemorySegment to = line(arena, from.byteSize());
        MemorySegment.copy(from, 0, to, 0, from.byteSize());
        return to;
    }
}
