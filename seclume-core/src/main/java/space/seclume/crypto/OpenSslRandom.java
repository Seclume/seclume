package space.seclume.crypto;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

import space.seclume.internal.SecretMemoryArena;

/**
 * Fresh entropy for OpenSSL's random generator after a restore.
 *
 * <p>seclume's own randomness ({@code Entropy}) asks the operating system on
 * every call and keeps no state, so a restored process gets new bytes from
 * the first call on. OpenSSL is different: its DRBG - which makes the
 * ephemeral P-256 and ML-KEM keys of every TLS handshake - keeps its state in
 * process memory, and a checkpoint image carries that state. Every instance
 * started from one image begins with the same DRBG and, until OpenSSL decides
 * to reseed on its own, would draw the same "random" key shares.
 *
 * <p>{@link #reseed()} reseeds the primary DRBG with prediction resistance,
 * which fetches entropy from the operating system; the per-thread DRBGs below
 * it notice the parent's new reseed count and reseed themselves before their
 * next output. The calling thread's two are reseeded directly as well.
 */
public final class OpenSslRandom {

    private static final MethodHandle PRIMARY;
    private static final MethodHandle PUBLIC;
    private static final MethodHandle PRIVATE;
    private static final MethodHandle RESEED;

    static {
        MethodHandle primary = null;
        MethodHandle publicDrbg = null;
        MethodHandle privateDrbg = null;
        MethodHandle reseed = null;
        if (LibCrypto.available()) {
            try {
                SymbolLookup lib = LibCrypto.lookup();
                Linker linker = Linker.nativeLinker();
                // EVP_RAND_CTX *RAND_get0_primary(OSSL_LIB_CTX *ctx); likewise _public, _private
                FunctionDescriptor get = FunctionDescriptor.of(ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS);
                primary = linker.downcallHandle(lib.find("RAND_get0_primary").orElseThrow(), get);
                publicDrbg = linker.downcallHandle(lib.find("RAND_get0_public").orElseThrow(), get);
                privateDrbg = linker.downcallHandle(lib.find("RAND_get0_private").orElseThrow(), get);
                // int EVP_RAND_reseed(EVP_RAND_CTX *ctx, int prediction_resistance,
                //     const unsigned char *ent, size_t ent_len,
                //     const unsigned char *addin, size_t addin_len);
                reseed = linker.downcallHandle(lib.find("EVP_RAND_reseed").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                                ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                                ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
            } catch (RuntimeException noOpenSsl) {
                primary = null;
            }
        }
        PRIMARY = primary;
        PUBLIC = publicDrbg;
        PRIVATE = privateDrbg;
        RESEED = reseed;
    }

    private OpenSslRandom() {
    }

    private static final java.util.concurrent.atomic.AtomicLong REQUESTS =
            new java.util.concurrent.atomic.AtomicLong();

    /**
     * How often a reseed was asked for, OpenSSL there or not - for a test that
     * has to see that a restore asks before it lets new secrets through.
     */
    public static long reseedsRequested() {
        return REQUESTS.get();
    }

    /** Whether there is an OpenSSL here whose generator can be reseeded. */
    public static boolean available() {
        return PRIMARY != null;
    }

    /**
     * Reseeds OpenSSL's generators from the operating system.
     *
     * @return true if OpenSSL is present and the primary generator took the
     *         new seed; false if there is no OpenSSL to reseed
     * @throws IllegalStateException if OpenSSL is present and refused
     */
    public static boolean reseed() {
        REQUESTS.incrementAndGet();
        if (!available()) {
            return false;
        }
        try {
            reseed((MemorySegment) PRIMARY.invokeExact(MemorySegment.NULL), "primary");
            reseed((MemorySegment) PUBLIC.invokeExact(MemorySegment.NULL), "public");
            reseed((MemorySegment) PRIVATE.invokeExact(MemorySegment.NULL), "private");
            return true;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("reseeding OpenSSL's random generator failed", t);
        }
    }

    /** How many bytes of the operating system's entropy {@link #freshen()} mixes in. */
    static final int FRESH_BYTES = 32;

    private static final java.util.concurrent.atomic.AtomicLong FRESHENED =
            new java.util.concurrent.atomic.AtomicLong();

    /** How many generators took fresh entropy from {@link #freshen()}, two each time - for the tests. */
    static long freshened() {
        return FRESHENED.get();
    }

    /**
     * Mixes 32 bytes from the operating system into the calling thread's two
     * generators, before a key is made from them.
     *
     * <p>{@link #reseed()} after a restore needs somebody to call it: the
     * seclume-crac module does, on a CRaC restore. A process that was cloned
     * without anyone being told - a Lambda SnapStart snapshot started many
     * times, a VM image cloned, a container checkpointed by other means -
     * would otherwise hand out the same key shares from every clone until
     * OpenSSL reseeded on its own. So every key generation calls this first:
     * the bytes come from {@code getrandom(2)} at that moment, which the kernel
     * gives each clone afresh, and go in as additional input, so the next
     * output differs between clones even where the generator's state was
     * copied. No prediction resistance, so no extra entropy-source call inside
     * OpenSSL: the cost is one system call and two reseeds of a DRBG.
     *
     * <p>Does nothing where there is no OpenSSL (CNG takes its randomness from
     * the operating system, which reseeds on a VM generation change).
     *
     * @throws IllegalStateException if OpenSSL is present and refused - the key
     *         must not then be made
     */
    public static void freshen() {
        if (!available()) {
            return;
        }
        try (java.lang.foreign.Arena arena = SecretMemoryArena.ofScratch()) {
            MemorySegment fresh = arena.allocate(FRESH_BYTES);
            try {
                space.seclume.internal.Entropy.fill(fresh);
                addIn((MemorySegment) PUBLIC.invokeExact(MemorySegment.NULL), fresh, "public");
                addIn((MemorySegment) PRIVATE.invokeExact(MemorySegment.NULL), fresh, "private");
            } catch (IllegalStateException e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException("mixing fresh entropy into OpenSSL failed", t);
            } finally {
                fresh.fill((byte) 0);
            }
        }
    }

    private static void addIn(MemorySegment drbg, MemorySegment fresh, String which)
            throws Throwable {
        if (drbg.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("OpenSSL has no " + which + " random generator");
        }
        int ok = (int) RESEED.invokeExact(drbg, 0, MemorySegment.NULL, 0L, fresh,
                fresh.byteSize());
        if (ok != 1) {
            throw new IllegalStateException("OpenSSL refused fresh input for its " + which
                    + " random generator");
        }
        FRESHENED.incrementAndGet();
    }

    private static void reseed(MemorySegment drbg, String which) throws Throwable {
        if (drbg.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("OpenSSL has no " + which + " random generator");
        }
        int ok = (int) RESEED.invokeExact(drbg, 1, MemorySegment.NULL, 0L,
                MemorySegment.NULL, 0L);
        if (ok != 1) {
            throw new IllegalStateException("OpenSSL refused to reseed its " + which
                    + " random generator");
        }
    }
}
