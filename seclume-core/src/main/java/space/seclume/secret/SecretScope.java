package space.seclume.secret;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import space.seclume.internal.MemoryLock;

/**
 * The only way to get a segment a secret may live in.
 *
 * <p>It wraps the three things every piece of protocol code would otherwise
 * have to get right on its own, and would eventually forget: allocation in a
 * {@link Arena#ofShared() shared arena}, pinning the page in RAM, and - the
 * actual point - <b>zeroing before release</b>. Released native memory is
 * reused by the allocator, not erased; without the zeroing the password would
 * still be sitting somewhere in the process.
 *
 * <p>An owned scope can be closed by a timeout or cancellation thread. Its
 * contents still require coordinated access: stop writers before closing,
 * and safely publish the scope when handing it to another thread. It lives
 * as briefly as possible - typically for the duration of a handshake:
 *
 * {@snippet :
 * try (SecretScope scope = SecretScope.fromProvider(provider)) {
 *     handshake(scope.secret());
 * }
 * }
 */
public final class SecretScope implements AutoCloseable {

    /**
     * How many secret segments this JVM has allocated. The integrated
     * authentication test uses it to check that the SSPI/Kerberos path touches
     * no secret at all - there the counter has to stay put.
     */
    private static final AtomicLong ALLOCATIONS = new AtomicLong();

    /**
     * How many of those are open now: one more with each allocation, one less
     * with each close.
     *
     * <p>A count of its own beside {@link #ALLOCATIONS}, which tells "never
     * opened" from "opened and closed". It was the difference of two counters,
     * allocations and closes, read one after the other: what other threads
     * opened and closed in between was in the second and not in the first, and
     * the gauge went as far as -2,353 with two scopes open at most (review,
     * 31.12.2026).
     */
    private static final AtomicLong OPEN = new AtomicLong();

    private final Arena arena;
    private final boolean ownsArena;
    private final MemorySegment segment;
    private final boolean locked;
    /**
     * In secret pages ({@link space.seclume.internal.SecretMemory}): locked and
     * out of dumps by the kernel itself, and given back when the arena closes -
     * {@link MemoryLock} has nothing to count for it.
     */
    private final boolean secretPages;
    private int length;
    /**
     * Set once, by whichever close gets there first. A shared scope can be
     * closed from two threads at once - a worker finishing and a timeout
     * giving up on it - and a plain flag let both through: the page count in
     * {@link MemoryLock} was then decremented twice, and a page another live
     * secret still sits on went back into core dumps.
     */
    private final AtomicBoolean closed = new AtomicBoolean();

    private SecretScope(Arena arena, boolean ownsArena, int capacity) {
        // While a checkpoint is being taken, no new secret: it would land in
        // the image. Returns at once in every other moment of the process.
        try {
            space.seclume.internal.Checkpoint.awaitOpen();
        } catch (RuntimeException interrupted) {
            if (ownsArena) {
                arena.close();
            }
            throw interrupted;
        }
        if (capacity <= 0) {
            if (ownsArena) {
                arena.close();
            }
            throw new IllegalArgumentException("capacity must be positive");
        }
        try {
            // -Dseclume.dumpable=false: not dumpable before the first secret, or none.
            space.seclume.internal.ProcessHardening.apply();
        } catch (RuntimeException refused) {
            if (ownsArena) {
                arena.close();
            }
            throw refused;
        }
        this.arena = arena;
        this.ownsArena = ownsArena;
        MemorySegment allocated = null;
        try {
            // Secret pages where the kernel has them: neither another process
            // nor root reads them through /proc/<pid>/mem or ptrace. May throw
            // under -Dseclume.secretmem=required.
            allocated = space.seclume.internal.SecretMemory.allocate(capacity, arena);
            this.secretPages = allocated != null;
            if (allocated == null) {
                allocated = arena.allocate(capacity);
                // May throw: -Dseclume.mlock.required=true makes a page that cannot
                // be pinned and kept out of dumps an error rather than a warning.
                this.locked = MemoryLock.lock(allocated);
            } else {
                this.locked = true;
            }
        } catch (Throwable t) {
            // Nothing secret is in it yet, but an arena of our own that is
            // never closed is native memory nobody will ever release.
            if (ownsArena) {
                try {
                    arena.close();
                } catch (Throwable suppressed) {
                    t.addSuppressed(suppressed);
                }
            }
            throw t;
        }
        this.segment = allocated;
        this.length = 0;
        ALLOCATIONS.incrementAndGet();
        OPEN.incrementAndGet();
        if (TRACE) {
            ORIGINS.put(this, origin());
        }
    }

    /**
     * {@code -Dseclume.debug.scopes=true}: each open scope remembers who
     * opened it, so that a refused checkpoint can say where the open secret
     * came from - with the count alone, #58 had nobody to point at. Off by
     * default: a stack walk per secret is not free.
     */
    private static final boolean TRACE = Boolean.getBoolean("seclume.debug.scopes");
    private static final java.util.Map<SecretScope, String> ORIGINS =
            java.util.Collections.synchronizedMap(new java.util.IdentityHashMap<>());

    private static String origin() {
        return StackWalker.getInstance().walk(frames -> frames
                .map(StackWalker.StackFrame::toStackTraceElement)
                .filter(frame -> !frame.getClassName().equals(SecretScope.class.getName()))
                .findFirst().map(StackTraceElement::toString).orElse("?"));
    }

    /**
     * Where the scopes open now were opened, distinct, at most {@code limit} -
     * empty unless {@code -Dseclume.debug.scopes=true}.
     */
    public static java.util.List<String> openedAt(int limit) {
        synchronized (ORIGINS) {
            return ORIGINS.values().stream().distinct().limit(limit).toList(); // mutation-equivalent: the mutants run untraced, where nothing is remembered; traced it is the crac module's test
        }
    }

    /** Whether open scopes remember where they were opened. */
    public static boolean tracingOrigins() {
        return TRACE; // mutation-equivalent: the mutants run untraced, so false is what it says; SecretChangedLinesTest checks it against the property
    }

    /** An empty segment in its own shared arena, closable from any thread. */
    public static SecretScope allocate(int capacity) {
        return new SecretScope(Arena.ofShared(), true, capacity);
    }

    /**
     * An empty segment for the calling thread alone, which alone can use and close it: for
     * what is filled, read and wiped within one method. Closing a shared arena makes every
     * thread of the process stop for a moment - 24 microseconds with ten threads, 157 with
     * three hundred - and a confined one costs two or three.
     */
    public static SecretScope allocateConfined(int capacity) {
        return new SecretScope(Arena.ofConfined(), true, capacity);
    }

    /**
     * Explicit shared-allocation spelling, equivalent to {@link #allocate}.
     * Kept for callers that already request cross-thread ownership explicitly.
     */
    public static SecretScope allocateShared(int capacity) {
        return allocate(capacity);
    }

    /**
     * Like {@link #allocate}, but in an arena someone else owns. Closing then
     * only zeroes - the memory is released when that arena closes.
     *
     * <p>Meant for callers that already have an arena for the handshake, and
     * for the zeroing proof in the tests: there the segment has to stay
     * readable after closing, so that it can be shown to really be zero.
     * The caller must keep the arena alive until this scope closes. A confined
     * arena retains its owner-thread restriction; use a shared arena when
     * cancellation or migration may close the scope on another thread.
     */
    public static SecretScope in(Arena arena, int capacity) {
        return new SecretScope(arena, false, capacity);
    }

    /**
     * Allocates according to {@link SecretProvider#maxSecretLength()} and lets
     * the provider write into it. If the provider fails, the segment is zeroed
     * and released before the exception travels on.
     */
    public static SecretScope fromProvider(SecretProvider provider) {
        return fromProvider(provider, false);
    }

    /**
     * As {@link #fromProvider(SecretProvider)}, for the calling thread alone - see
     * {@link #allocateConfined}: a secret read for one signature or one request header. A
     * provider that is not known to write on the thread that asks it gets the shared kind: one
     * of an application's own may well ask another thread.
     */
    public static SecretScope fromProviderConfined(SecretProvider provider) {
        Class<?> kind = space.seclume.internal.ProviderFront.behind(provider).getClass();
        return fromProvider(provider, kind == FileSecretProvider.class
                || kind == EnvFileSecretProvider.class || kind == VaultSecretProvider.class);
    }

    private static SecretScope fromProvider(SecretProvider provider, boolean confined) {
        // Every credential this library uses is fetched here, which makes it
        // the one place worth recording - and the one place where it has to
        // be said plainly what is recorded: that a fetch happened, from what
        // kind of provider, how long it took, and when the credential
        // expires. Never the secret, never its length, never a hash of it.
        // A length is a fact about a password that an attacker is glad to
        // have, and this class is the last place that should leak one.
        //
        // The recording is best effort, and it comes second: the scope is
        // handed back even when the recording fails, and when the fetch fails
        // the recording cannot swallow that failure. It used to sit in a
        // finally, where an exception out of the provider's expiry - its own
        // code - replaced the return value, and the open scope with the
        // secret in it was dropped on the floor, never wiped.
        space.seclume.jfr.SeclumeEvents.CredentialRotation event = beginRecording();
        SecretScope scope;
        try {
            scope = read(provider, confined);
        } catch (Throwable failure) {
            endRecording(event, provider, false, failure);
            space.seclume.audit.AccessLog.secretRead(provider, failure);
            throw failure;
        }
        try {
            endRecording(event, provider, true, null);
        } catch (Throwable error) {
            // Only an Error gets here - endRecording swallows exceptions.
            // Whoever would have owned the scope never sees it, so it is
            // closed here rather than lost.
            closeQuietly(scope, error);
            throw error;
        }
        // The inventory: that a provider of this kind was read, and when - it
        // swallows its own exceptions; an Error closes the scope, as above.
        try {
            space.seclume.inventory.CryptoInventory.secretRead(provider);
            // And the access log, when one is installed: who read it, when.
            space.seclume.audit.AccessLog.secretRead(provider, null);
        } catch (Error error) {
            closeQuietly(scope, error);
            throw error;
        }
        return scope;
    }

    private static space.seclume.jfr.SeclumeEvents.CredentialRotation beginRecording() {
        try {
            return space.seclume.jfr.Observed.beginCredential();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Never throws an exception; an Error travels on, see {@link #fromProvider}. */
    private static void endRecording(space.seclume.jfr.SeclumeEvents.CredentialRotation event,
            SecretProvider provider, boolean succeeded, Throwable failure) {
        if (event == null) {
            // Nothing is recording: the provider's expiry is not even asked,
            // so its code cannot break a login nobody is watching.
            return;
        }
        try {
            space.seclume.jfr.Observed.endCredential(event,
                    space.seclume.internal.ProviderFront.behind(provider).getClass()
                            .getSimpleName(), expiryOf(provider), succeeded);
        } catch (RuntimeException e) {
            if (failure != null) {
                failure.addSuppressed(e);
            }
        } catch (Error e) {
            if (failure != null) {
                failure.addSuppressed(e);
                return;
            }
            throw e;
        }
    }

    /** Seconds until the credential expires, or -1 when it does not. */
    private static long expiryOf(SecretProvider provider) {
        if (!(provider instanceof ExpiringCredentials expiring)) {
            return -1;
        }
        java.time.Instant until = expiring.credentialsValidUntil();
        return until == null ? -1
                : java.time.Duration.between(java.time.Instant.now(), until).toSeconds();
    }

    private static SecretScope read(SecretProvider provider, boolean confined) {
        SecretScope scope = confined ? allocateConfined(provider.maxSecretLength())
                : allocate(provider.maxSecretLength());
        // An interrupt from before is kept for afterwards: a file channel closes itself under
        // an interrupted thread, and the password file "could not be read".
        boolean interrupted = Thread.interrupted();
        try {
            int written = provider.writeSecret(scope.segment);
            if (written < 0 || written > scope.segment.byteSize()) {
                throw new SecretUnavailableException(
                        "provider reported an implausible secret length: " + written);
            }
            scope.length = written;
            return scope;
        } catch (Throwable failure) {
            // Throwable, not RuntimeException: an OutOfMemoryError or a
            // StackOverflowError out of the provider arrives with half a
            // secret already written, and needs the wipe as much as anything.
            closeQuietly(scope, failure);
            throw failure;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void closeQuietly(SecretScope scope, Throwable failure) {
        try {
            scope.close();
        } catch (Throwable suppressed) {
            failure.addSuppressed(suppressed);
        }
    }

    /** The whole segment - as large as was requested on allocation. */
    public MemorySegment segment() {
        checkOpen();
        return segment;
    }

    /** Only the part that was written; this is the secret itself. */
    public MemorySegment secret() {
        checkOpen();
        return segment.asSlice(0, length);
    }

    /** Length of the secret in bytes. */
    public int length() {
        checkOpen();
        return length;
    }

    /** Sets the length when your own code writes rather than the provider. */
    public void length(int written) {
        checkOpen();
        if (written < 0 || written > segment.byteSize()) {
            throw new IllegalArgumentException("length outside of the segment");
        }
        this.length = written;
    }

    /** Whether the page is pinned in RAM - for diagnostics and tests. */
    public boolean isLocked() {
        return locked;
    }

    /** How many secret segments this JVM has allocated so far. */
    public static long allocations() {
        return ALLOCATIONS.get();
    }

    /**
     * How many secret segments are open right now - allocated and not yet
     * zeroed.
     *
     * <p>This exists for one kind of test and is worth the two lines it costs:
     * the wipe is written as try-with-resources everywhere, so what can go
     * wrong is not the zeroing but an exit that never reaches it - an
     * authentication failure, a broken TLS handshake, a timeout, an interrupt.
     * Those paths are hard to observe from outside, because the memory is gone
     * by the time the exception arrives and reading it afterwards would be
     * reading freed pages. The gauge answers the question that is actually
     * being asked - did the scope get closed - without touching anything that
     * has been released. That {@link #close()} really zeroes is a separate
     * fact, proven separately.
     *
     * <p>In a healthy process this is zero between connections and at most as
     * large as the number of logins running at this instant.
     */
    public static long open() {
        return OPEN.get();
    }

    /**
     * Zeroes the segment and releases it. Closing more than once is allowed,
     * so that try-with-resources and an error path that closes early do not
     * get in each other's way. Concurrent closers wait for the wipe and release
     * to complete before returning. Callers must stop concurrent segment writers.
     */
    @Override
    public synchronized void close() {
        // Before the flag, not after: a confined scope closed from another
        // thread used to set it and then fail in fill() with
        // WrongThreadException - the secret neither wiped nor released, and
        // every later close() a no-op, the owner's included. Now the wrong
        // thread is refused and the owner can still close it. Found in a
        // review, 28.09.2026.
        if (!closed.get() && !segment.isAccessibleBy(Thread.currentThread())) {
            throw new WrongThreadException("this secret scope belongs to another thread, "
                    + "and only that thread can wipe it - it is still open");
        }
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            segment.fill((byte) 0);
        } finally {
            OPEN.decrementAndGet();
            if (TRACE) {
                ORIGINS.remove(this);
            }
            // Always, not only when the page was pinned: MemoryLock counted
            // this segment's pages whether or not mlock worked, and a count
            // never given back keeps the page pinned for good once another
            // secret there did get locked.
            try {
                if (!secretPages) {
                    MemoryLock.unlock(segment);
                }
            } finally {
                if (ownsArena) {
                    arena.close();
                }
            }
        }
    }

    /** No {@code toString} with content - it would end up in the log. */
    @Override
    public String toString() {
        return "SecretScope[capacity=" + (closed.get() ? "released" : segment.byteSize())
                + ", locked=" + locked + "]";
    }

    private void checkOpen() {
        if (closed.get()) {
            throw new IllegalStateException("secret scope is closed");
        }
    }
}
