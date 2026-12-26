package space.seclume.internal;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

import space.seclume.secret.SecretScope;

/**
 * An arena whose every segment is a {@link SecretScope}'s: secret pages where
 * the kernel has them, locked pages elsewhere - never the process's ordinary
 * memory, which root reads through {@code /proc/<pid>/mem}.
 *
 * <p>For key material and the arithmetic on it: AES round keys, the working
 * values of a Diffie-Hellman exponentiation, a derived key schedule. Anything
 * that takes an {@link Arena} - {@code BigWords}, a cipher - then works in
 * secret memory without knowing it. Closing wipes every segment, then frees it.
 *
 * <p>Secret memory is locked and scarce: an arena for what a key is made of,
 * not for packets or buffers.
 */
public final class SecretMemoryArena implements Arena {

    /**
     * The least taken at a time. What a computation needs are a dozen buffers of a block or a
     * digest: cut from one scope they cost less than from the ordinary heap, a scope for each
     * costs three times that.
     */
    private static final int SLAB = 256;

    private final Arena arena;
    private final boolean scratch;
    private final List<SecretScope> scopes = new ArrayList<>(2);
    /** A scratch arena's: not in a scope, so wiped here. */
    private final List<MemorySegment> plain = new ArrayList<>(1);
    /** What is left of the last piece taken; zeroed, as it came. */
    private MemorySegment left = MemorySegment.NULL;
    private long last;
    private boolean closed;
    /** The one thread that can close it, or null for any. */
    private final Thread owner;

    /** Not private for the test, which looks at the memory when {@code arena} is closed. */
    SecretMemoryArena(Arena arena, boolean scratch, Thread owner) {
        this.arena = arena;
        this.scratch = scratch;
        this.owner = owner;
    }

    /** For one thread: a computation, a step of a login. */
    public static SecretMemoryArena ofConfined() {
        return new SecretMemoryArena(Arena.ofConfined(), false, Thread.currentThread());
    }

    /** For what a connection keeps, used and closed on any thread. */
    public static SecretMemoryArena ofShared() {
        return new SecretMemoryArena(Arena.ofShared(), false, null);
    }

    /**
     * For the working values of one thread that are over in microseconds - an HMAC's round, a
     * block of AES: secret pages where the kernel has them, as the other two. Elsewhere it is
     * ordinary memory, wiped on close: locking a page and letting it go are system calls, and
     * would cost more than the computation, for each packet of a connection.
     */
    public static SecretMemoryArena ofScratch() {
        return new SecretMemoryArena(Arena.ofConfined(), true, Thread.currentThread());
    }

    /**
     * One buffer as of {@link #ofScratch}, in an arena of the caller's: secret pages where the
     * kernel has them, which are wiped when the arena closes; elsewhere ordinary memory, which
     * the caller wipes.
     */
    public static MemorySegment scratch(Arena arena, long byteSize) {
        MemorySegment pages = SecretMemory.allocate(byteSize, arena);
        return pages != null ? pages : arena.allocate(byteSize);
    }

    @Override
    public MemorySegment allocate(long byteSize, long byteAlignment) {
        if (byteSize < 0 || byteAlignment <= 0 || (byteAlignment & (byteAlignment - 1)) != 0) {
            throw new IllegalArgumentException("size " + byteSize + ", alignment " + byteAlignment);
        }
        long room = Math.max(1, byteSize) + byteAlignment - 1;
        if (room > Integer.MAX_VALUE) { // mutation-equivalent: a secret scope of Integer.MAX_VALUE bytes is past any memlock limit and refused either way
            throw new IllegalArgumentException("a secret of " + byteSize + " bytes");
        }
        synchronized (scopes) {
            long start = (byteAlignment - left.address() % byteAlignment) % byteAlignment;
            if (closed || left.byteSize() < start + Math.max(1, byteSize)) {
                // Twice as much each time, so that a long computation takes few of them.
                last = Math.max(room, Math.clamp(2 * last, SLAB, 16L * SLAB));
                left = take((int) last);
                start = (byteAlignment - left.address() % byteAlignment) % byteAlignment;
            }
            MemorySegment segment = left.asSlice(start, byteSize);
            left = left.asSlice(start + byteSize);
            return segment;
        }
    }

    private MemorySegment take(int size) {
        if (!scratch) {
            SecretScope scope = SecretScope.in(arena, size);
            scopes.add(scope);
            return scope.segment();
        }
        MemorySegment pages = SecretMemory.allocate(size, arena);
        if (pages == null) {
            pages = arena.allocate(size);
            plain.add(pages);
        }
        return pages;
    }

    @Override
    public java.lang.foreign.MemorySegment.Scope scope() {
        return arena.scope();
    }

    /** Wipes every segment, then frees them. */
    @Override
    public void close() {
        synchronized (scopes) {
            if (closed) {
                return;
            }
            // Before the flag, as SecretScope has it: set by a thread that then could not wipe
            // anything, it made every later close a no-op, the owner's included.
            if (owner != null && owner != Thread.currentThread()) {
                throw new WrongThreadException("this memory belongs to another thread, and only "
                        + "that thread can wipe it - it is still open");
            }
            closed = true;
        }
        try {
            for (int i = scopes.size() - 1; i >= 0; i--) {
                scopes.get(i).close();
            }
            for (MemorySegment segment : plain) {
                segment.fill((byte) 0);
            }
        } finally {
            arena.close();
        }
    }
}
