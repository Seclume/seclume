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

    private final Arena arena;
    private final List<SecretScope> scopes = new ArrayList<>(4);
    private boolean closed;

    private SecretMemoryArena(Arena arena) {
        this.arena = arena;
    }

    /** For one thread: a computation, a step of a login. */
    public static SecretMemoryArena ofConfined() {
        return new SecretMemoryArena(Arena.ofConfined());
    }

    /** For what a connection keeps, used and closed on any thread. */
    public static SecretMemoryArena ofShared() {
        return new SecretMemoryArena(Arena.ofShared());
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
        SecretScope scope = SecretScope.in(arena, (int) room);
        synchronized (scopes) {
            scopes.add(scope);
        }
        MemorySegment segment = scope.segment();
        long misaligned = segment.address() % byteAlignment;
        long start = misaligned == 0 ? 0 : byteAlignment - misaligned;
        return segment.asSlice(start, byteSize);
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
            closed = true;
        }
        try {
            for (int i = scopes.size() - 1; i >= 0; i--) {
                scopes.get(i).close();
            }
        } finally {
            arena.close();
        }
    }
}
