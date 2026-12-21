package space.seclume.oracle.auth;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

import space.seclume.secret.SecretScope;

/**
 * Native memory for one step of a login: {@link #allocate} for what is no
 * secret - a salt, an IV, a ciphertext - and {@link #secret} for the password,
 * a copy of it and the keys made from it. Those go into secret memory, as
 * {@link SecretScope} gives it: out of reach of other processes, root
 * included, where the system offers that. Memory from a plain arena is the
 * process's ordinary heap, readable through {@code /proc/<pid>/mem} for as
 * long as it holds the value - through thousands of PBKDF2 rounds, say.
 *
 * <p>Closing zeroes the secret parts and then frees everything.
 */
final class SecretArena implements AutoCloseable {

    private final Arena arena = Arena.ofConfined();
    private final List<SecretScope> scopes = new ArrayList<>(4);

    /** Memory for what is no secret. */
    MemorySegment allocate(long size) {
        return arena.allocate(size);
    }

    /** Secret memory of {@code size} bytes, at least one. */
    MemorySegment secret(long size) {
        SecretScope scope = SecretScope.in(arena, (int) Math.max(size, 1));
        scopes.add(scope);
        return scope.segment();
    }

    @Override
    public void close() {
        try {
            for (int i = scopes.size() - 1; i >= 0; i--) {
                scopes.get(i).close();
            }
        } finally {
            arena.close();
        }
    }
}
