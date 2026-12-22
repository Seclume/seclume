package space.seclume.oracle.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretScope;

/**
 * The login's copies of the password, and the keys made from it, are in
 * secret memory - not in the process's ordinary heap, where root read the
 * password through {@code /proc/<pid>/mem} during the PBKDF2 rounds of a
 * login (once in 40 reads). Each step counts the secret segments it takes
 * and leaves none open - counted for the whole process, so alone.
 */
@Isolated
class LoginSecretMemoryTest {

    private static final byte[] PASSWORD = "a-login-password-0123".getBytes(StandardCharsets.UTF_8);

    private static MemorySegment segment(Arena arena, byte[] bytes) {
        return arena.allocate(bytes.length).copyFrom(MemorySegment.ofArray(bytes));
    }

    private interface Step {
        void run(Arena arena);
    }

    private static void takesSecretMemory(String what, int atLeast, Step step) {
        try (Arena arena = Arena.ofConfined()) {
            long before = SecretScope.allocations();
            long open = SecretScope.open();
            step.run(arena);
            assertTrue(SecretScope.allocations() - before >= atLeast,
                    what + " kept the password or its keys in ordinary memory");
            assertEquals(open, SecretScope.open(), what + " left secret memory open");
        }
    }

    @Test
    void thePasswordHashWorksInSecretMemory() {
        takesSecretMemory("the password hash", 3, arena -> O5Login12c.passwordHash(
                segment(arena, PASSWORD), 0, PASSWORD.length, segment(arena, new byte[16]), 0, 16,
                4096, arena.allocate(O5Login12c.PASSWORD_HASH_LENGTH), 0));
    }

    @Test
    void thePasswordKeyWorksInSecretMemory() {
        takesSecretMemory("the password key", 1, arena -> O5Login12c.passwordKey(
                segment(arena, PASSWORD), 0, PASSWORD.length, segment(arena, new byte[16]), 0, 16,
                4096, arena.allocate(O5Login12c.DERIVED_LENGTH), 0));
    }

    @Test
    void thePasswordIsEncryptedFromSecretMemory() {
        takesSecretMemory("the encrypted password", 1, arena -> O5Login12c.encryptedPassword(
                segment(arena, new byte[32]), 0, segment(arena, PASSWORD), 0, PASSWORD.length,
                segment(arena, new byte[O5Login12c.PASSWORD_SALT_LENGTH]), 0,
                arena.allocate(512), 0));
    }

    @Test
    void theOlderVerifierHashesInSecretMemory() {
        takesSecretMemory("the 11g key", 1, arena -> O5Login.deriveKey(
                segment(arena, PASSWORD), 0, PASSWORD.length, segment(arena, new byte[10]), 0, 10,
                arena.allocate(O5Login.KEY_LENGTH), 0));
    }
}
