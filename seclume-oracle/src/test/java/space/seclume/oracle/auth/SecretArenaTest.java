package space.seclume.oracle.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;

import org.junit.jupiter.api.Test;

/** Everything a login step took - ordinary and secret - is freed when it ends. */
class SecretArenaTest {

    @Test
    void closingFreesTheOrdinaryAndTheSecretMemory() {
        SecretArena arena = new SecretArena();
        MemorySegment plain = arena.allocate(16);
        MemorySegment secret = arena.secret(16);
        MemorySegment empty = arena.secret(0);
        assertEquals(16, secret.byteSize());
        assertTrue(empty.byteSize() >= 1, "a secret of nothing still has a place");
        assertTrue(plain.scope().isAlive());
        arena.close();
        assertFalse(plain.scope().isAlive(), "the ordinary memory outlived the step");
        assertFalse(secret.scope().isAlive(), "the secret memory outlived the step");
    }
}
