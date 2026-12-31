package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.crypto.DiffieHellman;
import space.seclume.secret.SecretScope;

/**
 * Native network encryption's Diffie-Hellman group is the server's to choose,
 * and the client's exponent was as long as the prime: a 65535-byte prime was
 * years of CPU in connect, before any login. Groups of 1024 to 4096 bits are
 * taken, and the exponent is 256 bits whatever the group.
 */
class DhGroupTest {

    @Test
    void aDhGroupOutsideTheBoundsIsRefused() throws IOException {
        assertThrows(IOException.class, () -> AdvancedNegotiation.checkGroup(127, 127));
        assertThrows(IOException.class, () -> AdvancedNegotiation.checkGroup(513, 513));
        assertThrows(IOException.class, () -> AdvancedNegotiation.checkGroup(65535, 65535));
        assertThrows(IOException.class, () -> AdvancedNegotiation.checkGroup(256, 255),
                "a public value that is not the group's length");
        assertEquals(128, AdvancedNegotiation.checkGroup(128, 128));
        assertEquals(512, AdvancedNegotiation.checkGroup(512, 512));
    }

    /**
     * The exponent has 32 bytes, and the public value is the generator to the power of these 32
     * and nothing else. Worked out again rather than timed: what an exponent as long as the
     * modulus would cost was the test before, and a slow machine took as long for the short one -
     * by the clock on 31.12.2026, and by the thread's CPU time (13 s) on the same day.
     */
    @Test
    @Timeout(120)
    void theExponentIs256Bits() throws Exception {
        // Odd and of full length is all the arithmetic asks for; a prime takes a random while.
        BigInteger modulus = new BigInteger(4096, new SecureRandom()).setBit(4095).setBit(0);
        byte[] exact = Arrays.copyOfRange(modulus.toByteArray(), 1, 513);
        try (DiffieHellman dh = AdvancedNegotiation.keyPair(MemorySegment.ofArray(exact),
                MemorySegment.ofArray(new byte[] {2}))) {
            Field field = DiffieHellman.class.getDeclaredField("exponent");
            field.setAccessible(true);
            SecretScope exponent = (SecretScope) field.get(dh);
            assertEquals(32, exponent.length());
            byte[] own = new byte[512];
            dh.publicValue(MemorySegment.ofArray(own), 0);
            byte[] used = exponent.secret().toArray(ValueLayout.JAVA_BYTE);
            assertEquals(32, used.length);
            assertEquals(BigInteger.TWO.modPow(new BigInteger(1, used), modulus),
                    new BigInteger(1, own));
        }
    }
}
