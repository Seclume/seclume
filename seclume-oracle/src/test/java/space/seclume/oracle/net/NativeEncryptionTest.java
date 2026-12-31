package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.secret.SecretScope;

/**
 * The packet layer of native encryption without a server: the layout of a
 * sealed packet, and what opening one refuses. That the server takes what is
 * sealed here, and that its checksums pass, is shown against Oracle itself -
 * LocalOracleNneTest.
 */
class NativeEncryptionTest {

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 15, 16, 17, 100})
    void encryptionAloneRoundTripsAndPadsToWholeBlocks(int length) throws IOException {
        try (Arena arena = Arena.ofConfined(); SecretScope shared = secret(64);
             NativeEncryption sender = new NativeEncryption(NativeEncryption.AES256, 0, shared,
                     arena.allocate(16));
             NativeEncryption receiver = new NativeEncryption(NativeEncryption.AES256, 0, shared,
                     arena.allocate(16))) {
            MemorySegment data = arena.allocate(Math.max(1, length));
            for (int i = 0; i < length; i++) {
                data.set(ValueLayout.JAVA_BYTE, i, (byte) (i * 7 + 3));
            }
            MemorySegment packet = arena.allocate(length + sender.overhead());
            int sealed = sender.seal(data, 0, length, packet, 0);
            int blocks = (length + 15) / 16;
            assertEquals(blocks * 16 + 2, sealed, "whole blocks, the padding byte, the folding key");
            assertEquals(0, packet.get(ValueLayout.JAVA_BYTE, sealed - 1));
            if (length > 0) {
                assertFalse(packet.asSlice(0, length).mismatch(data.asSlice(0, length)) == -1,
                        "the data went out in the clear");
            }
            int opened = receiver.open(packet, 0, sealed);
            assertEquals(length, opened);
            assertEquals(-1, packet.asSlice(0, length).mismatch(data.asSlice(0, length)));
        }
    }

    /**
     * The checksum keys, made a second time with the JDK's own AES: from the
     * first five bytes of the shared secret and 0xff under the server's IV,
     * byte 5 set to 90 for what the client sends and to 180 for what it
     * receives. Two ends of this class agree with each other whatever they
     * derive; the server does not.
     */
    @Test
    void theChecksumKeysAreTheOnesTheServerDerives() throws Exception {
        try (Arena arena = Arena.ofConfined(); SecretScope shared = secret(64)) {
            byte[] iv = HexFormat.of().parseHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
            try (NativeEncryption client = new NativeEncryption(0, NativeEncryption.SHA256, shared,
                    MemorySegment.ofArray(iv))) {
                byte[] first = new byte[16];
                MemorySegment.copy(shared.segment(), ValueLayout.JAVA_BYTE, 0, first, 0, 5);
                first[5] = (byte) 0xff;
                byte[] seed = cbc(first, iv).update(new byte[32]);
                checkBothDirections(client, arena, seed);

                // After a reset the chain carries on from the last seed.
                client.reset();
                seed = cbc(Arrays.copyOf(seed, 16), Arrays.copyOfRange(seed, 16, 32)).update(seed);
                byte[] sent = cbc(directionKey(seed, 90), Arrays.copyOfRange(seed, 16, 32))
                        .update(sentBlock);
                assertArrayEquals(packet(sent), sealed(client, arena), "after a reset");
            }
        }
    }

    private static final byte[] DATA = {1, 2, 3, 4, 5, 6, 7};

    /** The keystream block of the last packet sent: the next one is made over it. */
    private byte[] sentBlock = new byte[32];

    /** Two packets each way, so that the keystream's chaining shows as well. */
    private void checkBothDirections(NativeEncryption client, Arena arena, byte[] seed)
            throws Exception {
        byte[] iv = Arrays.copyOfRange(seed, 16, 32);
        Cipher sending = cbc(directionKey(seed, 90), iv);
        Cipher receiving = cbc(directionKey(seed, 180), iv);
        byte[] receivedBlock = new byte[32];
        for (int i = 1; i <= 2; i++) {
            sentBlock = sending.update(sentBlock);
            assertArrayEquals(packet(sentBlock), sealed(client, arena), "packet " + i + " sent");
            receivedBlock = receiving.update(receivedBlock);
            MemorySegment received = arena.allocate(DATA.length + 33);
            received.copyFrom(MemorySegment.ofArray(packet(receivedBlock)));
            assertEquals(DATA.length, client.open(received, 0, (int) received.byteSize()),
                    "packet " + i + " received");
        }
    }

    private static byte[] sealed(NativeEncryption client, Arena arena) {
        MemorySegment data = arena.allocate(DATA.length);
        data.copyFrom(MemorySegment.ofArray(DATA));
        MemorySegment out = arena.allocate(DATA.length + client.overhead());
        int length = client.seal(data, 0, DATA.length, out, 0);
        return out.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE);
    }

    /** The data, SHA-256 over it and the keystream block, the folding key. */
    private static byte[] packet(byte[] block) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(DATA);
        byte[] checksum = digest.digest(block);
        byte[] packet = Arrays.copyOf(DATA, DATA.length + checksum.length + 1);
        System.arraycopy(checksum, 0, packet, DATA.length, checksum.length);
        return packet;
    }

    private static byte[] directionKey(byte[] seed, int direction) {
        byte[] key = Arrays.copyOf(seed, 16);
        key[5] = (byte) direction;
        return key;
    }

    private static Cipher cbc(byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return cipher;
    }

    @Test
    void aBadPaddingByteIsRefused() {
        try (Arena arena = Arena.ofConfined(); SecretScope shared = secret(64);
             NativeEncryption layer = new NativeEncryption(NativeEncryption.AES128, 0, shared,
                     arena.allocate(16))) {
            MemorySegment packet = arena.allocate(18);
            packet.set(ValueLayout.JAVA_BYTE, 16, (byte) 17);   // more padding than a block
            IOException refused = assertThrows(IOException.class, () -> layer.open(packet, 0, 18));
            assertTrue(refused.getMessage().contains("padding"), refused.getMessage());
            MemorySegment ragged = arena.allocate(20);
            assertThrows(IOException.class, () -> layer.open(ragged, 0, 20));
        }
    }

    @Test
    void onlyAesAndSha2AreTaken() {
        try (Arena arena = Arena.ofConfined(); SecretScope shared = secret(64)) {
            assertThrows(IllegalArgumentException.class,
                    () -> new NativeEncryption(6, 0, shared, arena.allocate(16)));      // RC4_256
            assertThrows(IllegalArgumentException.class,
                    () -> new NativeEncryption(NativeEncryption.AES256, 3, shared,
                            arena.allocate(16)));                                       // SHA1
        }
    }

    @Test
    void theModeFromTheUrl() {
        assertEquals(AdvancedNegotiation.Mode.ACCEPTED, AdvancedNegotiation.Mode.of(null));
        assertEquals(AdvancedNegotiation.Mode.OFF, AdvancedNegotiation.Mode.of("off"));
        assertEquals(AdvancedNegotiation.Mode.REQUESTED, AdvancedNegotiation.Mode.of("Requested"));
        assertEquals(AdvancedNegotiation.Mode.REQUIRED, AdvancedNegotiation.Mode.of("required"));
        assertThrows(IllegalArgumentException.class, () -> AdvancedNegotiation.Mode.of("always"));
        assertFalse(AdvancedNegotiation.Mode.ACCEPTED.offered());
        assertTrue(AdvancedNegotiation.Mode.REQUIRED.offered());
    }

    @Test
    void theAcceptFlagsThatAskForTheNegotiation() {
        assertTrue(AdvancedNegotiation.wanted(0x59, 0x00));     // a listener that requires it
        assertTrue(AdvancedNegotiation.wanted(0x51, 0x01));     // offered and taken up
        assertFalse(AdvancedNegotiation.wanted(0x49, 0x0a));    // an ordinary listener
    }

    private static SecretScope secret(int length) {
        SecretScope scope = SecretScope.allocateShared(length);
        for (int i = 0; i < length; i++) {
            scope.segment().set(ValueLayout.JAVA_BYTE, i, (byte) (i * 13 + 1));
        }
        scope.length(length);
        return scope;
    }

    /**
     * The server's choice has to be one the client offered. Under
     * nativeEncryption=required no "none" is offered for the checksum, and a
     * server that chose AES without one was taken at its word: CBC without
     * integrity, open to bit flips on the path.
     */
    @Test
    void anAlgorithmThatWasNotOfferedIsRefused() throws IOException {
        byte[] required = {NativeEncryption.SHA256, NativeEncryption.SHA384, NativeEncryption.SHA512};
        IOException none = assertThrows(IOException.class,
                () -> AdvancedNegotiation.requireOffered("checksum", 0, required));
        assertTrue(none.getMessage().contains("(none)"), none.getMessage());
        // The advice for a connection inside TLS, which offers "none" alone - and for no other.
        assertFalse(none.getMessage().contains("inside TLS"), none.getMessage());
        for (byte[] offered : new byte[][] {{0}, {17}, {0, 17}}) {
            IOException other = assertThrows(IOException.class,
                    () -> AdvancedNegotiation.requireOffered("encryption", 0x99, offered));
            assertEquals(offered.length == 1 && offered[0] == 0,
                    other.getMessage().contains("nativeEncryption=requested"), other.getMessage());
        }
        assertThrows(IOException.class,
                () -> AdvancedNegotiation.requireOffered("encryption", 0x99, new byte[] {17, 0}));
        AdvancedNegotiation.requireOffered("checksum", NativeEncryption.SHA512, required);
        AdvancedNegotiation.requireOffered("encryption", 0, new byte[] {17, 0});
        AdvancedNegotiation.requireOffered("encryption", NativeEncryption.AES256,
                new byte[] {NativeEncryption.AES256});
    }

    @Test
    void optionalEncryptionStillRequiresIntegrityWhenChosen() throws IOException {
        byte[] offered = {NativeEncryption.SHA256, 0};
        AdvancedNegotiation.requireIntegrity(0, 0, offered);
        AdvancedNegotiation.requireIntegrity(NativeEncryption.AES128, NativeEncryption.SHA256, offered);
        assertThrows(IOException.class,
                () -> AdvancedNegotiation.requireIntegrity(NativeEncryption.AES128, 0, offered));
        assertThrows(IOException.class,
                () -> AdvancedNegotiation.requireIntegrity(0, NativeEncryption.SHA512, offered));
    }
}
