package space.seclume.field;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import space.seclume.field.EncryptedColumn.Context;
import space.seclume.field.EncryptedColumn.Mode;
import space.seclume.field.EncryptedColumn.Padding;
import space.seclume.secret.SecretProvider;

/**
 * A ciphertext showed its plaintext's length to the byte: a column of
 * diagnoses told "flu" from "pancreatic carcinoma" by length alone. A column
 * can pad now - to multiples of a size, or to powers of two - and only the
 * padded size shows. Padded and unpadded values are read by every column.
 */
class PaddingTest {

    private static SecretProvider key() {
        return new SecretProvider() {
            @Override
            public int writeSecret(MemorySegment target) {
                for (int i = 0; i < 32; i++) {
                    target.set(ValueLayout.JAVA_BYTE, i, (byte) (11 * i + 3));
                }
                return 32;
            }

            @Override
            public int maxSecretLength() {
                return 32;
            }
        };
    }

    private static MemorySegment text(String text) {
        return MemorySegment.ofArray(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String read(EncryptedColumn column, byte[] value) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment target = arena.allocate(Math.max(1, column.plaintextLength(value)));
            int length = column.decrypt(value, target);
            return new String(target.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE),
                    StandardCharsets.UTF_8);
        }
    }

    @Test
    void valuesOfOnePaddedSizeLookAlike() {
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).build()) {
            EncryptedColumn column = keys.column("patients.diagnosis", Mode.RANDOMIZED,
                    Context.OPTIONAL, Padding.toMultipleOf(32));
            Set<Integer> lengths = new HashSet<>();
            for (String diagnosis : new String[] {"", "flu", "fracture", "pancreatic carcin"}) {
                byte[] value = column.encrypt(text(diagnosis));
                lengths.add(value.length);
                assertEquals(diagnosis, read(column, value));
            }
            assertEquals(Set.of(EncryptedColumn.OVERHEAD + 32), lengths,
                    "every value up to 28 bytes is one padded size");
            assertEquals(EncryptedColumn.OVERHEAD + 64,
                    column.encrypt(text("x".repeat(29))).length);
        }
    }

    @Test
    void powersOfTwoShowTheOrderOfMagnitude() {
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).build()) {
            EncryptedColumn column = keys.column("notes.body", Mode.RANDOMIZED, Context.OPTIONAL,
                    Padding.toPowerOfTwo(16));
            assertEquals(EncryptedColumn.OVERHEAD + 16, column.encrypt(text("a")).length);
            assertEquals(EncryptedColumn.OVERHEAD + 32, column.encrypt(text("a".repeat(13))).length);
            assertEquals(EncryptedColumn.OVERHEAD + 1024,
                    column.encrypt(text("a".repeat(600))).length);
            assertEquals("a".repeat(600), read(column, column.encrypt(text("a".repeat(600)))));
        }
    }

    /** Switching padding on needs no migration; rotation finds what to rewrite. */
    @Test
    void paddedAndUnpaddedValuesAreReadByEveryColumn() {
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).build()) {
            EncryptedColumn plain = keys.column("users.ssn", Mode.DETERMINISTIC);
            EncryptedColumn padded = keys.column("users.ssn", Mode.DETERMINISTIC, Context.OPTIONAL,
                    Padding.toMultipleOf(16));
            byte[] old = plain.encrypt(text("123-45-6789"));
            byte[] fresh = padded.encrypt(text("123-45-6789"));
            assertEquals("123-45-6789", read(padded, old));
            assertEquals("123-45-6789", read(plain, fresh));
            assertTrue(padded.needsReencryption(old), "an unpadded value in a padding column");
            assertFalse(padded.needsReencryption(fresh));
            assertFalse(plain.needsReencryption(fresh), "padding is never taken off");
            assertArrayEquals(fresh, padded.reencrypt(old), "deterministic: the same padded value");
            assertArrayEquals(fresh, padded.searchTerms(text("123-45-6789")).get(0),
                    "a search finds the padded value");
        }
    }

    /**
     * A new primary key took the padding off in a column that no longer names it: after the
     * rotation the length showed that the padding was there to hide.
     */
    @Test
    void aRotationLeavesThePaddingOn() {
        var one = key();
        var two = key();
        for (Mode mode : Mode.values()) {
            for (Padding before : new Padding[] {Padding.toMultipleOf(64), Padding.toPowerOfTwo(24)}) {
                try (FieldKeys old = FieldKeys.builder().key(1, one).build();
                     FieldKeys keys = FieldKeys.builder().key(1, one).key(2, two).primary(2).build()) {
                    byte[] was = old.column("t.c", mode, Context.OPTIONAL, before).encrypt(text("ab"));
                    EncryptedColumn now = keys.column("t.c", mode, Context.OPTIONAL,
                            Padding.NONE.formerly(before));
                    byte[] rotated = now.reencrypt(was);
                    assertEquals(2, now.keyId(rotated));
                    assertEquals(was.length, rotated.length);
                    assertEquals("ab", read(now, rotated));
                    assertFalse(now.needsReencryption(rotated));
                    if (mode == Mode.DETERMINISTIC) {
                        assertTrue(finds(now, "ab", rotated));
                    }
                    byte[] plain = old.column("t.c", mode).encrypt(text("ab"));
                    assertEquals(plain.length, now.reencrypt(plain).length, "none is put on either");
                    EncryptedColumn pads = keys.column("t.c", mode, Context.OPTIONAL,
                            Padding.toMultipleOf(128));
                    assertEquals(EncryptedColumn.OVERHEAD + 128, pads.reencrypt(was).length);
                }
            }
        }
    }

    /** The flag is authenticated: a value whose padding bit is flipped does not open. */
    @Test
    void thePaddingFlagCannotBeFlipped() {
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).build()) {
            EncryptedColumn column = keys.column("t.c", Mode.RANDOMIZED, Context.OPTIONAL,
                    Padding.toMultipleOf(16));
            byte[] value = column.encrypt(text("secret"));
            value[1] ^= EncryptedColumn.PADDED;
            assertThrows(FieldEncryptionException.class, () -> read(column, value));
        }
    }

    @Test
    void sizesOutOfRangeAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> Padding.toMultipleOf(1));
        assertThrows(IllegalArgumentException.class, () -> Padding.toMultipleOf(65537));
        assertThrows(IllegalArgumentException.class, () -> Padding.toPowerOfTwo(0));
    }

    /** A row written before the padding was turned on is searched for as well, under every key. */
    @Test
    void aSearchFindsWhatWasWrittenBeforeThePadding() {
        var one = key();
        var two = key();
        try (FieldKeys before = FieldKeys.builder().key(1, one).build();
             FieldKeys keys = FieldKeys.builder().key(1, one).key(2, two).primary(2).build()) {
            byte[] old = before.column("users.ssn", Mode.DETERMINISTIC).encrypt(text("123-45-6789"));
            EncryptedColumn padded = keys.column("users.ssn", Mode.DETERMINISTIC, Context.OPTIONAL,
                    Padding.toMultipleOf(16));
            java.util.List<byte[]> terms = padded.searchTerms(text("123-45-6789"));
            assertEquals(4, terms.size());
            assertArrayEquals(padded.encrypt(text("123-45-6789")), terms.get(0));
            assertEquals(1, terms.stream().filter(term -> java.util.Arrays.equals(term, old))
                    .count(), "the old row was not found");
            assertEquals(2, keys.column("users.ssn", Mode.DETERMINISTIC)
                    .searchTerms(text("123-45-6789")).size());
        }
    }

    private static boolean finds(EncryptedColumn column, String value, byte[] stored) {
        return column.searchTerms(text(value)).stream()
                .anyMatch(term -> java.util.Arrays.equals(term, stored));
    }

    /**
     * Another padding, or none any more: a deterministic value is another one then, and the
     * rows written before were not found - nor named by needsReencryption as to be rewritten.
     */
    @Test
    void aSearchFindsWhatWasWrittenWithAnEarlierPadding() {
        String value = "123-45-6789";
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).key(2, key()).build()) {
            Padding[] all = {Padding.NONE, Padding.toMultipleOf(32), Padding.toMultipleOf(48),
                Padding.toPowerOfTwo(16), Padding.toPowerOfTwo(24)};
            for (Padding before : all) {
                byte[] old = keys.column("users.ssn", Mode.DETERMINISTIC, Context.OPTIONAL, before)
                        .encrypt(text(value));
                for (Padding now : all) {
                    EncryptedColumn told = keys.column("users.ssn", Mode.DETERMINISTIC,
                            Context.OPTIONAL, now.formerly(before));
                    assertTrue(finds(told, value, old), before + " to " + now);
                    assertArrayEquals(told.encrypt(text(value)),
                            told.searchTerms(text(value)).get(0), "the present one first");
                    assertEquals(told.searchTerms(text("another")).size(),
                            told.searchTerms(text(value)).size(), "as many for every value");
                    assertEquals(value, read(told, told.reencrypt(old)));
                }
            }
            EncryptedColumn now = keys.column("users.ssn", Mode.DETERMINISTIC, Context.OPTIONAL,
                    Padding.toMultipleOf(48).formerly(all[1], all[3]));
            assertEquals(2 * 4, now.searchTerms(text(value)).size());
        }
    }

    /** What the present padding cannot have written is to be written again; as far as it shows. */
    @Test
    void aValueOfAnotherPaddingIsToBeWrittenAgain() {
        Object[][] cases = {{Padding.toMultipleOf(32), 5, Padding.toMultipleOf(64), true},
            {Padding.toMultipleOf(32), 50, Padding.toMultipleOf(64), false},
            {Padding.toMultipleOf(64), 5, Padding.toMultipleOf(32), false},
            {Padding.toMultipleOf(48), 5, Padding.toPowerOfTwo(16), true},
            {Padding.toMultipleOf(96), 5, Padding.toPowerOfTwo(24), false},
            {Padding.toMultipleOf(120), 5, Padding.toPowerOfTwo(24), true},
            {Padding.toPowerOfTwo(16), 5, Padding.toPowerOfTwo(64), true},
            {Padding.toPowerOfTwo(16), 5, Padding.toMultipleOf(16), false}};
        try (FieldKeys keys = FieldKeys.builder().key(1, key()).build()) {
            for (Object[] c : cases) {
                byte[] old = keys.column("t.c", Mode.RANDOMIZED, Context.OPTIONAL, (Padding) c[0])
                        .encrypt(text("a".repeat((int) c[1])));
                EncryptedColumn now = keys.column("t.c", Mode.RANDOMIZED, Context.OPTIONAL,
                        (Padding) c[2]);
                assertEquals(c[3], now.needsReencryption(old), c[0] + " to " + c[2]);
                assertFalse(now.needsReencryption(now.reencrypt(old)));
            }
        }
    }
}
