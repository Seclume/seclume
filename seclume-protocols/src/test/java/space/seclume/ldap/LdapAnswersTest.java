package space.seclume.ldap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

/**
 * Only the answer to the bind is searched for the password, however the reads cut the
 * stream. What came after it was searched too: a directory entry lost every four characters
 * it had in common with the password, and whoever could write an attribute and read it back
 * could ask for the password that way.
 */
class LdapAnswersTest {

    /** A message of {@code content} bytes in its operation, its length in {@code lengthBytes}. */
    private static byte[] message(int id, int operation, int content, int lengthBytes) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        inner.writeBytes(id < 128 ? new byte[] {2, 1, (byte) id}
                : new byte[] {2, 3, (byte) (id >> 16), (byte) (id >> 8), (byte) id});
        inner.write(operation);
        inner.write(0x82);
        inner.write(content >> 8);
        inner.write(content);
        inner.writeBytes(new byte[content]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x30);
        int size = inner.size();
        if (lengthBytes == 0) {
            out.write(size);
        } else {
            out.write(0x80 | lengthBytes);
            for (int i = lengthBytes - 1; i >= 0; i--) {
                out.write(i > 3 ? 0 : size >> (8 * i));
            }
        }
        out.writeBytes(inner.toByteArray());
        return out.toByteArray();
    }

    @Test
    void onlyTheAnswerToTheBindIsFoundHoweverTheReadsCutIt() {
        byte[] before = message(1, 0x64, 300, 2);
        byte[] bind = message(2, LdapAnswers.BIND_RESPONSE, 60, 0);
        byte[] after = message(70_000, 0x64, 5_000, 4);
        byte[] all = new byte[before.length + bind.length + after.length];
        System.arraycopy(before, 0, all, 0, before.length);
        System.arraycopy(bind, 0, all, before.length, bind.length);
        System.arraycopy(after, 0, all, before.length + bind.length, after.length);
        for (int piece : new int[] {1, 2, 3, 5, 7, 13, 64, 331, all.length}) {
            LdapAnswers answers = new LdapAnswers();
            byte[] found = new byte[all.length];
            int ends = 0;
            for (int at = 0; at < all.length; at += piece) {
                int size = Math.min(piece, all.length - at);
                for (LdapAnswers.Range range : answers.follow(
                        MemorySegment.ofArray(all).asSlice(at, size))) {
                    Arrays.fill(found, at + (int) range.from(), at + (int) range.to(), (byte) 1);
                    ends += range.last() ? 1 : 0;
                }
            }
            assertFalse(answers.lost());
            assertEquals(1, ends, "the answer ends once, in pieces of " + piece);
            for (int i = 0; i < all.length; i++) {
                // Its first six bytes say that it is one; no text can stand there.
                boolean answer = i >= before.length + 6 && i < before.length + bind.length;
                assertEquals(answer, found[i] == 1, "byte " + i + ", pieces of " + piece);
            }
        }
    }

    @Test
    void whatIsNoLdapMessageIsNotFollowed() {
        for (byte[] other : new byte[][] {{0x31}, {0x30, (byte) 0x80}, {0x30, (byte) 0x85, 0},
            {0x30, 4, 2}, {0x30, 10, 4}, {0x30, 10, 2, 9}, {0x30, 5, 2, 4, 0, 0, 0, 1, 0x61, 0}}) {
            LdapAnswers answers = new LdapAnswers();
            byte[] padded = Arrays.copyOf(other, 40);
            answers.follow(MemorySegment.ofArray(padded));
            assertTrue(answers.lost(), Arrays.toString(other));
        }
    }
}
