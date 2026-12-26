package space.seclume.ldap;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.List;

/**
 * Follows the messages an LDAP server sends, however the reads cut them, and says which
 * bytes belong to a {@code BindResponse}.
 *
 * <p>Only that answer may repeat the password it was sent, and only it is searched for it.
 * Searching what came after it as well, up to 64 KB, starred out every four characters a
 * directory entry had in common with the password - the entry was wrong, and whoever may
 * write an attribute and read it back could ask for the password piece by piece.
 */
final class LdapAnswers {

    private static final int SEQUENCE = 0x30;
    private static final int INTEGER = 0x02;
    static final int BIND_RESPONSE = 0x61;

    /** The start of a message: tag, length, message id and the operation's tag. */
    private final byte[] head = new byte[13]; // seclume-allow: the head of a server's message, no secret
    private int held;
    /** Bytes of the current message still to come. */
    private long left;
    private boolean bindResponse;
    /** No LDAP message where one should start: nothing more can be told apart. */
    private boolean lost;

    /** A run of a chunk, and whether the BindResponse ends with it. */
    record Range(long from, long to, boolean last) {
    }

    /** Whether what arrives is no longer understood. */
    boolean lost() {
        return lost;
    }

    /** The runs of {@code chunk} that belong to a BindResponse. */
    List<Range> follow(MemorySegment chunk) {
        List<Range> found = List.of();
        long at = 0;
        while (at < chunk.byteSize() && !lost) {
            if (left == 0) {
                head[held++] = chunk.get(ValueLayout.JAVA_BYTE, at++);
                readHead();
                continue;
            }
            long end = at + Math.min(left, chunk.byteSize() - at);
            left -= end - at;
            if (bindResponse) {
                if (found.isEmpty()) {
                    found = new ArrayList<>(1);
                }
                found.add(new Range(at, end, left == 0));
            }
            at = end;
        }
        return found;
    }

    /** Looks at what is held of the head; sets {@link #left} once it says enough. */
    private void readHead() {
        if ((head[0] & 0xff) != SEQUENCE) {
            lost = true;
            return;
        }
        if (held < 2) {
            return;
        }
        int first = head[1] & 0xff;
        int lengthBytes = first < 0x80 ? 0 : first & 0x7f;
        if (first == 0x80 || lengthBytes > 4) {
            lost = true;
            return;
        }
        if (held < 2 + lengthBytes) {
            return;
        }
        long content = first < 0x80 ? first : 0;
        for (int i = 0; i < lengthBytes; i++) {
            content = content << 8 | (head[2 + i] & 0xff);
        }
        int id = 2 + lengthBytes;
        if (content < 5) {                             // an id and an operation, at least
            lost = true;
            return;
        }
        if (held < id + 2) {
            return;
        }
        int idLength = head[id + 1];
        if (head[id] != INTEGER || idLength < 1 || idLength > 4) {
            lost = true;
            return;
        }
        int operation = id + 2 + idLength;
        if (held <= operation) {
            return;
        }
        bindResponse = (head[operation] & 0xff) == BIND_RESPONSE;
        left = content - (operation + 1 - id);
        held = 0;
        if (left < 0) {
            lost = true;
        }
    }
}
