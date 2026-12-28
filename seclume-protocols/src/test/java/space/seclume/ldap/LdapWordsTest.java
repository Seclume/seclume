package space.seclume.ldap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

/**
 * Why a server refused StartTLS goes into the exception - and comes in the clear, from whoever is
 * on the way: a line break in it began a line of its own in the log.
 */
class LdapWordsTest {

    @Test
    void whatTheServerSaysIsOneLineInAMessageAndAsItIsForJndi() throws Exception {
        byte[] words = "no\n2026-12-27 INFO bind of cn=admin".getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        message.writeBytes(new byte[] {0x30, (byte) (3 + 2 + 7 + words.length), 0x02, 0x01, 0x01,
            0x78, (byte) (7 + words.length), 0x0a, 0x01, 0x34, 0x04, 0x00, 0x04, (byte) words.length});
        message.writeBytes(words);
        LdapSocket.ParsedResult answer = LdapSocket.response(message.toByteArray(), message.size(),
                0x78);
        assertEquals(0x34, answer.resultCode());
        assertEquals("no\\x0a2026-12-27 INFO bind of cn=admin", answer.diagnostic());
        assertArrayEquals(words, answer.diagBytes());
    }
}
