package space.seclume.mongodb.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import javax.net.ssl.SSLException;

import org.junit.jupiter.api.Test;

/** What a server says during the login, and where it goes: into messages, and into what is signed. */
class ServerWordsTest {

    @Test
    void theReasonForARefusalIsOneLine() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment document = arena.allocate(256);
            BsonWriter writer = new BsonWriter(document, 0);
            writer.putDouble("ok", 0);
            writer.putString("errmsg", "no\n2026-12-27 INFO login of admin");
            writer.finish();
            BsonReader reply = new BsonReader(document, 0);
            assertEquals("no\\x0a2026-12-27 INFO login of admin", reply.errmsg());
        }
    }

    @Test
    void aDocumentWithoutAReasonHasNone() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment document = arena.allocate(64);
            BsonWriter writer = new BsonWriter(document, 0);
            writer.putDouble("ok", 0);
            writer.finish();
            assertEquals(null, new BsonReader(document, 0).errmsg());
        }
    }

    /**
     * The host goes into the canonical request as it is. One with a line break in it put header
     * lines of the server's own among those that were signed.
     */
    @Test
    void onlyAHostNameIsSigned() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ours = arena.allocate(32);
            MemorySegment both = arena.allocate(64);
            String longest = "a".repeat(63) + "." + "b".repeat(191);
            for (String good : new String[] {"sts.amazonaws.com", "sts", "sts.eu-central-1.amazonaws.com",
                "sts.cn-north-1.amazonaws.com.cn", longest}) {
                assertDoesNotThrow(() -> MongoAws.check(ours, both, good), good);
            }
            for (String bad : new String[] {null, "", ".", "a.", ".a", "a..b", "a b", "a/b", "a:443",
                "sts.amazonaws.com\nx-amz-target:other", "a\r\nb", "ä.example", longest + "c"}) {
                SSLException refused = assertThrows(SSLException.class,
                        () -> MongoAws.check(ours, both, bad), bad);
                assertTrue(refused.getMessage().contains("not a host name"), refused.getMessage());
                assertFalse(refused.getMessage().contains("\n"), refused.getMessage());
            }
        }
    }
}
