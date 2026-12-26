package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** A server names another one: whether it is one the URL lists decides who gets the credential. */
class KnownHostsTest {

    @Test
    void theList() {
        assertEquals(List.of(), KnownHosts.list(null));
        assertEquals(List.of(), KnownHosts.list(" , "));
        assertEquals(List.of("a.example.com", ".rabbit.internal", "2001:db8::1", "*"),
                KnownHosts.list("A.example.com, .Rabbit.internal,,[2001:DB8::1],*"));
    }

    @Test
    void whoIsOnIt() {
        List<String> some = KnownHosts.list("a.example.com,.rabbit.internal,[2001:db8::1],10.0.0.7");
        for (String host : new String[] {"a.example.com", "A.EXAMPLE.com", "x.rabbit.internal",
            "x.y.Rabbit.internal", "2001:db8:0:0:0:0:0:1", "[2001:db8::1]", "10.0.0.7"}) {
            assertTrue(KnownHosts.allowed(some, host), host);
        }
        for (String host : new String[] {"b.example.com", "example.com", "xa.example.com",
            "a.example.com.evil.test", "rabbit.internal", "evilrabbit.internal", "2001:db8::2",
            "10.0.0.70", "10.0.0.8", ""}) {
            assertFalse(KnownHosts.allowed(some, host), host);
        }
        assertFalse(KnownHosts.allowed(List.of(), "a.example.com"));
        assertTrue(KnownHosts.allowed(List.of("*"), "anything.test"));
    }

    /** By their digits only: a name is never looked up, and is no address. */
    @Test
    void namesAndAddresses() {
        assertTrue(KnownHosts.same("::1", "[0:0:0:0:0:0:0:1]"));
        assertFalse(KnownHosts.same("::1", "::2"));
        assertFalse(KnownHosts.same("[a", "a"));
        assertFalse(KnownHosts.same("xa]", "a"));
        assertFalse(KnownHosts.same("a", "a]"));
        assertFalse(KnownHosts.same("localhost", "127.0.0.1"));
        assertFalse(KnownHosts.same("127.0.0.1", "localhost"));
        assertTrue(KnownHosts.same("db.example.com", "DB.example.com"));
        for (String host : new String[] {"127.0.0.1", "::1", "[::1]", "2001:db8::1"}) {
            assertTrue(KnownHosts.isAddress(host), host);
        }
        for (String host : new String[] {"", "localhost", "1a.example.com", "a:b", "7up.test"}) {
            assertFalse(KnownHosts.isAddress(host), host);
        }
    }
}
