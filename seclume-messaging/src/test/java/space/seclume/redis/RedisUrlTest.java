package space.seclume.redis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import org.junit.jupiter.api.Test;

/** What a Redis URL says, and that nothing it says is passed over. */
class RedisUrlTest {

    private static final String SECRET = "provider=file&path=/run/secrets/redis";
    private static final String PIN = "sha256/" + "A".repeat(43) + "=";

    private static String refusal(String url) {
        return assertThrows(IllegalArgumentException.class, () -> RedisUrl.parse(url)).getMessage();
    }

    /** One letter short of "only this server", and the password went out in the clear. */
    @Test
    void aPinWithoutTlsIsRefused() {
        assertNotNull(RedisUrl.parse("rediss://cache?" + SECRET + "&tlsPin=" + PIN).trust());
        for (String[] wrong : new String[][] {{"redis://cache?", "write rediss://"},
            {"redis-sentinel://cache?sentinelMasterId=m&", "write rediss-sentinel://"}}) {
            for (String trust : new String[] {"tlsPin=" + PIN, "tls-pin=" + PIN,
                "tlsRootCert=/ca.pem"}) {
                String why = refusal(wrong[0] + SECRET + "&" + trust);
                assertTrue(why.contains(wrong[1]), why);
            }
        }
    }

    @Test
    void whatNobodyReadsIsRefused() {
        assertTrue(refusal("rediss://cache?" + SECRET + "&tlsPin").contains("(is it tlsPin?) has no value"));
        assertTrue(refusal("redis://cache?" + SECRET + "&ssl=true").contains("option 3 of the URL is none"));
        assertTrue(refusal("rediss://cache?" + SECRET + "&timout=5").contains("(is it timeout?) is none"));
        assertTrue(refusal("rediss://cache?" + SECRET + "&timeout=5&timeout=6")
                .contains("option 4 of the URL has the name of option 3"));
        assertTrue(refusal("rediss://cache?" + SECRET + "&sentinelUser=s")
                .contains("sentinelMasterId"));
        assertTrue(refusal("rediss://cache?" + SECRET + "&sentinelAuth=true")
                .contains("sentinelMasterId"));
        assertTrue(refusal("rediss-sentinel://s?sentinelMasterId=m&" + SECRET
                + "&sentinel-provider=file&sentinel-path=/s&sentinel-pth=/x").contains("option 6 of the URL is none"));
    }

    @Test
    void aTimeoutIsANumberAndZeroIsNone() {
        RedisUrl url = RedisUrl.parse("redis://cache?" + SECRET + "&timeout=0&connectTimeout=1");
        assertEquals(0, url.timeout());
        assertEquals(1, url.connectTimeout());
        assertEquals(2000, RedisUrl.parse("redis://cache?" + SECRET).timeout());
        assertEquals(5000, RedisUrl.parse("redis://cache?" + SECRET).connectTimeout());
        for (String wrong : new String[] {"timeout=-1", "timeout=2s", "connectTimeout=0",
            "connectTimeout="}) {
            assertTrue(refusal("redis://cache?" + SECRET + "&" + wrong)
                    .contains("is a number of milliseconds"), wrong);
        }
    }

    /** An address is the same however it is written, and a resolver writes it its own way. */
    @Test
    void anIpv6NodeIsTheSameHoweverItIsWritten() {
        RedisUrl url = RedisUrl.parse("rediss://[2001:db8::1]:6380,cache?" + SECRET
                + "&cluster-hosts=.nodes.example.com,2001:db8::7");
        for (String same : new String[] {"2001:db8::1", "2001:db8:0:0:0:0:0:1", "2001:DB8::1",
            "[2001:db8::1]"}) {
            assertTrue(url.mayReceive(same), same);
            assertTrue(url.isListedNode(same, 6380), same);
            assertFalse(url.isListedNode(same, 6381), same);
        }
        assertTrue(url.mayReceive("2001:db8:0:0:0:0:0:7"));
        assertTrue(url.mayReceive("a.nodes.example.com"));
        assertTrue(url.mayReceive("CACHE"));
        for (String other : new String[] {"2001:db8::2", "nodes.example.com", "cache.evil", "10.0.0.1",
            "cache.default.svc.cluster.local"}) {
            assertFalse(url.mayReceive(other), other);
        }
    }

    /** The name a DNS search list completed is not the one the application wrote. */
    @Test
    void aResolvedAddressKeepsTheNameThatWasAskedFor() throws Exception {
        InetSocketAddress asked = InetSocketAddress.createUnresolved("redis", 6379);
        InetSocketAddress found = new InetSocketAddress(InetAddress.getByAddress(
                "redis.default.svc.cluster.local", new byte[] {10, 0, 0, 9}), 6379);
        InetSocketAddress kept = (InetSocketAddress) AskedNames.named(asked, found);
        assertEquals("redis", kept.getHostString());
        assertEquals(found.getAddress(), kept.getAddress());
        assertEquals(6379, kept.getPort());
        InetSocketAddress same = new InetSocketAddress(InetAddress.getByAddress("redis",
                new byte[] {10, 0, 0, 9}), 6379);
        assertSame(same, AskedNames.named(asked, same));
        assertSame(asked, AskedNames.named(asked, asked), "not resolved: nothing to keep");

        InetSocketAddress v6 = InetSocketAddress.createUnresolved("2001:db8::1", 6379);
        InetSocketAddress written = new InetSocketAddress(InetAddress.ofLiteral("2001:db8::1"), 6379);
        assertEquals(written.getAddress(), ((InetSocketAddress) AskedNames.named(v6, written))
                .getAddress());
    }
}
