package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The one rule for hosts a cluster announces - MongoDB's members, Kafka's
 * brokers: discovery may reorder the configured hosts, never extend them
 * beyond their domains and what is explicitly allowed.
 */
class SeedDomainsTest {

    @Test
    void theSeedsTheirDomainAndAllowedSuffixes() {
        List<String> seeds = SeedDomains.hostsOf(List.of("db1.corp.example:27017",
                "SASL_SSL://b1.kafka.corp.example:9093", "[2001:db8::1]:9093", "10.0.0.5"));
        assertEquals(List.of("db1.corp.example", "b1.kafka.corp.example", "2001:db8::1",
                "10.0.0.5"), seeds);
        assertTrue(SeedDomains.admits("db1.corp.example", seeds, List.of()));
        assertTrue(SeedDomains.admits("DB2.corp.example", seeds, List.of()), "the seed's domain");
        assertTrue(SeedDomains.admits("b9.kafka.corp.example", seeds, List.of()));
        assertTrue(SeedDomains.admits("2001:db8::1", seeds, List.of()));
        assertFalse(SeedDomains.admits("2001:db8::2", seeds, List.of()), "an address admits itself");
        assertFalse(SeedDomains.admits("10.0.0.6", seeds, List.of()));
        assertFalse(SeedDomains.admits("evil.example", seeds, List.of()));
        assertFalse(SeedDomains.admits("corp.example.evil.example", seeds, List.of()));
        assertTrue(SeedDomains.admits("x.partner.example", seeds,
                SeedDomains.suffixes("*.partner.example")));
        assertFalse(SeedDomains.admits("x.notpartner.example", seeds,
                SeedDomains.suffixes("partner.example")));
    }

    @Test
    void aParentDomainAnybodyMayRegisterUnderAdmitsNothingMore() {
        // A compromised member announcing attacker.co.uk - with a valid public
        // certificate - would otherwise get the login of a client seeded with db.co.uk.
        List<String> icann = List.of("db.co.uk");
        assertFalse(SeedDomains.admits("attacker.co.uk", icann, List.of()));
        assertTrue(SeedDomains.admits("db.co.uk", icann, List.of()), "the seed itself");
        // The private section too: dynamic DNS, hosting platforms.
        List<String> shared = List.of("mydb.duckdns.org");
        assertFalse(SeedDomains.admits("attacker.duckdns.org", shared, List.of()));
        // A registrable domain below the suffix still admits its siblings.
        List<String> own = List.of("a.db.example.co.uk");
        assertTrue(SeedDomains.admits("b.db.example.co.uk", own, List.of()));
        assertFalse(SeedDomains.admits("other.co.uk", own, List.of()));
        // Named explicitly, it is the user's choice.
        assertTrue(SeedDomains.admits("db2.duckdns.org", shared,
                SeedDomains.suffixes("db2.duckdns.org")));
    }

    /**
     * A seed that is a public suffix itself, by a wildcard rule: an EC2 public
     * name is one (*.compute-1.amazonaws.com), and its parent is on the list
     * by no exact entry - checked against the parent alone, every EC2 host in
     * the region was admitted.
     */
    @Test
    void aSeedThatIsAPublicSuffixItselfAdmitsOnlyItself() {
        List<String> ec2 = List.of("ec2-1-2-3-4.compute-1.amazonaws.com");
        assertTrue(SeedDomains.admits("ec2-1-2-3-4.compute-1.amazonaws.com", ec2, List.of()));
        assertFalse(SeedDomains.admits("ec2-5-6-7-8.compute-1.amazonaws.com", ec2, List.of()));
    }

    @Test
    void aSingleLabelSeedAdmitsOnlyItself() {
        // "localhost" has no parent domain to share.
        List<String> seeds = List.of("localhost");
        assertTrue(SeedDomains.admits("localhost", seeds, List.of()));
        assertFalse(SeedDomains.admits("evil.localhost", seeds, List.of()));
    }
}
