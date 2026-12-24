package space.seclume.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.ValueLayout;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import space.seclume.secret.SecretScope;
import space.seclume.secret.SecretUnavailableException;

/**
 * How often a source of temporary credentials is asked, and what becomes of
 * the sets a request may still be on its way with.
 *
 * <p>A source can answer with a set that is already about to expire - the
 * instance metadata service hands out the old one until the next is there.
 * Asked again for every request, each answer was a new generation, and the
 * fourth request closed the credentials the first one had just been signed
 * with: its session token was gone before the request was written.
 */
class TemporaryCredentialsRefreshTest {

    /** A source that counts how often it is asked, with a clock a test moves. */
    private static final class Source extends TemporaryCredentials {
        private Instant now = Instant.parse("2026-11-12T08:00:00Z");
        private long validFor;
        private boolean unreachable;
        private int asked;
        private Runnable slow;
        private final List<SecretScope> handedOut = new ArrayList<>();

        Source(long validForSeconds) {
            this.validFor = validForSeconds;
        }

        @Override
        Instant now() {
            return now;
        }

        @Override
        Fetched fetch() {
            asked++;
            if (slow != null) {
                slow.run();
            }
            if (unreachable) {
                throw new SecretUnavailableException("the source could not be reached");
            }
            SecretScope key = secret("key-" + asked);
            SecretScope token = secret("token-" + asked);
            handedOut.add(key);
            handedOut.add(token);
            return new Fetched("ASIA" + asked, now.plusSeconds(validFor), key, token);
        }

        @Override
        String name() {
            return "test";
        }

        void later(long seconds) {
            now = now.plusSeconds(seconds);
        }

        private static SecretScope secret(String text) {
            SecretScope scope = SecretScope.allocate(32);
            for (int i = 0; i < text.length(); i++) {
                scope.segment().set(ValueLayout.JAVA_BYTE, i, (byte) text.charAt(i));
            }
            scope.length(text.length());
            return scope;
        }
    }

    private final List<Source> sources = new ArrayList<>();

    private Source source(long validForSeconds) {
        Source source = new Source(validForSeconds);
        sources.add(source);
        return source;
    }

    @AfterEach
    void wipe() {
        for (Source source : sources) {
            source.handedOut.forEach(SecretScope::close);
        }
    }

    /**
     * One asks for the next set while the others go on with the one at hand. All of them stood
     * still until the source had answered, or had not.
     */
    @Test
    void theOthersDoNotWaitForTheNextSet() throws Exception {
        Source source = source(3600);
        var first = source.current();
        source.later(3600 - 60);                     // about to expire, and still good
        java.util.concurrent.CountDownLatch asking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        source.slow = () -> {
            asking.countDown();
            try {
                answer.await(30, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        var next = new java.util.concurrent.atomic.AtomicReference<Object>();
        Thread one = Thread.ofPlatform().start(() -> next.set(source.current()));
        assertTrue(asking.await(10, java.util.concurrent.TimeUnit.SECONDS));
        assertSame(first, org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(5), source::current));
        assertEquals(2, source.asked, "and nobody asks a second time");
        answer.countDown();
        one.join(10_000);
        assertNotSame(first, next.get());
        assertSame(next.get(), source.current());
    }

    @Test
    void aSetWithAnHourLeftIsFetchedOnce() {
        Source source = source(3600);
        TemporaryCredentials.Generation first = source.current();
        for (int i = 0; i < 10; i++) {
            source.later(60);
            assertSame(first, source.current());
        }
        assertEquals(1, source.asked);
    }

    @Test
    void fiveMinutesBeforeItsEndTheNextSetIsFetched() {
        Source source = source(3600);
        TemporaryCredentials.Generation first = source.current();
        source.later(3600 - 299);
        TemporaryCredentials.Generation second = source.current();
        assertNotSame(first, second);
        assertEquals("ASIA2", second.accessKeyId);
        assertEquals(2, source.asked);
    }

    /**
     * Two generations' placeholders share nothing but the prefix: they were a
     * process nonce, a count and an identity hash, so one seen in a log named
     * the next. Each is random now, 16 bytes of it.
     */
    @Test
    void placeholdersOfTwoGenerationsAreUnrelated() {
        Source source = source(3600);
        String first = source.current().placeholder;
        source.later(3600 - 299);
        String second = source.current().placeholder;
        String prefix = TemporaryCredentials.TOKEN_PREFIX;
        assertTrue(first.startsWith(prefix) && second.startsWith(prefix));
        String a = first.substring(prefix.length());
        String b = second.substring(prefix.length());
        assertEquals(32, a.length(), first);
        assertEquals(32, b.length(), second);
        int same = 0;
        while (same < a.length() && a.charAt(same) == b.charAt(same)) {
            same++;
        }
        assertTrue(same < 8, "the two placeholders begin alike: " + first + ", " + second);
        assertTrue(!a.contains("-") && !b.contains("-"), "a count is still in it");
    }

    @Test
    void aSetAlreadyNearItsEndIsNotFetchedAgainForEveryRequest() {
        Source source = source(60);                 // what the source has is nearly over
        TemporaryCredentials.Generation signedWith = source.current();
        for (int i = 0; i < 20; i++) {
            assertSame(signedWith, source.current());
        }
        assertEquals(1, source.asked, "one answer is lived with for a few seconds");
        // The request signed with the first set is written now: its token is there.
        assertNotNull(TemporaryCredentials.byPlaceholder(signedWith.placeholder));
        assertEquals(7, signedWith.token.length());
    }

    @Test
    void itIsAskedAgainAfterAFewSeconds() {
        Source source = source(60);
        TemporaryCredentials.Generation first = source.current();
        source.later(TemporaryCredentials.RETRY_SECONDS - 1);
        assertSame(first, source.current());
        source.later(1);
        source.validFor = 3600;                     // the next set is there now
        TemporaryCredentials.Generation second = source.current();
        assertNotSame(first, second);
        assertEquals(2, source.asked);
        source.later(600);
        assertSame(second, source.current());
        assertEquals(2, source.asked);
        // The one before stays for a request that is still on its way with it.
        assertSame(first, TemporaryCredentials.byPlaceholder(first.placeholder));
    }

    @Test
    void aSourceThatCannotBeReachedLeavesTheSetThatIsStillValid() {
        Source source = source(3600);
        TemporaryCredentials.Generation first = source.current();
        source.later(3600 - 200);                   // due, and valid for 200 seconds more
        source.unreachable = true;
        assertSame(first, source.current());
        assertSame(first, source.current());
        assertEquals(2, source.asked, "asked once, then left alone for a few seconds");
        source.later(TemporaryCredentials.RETRY_SECONDS);
        assertSame(first, source.current());
        assertEquals(3, source.asked);
        source.unreachable = false;
        source.later(TemporaryCredentials.RETRY_SECONDS);
        assertEquals("ASIA4", source.current().accessKeyId);
    }

    @Test
    void anExpiredSetIsNotUsedWhenTheSourceCannotBeReached() {
        Source source = source(3600);
        source.current();
        source.later(3601);
        source.unreachable = true;
        assertThrows(SecretUnavailableException.class, source::current);
        assertThrows(SecretUnavailableException.class, source::current);
        assertEquals(3, source.asked, "every request asks: there is nothing to live with");
    }

    @Test
    void withoutAnySetTheFailureIsTheCallers() {
        Source source = source(3600);
        source.unreachable = true;
        assertThrows(SecretUnavailableException.class, source::current);
        source.unreachable = false;
        assertEquals("ASIA2", source.current().accessKeyId);
    }

    /** An Error in the one that asks must not be the last anybody asked. */
    @Test
    void afterAnErrorSomebodyAsksAgain() {
        Source source = source(3600);
        source.current();
        source.later(3600 - 60);
        source.slow = () -> {
            throw new StackOverflowError("a test's");
        };
        assertThrows(StackOverflowError.class, source::current);
        source.slow = null;
        source.current();
        assertEquals(3, source.asked);
    }

    /** ECS gives a path and no token file; what is given in the URL comes first. */
    @Test
    void theContainersAddressAsEcsAndEksGiveIt() {
        var ecs = CredentialSources.container(java.util.Map.of(), java.util.Map.of(
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/1?x=2")::get);
        assertEquals("http://169.254.170.2/v2/credentials/1?x=2", ecs.uri.toString());
        assertEquals("/v2/credentials/1?x=2", CredentialSources.Container.path(ecs.uri));
        assertEquals("/", CredentialSources.Container.path(java.net.URI.create("http://127.0.0.1")));
        assertEquals(null, ecs.tokenFile);
        assertEquals("http://169.254.170.2/mine", CredentialSources.container(java.util.Map.of(
                "container-relative-uri", "mine"), java.util.Map.of(
                "AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.1/other")::get).uri.toString());
        IllegalArgumentException none = assertThrows(IllegalArgumentException.class,
                () -> CredentialSources.container(java.util.Map.of(), name -> null));
        assertTrue(none.getMessage().contains("RELATIVE_URI"), none.getMessage());
        assertThrows(IllegalArgumentException.class, () -> CredentialSources.container(
                java.util.Map.of("container-uri", "http://127.0.0.1/x"), name -> null),
                "a whole address goes with a token");
    }
}
