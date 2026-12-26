package space.seclume.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * How often a workload's credentials source is asked. Kept until five minutes
 * before they expire - and a source that answers with credentials already
 * inside those five minutes was asked again for every single use, a round trip
 * to the metadata service each time, under the lock every user waits for.
 */
class AwsInstanceRoleRefreshTest {

    /** A clock a test moves. */
    private static final class Moving extends Clock {
        private Instant now = Instant.parse("2026-11-12T08:00:00Z");

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        void later(long seconds) {
            now = now.plusSeconds(seconds);
        }
    }

    private final Moving clock = new Moving();
    private long validFor = 3600;
    private boolean unreachable;
    private boolean empty;
    private int asked;
    private AwsInstanceRole.Fetched answered;
    private final AwsInstanceRole role = new AwsInstanceRole(() -> {
        asked++;
        if (empty) {
            return null;
        }
        if (unreachable) {
            throw new SecretUnavailableException("the metadata service could not be reached");
        }
        answered = new AwsInstanceRole.Fetched("ASIA" + asked,
                clock.instant().plusSeconds(validFor), secret("key-" + asked),
                secret("token-" + asked));
        return answered;
    }, clock);

    @AfterEach
    void wipe() {
        role.close();
    }

    private static SecretScope secret(String text) {
        SecretScope scope = SecretScope.allocate(32);
        for (int i = 0; i < text.length(); i++) {
            scope.segment().set(ValueLayout.JAVA_BYTE, i, (byte) text.charAt(i));
        }
        scope.length(text.length());
        return scope;
    }

    /** The access key id and the secret key the role hands out now - test values, no secrets. */
    private String current() {
        return role.use((id, key, token) -> {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(32);
                int length = key.writeSecret(out);
                StringBuilder text = new StringBuilder(id).append('/');
                for (int i = 0; i < length; i++) {
                    text.append((char) out.get(ValueLayout.JAVA_BYTE, i));
                }
                return text.toString();
            }
        });
    }

    @Test
    void credentialsWithAnHourLeftAreFetchedOnce() {
        for (int i = 0; i < 10; i++) {
            assertEquals("ASIA1/key-1", current());
            clock.later(60);
        }
        assertEquals(1, asked);
    }

    @Test
    void fiveMinutesBeforeTheirEndTheNextAreFetched() {
        assertEquals("ASIA1/key-1", current());
        AwsInstanceRole.Fetched first = answered;
        clock.later(3600 - 299);
        assertEquals("ASIA2/key-2", current());
        assertEquals(2, asked);
        assertThrows(IllegalStateException.class, first.secretKey()::secret, "the old key is kept");
        assertThrows(IllegalStateException.class, first.sessionToken()::secret);
        assertEquals(clock.instant().plusSeconds(3600), role.validUntil());
    }

    @Test
    void credentialsAlreadyNearTheirEndAreNotFetchedForEveryUse() {
        validFor = 60;                              // what the source has is nearly over
        for (int i = 0; i < 20; i++) {
            assertEquals("ASIA1/key-1", current());
        }
        assertEquals(1, asked, "one answer is lived with for a few seconds");
        clock.later(AwsInstanceRole.RETRY_SECONDS);
        validFor = 3600;                            // the next ones are there now
        assertEquals("ASIA2/key-2", current());
        clock.later(600);
        assertEquals("ASIA2/key-2", current());
        assertEquals(2, asked);
    }

    @Test
    void aSourceThatCannotBeReachedLeavesWhatIsStillValid() {
        assertEquals("ASIA1/key-1", current());
        clock.later(3600 - 200);                    // due, and valid for 200 seconds more
        unreachable = true;
        assertEquals("ASIA1/key-1", current());
        assertEquals("ASIA1/key-1", current());
        assertEquals(2, asked, "asked once, then left alone for a few seconds");
        clock.later(AwsInstanceRole.RETRY_SECONDS);
        assertEquals("ASIA1/key-1", current());
        assertEquals(3, asked);
        unreachable = false;
        clock.later(AwsInstanceRole.RETRY_SECONDS);
        assertEquals("ASIA4/key-4", current());
    }

    @Test
    void anEmptyAnswerCannotExtendCredentialsPastTheirExpiry() {
        assertEquals("ASIA1/key-1", current());
        clock.later(3599);
        empty = true;
        assertEquals("ASIA1/key-1", current());
        assertEquals(2, asked);
        clock.later(1);
        assertThrows(SecretUnavailableException.class, this::current);
        assertEquals(3, asked);
        empty = false;
        assertEquals("ASIA4/key-4", current());
    }

    @Test
    void expiredAnswersAreWipedAndDoNotReplaceAValidKey() {
        validFor = 0;
        assertThrows(SecretUnavailableException.class, this::current);
        assertThrows(IllegalStateException.class, answered.secretKey()::segment);
        assertThrows(IllegalStateException.class, answered.sessionToken()::segment);
        validFor = 3600;
        assertEquals("ASIA2/key-2", current());
        clock.later(3500);
        validFor = -1;
        assertEquals("ASIA2/key-2", current());
        assertThrows(IllegalStateException.class, answered.secretKey()::segment);
        assertThrows(IllegalStateException.class, answered.sessionToken()::segment);
    }

    @Test
    void aSlowRefreshCannotReplaceTheNewerSetFetchedAtExpiry() throws Exception {
        var asking = new java.util.concurrent.CountDownLatch(1);
        var answer = new java.util.concurrent.CountDownLatch(1);
        var times = new java.util.concurrent.atomic.AtomicInteger();
        var slow = new AwsInstanceRole(() -> {
            int time = times.incrementAndGet();
            if (time == 2) {
                asking.countDown();
                try {
                    if (!answer.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                        throw new AssertionError("no response");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
            }
            return new AwsInstanceRole.Fetched("ASIA" + time, clock.instant().plusSeconds(3600),
                    secret("key-" + time), secret("token-" + time));
        }, clock);
        try {
            assertEquals("ASIA1", slow.use((id, key, token) -> id));
            clock.later(3599);
            var pending = new java.util.concurrent.FutureTask<>(
                    () -> slow.use((id, key, token) -> id));
            Thread.ofPlatform().start(pending);
            org.junit.jupiter.api.Assertions.assertTrue(
                    asking.await(10, java.util.concurrent.TimeUnit.SECONDS));
            clock.later(1);
            assertEquals("ASIA3", slow.use((id, key, token) -> id));
            answer.countDown();
            assertEquals("ASIA3", pending.get(10, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals("ASIA3", slow.use((id, key, token) -> id));
            assertEquals(3, times.get());
        } finally {
            answer.countDown();
            slow.close();
        }
    }

    /** Wiped and fetched anew meanwhile: two changes, and they must not cancel each other out. */
    @Test
    void aSlowRefreshCannotReplaceTheSetFetchedAfterACheckpoint() throws Exception {
        var asking = new java.util.concurrent.CountDownLatch(1);
        var answer = new java.util.concurrent.CountDownLatch(1);
        var times = new java.util.concurrent.atomic.AtomicInteger();
        var slow = new AwsInstanceRole(() -> {
            int time = times.incrementAndGet();
            if (time == 2) {
                asking.countDown();
                try {
                    if (!answer.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                        throw new AssertionError("no response");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
            }
            return new AwsInstanceRole.Fetched("ASIA" + time, clock.instant().plusSeconds(3600),
                    secret("key-" + time), secret("token-" + time));
        }, clock);
        try {
            assertEquals("ASIA1", slow.use((id, key, token) -> id));
            clock.later(3599);
            var pending = new java.util.concurrent.FutureTask<>(
                    () -> slow.use((id, key, token) -> id));
            Thread.ofPlatform().start(pending);
            org.junit.jupiter.api.Assertions.assertTrue(
                    asking.await(10, java.util.concurrent.TimeUnit.SECONDS));
            slow.close();                           // a checkpoint
            assertEquals("ASIA3", slow.use((id, key, token) -> id));
            answer.countDown();
            assertEquals("ASIA3", pending.get(10, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals("ASIA3", slow.use((id, key, token) -> id));
            assertEquals(3, times.get());
        } finally {
            answer.countDown();
            slow.close();
        }
    }

    /** Said once per attempt, by the failure's kind: its message may quote what the source sent. */
    @Test
    void aFailedRefreshIsSaidWithoutTheSourcesWords() {
        var records = new java.util.concurrent.CopyOnWriteArrayList<java.util.logging.LogRecord>();
        var thread = Thread.currentThread().threadId();
        var handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getLongThreadID() == thread) {
                    records.add(record);
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        var logger = java.util.logging.Logger.getLogger(AwsInstanceRole.class.getName());
        logger.addHandler(handler);
        try {
            current();
            clock.later(3600 - 200);
            unreachable = true;
            current();
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(1, records.size());
        assertEquals(java.util.logging.Level.WARNING, records.getFirst().getLevel());
        String said = records.getFirst().getMessage();
        org.junit.jupiter.api.Assertions.assertTrue(
                said.endsWith(": SecretUnavailableException"), said);
    }

    @Test
    void expiredCredentialsAreNotUsedWhenTheSourceCannotBeReached() {
        assertEquals("ASIA1/key-1", current());
        clock.later(3601);
        unreachable = true;
        assertThrows(SecretUnavailableException.class, this::current);
        assertThrows(SecretUnavailableException.class, this::current);
        assertEquals(3, asked, "every use asks: there is nothing to live with");
        unreachable = false;
        assertEquals("ASIA4/key-4", current());
    }

    @Test
    void afterTheyWereWipedTheyAreFetchedAtOnce() {
        validFor = 60;
        assertEquals("ASIA1/key-1", current());
        role.close();                               // a checkpoint drops them
        assertEquals("ASIA2/key-2", current());
        assertEquals(2, asked);
    }

    /** One use over the network, and every other one of the process stood behind it. */
    @Test
    void usesDoNotWaitForEachOther() throws Exception {
        assertEquals("ASIA1/key-1", current());
        String within = role.use((id, key, token) -> {
            var other = new java.util.concurrent.FutureTask<>(this::current);
            Thread.ofPlatform().start(other);
            try {
                String seen = other.get(10, java.util.concurrent.TimeUnit.SECONDS);
                role.close();                       // a checkpoint, or the next set, meanwhile
                try (Arena arena = Arena.ofConfined()) {
                    assertEquals(5, key.writeSecret(arena.allocate(32)));
                    assertEquals(7, token.writeSecret(arena.allocate(32)));
                }
                return seen;
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
        assertEquals("ASIA1/key-1", within);
    }

    /** While one asks for the next set the others go on; after an Error somebody asks again. */
    @Test
    void theOthersGoOnWhileOneAsks() throws Exception {
        java.util.concurrent.CountDownLatch asking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger times =
                new java.util.concurrent.atomic.AtomicInteger();
        AwsInstanceRole slow = new AwsInstanceRole(() -> {
            int time = times.incrementAndGet();
            if (time == 2) {
                asking.countDown();
                try {
                    answer.await(30, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new StackOverflowError("a test's");
            }
            return new AwsInstanceRole.Fetched("ASIA" + time, clock.instant().plusSeconds(3600),
                    secret("key-" + time), secret("token-" + time));
        }, clock);
        AwsInstanceRole.TimedUse<String> named = (id, key, token, until) -> id + " "
                + java.time.Duration.between(clock.instant(), until).toSeconds();
        assertEquals("ASIA1 3600", slow.useTimed(named));
        clock.later(3600 - 60);
        var one = new java.util.concurrent.FutureTask<>(() -> slow.useTimed(named));
        Thread.ofPlatform().start(one);
        org.junit.jupiter.api.Assertions.assertTrue(
                asking.await(10, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals("ASIA1 60", org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(5), () -> slow.useTimed(named)));
        assertEquals(2, times.get());
        answer.countDown();
        assertThrows(java.util.concurrent.ExecutionException.class,
                () -> one.get(10, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals("ASIA3 3600", slow.useTimed(named));
        assertEquals(clock.instant().plusSeconds(3600), slow.validUntil());
        slow.close();
    }

    /** A checkpoint wipes what there is; a set asked for before it came afterwards, and stayed. */
    @Test
    void whatWasAskedForBeforeACheckpointIsNotKept() throws Exception {
        var ofTwo = new java.util.concurrent.CountDownLatch[] {
            new java.util.concurrent.CountDownLatch(1), new java.util.concurrent.CountDownLatch(1)};
        java.util.concurrent.atomic.AtomicInteger times =
                new java.util.concurrent.atomic.AtomicInteger();
        java.util.List<SecretScope> second = new java.util.concurrent.CopyOnWriteArrayList<>();
        boolean[] refused = {false};
        AwsInstanceRole slow = new AwsInstanceRole(() -> {
            int time = times.incrementAndGet();
            SecretScope key = secret("key-" + time);
            SecretScope token = secret("token-" + time);
            if (time == 2 || time == 4) {
                second.add(key);
                second.add(token);
                ofTwo[0].countDown();
                try {
                    ofTwo[1].await(30, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (refused[0]) {
                key.close();
                token.close();
                throw new SecretUnavailableException("a refusal");
            }
            return new AwsInstanceRole.Fetched("ASIA" + time, clock.instant().plusSeconds(3600),
                    key, token);
        }, clock);
        try {
            assertEquals("ASIA1", slow.use((id, key, token) -> id));
            clock.later(3600 - 200);
            var asked = new java.util.concurrent.FutureTask<>(
                    () -> slow.use((id, key, token) -> id));
            Thread.ofPlatform().start(asked);
            org.junit.jupiter.api.Assertions.assertTrue(
                    ofTwo[0].await(10, java.util.concurrent.TimeUnit.SECONDS));
            slow.close();
            ofTwo[1].countDown();
            assertEquals("ASIA3", asked.get(10, java.util.concurrent.TimeUnit.SECONDS));
            for (SecretScope each : second) {
                assertThrows(IllegalStateException.class, each::segment);
            }
            assertEquals("ASIA3", slow.use((id, key, token) -> id));
            // And where none came, the reason is told.
            clock.later(3600 - 200);
            refused[0] = true;
            ofTwo[0] = new java.util.concurrent.CountDownLatch(1);
            ofTwo[1] = new java.util.concurrent.CountDownLatch(1);
            var none = new java.util.concurrent.FutureTask<>(
                    () -> slow.use((id, key, token) -> id));
            Thread.ofPlatform().start(none);
            org.junit.jupiter.api.Assertions.assertTrue(
                    ofTwo[0].await(10, java.util.concurrent.TimeUnit.SECONDS));
            slow.close();
            ofTwo[1].countDown();
            assertEquals("a refusal", assertThrows(java.util.concurrent.ExecutionException.class,
                    () -> none.get(10, java.util.concurrent.TimeUnit.SECONDS)).getCause()
                    .getMessage());
        } finally {
            ofTwo[1].countDown();
            slow.close();
        }
    }
}
