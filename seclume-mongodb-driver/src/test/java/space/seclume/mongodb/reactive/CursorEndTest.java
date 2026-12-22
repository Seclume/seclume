package space.seclume.mongodb.reactive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

import com.mongodb.ServerAddress;
import com.mongodb.ServerCursor;
import com.mongodb.client.MongoCursor;

/**
 * When a cursor's publisher ends, and what it leaves out. A subscriber that
 * asks for exactly what is there gets {@code onComplete} without asking
 * again, as from the official driver; a cursor still open on the server
 * waits. A null value - a BSON null among distinct's values - is not handed
 * on (Reactive Streams 2.13), as the official driver leaves it out too.
 */
class CursorEndTest {

    /** A cursor over values in one batch; {@code open} for a cursor the server keeps. */
    private static final class FakeCursor implements MongoCursor<String> {
        private final List<String> values;
        private final boolean open;
        private final CountDownLatch closed = new CountDownLatch(1);
        private int at;

        FakeCursor(boolean open, String... values) {
            this.open = open;
            this.values = Collections.unmodifiableList(Arrays.asList(values));
        }

        @Override
        public boolean hasNext() {
            return at < values.size();
        }

        @Override
        public String next() {
            if (!hasNext()) {
                throw new NoSuchElementException();
            }
            return values.get(at++);
        }

        @Override
        public int available() {
            return values.size() - at;
        }

        @Override
        public String tryNext() {
            return hasNext() ? next() : null;
        }

        @Override
        public ServerCursor getServerCursor() {
            return open ? new ServerCursor(42, new ServerAddress()) : null;
        }

        @Override
        public ServerAddress getServerAddress() {
            return new ServerAddress();
        }

        @Override
        public void close() {
            closed.countDown();
        }
    }

    private static final class Recorder implements Subscriber<String> {
        final List<String> values = Collections.synchronizedList(new ArrayList<>());
        final CompletableFuture<Void> done = new CompletableFuture<>();
        private final long demand;
        volatile Subscription subscription;

        Recorder(long demand) {
            this.demand = demand;
        }

        @Override
        public void onSubscribe(Subscription value) {
            subscription = value;
            value.request(demand);
        }

        @Override
        public void onNext(String value) {
            values.add(value);
        }

        @Override
        public void onError(Throwable error) {
            done.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            done.complete(null);
        }
    }

    @Test
    void asManyAsThereAreCompletesWithoutAnotherRequest() throws Exception {
        for (String[] values : new String[][] {{"one"}, {"one", "two", "three"}}) {
            FakeCursor cursor = new FakeCursor(false, values);
            Recorder recorder = new Recorder(values.length);
            Publishers.many(() -> cursor).subscribe(recorder);
            recorder.done.get(5, TimeUnit.SECONDS);
            assertEquals(List.of(values), recorder.values);
            assertTrue(cursor.closed.await(5, TimeUnit.SECONDS), "the cursor is closed");
        }
    }

    @Test
    void aCursorStillOpenOnTheServerWaitsForDemand() throws Exception {
        FakeCursor cursor = new FakeCursor(true, "event");
        Recorder recorder = new Recorder(1);
        Publishers.many(() -> cursor).subscribe(recorder);
        assertFalse(cursor.closed.await(300, TimeUnit.MILLISECONDS));
        assertEquals(List.of("event"), recorder.values);
        assertFalse(recorder.done.isDone(), "a tailable cursor does not complete by itself");
        recorder.subscription.cancel();
        assertTrue(cursor.closed.await(5, TimeUnit.SECONDS));
    }

    @Test
    void aNullValueIsLeftOut() throws Exception {
        for (long demand : new long[] {Long.MAX_VALUE, 1}) {
            FakeCursor cursor = new FakeCursor(false, null, "blue");
            Recorder recorder = new Recorder(demand);
            Publishers.many(() -> cursor).subscribe(recorder);
            recorder.done.get(5, TimeUnit.SECONDS);
            assertEquals(List.of("blue"), recorder.values, "demand " + demand);
        }
        FakeCursor control = new FakeCursor(false, "blue");
        Recorder recorder = new Recorder(Long.MAX_VALUE);
        Publishers.many(() -> control).subscribe(recorder);
        recorder.done.get(5, TimeUnit.SECONDS);
        assertEquals(List.of("blue"), recorder.values);
    }

    @Test
    void aListsNullIsLeftOut() throws Exception {
        CompletableFuture<List<String>> result = new CompletableFuture<>();
        List<String> got = Collections.synchronizedList(new ArrayList<>());
        Publishers.list(() -> Arrays.asList(null, "blue")).subscribe(new Subscriber<String>() {
            @Override
            public void onSubscribe(Subscription subscription) {
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(String value) {
                got.add(value);
            }

            @Override
            public void onError(Throwable error) {
                result.completeExceptionally(error);
            }

            @Override
            public void onComplete() {
                result.complete(got);
            }
        });
        assertEquals(List.of("blue"), result.get(5, TimeUnit.SECONDS));
    }
}
