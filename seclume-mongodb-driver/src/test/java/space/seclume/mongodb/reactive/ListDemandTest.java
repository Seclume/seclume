package space.seclume.mongodb.reactive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

class ListDemandTest {
    private final AtomicInteger calls = new AtomicInteger();

    private CompletableFuture<List<String>> subscribe(long demand) {
        var result = new CompletableFuture<List<String>>();
        Publishers.list(() -> {
            calls.incrementAndGet();
            return List.of("first", "second");
        }).subscribe(new Subscriber<>() {
            private final List<String> names = new ArrayList<>();
            private Subscription subscription;

            @Override
            public void onSubscribe(Subscription value) {
                subscription = value;
                value.request(demand);
            }

            @Override
            public void onNext(String name) {
                names.add(name);
                subscription.request(1);
            }

            @Override public void onError(Throwable error) { result.completeExceptionally(error); }
            @Override public void onComplete() { result.complete(names); }
        });
        return result;
    }

    @Test
    void invalidInitialDemandCannotStartAnIndexCommand() throws Exception {
        Throwable failure = subscribe(0).handle((value, error) -> error).get(5, TimeUnit.SECONDS);
        assertInstanceOf(IllegalArgumentException.class, failure);
        assertEquals(0, calls.get());
    }

    @Test
    void requestingOneAtATimeRunsTheCommandOnce() throws Exception {
        assertEquals(List.of("first", "second"), subscribe(1).get(5, TimeUnit.SECONDS));
        assertEquals(1, calls.get());
    }
}
