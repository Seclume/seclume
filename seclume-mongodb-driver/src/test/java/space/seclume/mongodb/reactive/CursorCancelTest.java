package space.seclume.mongodb.reactive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

import com.mongodb.client.MongoCursor;

class CursorCancelTest {
    @ParameterizedTest
    @ValueSource(strings = {"open", "hasNext", "next", "onNext"})
    void interruptsOnlyCursorCallsAndClosesWithClearStatus(String stage) throws Exception {
        stopDuring(stage, false);
    }

    @ParameterizedTest
    @ValueSource(strings = {"open", "hasNext", "next", "onNext"})
    void invalidDemandEndsABlockedReadBeforeSignallingTheError(String stage) throws Exception {
        stopDuring(stage, true);
    }

    @SuppressWarnings("unchecked")
    private void stopDuring(String stage, boolean badRequest) throws Exception {
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var interrupted = new CompletableFuture<Boolean>();
        var closed = new CompletableFuture<Boolean>();
        var terminal = new CompletableFuture<Throwable>();
        var subscription = new CompletableFuture<Subscription>();
        Runnable pause = () -> {
            started.countDown();
            try {
                release.await();
                interrupted.complete(false);
            } catch (InterruptedException expected) {
                Thread.currentThread().interrupt();
                interrupted.complete(true);
            }
        };
        MongoCursor<Long> cursor = (MongoCursor<Long>) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {MongoCursor.class}, (proxy, method, args) -> {
                    if (stage.equals(method.getName())) {
                        pause.run();
                    }
                    return switch (method.getName()) {
                        case "hasNext" -> true;
                        case "next" -> 1L;
                        case "available" -> 1;
                        case "close" -> {
                            closed.complete(Thread.currentThread().isInterrupted());
                            yield null;
                        }
                        default -> throw new AssertionError(method);
                    };
                });
        Publishers.many(() -> {
            if (stage.equals("open")) {
                pause.run();
            }
            return cursor;
        }).subscribe(new Subscriber<>() {
            @Override
            public void onSubscribe(Subscription value) {
                subscription.complete(value);
                value.request(1);
            }
            @Override public void onNext(Long value) { pause.run(); }
            @Override public void onError(Throwable error) { terminal.complete(error); }
            @Override public void onComplete() { terminal.completeExceptionally(new AssertionError()); }
        });
        try {
            org.junit.jupiter.api.Assertions.assertTrue(started.await(5, TimeUnit.SECONDS));
            if (badRequest) {
                subscription.join().request(0);
            } else {
                subscription.join().cancel();
            }
            if (stage.equals("onNext")) {
                release.countDown();
            }
            assertEquals(!stage.equals("onNext"), interrupted.get(5, TimeUnit.SECONDS));
            assertFalse(closed.get(5, TimeUnit.SECONDS));
            if (badRequest) {
                assertInstanceOf(IllegalArgumentException.class, terminal.get(5, TimeUnit.SECONDS));
            } else {
                assertFalse(terminal.isDone());
            }
        } finally {
            subscription.join().cancel();
            release.countDown();
        }
    }
}
