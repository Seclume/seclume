package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;

import space.seclume.QueryFingerprint;
import space.seclume.jfr.Observed;
import space.seclume.jfr.StatementListener;

/** {@code seclume.query-storms=true}: off by default, and beside another listener when there is one. */
class QueryStormsAutoConfigurationTest {

    @AfterEach
    void removeTheListener() {
        Observed.listen(null);
    }

    @Test
    void offUnlessAskedFor() {
        try (AnnotationConfigApplicationContext context = context(Map.of())) {
            assertEquals(0, context.getBeanNamesForType(SeclumeQueryStorms.class).length);
            assertFalse(Observed.isListening(), "nothing listens to statements by default");
        }
    }

    @Test
    void onWhenAskedForAndOffWithTheContext() {
        try (AnnotationConfigApplicationContext context =
                     context(Map.of("seclume.query-storms", "true",
                             "seclume.query-storms.threshold", "3"))) {
            assertEquals(1, context.getBeanNamesForType(SeclumeQueryStorms.class).length);
            assertTrue(Observed.isListening());
            for (int i = 0; i < 5; i++) {
                run("select * from orders where id = " + i);
            }
        }
        assertFalse(Observed.isListening(), "the listener goes with the context");
    }

    /** A listener the application has - tracing, say - still hears every statement. */
    @Test
    void anotherListenerStillHearsEveryStatement() {
        try (AnnotationConfigApplicationContext context =
                     context(Map.of("seclume.query-storms", "true"), Counting.class)) {
            Counting counting = context.getBean(Counting.class);
            for (int i = 0; i < 4; i++) {
                run("select * from orders where id = " + i);
            }
            assertEquals(4, counting.ended.get());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Counting {

        final AtomicInteger ended = new AtomicInteger();

        @Bean
        StatementListener countingListener() {
            return kind -> (fingerprint, rows, failed) -> ended.incrementAndGet();
        }
    }

    private static void run(String sql) {
        Observed.endQuery(Observed.beginQuery("postgresql"), "postgresql", sql,
                QueryFingerprint.Dialect.POSTGRESQL, 1, false);
    }

    private static AnnotationConfigApplicationContext context(Map<String, Object> properties,
                                                              Class<?>... extra) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        context.register(SeclumeAutoConfiguration.class);
        if (extra.length > 0) {
            context.register(extra);
        }
        context.refresh();
        return context;
    }
}
