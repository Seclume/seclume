package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.SQLTransactionRollbackException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

class AfterCommitFailureTest {
    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({SeclumeTransactionRetryAutoConfiguration.class,
            TransactionAutoConfiguration.class})
    static class Config {
        @Bean
        TransactionRetryAutoConfigurationTest.Log transactions() {
            return new TransactionRetryAutoConfigurationTest.Log();
        }

        @Bean
        Writer writer() {
            return new Writer();
        }
    }

    static class Writer {
        private final AtomicInteger calls = new AtomicInteger();

        @Transactional
        public void save() {
            int attempt = calls.incrementAndGet();
            TransactionSynchronizationManager.registerSynchronization(
                    new TransactionSynchronization() {
                        @Override
                        public void afterCommit() {
                            if (attempt == 1) {
                                var secondary = new SQLTransactionRollbackException(
                                        "independent follow-up failed", "40001");
                                throw new IllegalStateException(secondary);
                            }
                        }
                    });
        }
    }

    private void oneCommit(boolean enabled) {
        try (var context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource(
                    "test", Map.of("seclume.transaction-retry.enabled", String.valueOf(enabled))));
            context.register(Config.class);
            context.refresh();
            var log = context.getBean(TransactionRetryAutoConfigurationTest.Log.class);
            try {
                context.getBean(Writer.class).save();
            } catch (IllegalStateException expected) {
                assertInstanceOf(SQLTransactionRollbackException.class, expected.getCause());
            }
            assertEquals(1L, log.lines.stream().filter("commit"::equals).count(),
                    log.lines.toString());
        }
    }

    @Test
    void controlWithoutRetry() {
        oneCommit(false);
    }

    @Test
    void aCallbackFailureCannotRepeatCommittedWork() {
        oneCommit(true);
    }
}
