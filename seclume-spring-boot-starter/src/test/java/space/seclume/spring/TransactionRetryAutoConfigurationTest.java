package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLTransactionRollbackException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;

import space.seclume.TransactionResolutionUnknownException;

/** {@code seclume.transaction-retry.enabled=true}, with Spring's own transactions around it. */
class TransactionRetryAutoConfigurationTest {

    private static final Map<String, Object> ON = Map.of(
            "seclume.transaction-retry.enabled", "true",
            "seclume.transaction-retry.first-wait", "1ms");

    @Test
    void offUnlessAskedFor() {
        try (AnnotationConfigApplicationContext context = context(Map.of())) {
            Orders orders = context.getBean(Orders.class);
            orders.failWith(new SQLTransactionRollbackException("deadlock", "40001"));
            assertThrows(IllegalStateException.class, orders::place);
            assertEquals(List.of("begin", "place", "rollback"), context.getBean(Log.class).lines);
        }
    }

    @Test
    void aDeadlockRunsTheMethodAgainInATransactionOfItsOwn() {
        try (AnnotationConfigApplicationContext context = context(ON)) {
            Orders orders = context.getBean(Orders.class);
            orders.failWith(new SQLTransactionRollbackException("deadlock", "40001"));
            assertEquals("placed", orders.place());
            assertEquals(List.of("begin", "place", "rollback", "begin", "place", "commit"),
                    context.getBean(Log.class).lines);
        }
    }

    @Test
    void aCommitThatTurnsOutNotToHaveBeenAppliedIsRunAgainAndAnUnknownOneIsNot() {
        try (AnnotationConfigApplicationContext context = context(ON)) {
            Log log = context.getBean(Log.class);
            log.commits.add(new SQLTransactionRollbackException("never applied", "40000"));
            assertEquals("placed", context.getBean(Orders.class).place());
            assertEquals(List.of("begin", "place", "commit", "begin", "place", "commit"), log.lines);

            log.lines.clear();
            log.commits.add(TransactionResolutionUnknownException.duringCommit(
                    new SQLNonTransientConnectionException("gone", "08006")));
            assertThrows(TransactionSystemException.class, context.getBean(Orders.class)::place);
            assertEquals(List.of("begin", "place", "commit"), log.lines);
        }
    }

    /** Inside a transaction it is that one's method that runs again, not the inner one. */
    @Test
    void onlyTheMethodThatBeganTheTransactionRunsAgain() {
        try (AnnotationConfigApplicationContext context = context(ON)) {
            Orders orders = context.getBean(Orders.class);
            orders.failWith(new SQLTransactionRollbackException("deadlock", "40001"));
            context.getBean(Shop.class).sell();
            assertEquals(List.of("begin", "sell", "place", "rollback", "begin", "sell", "place",
                    "commit"), context.getBean(Log.class).lines);
        }
    }

    @Test
    void notMoreOftenThanAllowedAndNotForWhatWillFailAgain() {
        try (AnnotationConfigApplicationContext context = context(ON)) {
            Orders orders = context.getBean(Orders.class);
            Log log = context.getBean(Log.class);
            for (int i = 0; i < 5; i++) {
                orders.failWith(new SQLTransactionRollbackException("deadlock", "40001"));
            }
            assertThrows(IllegalStateException.class, orders::place);
            assertEquals(3, log.lines.stream().filter("place"::equals).count());

            log.lines.clear();
            orders.failWith(null);
            orders.failWith(new SQLException("duplicate key", "23505"));
            assertThrows(IllegalStateException.class, orders::place);
            assertEquals(1, log.lines.stream().filter("place"::equals).count());

            log.lines.clear();
            orders.failWith(new SQLTransactionRollbackException("deadlock", "40001"));
            assertThrows(IllegalStateException.class, orders::outside);
            assertEquals(List.of("outside"), log.lines, "no transaction, nothing was undone");
        }
    }

    /** What another driver throws for a lost connection may have been its COMMIT. */
    @Test
    void aLostConnectionCountsOnlyFromADriverThatNamesALostCommit() {
        SQLException lost = new SQLNonTransientConnectionException("gone", "08006");
        lost.setStackTrace(new StackTraceElement[] {
                new StackTraceElement("space.seclume.postgresql.PgSession", "read", "x", 1)});
        assertTrue(SeclumeTransactionRetryAutoConfiguration.Again.safe(
                new IllegalStateException(lost)));
        lost.setStackTrace(new StackTraceElement[] {
                new StackTraceElement("org.example.Driver", "read", "x", 1)});
        assertFalse(SeclumeTransactionRetryAutoConfiguration.Again.safe(
                new IllegalStateException(lost)));
    }

    private static AnnotationConfigApplicationContext context(Map<String, Object> properties) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test", properties));
        // As a Spring Boot application has it.
        context.getEnvironment().setConversionService(
                new org.springframework.boot.convert.ApplicationConversionService());
        context.register(Application.class);
        context.refresh();
        return context;
    }

    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({SeclumeTransactionRetryAutoConfiguration.class,
            TransactionAutoConfiguration.class})
    static class Application {

        @Bean
        Log log() {
            return new Log();
        }

        @Bean
        Orders orders(Log log) {
            return new Orders(log);
        }

        @Bean
        Shop shop(Log log, Orders orders) {
            return new Shop(log, orders);
        }
    }

    static class Orders {

        private final Deque<SQLException> failures = new ArrayDeque<>();
        private final Log log;

        Orders(Log log) {
            this.log = log;
        }

        /** For one call each; null for no more of them. */
        public void failWith(SQLException failure) {
            if (failure == null) {
                failures.clear();
            } else {
                failures.add(failure);
            }
        }

        @Transactional
        public String place() {
            return work("place");
        }

        @Transactional(propagation = Propagation.NOT_SUPPORTED)
        public String outside() {
            return work("outside");
        }

        private String work(String name) {
            log.lines.add(name);
            SQLException failure = failures.poll();
            if (failure != null) {
                throw new IllegalStateException(failure);
            }
            return "placed";
        }
    }

    static class Shop {

        private final Log log;
        private final Orders orders;

        Shop(Log log, Orders orders) {
            this.log = log;
            this.orders = orders;
        }

        @Transactional
        public void sell() {
            log.lines.add("sell");
            orders.place();
        }
    }

    /** A transaction manager that writes down what it is told. */
    static class Log extends AbstractPlatformTransactionManager {

        private static final long serialVersionUID = 1L;

        final transient List<String> lines = new ArrayList<>();
        final transient Deque<SQLException> commits = new ArrayDeque<>();
        private boolean open;

        @Override
        protected Object doGetTransaction() {
            return this;
        }

        @Override
        protected boolean isExistingTransaction(Object transaction) {
            return open;
        }

        @Override
        protected void doBegin(Object transaction, TransactionDefinition definition) {
            open = true;
            lines.add("begin");
        }

        @Override
        protected void doCommit(DefaultTransactionStatus status) {
            open = false;
            lines.add("commit");
            SQLException failure = commits.poll();
            if (failure != null) {
                throw new TransactionSystemException("commit", failure);
            }
        }

        @Override
        protected void doRollback(DefaultTransactionStatus status) {
            open = false;
            lines.add("rollback");
        }

        @Override
        protected void doSetRollbackOnly(DefaultTransactionStatus status) {
            // the whole of it is rolled back by the exception on its way out
        }
    }
}
