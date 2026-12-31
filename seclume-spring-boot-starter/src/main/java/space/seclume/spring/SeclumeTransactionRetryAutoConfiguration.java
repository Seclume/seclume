package space.seclume.spring;

import java.lang.reflect.Method;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.Advisor;
import org.springframework.aop.ProxyMethodInvocation;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Role;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.transaction.ConfigurableTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionExecution;
import org.springframework.transaction.TransactionExecutionListener;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionAttribute;
import org.springframework.transaction.interceptor.TransactionAttributeSource;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import space.seclume.RequestDeadline;
import space.seclume.Retry;

/**
 * {@code seclume.transaction-retry.enabled=true}: a {@code @Transactional} method is run again
 * when its transaction is known not to have been committed - a deadlock, a serialization
 * failure, a connection lost on the way.
 *
 * <p>Off by default, because the method runs again as a whole: what it does besides the
 * database, a mail, a call to another service, it does again too.
 *
 * <p>Only the method that began the transaction is repeated, never one inside it: the work
 * around it is gone as well. And only where that transaction is known to have ended without a
 * commit: an exception the method's rules let commit stands, and so does one that comes after the
 * commit, from an {@code afterCommit} callback - a deadlock in another transaction begun there
 * says nothing of this one. The transaction manager tells how it ended; one that cannot
 * (no {@code ConfigurableTransactionManager}) gets no repetition. What is worth it is
 * {@link Retry}'s decision; an outcome nobody knows ({@code 08007}) never is.
 *
 * <pre>
 * seclume.transaction-retry.enabled=true
 * seclume.transaction-retry.attempts=3
 * seclume.transaction-retry.first-wait=20ms
 * seclume.transaction-retry.longest-wait=1s
 * </pre>
 */
@AutoConfiguration(afterName =
        "org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration")
@ConditionalOnClass(name = "org.springframework.transaction.interceptor.TransactionAttributeSource")
@ConditionalOnProperty(name = "seclume.transaction-retry.enabled", havingValue = "true")
public class SeclumeTransactionRetryAutoConfiguration {

    @Bean
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnBean(TransactionAttributeSource.class)
    static Advisor seclumeTransactionRetry(Environment environment) {
        // Of its own, reading the same annotations: an advisor that needs Spring's bean asks for
        // it while that bean is being made.
        TransactionAttributeSource attributes = new AnnotationTransactionAttributeSource(false);
        int attempts = environment.getProperty("seclume.transaction-retry.attempts",
                Integer.class, 3);
        Duration first = environment.getProperty("seclume.transaction-retry.first-wait",
                Duration.class, Duration.ofMillis(20));
        Duration longest = environment.getProperty("seclume.transaction-retry.longest-wait",
                Duration.class, Duration.ofSeconds(1));
        if (attempts < 1 || first.isNegative() || longest.isNegative()) {
            throw new IllegalArgumentException("seclume.transaction-retry: at least one attempt, "
                    + "and no negative wait");
        }
        DefaultPointcutAdvisor advisor = new DefaultPointcutAdvisor(new StaticMethodMatcherPointcut() {
            @Override
            public boolean matches(Method method, Class<?> type) {
                return attributes.getTransactionAttribute(method, type) != null;
            }
        }, new Again(attributes, attempts, first, longest));
        // Around the transaction: Spring's own advisor is at the lowest precedence unless told
        // otherwise, and each attempt has to begin and end a transaction of its own.
        advisor.setOrder(Ordered.LOWEST_PRECEDENCE - 1);
        return advisor;
    }

    /** Has every transaction manager say how a transaction ended. */
    @Bean
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    static BeanPostProcessor seclumeTransactionOutcomes() {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String name) {
                if (bean instanceof ConfigurableTransactionManager manager
                        && !manager.getTransactionExecutionListeners().contains(Outcome.LISTENER)) {
                    manager.addListener(Outcome.LISTENER);
                }
                return bean;
            }
        };
    }

    /** What became of the transaction one attempt began. */
    static final class Outcome {

        /** The attempt this thread is in; an inner one of its own, for REQUIRES_NEW, on top. */
        private static final ThreadLocal<Outcome> CURRENT = new ThreadLocal<>();

        private final Outcome outer = CURRENT.get();
        /** The first transaction begun in this attempt is its own; others begin inside it. */
        private TransactionExecution own;
        private boolean told;
        private boolean committed;
        private Throwable undoing;

        static Outcome begin() {
            Outcome outcome = new Outcome();
            CURRENT.set(outcome);
            return outcome;
        }

        void end() {
            if (outer == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(outer);
            }
        }

        /**
         * Whether the method may run again as far as its transaction goes: rolled back, never
         * begun, or a commit that failed - whose failure then says whether it was applied. A
         * rollback that failed counts only for a lost connection: on one that lives the
         * transaction is open, and what is done with it next may commit it.
         */
        boolean notCommitted(Throwable failure) {
            return told && !committed && (undoing == null || Again.lost(failure));
        }

        static final TransactionExecutionListener LISTENER = new TransactionExecutionListener() {
            @Override
            public void afterBegin(TransactionExecution transaction, Throwable failure) {
                Outcome attempt = CURRENT.get();
                if (attempt != null && attempt.own == null) {
                    attempt.own = transaction;
                    attempt.told = failure != null;             // nothing began, nothing is kept
                }
            }

            @Override
            public void afterCommit(TransactionExecution transaction, Throwable failure) {
                Outcome attempt = of(transaction);
                if (attempt != null) {
                    attempt.told = true;
                    attempt.committed = failure == null;
                }
            }

            @Override
            public void afterRollback(TransactionExecution transaction, Throwable failure) {
                Outcome attempt = of(transaction);
                if (attempt != null) {
                    attempt.told = true;
                    attempt.undoing = failure;
                }
            }

            private static Outcome of(TransactionExecution transaction) {
                Outcome attempt = CURRENT.get();
                return attempt != null && attempt.own == transaction ? attempt : null;
            }
        };
    }

    /** Runs the method again, a transaction per attempt. */
    record Again(TransactionAttributeSource attributes, int attempts, Duration first,
                 Duration longest) implements MethodInterceptor {

        @Override
        public Object invoke(MethodInvocation invocation) throws Throwable {
            Class<?> type = invocation.getThis() == null ? null : invocation.getThis().getClass();
            TransactionAttribute attribute =
                    attributes.getTransactionAttribute(invocation.getMethod(), type);
            if (!beginsOne(attribute) || !(invocation instanceof ProxyMethodInvocation proxied)) {
                return invocation.proceed();
            }
            long wait = first.toNanos();
            for (int attempt = 1;; attempt++) {
                Outcome outcome = Outcome.begin();
                try {
                    return proxied.invocableClone().proceed();
                } catch (Throwable failure) {
                    if (attempt >= attempts || !attribute.rollbackOn(failure) || !safe(failure)
                            || !outcome.notCommitted(failure)
                            || RequestDeadline.nanosLeft(System.nanoTime(), Long.MAX_VALUE) <= wait) {
                        throw failure;
                    }
                } finally {
                    outcome.end();
                }
                long jittered = Math.min(longest.toNanos(), wait);
                Thread.sleep(Duration.ofNanos(jittered / 2
                        + ThreadLocalRandom.current().nextLong(jittered + 1)));
                wait = Math.min(longest.toNanos(), wait * 3);
            }
        }

        private static boolean beginsOne(TransactionAttribute attribute) {
            if (attribute == null) {
                return false;
            }
            return switch (attribute.getPropagationBehavior()) {
                case TransactionDefinition.PROPAGATION_REQUIRED,
                     TransactionDefinition.PROPAGATION_NESTED ->
                        !TransactionSynchronizationManager.isActualTransactionActive();
                case TransactionDefinition.PROPAGATION_REQUIRES_NEW -> true;
                default -> false;
            };
        }

        /** Whether a cause says that the transaction was not committed. */
        static boolean safe(Throwable failure) {
            int depth = 0;
            for (Throwable at = failure; at != null && depth < 20; at = at.getCause(), depth++) {
                if (at instanceof SQLException sql) {
                    return Retry.worthRetrying(sql) || Retry.brokeOff(sql) && bySeclume(sql);
                }
            }
            return false;
        }

        /** Whether the connection is gone, with whatever was open on it. */
        static boolean lost(Throwable failure) {
            int depth = 0;
            for (Throwable at = failure; at != null && depth < 20; at = at.getCause(), depth++) {
                if (at instanceof SQLException sql) {
                    return Retry.brokeOff(sql);
                }
            }
            return false;
        }

        /**
         * A lost connection says "not committed" only with a driver that says 08007 when it was
         * a COMMIT that was lost. seclume's do.
         */
        private static boolean bySeclume(SQLException failure) {
            StackTraceElement[] stack = failure.getStackTrace();
            return stack.length > 0 && stack[0].getClassName().startsWith("space.seclume.");
        }
    }
}
