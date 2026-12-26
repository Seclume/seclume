package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.FailedTransaction;

/** Whether the transaction has failed is asked through the pool's wrapper as well. */
class FailedTransactionTest {

    private static Connection connection(AtomicBoolean failed, Class<?>... types) {
        return (Connection) Proxy.newProxyInstance(FailedTransactionTest.class.getClassLoader(),
                types, (self, method, args) -> switch (method.getName()) {
                    case "transactionFailed" -> failed.get();
                    case "isValid", "getAutoCommit" -> true;
                    case "hashCode" -> System.identityHashCode(self);
                    case "equals" -> self == args[0];
                    default -> method.getReturnType() == boolean.class ? false
                            : method.getReturnType() == int.class ? 0 : null;
                });
    }

    private static DataSource source(Connection connection) {
        return (DataSource) Proxy.newProxyInstance(FailedTransactionTest.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (self, method, args) ->
                        method.getName().equals("getConnection") ? connection
                                : method.getReturnType() == boolean.class ? false
                                : method.getReturnType() == int.class ? 0 : null);
    }

    @Test
    void theWrapperSaysWhatTheConnectionSays() throws Exception {
        AtomicBoolean failed = new AtomicBoolean();
        for (Class<?>[] types : new Class<?>[][] {{Connection.class, FailedTransaction.class},
            {Connection.class}}) {
            PoolSettings settings = new PoolSettings();
            settings.setMaximumPoolSize(1);
            settings.setMinimumIdle(0);
            settings.setShutdownTimeout(Duration.ZERO);
            settings.setConnectionTimeout(Duration.ofSeconds(5));
            try (SeclumePool pool = new SeclumePool(source(connection(failed, types)), settings);
                 Connection borrowed = pool.getConnection()) {
                FailedTransaction asked = assertInstanceOf(FailedTransaction.class, borrowed);
                failed.set(false);
                assertFalse(asked.transactionFailed());
                failed.set(true);
                assertEquals(types.length == 2, asked.transactionFailed());
                failed.set(false);
            }
        }
    }
}
