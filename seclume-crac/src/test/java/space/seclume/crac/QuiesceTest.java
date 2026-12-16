package space.seclume.crac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import space.seclume.crypto.PrivateSigningKey;
import space.seclume.pool.PoolSettings;
import space.seclume.pool.SeclumePool;
import space.seclume.secret.SecretScope;

/**
 * The checkpoint barrier (N6): it waits for borrowed connections and open
 * secrets, and refuses the checkpoint when they do not go away.
 */
@Timeout(60)
class QuiesceTest {

    /** Connections that do nothing but know whether they were closed. */
    private static final class Source implements DataSource {
        Runnable opening = () -> { };
        Runnable closing = () -> { };

        @Override
        public Connection getConnection() {
            opening.run();
            AtomicBoolean closed = new AtomicBoolean();
            return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[] {Connection.class}, (self, method, args) -> switch (method.getName()) {
                        case "close" -> {
                            closing.run();
                            closed.set(true);
                            yield null;
                        }
                        case "isClosed" -> closed.get();
                        case "isValid" -> !closed.get();
                        case "getAutoCommit" -> true;
                        case "isReadOnly" -> false;
                        case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                        case "hashCode" -> System.identityHashCode(self);
                        case "equals" -> self == args[0];
                        case "toString" -> "QuiesceTest.Connection";
                        default -> zeroOf(method.getReturnType());
                    });
        }

        /** What a method returning {@code type} returns when it has nothing to say. */
        private static Object zeroOf(Class<?> type) {
            if (type == boolean.class) {
                return false;
            }
            if (type == int.class) {
                return 0;
            }
            if (type == long.class) {
                return 0L;
            }
            return null;
        }

        @Override
        public Connection getConnection(String user, String password) throws SQLException {
            throw new SQLException("not used");
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {
        }

        @Override
        public void setLoginTimeout(int seconds) {
        }

        @Override
        public int getLoginTimeout() {
            return 0;
        }

        @Override
        public Logger getParentLogger() throws SQLFeatureNotSupportedException {
            throw new SQLFeatureNotSupportedException();
        }

        @Override
        public <T> T unwrap(Class<T> iface) throws SQLException {
            throw new SQLException("not a wrapper");
        }

        @Override
        public boolean isWrapperFor(Class<?> iface) {
            return false;
        }
    }

    private static SeclumePool pool() {
        return pool(new Source());
    }

    private static SeclumePool pool(Source source) {
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(2);
        settings.setMinimumIdle(0);
        settings.setConnectionTimeout(Duration.ofSeconds(2));
        return new SeclumePool(source, settings);
    }

    @Test
    void aLoginBeforeRegistrationHoldsTheCheckpoint() throws Exception {
        checkTransition(true);
    }

    @Test
    void aPhysicalCloseAfterRemovalHoldsTheCheckpoint() throws Exception {
        checkTransition(false);
    }

    private static void checkTransition(boolean opening) throws Exception {
        Source source = new Source();
        CountDownLatch insideDriver = new CountDownLatch(1);
        CountDownLatch proceed = new CountDownLatch(1);
        Runnable pause = () -> {
            insideDriver.countDown();
            try {
                assertTrue(proceed.await(10, TimeUnit.SECONDS));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
        };
        if (opening) {
            source.opening = pause;
        } else {
            source.closing = pause;
        }
        try (SeclumePool pool = pool(source);
             var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            pool.suspend();
            var job = executor.submit(() -> {
                pool.getConnection().close();
                return null;
            });
            try {
                assertTrue(insideDriver.await(5, TimeUnit.SECONDS));
                assertEquals(0, pool.activeCount());
                assertEquals(0, pool.totalCount());
                assertThrows(IllegalStateException.class, () -> SeclumeCrac.quiescePool(pool, 40));
                assertThrows(IllegalStateException.class, () -> SeclumeCrac.quiesce(pool, 40));
            } finally {
                proceed.countDown();
                SeclumeCrac.restored(pool);
            }
            job.get(5, TimeUnit.SECONDS);
            SeclumeCrac.quiescePool(pool, 1000);
            pool.resume();
        }
    }

    @Test
    void aQuietPoolIsReadyAtOnce() throws Exception {
        try (SeclumePool pool = pool()) {
            pool.getConnection().close();
            SeclumeCrac.quiesce(pool, 2000);
            assertEquals(0, pool.activeCount());
            assertEquals(0, pool.idleCount(), "the idle connection survived the checkpoint");
            SeclumeCrac.restored(pool);
        }
    }

    @Test
    void aBorrowedConnectionHoldsTheCheckpointUntilItComesBack() throws Exception {
        try (SeclumePool pool = pool()) {
            Connection borrowed = pool.getConnection();
            Thread returner = Thread.ofPlatform().start(() -> {
                try {
                    Thread.sleep(300);
                    borrowed.close();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            long start = System.nanoTime();
            SeclumeCrac.quiesce(pool, 5000);
            assertTrue(System.nanoTime() - start >= Duration.ofMillis(250).toNanos(),
                    "the checkpoint did not wait for the borrowed connection");
            returner.join();
            SeclumeCrac.restored(pool);
        }
    }

    /**
     * The pool's own part, as its CRaC resource runs it: suspended, and a
     * connection kept past the wait refuses the checkpoint - the pool then
     * lends again, and a connection given back in time lets it go ahead.
     */
    @Test
    void thePoolsPartRefusesWhileAConnectionIsKeptAndResumesThePool() throws Exception {
        try (SeclumePool pool = pool()) {
            Connection kept = pool.getConnection();
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> SeclumeCrac.quiescePool(pool, 100));
            assertTrue(refused.getMessage().contains("1 connection(s) are still borrowed"),
                    refused.getMessage());
            kept.close();
            pool.getConnection().close();                // resumed: it lends again
            SeclumeCrac.quiescePool(pool, 2000);
            assertEquals(0, pool.activeCount());
            pool.resume();
        }
    }

    /** The resource register() gives CRaC: before the checkpoint the pool's part, after it the pool again. */
    @Test
    void thePoolsResourceSuspendsBeforeAndResumesAfter() throws Exception {
        Class<?> type = Class.forName(SeclumeCrac.class.getName() + "$PoolResource");
        java.lang.reflect.Constructor<?> make = type.getDeclaredConstructor(SeclumePool.class);
        make.setAccessible(true);
        try (SeclumePool pool = pool()) {
            org.crac.Resource resource = (org.crac.Resource) make.newInstance(pool);
            resource.beforeCheckpoint(null);
            assertEquals(0, pool.activeCount());
            resource.afterRestore(null);
            pool.getConnection().close();                // lends again after the restore
        }
    }

    @Test
    void aConnectionThatNeverComesBackRefusesTheCheckpoint() throws Exception {
        try (SeclumePool pool = pool()) {
            Connection borrowed = pool.getConnection();
            try {
                IllegalStateException refused = assertThrows(IllegalStateException.class,
                        () -> SeclumeCrac.quiesce(pool, 300));
                assertTrue(refused.getMessage().contains("1 connection"), refused.getMessage());
            } finally {
                borrowed.close();
            }
        }
    }

    @Test
    void anOpenSecretRefusesTheCheckpoint() throws Exception {
        try (SeclumePool pool = pool(); SecretScope held = SecretScope.allocate(16)) {
            assertEquals(16, held.segment().byteSize());
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> SeclumeCrac.quiesce(pool, 300));
            assertTrue(refused.getMessage().contains("secret"), refused.getMessage());
            // The count alone names nobody: where the secret came from, or how to find out -
            // as the process's own refusal says it.
            assertTrue(refused.getMessage().contains("seclume.debug.scopes")
                    || refused.getMessage().contains("opened at"), refused.getMessage());
        }
    }

    /**
     * A private key in OpenSSL's or CNG's memory is in the image. One that
     * cannot be read again - generated, here - refuses the checkpoint, and the
     * refusal says who made it.
     */
    @Test
    void aPrivateKeyThatCannotBeReadAgainRefusesTheCheckpoint() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(PrivateSigningKey.available(),
                "neither OpenSSL 3 nor CNG here");
        try (SeclumePool pool = pool(); PrivateSigningKey generated = PrivateSigningKey.generateP256()) {
            assertTrue(generated.publicKey().length > 0);
            IllegalStateException refused = assertThrows(IllegalStateException.class,
                    () -> SeclumeCrac.quiesce(pool, 300));
            assertTrue(refused.getMessage().contains("1 private key(s) held"), refused.getMessage());
            assertTrue(refused.getMessage().contains(QuiesceTest.class.getName()),
                    refused.getMessage());
        }
    }

    /** One that can be read again is dropped, the checkpoint taken, and it signs after the restore. */
    @Test
    void aPrivateKeyReadFromItsSourceIsDroppedAndReadAgain() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(PrivateSigningKey.available(),
                "neither OpenSSL 3 nor CNG here");
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        byte[] der = generator.generateKeyPair().getPrivate().getEncoded();
        try (SeclumePool pool = pool();
             PrivateSigningKey key = PrivateSigningKey.reloadable(() -> {
                 try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                     java.lang.foreign.MemorySegment encoded = arena.allocate(der.length);
                     java.lang.foreign.MemorySegment.copy(der, 0, encoded,
                             java.lang.foreign.ValueLayout.JAVA_BYTE, 0, der.length);
                     return PrivateSigningKey.decode(encoded, der.length);
                 }
             }, "the test's key")) {
            SeclumeCrac.quiesce(pool, 2000);
            assertEquals(0, PrivateSigningKey.held(), "a key is in the image");
            SeclumeCrac.restored(pool);
            try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
                java.lang.foreign.MemorySegment out = arena.allocate(PrivateSigningKey.MAX_SIGNATURE);
                assertTrue(key.sign("SHA256", false, arena.allocate(1), 1, out) > 0,
                        "the key was not read again");
            }
        }
    }

    /**
     * P4: from the barrier to the restore, a login that starts waits - its
     * secret would otherwise be made in the window before the image is
     * written, and end up in it.
     */
    @Test
    void aSecretRequestedAfterTheBarrierWaitsForTheRestore() throws Exception {
        try (SeclumePool pool = pool()) {
            SeclumeCrac.quiesce(pool, 2000);
            assertTrue(space.seclume.internal.Checkpoint.holding(), "nothing holds new secrets");
            java.util.concurrent.CountDownLatch made = new java.util.concurrent.CountDownLatch(1);
            Thread login = Thread.ofPlatform().start(() -> {
                try (SecretScope scope = SecretScope.allocate(16)) {
                    assertEquals(16, scope.segment().byteSize());
                    made.countDown();
                }
            });
            assertTrue(!made.await(300, java.util.concurrent.TimeUnit.MILLISECONDS),
                    "a secret was made while the checkpoint was being taken");
            SeclumeCrac.restored(pool);
            assertTrue(made.await(5, java.util.concurrent.TimeUnit.SECONDS),
                    "the restore did not let it through");
            login.join();
        }
    }

    /** A refused checkpoint lets new secrets through again. */
    @Test
    void aRefusedCheckpointHoldsNothingBack() throws Exception {
        try (SeclumePool pool = pool()) {
            Connection borrowed = pool.getConnection();
            try {
                assertThrows(IllegalStateException.class, () -> SeclumeCrac.quiesce(pool, 200));
                assertTrue(!space.seclume.internal.Checkpoint.holding(),
                        "a refused checkpoint kept new secrets waiting");
            } finally {
                borrowed.close();
            }
        }
    }

    @Test
    void interruptedCheckpointRestoresIdleReuseOnBothPaths() throws Exception {
        for (boolean combined : new boolean[] {false, true}) {
            try (SeclumePool pool = pool()) {
                try (Connection held = pool.getConnection()) {
                    assertTrue(held.isValid(1));
                    assertThrows(InterruptedException.class, () -> {
                        Thread.currentThread().interrupt();
                        try {
                            if (combined) {
                                SeclumeCrac.quiesce(pool, 2000);
                            } else {
                                SeclumeCrac.quiescePool(pool, 2000);
                            }
                        } finally {
                            Thread.interrupted();
                        }
                    });
                }
                pool.getConnection().close();
                assertEquals(1, pool.idleCount(), "an interrupted checkpoint left the pool suspended");
            }
        }
    }
}
