package space.seclume.spring;

import javax.sql.DataSource;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import io.r2dbc.spi.ConnectionFactory;
import space.seclume.pool.SeclumePool;
import space.seclume.r2dbc.ReactiveSessionContext;
import space.seclume.r2dbc.SeclumeConnectionFactory;

/**
 * R2DBC over the seclume pool: with {@code seclume-r2dbc} on the class path,
 * the application's {@code ConnectionFactory} borrows from the same
 * {@code DataSource} that {@code seclume.datasources} configures.
 *
 * <p>So a reactive application gets what a blocking one gets - the password
 * never on the heap, its own TLS, and the session reset on every return,
 * because closing an R2DBC connection returns the pooled JDBC one. Spring
 * Boot's own R2DBC configuration steps aside: its {@code ConnectionFactory}
 * is conditional on there being none, and this one comes first. Spring's
 * {@code R2dbcTransactionManager} and {@code DatabaseClient} use it as they
 * would any other.
 *
 * <p>The placeholders are each database's own ({@code $1}, {@code ?},
 * {@code @name}, {@code :name}). Where all pools are of one kind of database, the
 * factory is named after it, which is what {@code DatabaseClient} goes by. Where
 * they are not, the placeholders are read off each connection, and a
 * {@code DatabaseClient} has to be given its {@code BindMarkersFactory}.
 *
 * <p>The session context - a tenant for a row-level security policy - comes
 * from a {@link ReactiveSessionContext} bean, read off the Reactor context of
 * each subscriber. A {@link SeclumeSessionContext} alone is asked on whichever
 * thread borrows, which under R2DBC is an event loop or a thread of the
 * pool's: that is said at start-up, once, as a warning.
 */
@AutoConfiguration(after = SeclumeAutoConfiguration.class,
        beforeName = "org.springframework.boot.r2dbc.autoconfigure.R2dbcAutoConfiguration")
@ConditionalOnClass(name = {"io.r2dbc.spi.ConnectionFactory",
        "space.seclume.r2dbc.SeclumeConnectionFactory"})
@ConditionalOnBean(SeclumePool.class)
public class SeclumeR2dbcAutoConfiguration {

    private static final System.Logger LOG =
            System.getLogger(SeclumeR2dbcAutoConfiguration.class.getName());

    @Bean
    @ConditionalOnMissingBean(ConnectionFactory.class)
    ConnectionFactory connectionFactory(DataSource dataSource,
            ObjectProvider<ReactiveSessionContext> reactive,
            ObjectProvider<SeclumeSessionContext> blocking, ObjectProvider<SeclumePool> pools) {
        String database = database(poolsBehind(dataSource, pools));
        SeclumeConnectionFactory factory = database == null
                ? SeclumeConnectionFactory.over(dataSource)
                : SeclumeConnectionFactory.over(dataSource, database);
        ReactiveSessionContext context = reactive.getIfAvailable();
        if (context != null) {
            return factory.withSessionContext(context);
        }
        if (blocking.getIfAvailable() != null) {
            LOG.log(System.Logger.Level.WARNING, "seclume: R2DBC connections take their session "
                    + "context from a SeclumeSessionContext, which is asked on the borrowing "
                    + "thread - an event loop, or a thread of the pool's when it waits - and "
                    + "cannot see the Reactor context. Declare a ReactiveSessionContext bean.");
        }
        return factory;
    }

    /**
     * What the connections come from: the pool, or either of a split's. Of any
     * other data source nothing is known, whatever pools there are beside it.
     */
    private static java.util.List<Class<?>> poolsBehind(DataSource dataSource,
            ObjectProvider<SeclumePool> pools) {
        if (dataSource instanceof SeclumePool pool) {
            return java.util.List.of(pool.sourceType());
        }
        if (dataSource instanceof space.seclume.pool.ReadWriteSplit) {
            return pools.stream().<Class<?>>map(SeclumePool::sourceType).toList();
        }
        return java.util.List.of();
    }

    /** The one database all the pools are for, or null: none, several, or not seclume's. */
    static String database(java.util.List<? extends Class<?>> sources) {
        String one = null;
        for (Class<?> source : sources) {
            String name = source.getPackageName();
            if (!name.startsWith("space.seclume.") || !name.endsWith(".jdbc")) {
                return null;
            }
            String database = name.substring("space.seclume.".length(),
                    name.length() - ".jdbc".length());
            if (one != null && !one.equals(database)) {
                return null;
            }
            one = database;
        }
        return one;
    }
}
