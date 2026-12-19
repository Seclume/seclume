package space.seclume.helidon;

import java.lang.annotation.Annotation;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.sql.DataSource;

import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Any;
import jakarta.enterprise.inject.Default;
import jakarta.enterprise.inject.literal.NamedLiteral;
import jakarta.enterprise.inject.spi.AfterBeanDiscovery;
import jakarta.enterprise.inject.spi.BeforeShutdown;
import jakarta.enterprise.inject.spi.Extension;
import jakarta.inject.Singleton;

import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;
import org.eclipse.microprofile.config.spi.ConfigSource;

import space.seclume.field.FieldKeys;
import space.seclume.pool.SeclumePool;

/**
 * seclume for Helidon MP - or any CDI container with MicroProfile Config: each
 * {@code seclume.datasources.<name>} a {@code DataSource} bean
 * {@code @Named("<name>")} ({@code default} also {@code @Default}), and the
 * field encryption key ring a {@link FieldKeys} bean, built and installed when
 * the container starts and wiped when it stops. A password in the
 * configuration is a deployment error. The keys are {@link SeclumeSettings}'.
 */
public class SeclumeCdiExtension implements Extension {

    /**
     * The instance that made the beans of the running container. A container
     * can find this extension twice - Weld with discovery on, through the
     * service loader and again through the class path entry it scans - and
     * two instances would make every bean twice, and every injection
     * ambiguous; the second one stands aside.
     */
    private static final java.util.concurrent.atomic.AtomicReference<SeclumeCdiExtension> ACTIVE =
            new java.util.concurrent.atomic.AtomicReference<>();

    private final Map<String, SeclumePool> pools = new LinkedHashMap<>();
    private FieldKeys keys;
    private boolean madeBeans;

    void afterBeanDiscovery(@Observes AfterBeanDiscovery discovery) {
        if (!ACTIVE.compareAndSet(null, this) && ACTIVE.get() != this) {
            return;
        }
        // And once per instance: Weld can call an extension's observer once
        // for each deployment archive that sees it, with the one event.
        if (madeBeans) {
            return;
        }
        madeBeans = true;
        try {
            SeclumeSettings settings = SeclumeSettings.of(flat(ConfigProvider.getConfig()));
            settings.refusePasswords();
            keys = settings.fieldKeys();
            pools.putAll(settings.pools());
            registerBeans(discovery);
        } catch (java.sql.SQLException | RuntimeException e) {
            // The container does not start, and no BeforeShutdown follows.
            releaseResources();
            discovery.addDefinitionError(e);
        }
    }

    private void registerBeans(AfterBeanDiscovery discovery) {
        for (Map.Entry<String, SeclumePool> pool : pools.entrySet()) {
            SeclumePool instance = pool.getValue();
            // @SeclumeDataSource on every pool: a bean whose only qualifiers are
            // @Named and @Any gets @Default as well, by CDI's rule, and two named
            // pools would make @Inject DataSource ambiguous. Only "default" is
            // @Default.
            Annotation named = NamedLiteral.of(pool.getKey());
            Annotation qualifier = SeclumeDataSource.Literal.of(pool.getKey());
            Annotation[] qualifiers = pool.getKey().equals("default")
                    ? new Annotation[] {named, qualifier, Any.Literal.INSTANCE, Default.Literal.INSTANCE}
                    : new Annotation[] {named, qualifier, Any.Literal.INSTANCE};
            discovery.addBean()
                    .types(Object.class, DataSource.class, SeclumePool.class)
                    .scope(Singleton.class)
                    .qualifiers(qualifiers)
                    .createWith(context -> instance);
        }
        if (keys != null) {
            FieldKeys ring = keys;
            FieldKeys.install(ring);
            discovery.addBean()
                    .types(Object.class, FieldKeys.class)
                    .scope(Singleton.class)
                    .qualifiers(Default.Literal.INSTANCE, Any.Literal.INSTANCE)
                    .createWith(context -> ring);
        }
    }

    /** The instance whose beans the running container has, or {@code null}. */
    static SeclumeCdiExtension active() {
        return ACTIVE.get();
    }

    @Override
    public String toString() {
        return "SeclumeCdiExtension[data sources " + dataSourceNames()
                + (keys != null ? ", a key ring" : "") + "]";
    }

    /** The data sources this extension made beans of, by name - for a look from outside. */
    java.util.Set<String> dataSourceNames() {
        return java.util.Set.copyOf(pools.keySet());
    }

    void beforeShutdown(@Observes BeforeShutdown shutdown) {
        java.util.Objects.requireNonNull(shutdown, "the container's BeforeShutdown event");
        releaseResources();
    }

    private void releaseResources() {
        try {
            pools.values().forEach(SeclumePool::close);
        } finally {
            pools.clear();
            try {
                if (keys != null) {
                    keys.close();
                }
            } finally {
                keys = null;
                madeBeans = false;
                ACTIVE.compareAndSet(this, null);
            }
        }
    }

    /**
     * Every {@code seclume.*} and {@code javax.sql.DataSource.*} property, as
     * flat keys - and every environment variable that spells one
     * ({@code SECLUME_...}, {@code JAVAX_SQL_DATASOURCE_...}), for the password check. The names come from the config sources themselves as well as
     * from {@link Config#getPropertyNames()}: Helidon's MP config builds a tree
     * of its sources, and a name with a number in it -
     * {@code seclume.field-encryption.keys.1.uri} - can come out of that tree
     * as a list element under another name, or not at all. The value is the
     * config's where it has one, else that of the source of highest ordinal.
     */
    static Map<String, String> flat(Config config) {
        java.util.Set<String> names = new java.util.LinkedHashSet<>();
        config.getPropertyNames().forEach(names::add);
        List<ConfigSource> sources = new ArrayList<>();
        config.getConfigSources().forEach(sources::add);
        sources.sort(java.util.Comparator.comparingInt(ConfigSource::getOrdinal).reversed());
        for (ConfigSource source : sources) {
            names.addAll(source.getPropertyNames());
        }
        Map<String, String> all = new java.util.TreeMap<>();
        for (String name : names) {
            String lower = name.toLowerCase(java.util.Locale.ROOT);
            // Environment variables by their own names too: the environment's
            // source lists SECLUME_DATASOURCES_..._PASSWORD as that, and the
            // password check must see it.
            if (!name.startsWith("seclume.") && !lower.startsWith("javax.sql.datasource.")
                    && !lower.startsWith("seclume_") && !lower.startsWith("javax_sql_datasource_")) {
                continue;
            }
            String value = null;
            try {
                value = config.getOptionalValue(name, String.class).orElse(null);
            } catch (RuntimeException notInTheTree) {
                // read from the sources below
            }
            for (int i = 0; value == null && i < sources.size(); i++) {
                value = sources.get(i).getValue(name);
            }
            if (value != null) {
                all.put(name, value);
            }
        }
        return all;
    }
}
