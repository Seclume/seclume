package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;

/**
 * {@link PgSession.Settings#at} carries every component to the next server of
 * the list. A component added later and left out there falls back to its
 * default without a word - on every connection, since a single host goes
 * through it too: it dropped the TLS stack once, and currentSchema would have when that
 * was added. Each component is set to two different values in turn, so that
 * whatever default a dropped one would fall back to, one of them shows it.
 */
class SettingsAtTest {

    @Test
    void everyComponentGoesToTheNextServer() throws Exception {
        carried(0);
        carried(1);
    }

    private static void carried(int variant) throws Exception {
        RecordComponent[] components = PgSession.Settings.class.getRecordComponents();
        Class<?>[] types = Arrays.stream(components).map(RecordComponent::getType)
                .toArray(Class<?>[]::new);
        Constructor<PgSession.Settings> canonical =
                PgSession.Settings.class.getDeclaredConstructor(types);
        Object[] values = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            values[i] = value(components[i], variant);
        }
        PgSession.Settings settings = canonical.newInstance(values);

        PgSession.Settings copied = settings.at(new HostList.Host("other.example", 5499));

        assertEquals("other.example", copied.host());
        assertEquals(5499, copied.port());
        for (RecordComponent component : components) {
            if (component.getName().equals("host") || component.getName().equals("port")) {
                continue;
            }
            assertEquals(component.getAccessor().invoke(settings),
                    component.getAccessor().invoke(copied), component.getName() + " was dropped");
        }
    }

    /** One of two values per type; the two differ, so not both can be the default. */
    private static Object value(RecordComponent component, int variant) {
        Class<?> type = component.getType();
        if (type == boolean.class) {
            return variant == 0;
        }
        if (type == int.class) {
            return 4242 + variant;
        }
        if (type == String.class) {
            return "x" + variant + "-" + component.getName();
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            if (constants.length < 2) {
                throw new AssertionError(type + " has one constant - add a value here");
            }
            return constants[variant];
        }
        if (type == HostList.class) {
            return HostList.of("first.example", 5432);
        }
        if (type == ResultLimit.class) {
            return ResultLimit.of(1024, 10);
        }
        if (type == RequireAuth.class) {
            return RequireAuth.of("scram-sha-256");
        }
        if (type.isInterface()) {
            return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                    (self, method, args) -> switch (method.getName()) {
                        case "equals" -> self == args[0];
                        case "hashCode" -> System.identityHashCode(self);
                        case "toString" -> type.getSimpleName();
                        default -> null;
                    });
        }
        throw new AssertionError("no value other than the default for " + type
                + " (" + component.getName() + ") - add one here");
    }
}
