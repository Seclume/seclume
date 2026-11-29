package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.util.Arrays;
import java.util.Set;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;

/**
 * {@link MySession.Settings#at} carries every component to the next server of
 * the list. A component added later and left out there falls back to its
 * default without a word - on every connection, since a single host goes
 * through it too: it dropped the TLS stack once, and useAffectedRows when that
 * was added. Every component is set to something other than its default, so a
 * dropped one shows.
 */
class SettingsAtTest {

    @Test
    void everyComponentGoesToTheNextServer() throws Exception {
        RecordComponent[] components = MySession.Settings.class.getRecordComponents();
        Class<?>[] types = Arrays.stream(components).map(RecordComponent::getType)
                .toArray(Class<?>[]::new);
        Constructor<MySession.Settings> canonical =
                MySession.Settings.class.getDeclaredConstructor(types);
        Object[] values = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            values[i] = notTheDefault(components[i]);
        }
        MySession.Settings settings = canonical.newInstance(values);

        MySession.Settings moved = settings.at(new HostList.Host("other.example", 3399));

        assertEquals("other.example", moved.host());
        assertEquals(3399, moved.port());
        for (RecordComponent component : components) {
            if (component.getName().equals("host") || component.getName().equals("port")) {
                continue;
            }
            assertEquals(component.getAccessor().invoke(settings),
                    component.getAccessor().invoke(moved), component.getName() + " was dropped");
        }
    }

    private static Object notTheDefault(RecordComponent component) {
        Class<?> type = component.getType();
        if (type == boolean.class) {
            return true;
        }
        if (type == int.class) {
            return 4242;
        }
        if (type == String.class) {
            return "x-" + component.getName();
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            return constants[constants.length - 1];
        }
        if (type == HostList.class) {
            return HostList.of("first.example", 3306);
        }
        if (type == ResultLimit.class) {
            return ResultLimit.of(1024, 10);
        }
        if (type == Set.class) {
            return Set.of("sha256_password");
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
