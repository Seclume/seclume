package space.seclume.oracle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.util.Arrays;
import java.util.Set;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;
import space.seclume.internal.jdbc.TlsMode;

/**
 * {@link OracleSession.Settings#at} carries every component to the next
 * listener of the list, and {@link OracleSession.Settings#withTls} every one
 * but the TLS mode. A component added later and left out there falls back to
 * its default without a word - on every connection, since a single listener
 * goes through {@code at} too: native encryption or the 11g verifier opt-in
 * would be gone everywhere. Every component is set to something other than
 * what the shortest constructor fills in, so a component replaced by its
 * default shows as well as one left out.
 */
class SettingsAtTest {

    private static final RecordComponent[] COMPONENTS =
            OracleSession.Settings.class.getRecordComponents();

    @Test
    void everyComponentGoesToTheNextListener() throws Exception {
        OracleSession.Settings settings = allButDefaults();

        OracleSession.Settings moved = settings.at(new HostList.Host("other.example", 15210));

        assertEquals("other.example", moved.host());
        assertEquals(15210, moved.port());
        assertCarried(settings, moved, Set.of("host", "port"));
    }

    @Test
    void everyComponentButTheModeStaysWithAnotherTlsMode() throws Exception {
        OracleSession.Settings settings = allButDefaults();
        TlsMode other = settings.tls() == TlsMode.OFF ? TlsMode.REQUIRE : TlsMode.OFF;

        OracleSession.Settings changed = settings.withTls(other);

        assertEquals(other, changed.tls());
        assertCarried(settings, changed, Set.of("tls"));
    }

    private static void assertCarried(OracleSession.Settings from, OracleSession.Settings to,
                                      Set<String> changed) throws Exception {
        for (RecordComponent component : COMPONENTS) {
            if (changed.contains(component.getName())) {
                continue;
            }
            assertEquals(component.getAccessor().invoke(from),
                    component.getAccessor().invoke(to), component.getName() + " was dropped");
        }
    }

    private static OracleSession.Settings allButDefaults() throws Exception {
        OracleSession.Settings defaults =
                new OracleSession.Settings("first.example", 1521, "svc", "user", null);
        Class<?>[] types = Arrays.stream(COMPONENTS).map(RecordComponent::getType)
                .toArray(Class<?>[]::new);
        Constructor<OracleSession.Settings> canonical =
                OracleSession.Settings.class.getDeclaredConstructor(types);
        Object[] values = new Object[COMPONENTS.length];
        for (int i = 0; i < COMPONENTS.length; i++) {
            Object fallback = COMPONENTS[i].getAccessor().invoke(defaults);
            values[i] = notTheDefault(COMPONENTS[i], fallback);
            assertNotEquals(fallback, values[i], COMPONENTS[i].getName() + " is its default");
        }
        return canonical.newInstance(values);
    }

    private static Object notTheDefault(RecordComponent component, Object fallback) {
        Class<?> type = component.getType();
        if (type == boolean.class) {
            return !(Boolean) fallback;
        }
        if (type == int.class) {
            return (Integer) fallback + 4242;
        }
        if (type == String.class) {
            // Host and service go into the connect descriptor and the session
            // user into the login, and all are checked: letters, digits and an
            // underscore pass all three
            return "x_" + component.getName();
        }
        if (type.isEnum()) {
            return Arrays.stream(type.getEnumConstants()).filter(c -> c != fallback)
                    .findFirst().orElseThrow();
        }
        if (type == HostList.class) {
            return HostList.of("list.example", 1522);
        }
        if (type == ResultLimit.class) {
            return ResultLimit.of(1024, 10);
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
