package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.HostList;
import space.seclume.internal.jdbc.ResultLimit;

/**
 * {@link TdsSession.Settings#at} carries every component to the next server of
 * the list. A component added later and left out there falls back to its
 * default without a word - on every connection, since a single host goes
 * through it too, so a dropped TLS stack or client certificate would be
 * dropped everywhere. Every component is set to something other than what the
 * shortest constructor fills in, so a component replaced by its default
 * shows as well as one left out.
 */
class SettingsAtTest {

    @Test
    void everyComponentGoesToTheNextServer() throws Exception {
        TdsSession.Settings defaults =
                new TdsSession.Settings("first.example", 1433, "db", "user", null);
        RecordComponent[] components = TdsSession.Settings.class.getRecordComponents();
        Class<?>[] types = Arrays.stream(components).map(RecordComponent::getType)
                .toArray(Class<?>[]::new);
        Constructor<TdsSession.Settings> canonical =
                TdsSession.Settings.class.getDeclaredConstructor(types);
        Object[] values = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            Object fallback = components[i].getAccessor().invoke(defaults);
            values[i] = notTheDefault(components[i], fallback);
            assertNotEquals(fallback, values[i], components[i].getName() + " is its default");
        }
        TdsSession.Settings settings = canonical.newInstance(values);

        TdsSession.Settings moved = settings.at(new HostList.Host("other.example", 14330));

        assertEquals("other.example", moved.host());
        assertEquals(14330, moved.port());
        for (RecordComponent component : components) {
            if (component.getName().equals("host") || component.getName().equals("port")) {
                continue;
            }
            assertEquals(component.getAccessor().invoke(settings),
                    component.getAccessor().invoke(moved), component.getName() + " was dropped");
        }
    }

    /** Column encryption with a master key made for the test. */
    private static ColumnEncryption columnEncryption() {
        try {
            java.security.KeyPairGenerator rsa = java.security.KeyPairGenerator.getInstance("RSA");
            rsa.initialize(2048);
            java.nio.file.Path pem = java.nio.file.Files.createTempFile("cmk", ".pem");
            pem.toFile().deleteOnExit();
            java.nio.file.Files.writeString(pem, "-----BEGIN PRIVATE KEY-----\n" // gitleaks:allow - the header only, the key is made above
                    + java.util.Base64.getMimeEncoder().encodeToString(
                            rsa.generateKeyPair().getPrivate().getEncoded())
                    + "\n-----END PRIVATE KEY-----\n");
            return ColumnEncryption.of(java.util.Map.of(ColumnEncryption.SETTING, "Enabled",
                    ColumnEncryption.KEY_PREFIX + "provider", "file",
                    ColumnEncryption.KEY_PREFIX + "path", pem.toString()));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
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
            return "x-" + component.getName();
        }
        if (type.isEnum()) {
            return Arrays.stream(type.getEnumConstants()).filter(c -> c != fallback)
                    .findFirst().orElseThrow();
        }
        if (type == HostList.class) {
            return HostList.of("list.example", 1434);
        }
        if (type == ResultLimit.class) {
            return ResultLimit.of(1024, 10);
        }
        if (type == TdsSession.Settings.Intent.class) {
            return new TdsSession.Settings.Intent(true, true);
        }
        if (type == ColumnEncryption.class) {
            return columnEncryption();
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
