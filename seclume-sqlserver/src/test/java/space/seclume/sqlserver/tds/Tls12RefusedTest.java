package space.seclume.sqlserver.tds;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Proxy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.TlsLayers;
import space.seclume.internal.Transport;

/** {@code -Dseclume.tls.tls12=false} holds for the TLS inside TDS 7.4 too, which is 1.2 or nothing. */
// Alone: the system property is the whole JVM's.
@Isolated
class Tls12RefusedTest {

    @Test
    void withoutTls12ThereIsNoTds74() {
        Transport untouched = (Transport) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {Transport.class}, (proxy, method, arguments) -> switch (method.getName()) {
                    case "read", "write" -> throw new AssertionError("the handshake began");
                    default -> method.getReturnType() == boolean.class ? (Object) true
                            : method.getReturnType() == int.class ? (Object) 0 : null;
                });
        String before = System.getProperty("seclume.tls.tls12");
        System.setProperty("seclume.tls.tls12", "false");
        try {
            IOException refused = assertThrows(IOException.class,
                    () -> TlsLayers.startTls12(untouched, "sql.example", 1433, true, null));
            assertTrue(refused.getMessage().contains("tds=8.0"), refused.getMessage());
        } finally {
            if (before == null) {
                System.clearProperty("seclume.tls.tls12");
            } else {
                System.setProperty("seclume.tls.tls12", before);
            }
        }
    }
}
