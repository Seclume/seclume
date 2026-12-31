package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;

import org.junit.jupiter.api.Test;

import space.seclume.internal.TlsLayer;
import space.seclume.internal.Transport;
import space.seclume.oracle.net.AdvancedNegotiation.Mode;

/**
 * A server that asks for Oracle's negotiation gets it. Inside TLS it does not decide on native
 * encryption as well: by default nothing of it is offered there, and so no key exchange over a
 * group of the server's runs ahead of the login.
 */
class NegotiationInsideTlsTest {

    /** The four encryption and four checksum algorithms offered, or "none" alone of each. */
    private static final int SIX_ALGORITHMS = 6;

    @Test
    void theDefaultOffersNothingInsideTls() throws Exception {
        byte[] plain = asked(Mode.ACCEPTED, false);
        byte[] inside = asked(Mode.ACCEPTED, true);
        assertEquals(plain.length - SIX_ALGORITHMS, inside.length, "it still offers algorithms");
        assertArrayEquals(plain, asked(Mode.REQUESTED, false), "in the clear all is as before");
        assertArrayEquals(plain, asked(Mode.REQUESTED, true), "asked for, it runs inside TLS too");
    }

    /** What the client says to a server whose ACCEPT asks for the negotiation. */
    private static byte[] asked(Mode mode, boolean tls) throws Exception {
        ByteArrayOutputStream said = new ByteArrayOutputStream();
        Transport transport = standIn(Transport.class, said);
        NsChannel channel = NsChannel.over(transport, 318,
                tls ? standIn(TlsLayer.class, said) : null);
        Field flags = NsChannel.class.getDeclaredField("acceptFlags0");
        flags.setAccessible(true);
        flags.setInt(channel, 1);
        assertThrows(IOException.class, () -> channel.negotiate(mode), "the double has no answer");
        return said.toByteArray();
    }

    /** Takes down what is written, and ends where something is to be read. */
    private static <T> T standIn(Class<T> type, ByteArrayOutputStream said) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, arguments) -> switch (method.getName()) {
                    case "write" -> {
                        ByteBuffer from = (ByteBuffer) arguments[0];
                        int count = from.remaining();
                        while (from.hasRemaining()) {
                            said.write(from.get());
                        }
                        yield method.getReturnType() == int.class ? (Object) Integer.valueOf(count) : null;
                    }
                    case "read" -> (Object) (-1);
                    case "isOpen" -> (Object) true;
                    default -> method.getReturnType() == boolean.class ? (Object) false
                            : method.getReturnType() == int.class ? (Object) 0 : null;
                }));
    }
}
