package space.seclume.oracle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;

import space.seclume.secret.CallbackSecretProvider;

/**
 * A URL without tls= is verify-full since 0.15.0, and Oracle's plain listener
 * on 1521 speaks no TLS. The refusal says what to change, rather than only
 * what the handshake ran into.
 */
class PlainListenerHintTest {

    @Test
    void aTlsStartAgainstAPlainListenerSaysWhatToChange() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread plain = new Thread(() -> {
                // A plain listener: reads what arrives, makes nothing of it, hangs up.
                try (Socket socket = listener.accept(); InputStream in = socket.getInputStream()) {
                    if (in.read(new byte[512]) < 0) {
                        return;
                    }
                } catch (Exception ignored) {
                    // the test reads the client's side
                }
            }, "plain-listener");
            plain.setDaemon(true);
            plain.start();

            OracleSession.Settings settings = new OracleSession.Settings(
                    "127.0.0.1", listener.getLocalPort(), "FREEPDB1", "scott",
                    new CallbackSecretProvider(64, target -> 0), 5_000);
            SQLException refused = assertThrows(SQLException.class,
                    () -> OracleSession.open(settings).close());
            assertEquals("08001", refused.getSQLState());
            assertTrue(refused.getMessage().contains("tls=off")
                            && refused.getMessage().contains("TCPS"),
                    "the refusal names neither the TCPS listener nor tls=off: "
                            + refused.getMessage());
        }
    }
}
