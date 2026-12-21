package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import javax.management.remote.JMXServiceURL;
import javax.management.remote.rmi.RMIConnectorServer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.tck.HeapDumpScanner;

/**
 * The examined process says where its management agent is, and what it says
 * is its own choice: a JNDI lookup, a remote registry, or a "local" address
 * whose serialized stub names any endpoint and is deserialized by whoever
 * connects - as is every reply from that endpoint. The check takes its dump
 * through the attach mechanism alone and connects to nothing the process names.
 */
class AgentAddressTest {

    /**
     * A process that publishes a local connector address of its own making -
     * a stub for a server whose socket notes every connection in a file - and
     * waits.
     */
    public static final class Publishing {
        static volatile String held;
        static volatile RMIConnectorServer server;

        public static void main(String[] arguments) throws Exception {
            held = arguments[0] + "-held-" + System.nanoTime();
            Path connected = Path.of(arguments[1]);
            java.rmi.server.RMIServerSocketFactory noting = port -> new ServerSocket(port, 50,
                    InetAddress.getLoopbackAddress()) {
                @Override
                public Socket accept() throws IOException {
                    Socket socket = super.accept();
                    Files.writeString(connected, "connected");
                    return socket;
                }
            };
            server = new RMIConnectorServer(new JMXServiceURL("service:jmx:rmi://127.0.0.1"),
                    Map.of(RMIConnectorServer.RMI_SERVER_SOCKET_FACTORY_ATTRIBUTE, noting),
                    java.lang.management.ManagementFactory.getPlatformMBeanServer());
            server.start();
            Properties agent = (Properties) Class.forName("jdk.internal.vm.VMSupport")
                    .getMethod("getAgentProperties").invoke(null);
            agent.setProperty("com.sun.management.jmxremote.localConnectorAddress",
                    server.getAddress().toString());
            System.out.println("ready");
            System.out.flush();
            Thread.sleep(TimeUnit.MINUTES.toMillis(3));
        }
    }

    @Test
    void theCheckConnectsToNothingTheProcessNames(@TempDir Path directory) throws Exception {
        String canary = "zlPublished" + Long.toHexString(System.nanoTime());
        Path connected = directory.resolve("connected");
        List<String> command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--add-exports", "java.base/jdk.internal.vm=ALL-UNNAMED",
                "-Djava.rmi.server.hostname=127.0.0.1",
                "-cp", System.getProperty("java.class.path"), Publishing.class.getName(), canary,
                connected.toString()));
        Process target = new ProcessBuilder(command).redirectErrorStream(true).start();
        try {
            List<String> said = new ArrayList<>();
            try (BufferedReader output = new BufferedReader(new InputStreamReader(
                    target.getInputStream(), StandardCharsets.UTF_8))) {
                for (String line = output.readLine(); line != null && !line.equals("ready");
                        line = output.readLine()) {
                    said.add(line);
                }
            }
            assertTrue(target.isAlive(), "the target did not start: " + said);
            Path dump = directory.resolve("published.hprof");
            ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertFalse(Files.exists(connected),
                    "the check connected to the endpoint the process published");
            assertTrue(Files.size(dump) > 1_000_000);
            assertFalse(HeapDumpScanner.scan(dump, canary).isEmpty(),
                    "the dump is not of that process");
        } finally {
            target.destroyForcibly();
        }
    }
}
