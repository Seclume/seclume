package space.seclume.oracle.fan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.internal.TrustChoice;

/**
 * The ONS's certificate against {@code onsTlsPin}.
 *
 * <p>The ONS makes a new certificate with a new key each time it starts,
 * signed by the CA of the cluster's wallet. A pin of the node's key stopped
 * matching at the next restart - found against a live cluster - so the CA's
 * key is taken as a pin too, but only along signatures that verify.
 */
class OnsPinTest {

    @TempDir
    static Path dir;

    private static X509Certificate ca;
    private static X509Certificate otherCa;
    private static X509Certificate node;
    private static X509Certificate nodeOfTheOther;
    private static X509Certificate notACa;

    private static void keytool(String... args) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        command.addAll(List.of(args));
        command.addAll(List.of("-keystore", dir.resolve("ks.p12").toString(),
                "-storepass", "throwaway", "-storetype", "PKCS12"));
        Process run = new ProcessBuilder(command).redirectErrorStream(true)
                .redirectOutput(dir.resolve("keytool.log").toFile()).start();
        assertEquals(0, run.waitFor(), Files.readString(dir.resolve("keytool.log"),
                java.nio.charset.StandardCharsets.ISO_8859_1) + " - " + String.join(" ", args));
    }

    private static X509Certificate exported(String alias) throws Exception {
        Path file = dir.resolve(alias + ".pem");
        keytool("-exportcert", "-rfc", "-alias", alias, "-file", file.toString());
        return read(file);
    }

    private static X509Certificate read(Path file) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(Files.readAllBytes(file)));
    }

    /** A certificate for {@code alias}'s key, issued by {@code issuer}. */
    private static X509Certificate issued(String alias, String issuer, String... ext) throws Exception {
        Path request = dir.resolve(alias + ".csr");
        Path issued = dir.resolve(alias + "-by-" + issuer + ".pem");
        keytool("-certreq", "-alias", alias, "-file", request.toString());
        List<String> args = new ArrayList<>(List.of("-gencert", "-rfc", "-alias", issuer,
                "-infile", request.toString(), "-outfile", issued.toString()));
        for (String e : ext) {
            args.addAll(List.of("-ext", e));
        }
        keytool(args.toArray(String[]::new));
        return read(issued);
    }

    @BeforeAll
    static void aClusterWallet() throws Exception {
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "EC", "-dname",
                "O=Oracle_Clusterware, CN=cluster", "-ext", "bc:c", "-validity", "30");
        keytool("-genkeypair", "-alias", "other", "-keyalg", "EC", "-dname",
                "O=Oracle_Clusterware, CN=another cluster", "-ext", "bc:c", "-validity", "30");
        keytool("-genkeypair", "-alias", "node", "-keyalg", "EC", "-dname", "C=US, CN=ons_ssl");
        keytool("-genkeypair", "-alias", "plain", "-keyalg", "EC", "-dname", "CN=not a ca");
        ca = exported("ca");
        otherCa = exported("other");
        node = issued("node", "ca");
        nodeOfTheOther = issued("node", "other");
        notACa = exported("plain");
    }

    @Test
    void theNodesOwnKeyIsAPin() {
        assertNull(OracleFan.pinned(List.of(node, ca), TrustChoice.pinOf(node)));
        assertNull(OracleFan.pinned(List.of(node), TrustChoice.pinOf(node)));
    }

    /** The pin that outlives an ONS restart: the CA's, along a signature that verifies. */
    @Test
    void theClustersCaIsAPin() {
        assertNull(OracleFan.pinned(List.of(node, ca), TrustChoice.pinOf(ca)));
    }

    @Test
    void anotherClustersCaIsNot() {
        String refused = OracleFan.pinned(List.of(node, ca), TrustChoice.pinOf(otherCa));
        assertTrue(refused != null && refused.contains(TrustChoice.pinOf(node))
                && refused.contains(TrustChoice.pinOf(ca)), refused);
    }

    /** The pinned CA sent along with a certificate it did not sign proves nothing. */
    @Test
    void thePinnedCaBesideACertificateItDidNotSignIsRefused() {
        String refused = OracleFan.pinned(List.of(nodeOfTheOther, ca), TrustChoice.pinOf(ca));
        assertTrue(refused != null && refused.contains("does not hold"), refused);
    }

    @Test
    void thePinnedKeyInACertificateThatIsNoCaIsRefused() {
        String refused = OracleFan.pinned(List.of(node, notACa), TrustChoice.pinOf(notACa));
        assertTrue(refused != null && refused.contains("not a CA"), refused);
    }

    @Test
    void noCertificateIsRefused() {
        assertEquals("presented no certificate", OracleFan.pinned(List.of(), TrustChoice.pinOf(ca)));
    }
}
