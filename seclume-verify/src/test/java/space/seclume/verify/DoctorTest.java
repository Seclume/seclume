package space.seclume.verify;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;

import org.junit.jupiter.api.Test;
import space.seclume.Secured;
import space.seclume.ServerCapacity;

class DoctorTest {
    private static final String URL = "jdbc:seclume:postgresql://localhost/app?user=test&provider=file&path=unused";

    @Test
    void inlineSecretsAreRefusedWithoutEchoingThem() {
        for (String option : new String[] {"password", "pass-word", "%70assword", "PWD"}) {
            Report report = new Report();
            assertEquals(2, Doctor.run(URL + "&" + option + "=do-not-print-this", null, report));
            assertFalse(report.json(2).contains("do-not-print-this"));
            assertTrue(report.hasProblems());
        }
    }

    @Test
    void usageAndJsonKeepExitStatusConsistent() {
        for (String[] args : new String[][] {
                {"--doctor"}, {"--doctor", "--pool-size"},
                {"--doctor", URL, "--pool-size", "0"}, {"--doctor", "--print-pin", URL}}) {
            assertEquals(2, Doctor.mainRun(args, new PrintStream(new ByteArrayOutputStream()),
                    new PrintStream(new ByteArrayOutputStream())));
        }
        var output = new ByteArrayOutputStream();
        assertEquals(2, Doctor.mainRun(new String[] {"--doctor", "--json", "jdbc:unknown:secret"},
                new PrintStream(output), System.err));
        assertTrue(output.toString().contains("\"status\": 2"));
        assertFalse(output.toString().contains("jdbc:unknown:secret"));
    }

    @Test
    void nativeTlsWithVerificationIsAcceptedAndPoolShortfallIsActionable() throws Exception {
        Report report = inspect("TLSv1.3 / TLS_AES_256_GCM_SHA384 (seclume)", "&tls=verify-full", 4, 8);
        assertFalse(report.hasProblems(), report.toString());
        assertFalse(inspect("TLSv1.2 / TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (seclume)",
                "&tls=verify-full", 4, 8).hasProblems());
        Report shortfall = inspect("TLSv1.3 (seclume)", "&tls=verify-full", 9, 8);
        assertTrue(shortfall.hasProblems());
        assertTrue(shortfall.toString().contains("Reduce maximum-pool-size"));
    }

    @Test
    void jsseAndUnverifiedOrPlaintextConnectionsCannotLookProtected() throws Exception {
        for (String tls : new String[] {null, "TLSv1.3 / AES", "TLSv1.2 / AES"}) {
            assertTrue(inspect(tls, "&tls=verify-full", null, 8).hasProblems());
        }
        Report unchecked = inspect("TLSv1.3 (seclume)", "&tls=require", null, 8);
        assertTrue(unchecked.hasProblems());
        assertTrue(unchecked.toString().contains("tls=verify-full"));
        assertFalse(inspect("TLSv1.3 (seclume)", "&tls=require&tlsPin=public-pin", null, 8).hasProblems());
    }

    @Test
    void unknownCapacityAndMissingCertificateAreNotReportedAsPassed() throws Exception {
        Report report = inspect("TLSv1.3 (seclume)", "&tls=verify-full", 4, -1);
        assertTrue(report.toString().contains("UNKNOWN - capacity"));
        assertTrue(report.toString().contains("UNKNOWN - driver did not expose"));
    }

    @Test
    void strictOffIsARecommendationNotAProblem() {
        Report report = strict("", false, null, true, false);
        assertFalse(report.hasProblems(), report.toString());
        assertTrue(report.toString().contains("OFF - recommended in production"), report.toString());
        assertTrue(report.toString().contains("secretmem=required"), report.toString());
    }

    @Test
    void strictOnWithAClosedProcessPasses() {
        Report report = strict("", true, null, true, true);
        assertFalse(report.hasProblems(), report.toString());
        assertTrue(report.toString().contains("PASS - no setting weakens it"), report.toString());
        assertTrue(report.toString().contains("PASS - memfd_secret pages"), report.toString());
    }

    @Test
    void aContradictingSettingIsAProblemNamingTheSettings() {
        String refusal = "seclume.strict=true and seclume.dumpable=true contradict each other";
        Report report = strict("", true, refusal, true, false);
        assertTrue(report.hasProblems());
        assertTrue(report.toString().contains(refusal), report.toString());
        assertTrue(report.toString().contains("FAIL - a setting contradicts strict"), report.toString());
    }

    @Test
    void jsseFailsUnderStrictAndWouldFailWithoutIt() {
        for (String stack : new String[] {"jsse", "JDK"}) {
            Report on = strict("&tlsStack=" + stack, true, null, true, false);
            assertTrue(on.hasProblems(), on.toString());
            assertTrue(on.toString().contains("FAIL - tlsStack=jsse is refused"), on.toString());
            Report off = strict("&tlsStack=" + stack, false, null, true, false);
            assertFalse(off.hasProblems(), off.toString());
            assertTrue(off.toString().contains("WOULD FAIL"), off.toString());
        }
    }

    @Test
    void anOpenProcessUnderStrictIsAProblem() {
        assertTrue(strict("", true, null, false, false).hasProblems());
        assertFalse(strict("", false, null, false, false).hasProblems());
    }

    /**
     * An unknown tlsStack is refused at the login; Doctor said PASS for it,
     * before the login, because it only looked for jsse.
     */
    @Test
    void anUnknownTlsStackFailsAsTheDriverWouldRefuseIt() {
        Report report = strict("&tlsStack=openssl", true, null, true, false);
        assertTrue(report.hasProblems(), report.toString());
        assertTrue(report.toString().contains("FAIL - the driver refuses this tlsStack"),
                report.toString());
        assertFalse(report.toString().contains("PASS - configured for seclume"), report.toString());
        assertFalse(report.toString().contains("openssl"), "the report repeats the value: " + report);
        assertFalse(report.json(1).contains("openssl"), "the JSON repeats the value: " + report.json(1));
    }

    /**
     * strict=yes counts as asked for, and refuses every secret - Doctor said
     * ON and found nothing wrong. Now it is invalid and a problem, and the
     * value is not repeated.
     */
    @Test
    void anInvalidStrictValueIsAProblemAndIsNotRepeated() {
        String refusal = "seclume.strict is true or false, or not set - this value is neither, "
                + "and no secret is made";
        Report report = new Report();
        report.title("doctor");
        Doctor.strict(Doctor.settings(URL), true, false, refusal, true, false, report);
        assertTrue(report.hasProblems(), report.toString());
        assertTrue(report.toString().contains("INVALID"), report.toString());
        assertFalse(report.toString().contains("ON - "), report.toString());
    }

    private static Report strict(String options, boolean on, String refusal, boolean closed,
                                 boolean secretPages) {
        Report report = new Report();
        report.title("doctor");
        Doctor.strict(Doctor.settings(URL + options), on, true, refusal, closed, secretPages,
                report);
        return report;
    }

    private static Report inspect(String tls, String options, Integer pool, int free) throws Exception {
        Connection connection = (Connection) Proxy.newProxyInstance(DoctorTest.class.getClassLoader(),
                new Class<?>[] {Connection.class, Secured.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "tlsDescription" -> tls;
                    case "serverCertificate" -> null;
                    case "unwrap" -> (ServerCapacity) () -> new ServerCapacity.Capacity(free, 0);
                    default -> throw new SQLException("unexpected probe");
                });
        Report report = new Report();
        report.title("doctor");
        Doctor.inspect(connection, Doctor.settings(URL + options), pool, report);
        return report;
    }
}
