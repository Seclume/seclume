package space.seclume.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The part that has to be right even with no server anywhere near: what goes
 * into the report, and above all what does not.
 */
class VerifyTest {

    /**
     * A password has no business being in a URL - and if somebody put one
     * there anyway, it does not travel on into a ticket.
     */
    @Test
    void aPasswordInTheUrlIsTakenOutOfTheReport() {
        String url = "jdbc:seclume:postgresql://db:5432/app?user=app&password=hunter2&tls=require";
        String shown = Verify.withoutSecrets(url);
        assertFalse(shown.contains("hunter2"), shown);
        assertTrue(shown.contains("password=***"), shown);
        assertTrue(shown.contains("user=app"), shown);
        assertTrue(shown.contains("tls=require"), shown);
    }

    /**
     * The secret settings a provider nests - and the refusal for them comes
     * from the driver, after the report has printed its URL line.
     */
    @Test
    void nestedSecretSettingsAndAUserInfoPasswordAreTakenOutToo() {
        String url = "jdbc:seclume:postgresql://app:Info-Pw@db:5432/app?user=app"
                + "&provider=vault&token-value=hvs.Nested-1&share.1.value=Share-2"
                + "&secret-id-value=Role-3&dbPassword=Camel-4&pass%77ord=Enc-5"
                + "&session-token=Aws-6&token-provider=file&token-path=/run/t&path=/run/db";
        String shown = Verify.withoutSecrets(url);
        for (String secret : List.of("Info-Pw", "Nested-1", "Share-2", "Role-3", "Camel-4", "Enc-5",
                "Aws-6")) {
            assertFalse(shown.contains(secret), secret + ": " + shown);
        }
        for (String kept : List.of("//app:***@db:5432/app", "user=app", "provider=vault",
                "token-provider=file", "token-path=/run/t", "path=/run/db")) {
            assertTrue(shown.contains(kept), kept + ": " + shown);
        }
        assertEquals("jdbc:seclume:postgresql://[::1]:5432/app?user=app",
                Verify.withoutSecrets("jdbc:seclume:postgresql://[::1]:5432/app?user=app"));
    }

    @Test
    void aUrlWithoutOptionsIsLeftAlone() {
        String url = "jdbc:seclume:mysql://db:3306/app";
        assertEquals(url, Verify.withoutSecrets(url));
    }

    /** A URL no driver takes ends in a report, not in a stack trace. */
    @Test
    void anUnknownUrlIsReportedRatherThanThrown() {
        Report report = new Report();
        assertEquals(1, Verify.run("jdbc:something:else://host/db", report));
        assertTrue(report.toString().contains("no seclume driver"), report.toString());
        assertTrue(report.hasProblems());
    }

    /** A server that is not there: the report says what to try next. */
    @Test
    void anUnreachableServerIsReportedWithAdvice() {
        Report report = new Report();
        assertEquals(1, Verify.run(
                "jdbc:seclume:postgresql://127.0.0.1:1/app?user=app&provider=env&name=NOPE",
                report));
        String text = report.toString();
        assertTrue(text.contains("what to do"), text);
        assertTrue(text.contains("failed"), text);
        assertFalse(text.contains("TLS failed"), "that was not a TLS problem:\n" + text);
    }

    /**
     * A refused certificate is not an unreachable server.
     *
     * <p>Both arrive as SQLState 08, and the advice for 08 sends the reader to
     * check host, port and firewall - none of which is the problem when the
     * server answered and only its certificate was not accepted. That happened
     * for real against a test container, and cost a while.
     */
    @Test
    void aRefusedCertificateSaysSoInsteadOfBlamingTheNetwork() {
        SQLException failure = new SQLException("the login to db.example failed", "08001",
                new javax.net.ssl.SSLHandshakeException(
                        "PKIX path building failed: unable to find valid certification path"));
        assertTrue(Verify.isTlsFailure(failure));
        String advice = Verify.advice(failure);
        assertTrue(advice.contains("TLS failed"), advice);
        assertTrue(advice.contains("certificate"), advice);
        assertFalse(advice.contains("firewall"),
                "that advice belongs to a server nobody reached: " + advice);
    }

    /**
     * The own stack's refusal of the version: the server was reached and speaks
     * TLS, only not one this client offers. Seen against an Oracle listener
     * held to TLS 1.2 before the TLS 1.2 profile existed, where the advice was
     * to check the firewall.
     */
    @Test
    void aRefusedVersionSaysWhatTheServerLacks() {
        SQLException failure = new SQLException("TLS to db.example:2484 failed", "08001",
                new space.seclume.tls.TlsVersionRefused(new space.seclume.tls.TlsAlertException(
                        space.seclume.tls.TlsAlertException.FATAL,
                        space.seclume.tls.TlsAlertException.PROTOCOL_VERSION)));
        String advice = Verify.advice(failure);
        assertTrue(advice.contains("TLS 1.3 nor TLS 1.2"), advice);
        assertFalse(advice.contains("firewall"), advice);
    }

    /** An alert from the own stack is a TLS failure, not an unreachable server. */
    @Test
    void anAlertFromTheOwnStackIsATlsFailure() {
        SQLException failure = new SQLException("the login failed", "08001",
                new space.seclume.tls.TlsAlertException(space.seclume.tls.TlsAlertException.FATAL,
                        space.seclume.tls.TlsAlertException.BAD_CERTIFICATE));
        assertTrue(Verify.isTlsFailure(failure));
        assertFalse(Verify.advice(failure).contains("firewall"), Verify.advice(failure));
    }

    /** And the other way round: a plain connection failure keeps its own advice. */
    @Test
    void aConnectionFailureWithoutTlsKeepsTheNetworkAdvice() {
        SQLException failure = new SQLException("cannot reach db.example:5432", "08001",
                new java.net.ConnectException("Connection refused"));
        assertFalse(Verify.isTlsFailure(failure));
        assertTrue(Verify.advice(failure).contains("firewall"), Verify.advice(failure));
    }

    /** A TLS failure buried deeper than one level is still found. */
    @Test
    void theWholeChainIsSearched() {
        SQLException failure = new SQLException("the login failed", "08001",
                new java.io.IOException("handshake",
                        new javax.net.ssl.SSLException("certificate unknown")));
        assertTrue(Verify.isTlsFailure(failure));
    }

    /**
     * A URL the driver refuses is not a network problem.
     *
     * <p>Found by reading this tool's own JSON output: a URL carrying
     * {@code password=} came back with state {@code 08001} and the advice
     * "check host, port and firewall". All three were fine and no server had
     * been asked. The state was right and the sentence sent somebody to the
     * wrong place, which is the worse of the two failures a diagnostic can
     * have.
     */
    @Test
    void aRefusedSettingIsNotReportedAsANetworkProblem() {
        Report report = new Report();
        assertEquals(1, Verify.run(
                "jdbc:seclume:postgresql://127.0.0.1:1/db?user=app&password=hunter2", report));
        String text = report.toString();
        assertTrue(text.contains("refused before any server was asked"), text);
        assertFalse(text.contains("firewall"),
                "the network advice would send somebody checking three things that are "
                        + "fine: " + text);
    }

    /** The line goes into a ticket, whichever driver's URL it is. */
    @Test
    void thePasswordOfAnotherDriversUrlIsNotShown() {
        for (String url : new String[] {
            "jdbc:seclume:sqlserver://db:1433;databaseName=app;user=sa;password=hunter2",
            "jdbc:seclume:sqlserver://db:1433;password=hunter2?tls=require",
            "jdbc:seclume:oracle:thin:scott/hunter2@db:1521/app",
            "jdbc:seclume:mysql://(host=db,password=hunter2)/app",
            "jdbc:seclume:sqlserver://db:1433/app?user=app;password=hunter2",
            "jdbc:seclume:sqlserver://db:1433/app?user=app;hunter2;tls=require",
            "jdbc:seclume:postgresql://app:hunter2/x@db/app", "jdbc:seclume:postgresql://db/app"
                    + "?user=app&pass=hunter2", "jdbc:seclume:postgresql://db/app?api-key=hunter2",
            "jdbc:seclume:postgresql://db/app?api%zz=hunter2",
            "jdbc:seclume:postgresql://app:x?hunter2#/@db/app?user=app",
            "jdbc:seclume:postgresql://app:hunter2@db/app?user=app"}) {
            String shown = Verify.withoutSecrets(url);
            assertFalse(shown.contains("hunter2"), shown);
            assertTrue(shown.contains("db"), shown);
        }
    }

    /** Written as it is and not %-encoded: what is behind a & or a ? is the password still. */
    @Test
    void aPasswordWithASignOfTheUrlInItIsNotShownInPart() {
        for (String url : new String[] {
            "jdbc:postgresql://db/app?user=app&password=7&hunter2",
            "jdbc:postgresql://db/app?password=7&hunter2&ssl=true",
            "jdbc:mysql://(host=db,password=7?hunter2)/app",
            "jdbc:sqlserver://db:1433;password=7?hunter2;encrypt=true",
            "jdbc:oracle:thin:app/7?hunter2@//db:1521/app",
            "jdbc:oracle:thin:app/hunter2?7@db:1521:app",
            "jdbc:oracle:thin:app/7?hunter2?7@db:1521:app?user=app",
            "jdbc:oracle:oci:app/7?hunter2@db"}) {
            String shown = Verify.withoutSecrets(url);
            assertFalse(shown.contains("hunter2"), shown);
            assertTrue(shown.contains("db"), shown);
        }
        // What has a name is still there to be read, and so is an option without a value.
        assertEquals("jdbc:seclume:postgresql://db/app?user=a@b&tls&provider=file",
                Verify.withoutSecrets("jdbc:seclume:postgresql://db/app?user=a@b&tls&provider=file"));
    }
}
