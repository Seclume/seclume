package space.seclume.mysql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;

import javax.sql.XAConnection;
import javax.transaction.xa.XAException;
import javax.transaction.xa.XAResource;
import javax.transaction.xa.Xid;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;

import space.seclume.internal.jdbc.XidText;
import space.seclume.mysql.jdbc.MyDataSource;
import space.seclume.mysql.jdbc.MyXaDataSource;
import space.seclume.secret.CallbackSecretProvider;

/** What a server refuses of a branch, and what is left of the branch afterwards. */
@Timeout(30)
class XaRefusalTest {

    private static final String PASSWORD = "ein Testpasswort";
    /** MariaDB's answer to XA END once a deadlock has cost the branch its work. */
    private static final String GIVEN_UP = "XAER_RMFAIL: The command cannot be executed when "
            + "global transaction is in the  ROLLBACK ONLY state";

    private static final Xid XID = new XidText.Recovered(1, new byte[] {0x41}, new byte[] {0x42});

    private static XAConnection connect(FakeMySqlServer server) throws SQLException {
        byte[] bytes = PASSWORD.getBytes(StandardCharsets.UTF_8); // seclume-allow: a test password
        MyXaDataSource xa = new MyXaDataSource();
        MyDataSource source = xa.settings();
        source.setHost("127.0.0.1");
        source.setPort(server.port());
        source.setTls("prefer");                    // the stand-in: native, no TLS
        source.setAllowLegacyHashOverUnverifiedTls(true);
        source.setDatabase("testdb");
        source.setUser("app");
        source.setSecretProvider(new CallbackSecretProvider(64, target -> {
            for (int i = 0; i < bytes.length; i++) {
                target.set(ValueLayout.JAVA_BYTE, i, bytes[i]);
            }
            return bytes.length;
        }));
        return xa.getXAConnection();
    }

    private static XAException refused(Executable call) {
        return assertThrows(XAException.class, call);
    }

    private static List<String> branch(FakeMySqlServer server) {
        return server.received().stream().filter(sql -> sql.startsWith("xa "))
                .map(sql -> sql.replaceAll(" X'.*,1", "")).toList();
    }

    /** The server's own words are "check your data for consistency", and nothing is wrong with it. */
    @Test
    void whoMayNotListTheBranchesIsToldWhatIsMissing() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.refusing("xa recover", 1401, "XAE03", "XAER_RMERR: Fatal error occurred in the "
                    + "transaction branch - check your data for consistency").start();
            XAConnection xa = connect(server);
            XAException refused = refused(() -> xa.getXAResource().recover(XAResource.TMSTARTRSCAN));
            assertTrue(refused.getMessage().contains("XA_RECOVER_ADMIN"), refused.getMessage());
            assertEquals(XAException.XAER_RMERR, refused.errorCode);
            xa.close();
        }
    }

    @Test
    void aBranchTheServerGaveUpIsSaidToBeRolledBack() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.refusing("xa end", 1399, "XAE07", GIVEN_UP).start();
            XAConnection xa = connect(server);
            XAResource resource = xa.getXAResource();
            resource.start(XID, XAResource.TMNOFLAGS);
            assertEquals(XAException.XA_RBROLLBACK,
                    refused(() -> resource.end(XID, XAResource.TMFAIL)).errorCode);
            resource.rollback(XID);
            assertEquals(List.of("xa start", "xa end", "xa rollback"), branch(server));
            xa.close();
        }
    }

    /** Told that it is rolled back, no manager rolls it back: the driver has to. */
    @Test
    void theConnectionIsFreeAfterADecisionTheServerRefused() throws Exception {
        for (boolean onePhase : new boolean[] {false, true}) {
            try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
                server.refusing("xa end", 1399, "XAE07", GIVEN_UP).start();
                XAConnection xa = connect(server);
                XAResource resource = xa.getXAResource();
                resource.start(XID, XAResource.TMNOFLAGS);
                assertEquals(XAException.XA_RBROLLBACK, refused(() -> {
                    if (onePhase) {
                        resource.commit(XID, true);
                    } else {
                        resource.prepare(XID);
                    }
                }).errorCode);
                resource.start(XID, XAResource.TMNOFLAGS);
                assertEquals(List.of("xa start", "xa end", "xa rollback", "xa start"),
                        branch(server));
                xa.close();
            }
        }
    }

    /** A rollback without an end before it: the refused end does not keep it from going out. */
    @Test
    void aRollbackGoesOutThoughTheEndIsRefused() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.refusing("xa end", 1614, "XA102", "XA_RBDEADLOCK: Transaction branch was rolled "
                    + "back: deadlock was detected").start();
            XAConnection xa = connect(server);
            XAResource resource = xa.getXAResource();
            resource.start(XID, XAResource.TMNOFLAGS);
            resource.rollback(XID);
            assertEquals(List.of("xa start", "xa end", "xa rollback"), branch(server));
            xa.close();
        }
    }

    /** Another refusal of the end says nothing about the work: it stays for the manager. */
    @Test
    void anEndRefusedForAnotherReasonDecidesNothing() throws Exception {
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.refusing("xa end", 1399, "XAE07", "XAER_RMFAIL: The command cannot be executed "
                    + "when global transaction is in the  PREPARED state").start();
            XAConnection xa = connect(server);
            XAResource resource = xa.getXAResource();
            resource.start(XID, XAResource.TMNOFLAGS);
            assertEquals(XAException.XAER_PROTO, refused(() -> resource.rollback(XID)).errorCode);
            assertEquals(List.of("xa start", "xa end"), branch(server));
            xa.close();
        }
        try (FakeMySqlServer server = new FakeMySqlServer("app", PASSWORD)) {
            server.refusing("xa prepare", 1399, "XAE07", "XAER_RMFAIL: The command cannot be "
                    + "executed when global transaction is in the  ACTIVE state").start();
            XAConnection xa = connect(server);
            XAResource resource = xa.getXAResource();
            resource.start(XID, XAResource.TMNOFLAGS);
            assertEquals(XAException.XAER_PROTO, refused(() -> resource.prepare(XID)).errorCode);
            assertEquals(List.of("xa start", "xa end", "xa prepare"), branch(server));
            xa.close();
        }
    }
}
