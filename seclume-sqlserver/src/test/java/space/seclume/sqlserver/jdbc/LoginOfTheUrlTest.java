package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Properties;

import org.junit.jupiter.api.Test;

import space.seclume.secret.CallbackSecretProvider;
import space.seclume.secret.SecretProvider;
import space.seclume.sqlserver.tds.AccessToken;
import space.seclume.sqlserver.tds.Kerberos;

/** The kind of login the URL asks for stays, whoever brings the secret. */
class LoginOfTheUrlTest {

    private static final SecretProvider SECRET = new CallbackSecretProvider(8, target -> 0);

    private static TdsDataSource source(String options) throws SQLException {
        TdsDataSource source = new TdsDataSource();
        source.setUrl("jdbc:seclume:sqlserver://sql.example:1433/app?user=app&provider=none" + options);
        return source;
    }

    /** As a password it went into LOGIN7, scrambled and no more. */
    @Test
    void anAccessTokenStaysOne() throws SQLException {
        TdsDataSource source = source("&authentication=token");
        source.setSecretProvider(SECRET);
        assertTrue(AccessToken.is(source.settings().secret()));

        TdsDataSource password = source("");
        password.setSecretProvider(SECRET);
        assertFalse(AccessToken.is(password.settings().secret()));
        assertFalse(password.isIntegratedLogin());
    }

    @Test
    void anIntegratedLoginTakesNoSecret() throws SQLException {
        TdsDataSource source = source("&integratedSecurity=true");
        assertTrue(source.isIntegratedLogin());
        assertThrows(IllegalStateException.class, () -> source.setSecretProvider(SECRET));
        assertTrue(Kerberos.is(source.settings().secret()));
    }

    /** The host an RDS token is made for has to be the one it is sent to, here as elsewhere. */
    @Test
    void anRdsTokenGoesToItsOwnHostOnly() {
        SQLException refused = assertThrows(SQLException.class, () -> TdsUrl.settings(
                "jdbc:seclume:sqlserver://elsewhere.example:1433/app?user=app&provider=rds-iam"
                        + "&host=db.example&port=1433&region=eu-central-1&credentials=instance",
                new Properties()));
        assertTrue(refused.getMessage().contains("send it to elsewhere.example"), refused.getMessage());
    }
}
