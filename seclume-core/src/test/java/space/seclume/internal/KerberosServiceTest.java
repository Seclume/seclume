package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** A server names the service its ticket is for: only one of the host that was dialled is taken. */
class KerberosServiceTest {

    @Test
    void theServiceOfTheDialledHostIsTaken() {
        assertTrue(KerberosService.matches("mariadb/db1.example.com@EXAMPLE.COM", "db1.example.com"));
        assertTrue(KerberosService.matches("mariadb/db1.example.com", "DB1.Example.com."));
        assertTrue(KerberosService.matches("oracle/db1.example.com@EXAMPLE.COM", "db1"), "its first label");
    }

    @Test
    void anotherHostsServiceIsNot() {
        for (String principal : new String[] {"HTTP/intranet.example.com@EXAMPLE.COM",
                "mariadb/db1.example.com.evil.example", "mariadb/db10.example.com", "db1.example.com",
                "/db1.example.com", "mariadb/", "mariadb/x/db1.example.com", "db1$@EXAMPLE.COM", ""}) {
            assertFalse(KerberosService.matches(principal, "db1.example.com"), principal);
        }
        assertFalse(KerberosService.matches("mariadb/db10.example.com", "db1"));
        assertFalse(KerberosService.matches("mariadb/db1.example.com", null));
        assertFalse(KerberosService.matches("mariadb/db1.example.com", " "));
        // Only a first label stands for more than itself, and what begins with the realm's sign
        // is a realm.
        assertFalse(KerberosService.matches("mariadb/.db1.example.com", ".db1"));
        assertFalse(KerberosService.matches("mariadb/:1.example.com", ":1"));
        assertFalse(KerberosService.matches("@mariadb/db1.example.com", "db1.example.com"));
        assertTrue(KerberosService.matches("m/db1.example.com", "db1.example.com"));
    }

    @Test
    void theJvmCanNameOthers() {
        String list = " mariadb/db1.example.com , oracle/scan.example.com@OTHER.REALM";
        assertTrue(KerberosService.listed("mariadb/db1.example.com@EXAMPLE.COM", list));
        assertTrue(KerberosService.listed("oracle/scan.example.com@OTHER.REALM", list));
        assertFalse(KerberosService.listed("oracle/scan.example.com@EXAMPLE.COM", list), "another realm");
        assertFalse(KerberosService.listed("mariadb/db2.example.com", list));
        assertFalse(KerberosService.listed("", ","));
        assertFalse(KerberosService.listed("@x@EXAMPLE.COM", "@x"), "no service, a realm");
        assertFalse(KerberosService.listed("mariadb/db1.example.com", null));
    }

    @Test
    void theRefusalSaysWhatToDo() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> KerberosService.requireHost("HTTP/intranet.example.com@EXAMPLE.COM", "db1"));
        assertTrue(refused.getMessage().contains(
                "-Dseclume.kerberos.services=HTTP/intranet.example.com"), refused.getMessage());
        assertTrue(refused.getMessage().contains("no ticket was fetched"), refused.getMessage());
        KerberosService.requireHost("mariadb/db1.example.com@EXAMPLE.COM", "db1");
    }
}
