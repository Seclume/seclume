package space.seclume.postgresql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.util.Map;

import org.junit.jupiter.api.Test;

class PgReplicationStreamTest {

    @Test
    void theCommandQuotesWhatItTakesAndRefusesTheRest() throws SQLException {
        assertEquals("START_REPLICATION SLOT s1 LOGICAL 16/B374D848 (\"include-xids\" '0', "
                + "\"publication_names\" 'a''b')", PgReplicationStream.command("s1",
                        PgReplicationStream.lsn("16/B374D848"),
                        Map.of("publication_names", "a'b", "include-xids", "0")));
        assertEquals("START_REPLICATION SLOT s LOGICAL 0/0",
                PgReplicationStream.command("s", 0, Map.of()));
        for (String slot : new String[] {"slot; DROP", "Upper", "", "a b", null}) {
            assertEquals("42602", assertThrows(SQLException.class,
                    () -> PgReplicationStream.command(slot, 0, Map.of())).getSQLState());
        }
        assertEquals("42602", assertThrows(SQLException.class, () -> PgReplicationStream
                .command("s", 0, Map.of("a\" 'x'); --", "v"))).getSQLState());
        assertEquals("42602", assertThrows(SQLException.class, () -> PgReplicationStream
                .command("s", 0, Map.of("a", "nul\0"))).getSQLState());
    }

    @Test
    void positionsReadAndWriteAsPostgresqlDoes() {
        assertEquals(0x16_B374D848L, PgReplicationStream.lsn("16/B374D848"));
        assertEquals("16/B374D848", PgReplicationStream.lsn(0x16_B374D848L));
        assertEquals("0/0", PgReplicationStream.lsn(0));
        for (String bad : new String[] {"", "/1", "1/", "x/1", "123456789/0", "1-2", null,
            "0/-1", "+1/2", "-1/0", "1/+0", " 1/2", "1/2 "}) {
            assertThrows(IllegalArgumentException.class, () -> PgReplicationStream.lsn(bad), bad);
        }
        assertEquals(-1L, PgReplicationStream.lsn("FFFFFFFF/FFFFFFFF"));
        assertEquals("FFFFFFFF/FFFFFFFF", PgReplicationStream.lsn(-1L));
        assertEquals("80000000/0", PgReplicationStream.lsn(PgReplicationStream.lsn("80000000/0")));
    }

    /** The upper half of the range is positions too: a later one is later, whatever its sign. */
    @Test
    void positionsCompareUnsigned() {
        long below = PgReplicationStream.lsn("7FFFFFFF/FFFFFFFF");
        long above = PgReplicationStream.lsn("80000000/0");
        assertEquals(above, space.seclume.postgresql.PgSession.later(below, above));
        assertEquals(above, space.seclume.postgresql.PgSession.later(above, below));
        assertEquals(above, space.seclume.postgresql.PgSession.later(above, 5L),
                "an older acknowledgement does not move the position back");
    }

    /** A change's bytes are its own, whoever made it and whatever is done with a copy. */
    @Test
    void aChangeKeepsItsBytes() {
        byte[] given = {1, 2, 3};
        PgReplicationStream.Change made = new PgReplicationStream.Change(7, 9, given);
        given[0] = 42;
        byte[] handedOut = made.data();
        handedOut[1] = 42;
        org.junit.jupiter.api.Assertions.assertArrayEquals(new byte[] {1, 2, 3}, made.data());
        java.nio.ByteBuffer target = java.nio.ByteBuffer.allocate(5);
        target.put((byte) 9);
        made.copyTo(target);
        org.junit.jupiter.api.Assertions.assertArrayEquals(new byte[] {9, 1, 2, 3, 0}, target.array());
        assertEquals(4, target.position());
        assertEquals(3, made.size());
        assertEquals(new PgReplicationStream.Change(7, 9, new byte[] {1, 2, 3}), made);
        assertEquals("Change[0/7, 3 bytes]", made.toString());
        assertThrows(java.nio.BufferOverflowException.class,
                () -> made.copyTo(java.nio.ByteBuffer.allocate(2)));
    }
}
