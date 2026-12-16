package space.seclume.pool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * What a borrow hands out outlived it: kept by the application, it ran in whatever session
 * the pool lent the connection to next - another tenant's. Refused now, during the next
 * borrow as well as between the two: a view of a seclume interface refuses after its borrow,
 * what the driver made (metadata, a LOB) remembers the borrow it was made in, and the
 * driver's own connection, which can remember nothing, is not lent again.
 */
@Timeout(120)
class UnwrapAfterReturnTest {

    @Test
    void aVendorExtensionRetiresThePhysicalConnectionEvenWithoutALiveServer() throws Exception {
        StubDataSource source = new StubDataSource();
        source.beforeReturn(stub -> stub.takesContext = true);
        PoolSettings settings = new PoolSettings();
        settings.setMaximumPoolSize(1);
        settings.setMinimumIdle(0);
        try (SeclumePool pool = new SeclumePool(source, settings)) {
            StubDataSource.StubContext vendor;
            try (Connection first = pool.getConnection()) {
                vendor = first.unwrap(StubDataSource.StubContext.class);
                assertSame(source.handedOut().getFirst(), vendor.stub());
            }
            try (Connection next = pool.getConnection()) {
                assertNotSame(vendor.stub().proxy, ((PooledConnection) next).delegate());
                assertTrue(vendor.stub().closed.get());
            }
        }
    }

    static java.util.List<SessionContextTest.Db> databases() {
        return SessionContextTest.databases();
    }

    private static SeclumePool pool(SessionContextTest.Db db) throws SQLException {
        PoolSettings settings = SessionContextTest.settings();     // one connection
        // Validated on every borrow: the pool's own check of a parked
        // connection must not be what the refusal refuses.
        settings.setValidationBypassWindow(java.time.Duration.ZERO);
        return new SeclumePool(new SessionContextTest.UrlSource(SessionContextTest.url(db)),
                settings);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void theDriverConnectionItselfIsNotLentAgain(SessionContextTest.Db db) throws Exception {
        try (SeclumePool pool = pool(db)) {
            Connection kept;
            try (Connection borrowed = pool.getConnection()) {
                kept = (Connection) borrowed.unwrap(space.seclume.internal.jdbc.Fronted.class);
                try (Statement during = kept.createStatement()) {
                    assertTrue(during.execute(db.read()), "usable during the borrow");
                }
            }
            SQLException refused = assertThrows(SQLException.class, kept::createStatement);
            assertEquals("08003", refused.getSQLState());
            try (Connection next = pool.getConnection();
                 Statement statement = next.createStatement()) {
                assertTrue(statement.execute(db.read()), "the next borrow works as always");
                assertNotSame(kept, ((PooledConnection) next).delegate(),
                        "the connection unwrap handed out was lent again");
                assertEquals("08003", assertThrows(SQLException.class,
                        kept::createStatement).getSQLState());
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void metaDataKeptPastItsBorrowIsRefusedDuringTheNext(SessionContextTest.Db db)
            throws Exception {
        try (SeclumePool pool = pool(db)) {
            DatabaseMetaData kept;
            Connection first;
            try (Connection borrowed = pool.getConnection()) {
                first = ((PooledConnection) borrowed).delegate();
                kept = borrowed.getMetaData();
                kept.getTables(null, null, "%", new String[] {"TABLE"}).close();
            }
            try (Connection next = pool.getConnection()) {
                assertSame(first, ((PooledConnection) next).delegate(),
                        "a pool of one lends the same connection");
                SQLException refused = assertThrows(SQLException.class,
                        () -> kept.getTables(null, null, "%", new String[] {"TABLE"}));
                assertEquals("08003", refused.getSQLState());
                try (Statement statement = next.createStatement()) {
                    assertTrue(statement.execute(db.read()), "the borrow itself is not hurt");
                }
                next.getMetaData().getTables(null, null, "%", new String[] {"TABLE"}).close();
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aContextViewKeptPastItsBorrowIsRefusedDuringTheNext(SessionContextTest.Db db)
            throws Exception {
        try (SeclumePool pool = pool(db)) {
            space.seclume.SessionContext kept;
            Connection first;
            try (Connection borrowed = pool.getConnection()) {
                first = ((PooledConnection) borrowed).delegate();
                kept = borrowed.unwrap(space.seclume.SessionContext.class);
            }
            try (Connection next = pool.getConnection()) {
                assertSame(first, ((PooledConnection) next).delegate(),
                        "a view is not the driver connection: it is lent again");
                SQLException refused = assertThrows(SQLException.class,
                        () -> kept.setSessionContext(db.key(), "tenant-of-the-last-borrow"));
                assertEquals("08003", refused.getSQLState());
                try (Statement statement = next.createStatement();
                     java.sql.ResultSet row = statement.executeQuery(db.read())) {
                    assertTrue(row.next());
                    assertNotEquals("tenant-of-the-last-borrow", row.getString(1));
                }
            }
        }
    }

    /** Oracle's LOB reads through the session itself, later - not in the next borrow. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void anOracleLobKeptPastItsBorrowIsRefusedDuringTheNext(SessionContextTest.Db db)
            throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(db.name().equals("Oracle"),
                "LOB locators are Oracle's");
        try (SeclumePool pool = pool(db)) {
            java.sql.Blob kept;
            try (Connection borrowed = pool.getConnection();
                 Statement statement = borrowed.createStatement();
                 java.sql.ResultSet row = statement.executeQuery(
                         "select to_blob(hextoraw('0102030405')) from dual")) {
                row.next();
                kept = row.getBlob(1);
                assertEquals(5, kept.length(), "readable during the borrow");
            }
            try (Connection next = pool.getConnection()) {
                assertEquals("08003", assertThrows(SQLException.class,
                        () -> kept.getBytes(1, 5)).getSQLState());
                assertEquals("08003", assertThrows(SQLException.class,
                        kept::length).getSQLState());
                try (Statement statement = next.createStatement()) {
                    assertTrue(statement.execute(db.read()), "the borrow itself is not hurt");
                }
            }
        }
    }

    /** A Blob over a large object reads later, slice by slice - not in the next borrow. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("databases")
    void aLargeObjectBlobKeptPastItsBorrowIsRefusedDuringTheNext(SessionContextTest.Db db)
            throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(db.name().equals("PostgreSQL"),
                "large objects are PostgreSQL's");
        try (SeclumePool pool = pool(db)) {
            java.sql.Blob kept;
            long oid;
            try (Connection borrowed = pool.getConnection();
                 Statement statement = borrowed.createStatement()) {
                borrowed.setAutoCommit(false);
                try (java.sql.ResultSet row = statement.executeQuery(
                        "select lo_from_bytea(0, '\\x0102030405'::bytea)")) {
                    row.next();
                    oid = row.getLong(1);
                    try (java.sql.ResultSet blob = statement.executeQuery(
                            "select " + oid + "::oid")) {
                        blob.next();
                        kept = blob.getBlob(1);
                    }
                }
                assertEquals(5, kept.getBytes(1, 5).length, "readable during the borrow");
                borrowed.commit();
                borrowed.setAutoCommit(true);
            }
            try (Connection next = pool.getConnection()) {
                SQLException refused = assertThrows(SQLException.class,
                        () -> kept.getBytes(1, 5));
                assertEquals("08003", refused.getSQLState());
                try (Statement statement = next.createStatement()) {
                    statement.execute("select lo_unlink(" + oid + ")");
                }
            }
        }
    }
}
