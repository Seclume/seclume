package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.mysql.jdbc.MyDataSource;
import space.seclume.postgresql.jdbc.SeclumeDataSource;
import space.seclume.postgresql.jdbc.SeclumeXaDataSource;

/** Which database the application's R2DBC factory is named after. */
class R2dbcDatabaseNameTest {

    @Test
    void onePoolOrSeveralOfOneKindNameIt() {
        assertEquals("postgresql", SeclumeR2dbcAutoConfiguration.database(
                List.of(SeclumeDataSource.class)));
        assertEquals("postgresql", SeclumeR2dbcAutoConfiguration.database(
                List.of(SeclumeDataSource.class, SeclumeXaDataSource.class)));
        assertEquals("mysql", SeclumeR2dbcAutoConfiguration.database(List.of(MyDataSource.class)));
    }

    @Test
    void severalKindsOrAnothersDataSourceDoNot() {
        assertNull(SeclumeR2dbcAutoConfiguration.database(
                List.of(SeclumeDataSource.class, MyDataSource.class)));
        assertNull(SeclumeR2dbcAutoConfiguration.database(List.of(String.class)));
        assertNull(SeclumeR2dbcAutoConfiguration.database(List.of()));
    }
}
