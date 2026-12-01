package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Proxy;

import javax.sql.DataSource;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.r2dbc.core.binding.BindMarkersFactoryResolver;

/** Spring knows the placeholders of each database's factory, without being told. */
class SpringBindMarkersTest {

    @ParameterizedTest
    @CsvSource({"postgresql, $1", "mysql, ?", "mariadb, ?", "sqlserver, @P0_id", "oracle, :P0_id"})
    void theDatabaseClientFindsThePlaceholders(String database, String marker) {
        DataSource never = (DataSource) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    throw new AssertionError("no connection is needed to know them: " + method);
                });
        SeclumeConnectionFactory factory = SeclumeConnectionFactory.over(never, database);
        assertDoesNotThrow(() -> DatabaseClient.create(factory));
        assertEquals(marker, BindMarkersFactoryResolver.resolve(factory).create().next("id")
                .getPlaceholder());
    }
}
