package space.seclume.sqlserver.jdbc;

import java.sql.SQLException;

import space.seclume.internal.jdbc.ParameterSetters;
import space.seclume.sqlserver.tds.TdsParameters;

/**
 * The setters of both statements with parameters. A null keeps the type the caller named: one
 * without goes as {@code nvarchar}, and SQL Server refuses to convert that into a
 * {@code varbinary} column, null or not.
 */
interface TdsSetters extends ParameterSetters.LocalTimestamps {

    @Override
    default void setNull(int index, int sqlType) throws SQLException {
        setParameter(index, new TdsParameters.TypedNull(sqlType));
    }

    @Override
    default void setNull(int index, int sqlType, String typeName) throws SQLException {
        setNull(index, sqlType);
    }
}
