package space.seclume.pool;

/**
 * A result set as the pool lends it: every call goes to the driver's result set, and
 * {@link #getStatement()} answers the statement the borrower was handed. The driver's own
 * statement was what {@code rows.getStatement()} gave: kept, a cached one outlived the
 * borrow in the connection's statement cache and ran in the next borrower's session; its
 * {@code getConnection()} on a driver that does not know the pool was the physical
 * connection, closed under the pool or kept past the return.
 *
 * <p>The rows themselves are read without a check per call: what a borrow leaves open is
 * closed at its return, and a column read is the hottest call there is. What gets past the
 * borrow - the statement, an unwrapped driver object - is guarded.
 *
 * <p>Written out rather than proxied, for the reason {@link CachedPreparedStatement} gives.
 * Generated from the interface; {@code HandedDelegationTest} checks that every method hands
 * its call on.
 */
final class HandedResultSet implements java.sql.ResultSet {

    private final java.sql.ResultSet rows;
    private final java.sql.Statement statement;
    private final java.sql.Connection handle;

    private HandedResultSet(java.sql.ResultSet rows, java.sql.Statement statement,
                            java.sql.Connection handle) {
        this.rows = rows;
        this.statement = statement;
        this.handle = handle;
    }

    /**
     * The driver's result as the borrower gets it, or null for none. {@code last} is what the
     * statement handed out before: the same driver result comes back as the same object, as
     * it does from a driver - {@code getResultSet()} after {@code executeQuery()}.
     */
    static HandedResultSet of(java.sql.ResultSet rows, HandedResultSet last,
                              java.sql.Statement statement, java.sql.Connection handle) {
        if (rows == null) {
            return null;
        }
        if (rows instanceof HandedResultSet handed) {
            return handed;
        }
        if (last != null && last.rows == rows) {
            return last;
        }
        return new HandedResultSet(rows, statement, handle);
    }

    /** The driver's result set - for the pool's own bookkeeping and for tests. */
    java.sql.ResultSet delegate() {
        return rows;
    }

    @Override
    public java.sql.Statement getStatement() throws java.sql.SQLException {
        return statement;
    }

    @Override
    public boolean isWrapperFor(java.lang.Class<?> a0) throws java.sql.SQLException {
        return a0.isInstance(this) || rows.isWrapperFor(a0);
    }

    /** A driver object behind the result can lead to its statement and connection: see RAW. */
    @Override
    public <T> T unwrap(java.lang.Class<T> a0) throws java.sql.SQLException {
        if (a0.isInstance(this)) {
            return a0.cast(this);
        }
        checkBorrow();
        if (a0 == space.seclume.Sensitive.class) {
            return a0.cast(reader(space.seclume.Sensitive.of(rows)));
        }
        return PooledConnection.unwrapStatement(handle, this, rows, a0);
    }

    private void checkBorrow() throws java.sql.SQLException {
        if (handle != null && handle.isClosed()) {
            throw new java.sql.SQLException(
                    "this result's connection was returned to the pool", "08003");
        }
    }

    /** A native read must not hand out the driver's result or retire the connection. */
    private space.seclume.Sensitive reader(space.seclume.Sensitive driver) {
        return new space.seclume.Sensitive() {
            private void open() throws java.sql.SQLException {
                checkBorrow();
                if (statement.isClosed() || rows.isClosed()) {
                    throw new java.sql.SQLException("this result set was closed", "HY010");
                }
            }

            @Override
            public int length(int column) throws java.sql.SQLException {
                open();
                return driver.length(column);
            }

            @Override
            public int readInto(int column, java.lang.foreign.MemorySegment target)
                    throws java.sql.SQLException {
                open();
                return driver.readInto(column, target);
            }
        };
    }

    @Override
    public boolean absolute(int a0) throws java.sql.SQLException {
        return rows.absolute(a0);
    }

    @Override
    public void afterLast() throws java.sql.SQLException {
        rows.afterLast();
    }

    @Override
    public void beforeFirst() throws java.sql.SQLException {
        rows.beforeFirst();
    }

    @Override
    public void cancelRowUpdates() throws java.sql.SQLException {
        rows.cancelRowUpdates();
    }

    @Override
    public void clearWarnings() throws java.sql.SQLException {
        rows.clearWarnings();
    }

    @Override
    public void close() throws java.sql.SQLException {
        rows.close();
    }

    @Override
    public void deleteRow() throws java.sql.SQLException {
        rows.deleteRow();
    }

    @Override
    public int findColumn(java.lang.String a0) throws java.sql.SQLException {
        return rows.findColumn(a0);
    }

    @Override
    public boolean first() throws java.sql.SQLException {
        return rows.first();
    }

    @Override
    public java.sql.Array getArray(java.lang.String a0) throws java.sql.SQLException {
        return rows.getArray(a0);
    }

    @Override
    public java.sql.Array getArray(int a0) throws java.sql.SQLException {
        return rows.getArray(a0);
    }

    @Override
    public java.io.InputStream getAsciiStream(java.lang.String a0) throws java.sql.SQLException {
        return rows.getAsciiStream(a0);
    }

    @Override
    public java.io.InputStream getAsciiStream(int a0) throws java.sql.SQLException {
        return rows.getAsciiStream(a0);
    }

    @Deprecated
    @SuppressWarnings("deprecation")
    @Override
    public java.math.BigDecimal getBigDecimal(java.lang.String a0, int a1) throws java.sql.SQLException {
        return rows.getBigDecimal(a0, a1);
    }

    @Override
    public java.math.BigDecimal getBigDecimal(java.lang.String a0) throws java.sql.SQLException {
        return rows.getBigDecimal(a0);
    }

    @Deprecated
    @SuppressWarnings("deprecation")
    @Override
    public java.math.BigDecimal getBigDecimal(int a0, int a1) throws java.sql.SQLException {
        return rows.getBigDecimal(a0, a1);
    }

    @Override
    public java.math.BigDecimal getBigDecimal(int a0) throws java.sql.SQLException {
        return rows.getBigDecimal(a0);
    }

    @Override
    public java.io.InputStream getBinaryStream(java.lang.String a0) throws java.sql.SQLException {
        return rows.getBinaryStream(a0);
    }

    @Override
    public java.io.InputStream getBinaryStream(int a0) throws java.sql.SQLException {
        return rows.getBinaryStream(a0);
    }

    @Override
    public java.sql.Blob getBlob(java.lang.String a0) throws java.sql.SQLException {
        return rows.getBlob(a0);
    }

    @Override
    public java.sql.Blob getBlob(int a0) throws java.sql.SQLException {
        return rows.getBlob(a0);
    }

    @Override
    public boolean getBoolean(java.lang.String a0) throws java.sql.SQLException {
        return rows.getBoolean(a0);
    }

    @Override
    public boolean getBoolean(int a0) throws java.sql.SQLException {
        return rows.getBoolean(a0);
    }

    @Override
    public byte getByte(java.lang.String a0) throws java.sql.SQLException {
        return rows.getByte(a0);
    }

    @Override
    public byte getByte(int a0) throws java.sql.SQLException {
        return rows.getByte(a0);
    }

    @Override
    public byte[] getBytes(java.lang.String a0) throws java.sql.SQLException {
        return rows.getBytes(a0); // seclume-allow: delegation - the driver's value, handed on
    }

    @Override
    public byte[] getBytes(int a0) throws java.sql.SQLException {
        return rows.getBytes(a0); // seclume-allow: delegation - the driver's value, handed on
    }

    @Override
    public java.io.Reader getCharacterStream(java.lang.String a0) throws java.sql.SQLException {
        return rows.getCharacterStream(a0);
    }

    @Override
    public java.io.Reader getCharacterStream(int a0) throws java.sql.SQLException {
        return rows.getCharacterStream(a0);
    }

    @Override
    public java.sql.Clob getClob(java.lang.String a0) throws java.sql.SQLException {
        return rows.getClob(a0);
    }

    @Override
    public java.sql.Clob getClob(int a0) throws java.sql.SQLException {
        return rows.getClob(a0);
    }

    @Override
    public int getConcurrency() throws java.sql.SQLException {
        return rows.getConcurrency();
    }

    @Override
    public java.lang.String getCursorName() throws java.sql.SQLException {
        return rows.getCursorName();
    }

    @Override
    public java.sql.Date getDate(java.lang.String a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getDate(a0, a1);
    }

    @Override
    public java.sql.Date getDate(java.lang.String a0) throws java.sql.SQLException {
        return rows.getDate(a0);
    }

    @Override
    public java.sql.Date getDate(int a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getDate(a0, a1);
    }

    @Override
    public java.sql.Date getDate(int a0) throws java.sql.SQLException {
        return rows.getDate(a0);
    }

    @Override
    public double getDouble(java.lang.String a0) throws java.sql.SQLException {
        return rows.getDouble(a0);
    }

    @Override
    public double getDouble(int a0) throws java.sql.SQLException {
        return rows.getDouble(a0);
    }

    @Override
    public int getFetchDirection() throws java.sql.SQLException {
        return rows.getFetchDirection();
    }

    @Override
    public int getFetchSize() throws java.sql.SQLException {
        return rows.getFetchSize();
    }

    @Override
    public float getFloat(java.lang.String a0) throws java.sql.SQLException {
        return rows.getFloat(a0);
    }

    @Override
    public float getFloat(int a0) throws java.sql.SQLException {
        return rows.getFloat(a0);
    }

    @Override
    public int getHoldability() throws java.sql.SQLException {
        return rows.getHoldability();
    }

    @Override
    public int getInt(java.lang.String a0) throws java.sql.SQLException {
        return rows.getInt(a0);
    }

    @Override
    public int getInt(int a0) throws java.sql.SQLException {
        return rows.getInt(a0);
    }

    @Override
    public long getLong(java.lang.String a0) throws java.sql.SQLException {
        return rows.getLong(a0);
    }

    @Override
    public long getLong(int a0) throws java.sql.SQLException {
        return rows.getLong(a0);
    }

    @Override
    public java.sql.ResultSetMetaData getMetaData() throws java.sql.SQLException {
        return rows.getMetaData();
    }

    @Override
    public java.io.Reader getNCharacterStream(java.lang.String a0) throws java.sql.SQLException {
        return rows.getNCharacterStream(a0);
    }

    @Override
    public java.io.Reader getNCharacterStream(int a0) throws java.sql.SQLException {
        return rows.getNCharacterStream(a0);
    }

    @Override
    public java.sql.NClob getNClob(java.lang.String a0) throws java.sql.SQLException {
        return rows.getNClob(a0);
    }

    @Override
    public java.sql.NClob getNClob(int a0) throws java.sql.SQLException {
        return rows.getNClob(a0);
    }

    @Override
    public java.lang.String getNString(java.lang.String a0) throws java.sql.SQLException {
        return rows.getNString(a0);
    }

    @Override
    public java.lang.String getNString(int a0) throws java.sql.SQLException {
        return rows.getNString(a0);
    }

    @Override
    public <T> T getObject(java.lang.String a0, java.lang.Class<T> a1) throws java.sql.SQLException {
        return rows.getObject(a0, a1);
    }

    @Override
    public java.lang.Object getObject(java.lang.String a0, java.util.Map<java.lang.String, java.lang.Class<?>> a1) throws java.sql.SQLException {
        return rows.getObject(a0, a1);
    }

    @Override
    public java.lang.Object getObject(java.lang.String a0) throws java.sql.SQLException {
        return rows.getObject(a0);
    }

    @Override
    public <T> T getObject(int a0, java.lang.Class<T> a1) throws java.sql.SQLException {
        return rows.getObject(a0, a1);
    }

    @Override
    public java.lang.Object getObject(int a0, java.util.Map<java.lang.String, java.lang.Class<?>> a1) throws java.sql.SQLException {
        return rows.getObject(a0, a1);
    }

    @Override
    public java.lang.Object getObject(int a0) throws java.sql.SQLException {
        return rows.getObject(a0);
    }

    @Override
    public java.sql.Ref getRef(java.lang.String a0) throws java.sql.SQLException {
        return rows.getRef(a0);
    }

    @Override
    public java.sql.Ref getRef(int a0) throws java.sql.SQLException {
        return rows.getRef(a0);
    }

    @Override
    public int getRow() throws java.sql.SQLException {
        return rows.getRow();
    }

    @Override
    public java.sql.RowId getRowId(java.lang.String a0) throws java.sql.SQLException {
        return rows.getRowId(a0);
    }

    @Override
    public java.sql.RowId getRowId(int a0) throws java.sql.SQLException {
        return rows.getRowId(a0);
    }

    @Override
    public java.sql.SQLXML getSQLXML(java.lang.String a0) throws java.sql.SQLException {
        return rows.getSQLXML(a0);
    }

    @Override
    public java.sql.SQLXML getSQLXML(int a0) throws java.sql.SQLException {
        return rows.getSQLXML(a0);
    }

    @Override
    public short getShort(java.lang.String a0) throws java.sql.SQLException {
        return rows.getShort(a0);
    }

    @Override
    public short getShort(int a0) throws java.sql.SQLException {
        return rows.getShort(a0);
    }

    @Override
    public java.lang.String getString(java.lang.String a0) throws java.sql.SQLException {
        return rows.getString(a0);
    }

    @Override
    public java.lang.String getString(int a0) throws java.sql.SQLException {
        return rows.getString(a0);
    }

    @Override
    public java.sql.Time getTime(java.lang.String a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getTime(a0, a1);
    }

    @Override
    public java.sql.Time getTime(java.lang.String a0) throws java.sql.SQLException {
        return rows.getTime(a0);
    }

    @Override
    public java.sql.Time getTime(int a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getTime(a0, a1);
    }

    @Override
    public java.sql.Time getTime(int a0) throws java.sql.SQLException {
        return rows.getTime(a0);
    }

    @Override
    public java.sql.Timestamp getTimestamp(java.lang.String a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getTimestamp(a0, a1);
    }

    @Override
    public java.sql.Timestamp getTimestamp(java.lang.String a0) throws java.sql.SQLException {
        return rows.getTimestamp(a0);
    }

    @Override
    public java.sql.Timestamp getTimestamp(int a0, java.util.Calendar a1) throws java.sql.SQLException {
        return rows.getTimestamp(a0, a1);
    }

    @Override
    public java.sql.Timestamp getTimestamp(int a0) throws java.sql.SQLException {
        return rows.getTimestamp(a0);
    }

    @Override
    public int getType() throws java.sql.SQLException {
        return rows.getType();
    }

    @Override
    public java.net.URL getURL(java.lang.String a0) throws java.sql.SQLException {
        return rows.getURL(a0);
    }

    @Override
    public java.net.URL getURL(int a0) throws java.sql.SQLException {
        return rows.getURL(a0);
    }

    @Deprecated
    @SuppressWarnings("deprecation")
    @Override
    public java.io.InputStream getUnicodeStream(java.lang.String a0) throws java.sql.SQLException {
        return rows.getUnicodeStream(a0);
    }

    @Deprecated
    @SuppressWarnings("deprecation")
    @Override
    public java.io.InputStream getUnicodeStream(int a0) throws java.sql.SQLException {
        return rows.getUnicodeStream(a0);
    }

    @Override
    public java.sql.SQLWarning getWarnings() throws java.sql.SQLException {
        return rows.getWarnings();
    }

    @Override
    public void insertRow() throws java.sql.SQLException {
        rows.insertRow();
    }

    @Override
    public boolean isAfterLast() throws java.sql.SQLException {
        return rows.isAfterLast();
    }

    @Override
    public boolean isBeforeFirst() throws java.sql.SQLException {
        return rows.isBeforeFirst();
    }

    @Override
    public boolean isClosed() throws java.sql.SQLException {
        return rows.isClosed();
    }

    @Override
    public boolean isFirst() throws java.sql.SQLException {
        return rows.isFirst();
    }

    @Override
    public boolean isLast() throws java.sql.SQLException {
        return rows.isLast();
    }

    @Override
    public boolean last() throws java.sql.SQLException {
        return rows.last();
    }

    @Override
    public void moveToCurrentRow() throws java.sql.SQLException {
        rows.moveToCurrentRow();
    }

    @Override
    public void moveToInsertRow() throws java.sql.SQLException {
        rows.moveToInsertRow();
    }

    @Override
    public boolean next() throws java.sql.SQLException {
        return rows.next();
    }

    @Override
    public boolean previous() throws java.sql.SQLException {
        return rows.previous();
    }

    @Override
    public void refreshRow() throws java.sql.SQLException {
        rows.refreshRow();
    }

    @Override
    public boolean relative(int a0) throws java.sql.SQLException {
        return rows.relative(a0);
    }

    @Override
    public boolean rowDeleted() throws java.sql.SQLException {
        return rows.rowDeleted();
    }

    @Override
    public boolean rowInserted() throws java.sql.SQLException {
        return rows.rowInserted();
    }

    @Override
    public boolean rowUpdated() throws java.sql.SQLException {
        return rows.rowUpdated();
    }

    @Override
    public void setFetchDirection(int a0) throws java.sql.SQLException {
        rows.setFetchDirection(a0);
    }

    @Override
    public void setFetchSize(int a0) throws java.sql.SQLException {
        rows.setFetchSize(a0);
    }

    @Override
    public void updateArray(java.lang.String a0, java.sql.Array a1) throws java.sql.SQLException {
        rows.updateArray(a0, a1);
    }

    @Override
    public void updateArray(int a0, java.sql.Array a1) throws java.sql.SQLException {
        rows.updateArray(a0, a1);
    }

    @Override
    public void updateAsciiStream(java.lang.String a0, java.io.InputStream a1, int a2) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1, a2);
    }

    @Override
    public void updateAsciiStream(java.lang.String a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1, a2);
    }

    @Override
    public void updateAsciiStream(java.lang.String a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1);
    }

    @Override
    public void updateAsciiStream(int a0, java.io.InputStream a1, int a2) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1, a2);
    }

    @Override
    public void updateAsciiStream(int a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1, a2);
    }

    @Override
    public void updateAsciiStream(int a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateAsciiStream(a0, a1);
    }

    @Override
    public void updateBigDecimal(java.lang.String a0, java.math.BigDecimal a1) throws java.sql.SQLException {
        rows.updateBigDecimal(a0, a1);
    }

    @Override
    public void updateBigDecimal(int a0, java.math.BigDecimal a1) throws java.sql.SQLException {
        rows.updateBigDecimal(a0, a1);
    }

    @Override
    public void updateBinaryStream(java.lang.String a0, java.io.InputStream a1, int a2) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1, a2);
    }

    @Override
    public void updateBinaryStream(java.lang.String a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1, a2);
    }

    @Override
    public void updateBinaryStream(java.lang.String a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1);
    }

    @Override
    public void updateBinaryStream(int a0, java.io.InputStream a1, int a2) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1, a2);
    }

    @Override
    public void updateBinaryStream(int a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1, a2);
    }

    @Override
    public void updateBinaryStream(int a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateBinaryStream(a0, a1);
    }

    @Override
    public void updateBlob(java.lang.String a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateBlob(a0, a1, a2);
    }

    @Override
    public void updateBlob(java.lang.String a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateBlob(a0, a1);
    }

    @Override
    public void updateBlob(java.lang.String a0, java.sql.Blob a1) throws java.sql.SQLException {
        rows.updateBlob(a0, a1);
    }

    @Override
    public void updateBlob(int a0, java.io.InputStream a1, long a2) throws java.sql.SQLException {
        rows.updateBlob(a0, a1, a2);
    }

    @Override
    public void updateBlob(int a0, java.io.InputStream a1) throws java.sql.SQLException {
        rows.updateBlob(a0, a1);
    }

    @Override
    public void updateBlob(int a0, java.sql.Blob a1) throws java.sql.SQLException {
        rows.updateBlob(a0, a1);
    }

    @Override
    public void updateBoolean(java.lang.String a0, boolean a1) throws java.sql.SQLException {
        rows.updateBoolean(a0, a1);
    }

    @Override
    public void updateBoolean(int a0, boolean a1) throws java.sql.SQLException {
        rows.updateBoolean(a0, a1);
    }

    @Override
    public void updateByte(java.lang.String a0, byte a1) throws java.sql.SQLException {
        rows.updateByte(a0, a1);
    }

    @Override
    public void updateByte(int a0, byte a1) throws java.sql.SQLException {
        rows.updateByte(a0, a1);
    }

    @Override
    public void updateBytes(java.lang.String a0, byte[] a1) throws java.sql.SQLException {
        rows.updateBytes(a0, a1);
    }

    @Override
    public void updateBytes(int a0, byte[] a1) throws java.sql.SQLException {
        rows.updateBytes(a0, a1);
    }

    @Override
    public void updateCharacterStream(java.lang.String a0, java.io.Reader a1, int a2) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateCharacterStream(java.lang.String a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateCharacterStream(java.lang.String a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1);
    }

    @Override
    public void updateCharacterStream(int a0, java.io.Reader a1, int a2) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateCharacterStream(int a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateCharacterStream(int a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateCharacterStream(a0, a1);
    }

    @Override
    public void updateClob(java.lang.String a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateClob(a0, a1, a2);
    }

    @Override
    public void updateClob(java.lang.String a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateClob(a0, a1);
    }

    @Override
    public void updateClob(java.lang.String a0, java.sql.Clob a1) throws java.sql.SQLException {
        rows.updateClob(a0, a1);
    }

    @Override
    public void updateClob(int a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateClob(a0, a1, a2);
    }

    @Override
    public void updateClob(int a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateClob(a0, a1);
    }

    @Override
    public void updateClob(int a0, java.sql.Clob a1) throws java.sql.SQLException {
        rows.updateClob(a0, a1);
    }

    @Override
    public void updateDate(java.lang.String a0, java.sql.Date a1) throws java.sql.SQLException {
        rows.updateDate(a0, a1);
    }

    @Override
    public void updateDate(int a0, java.sql.Date a1) throws java.sql.SQLException {
        rows.updateDate(a0, a1);
    }

    @Override
    public void updateDouble(java.lang.String a0, double a1) throws java.sql.SQLException {
        rows.updateDouble(a0, a1);
    }

    @Override
    public void updateDouble(int a0, double a1) throws java.sql.SQLException {
        rows.updateDouble(a0, a1);
    }

    @Override
    public void updateFloat(java.lang.String a0, float a1) throws java.sql.SQLException {
        rows.updateFloat(a0, a1);
    }

    @Override
    public void updateFloat(int a0, float a1) throws java.sql.SQLException {
        rows.updateFloat(a0, a1);
    }

    @Override
    public void updateInt(java.lang.String a0, int a1) throws java.sql.SQLException {
        rows.updateInt(a0, a1);
    }

    @Override
    public void updateInt(int a0, int a1) throws java.sql.SQLException {
        rows.updateInt(a0, a1);
    }

    @Override
    public void updateLong(java.lang.String a0, long a1) throws java.sql.SQLException {
        rows.updateLong(a0, a1);
    }

    @Override
    public void updateLong(int a0, long a1) throws java.sql.SQLException {
        rows.updateLong(a0, a1);
    }

    @Override
    public void updateNCharacterStream(java.lang.String a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateNCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateNCharacterStream(java.lang.String a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateNCharacterStream(a0, a1);
    }

    @Override
    public void updateNCharacterStream(int a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateNCharacterStream(a0, a1, a2);
    }

    @Override
    public void updateNCharacterStream(int a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateNCharacterStream(a0, a1);
    }

    @Override
    public void updateNClob(java.lang.String a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateNClob(a0, a1, a2);
    }

    @Override
    public void updateNClob(java.lang.String a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateNClob(a0, a1);
    }

    @Override
    public void updateNClob(java.lang.String a0, java.sql.NClob a1) throws java.sql.SQLException {
        rows.updateNClob(a0, a1);
    }

    @Override
    public void updateNClob(int a0, java.io.Reader a1, long a2) throws java.sql.SQLException {
        rows.updateNClob(a0, a1, a2);
    }

    @Override
    public void updateNClob(int a0, java.io.Reader a1) throws java.sql.SQLException {
        rows.updateNClob(a0, a1);
    }

    @Override
    public void updateNClob(int a0, java.sql.NClob a1) throws java.sql.SQLException {
        rows.updateNClob(a0, a1);
    }

    @Override
    public void updateNString(java.lang.String a0, java.lang.String a1) throws java.sql.SQLException {
        rows.updateNString(a0, a1);
    }

    @Override
    public void updateNString(int a0, java.lang.String a1) throws java.sql.SQLException {
        rows.updateNString(a0, a1);
    }

    @Override
    public void updateNull(java.lang.String a0) throws java.sql.SQLException {
        rows.updateNull(a0);
    }

    @Override
    public void updateNull(int a0) throws java.sql.SQLException {
        rows.updateNull(a0);
    }

    @Override
    public void updateObject(java.lang.String a0, java.lang.Object a1, int a2) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2);
    }

    @Override
    public void updateObject(java.lang.String a0, java.lang.Object a1, java.sql.SQLType a2, int a3) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2, a3);
    }

    @Override
    public void updateObject(java.lang.String a0, java.lang.Object a1, java.sql.SQLType a2) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2);
    }

    @Override
    public void updateObject(java.lang.String a0, java.lang.Object a1) throws java.sql.SQLException {
        rows.updateObject(a0, a1);
    }

    @Override
    public void updateObject(int a0, java.lang.Object a1, int a2) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2);
    }

    @Override
    public void updateObject(int a0, java.lang.Object a1, java.sql.SQLType a2, int a3) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2, a3);
    }

    @Override
    public void updateObject(int a0, java.lang.Object a1, java.sql.SQLType a2) throws java.sql.SQLException {
        rows.updateObject(a0, a1, a2);
    }

    @Override
    public void updateObject(int a0, java.lang.Object a1) throws java.sql.SQLException {
        rows.updateObject(a0, a1);
    }

    @Override
    public void updateRef(java.lang.String a0, java.sql.Ref a1) throws java.sql.SQLException {
        rows.updateRef(a0, a1);
    }

    @Override
    public void updateRef(int a0, java.sql.Ref a1) throws java.sql.SQLException {
        rows.updateRef(a0, a1);
    }

    @Override
    public void updateRow() throws java.sql.SQLException {
        rows.updateRow();
    }

    @Override
    public void updateRowId(java.lang.String a0, java.sql.RowId a1) throws java.sql.SQLException {
        rows.updateRowId(a0, a1);
    }

    @Override
    public void updateRowId(int a0, java.sql.RowId a1) throws java.sql.SQLException {
        rows.updateRowId(a0, a1);
    }

    @Override
    public void updateSQLXML(java.lang.String a0, java.sql.SQLXML a1) throws java.sql.SQLException {
        rows.updateSQLXML(a0, a1);
    }

    @Override
    public void updateSQLXML(int a0, java.sql.SQLXML a1) throws java.sql.SQLException {
        rows.updateSQLXML(a0, a1);
    }

    @Override
    public void updateShort(java.lang.String a0, short a1) throws java.sql.SQLException {
        rows.updateShort(a0, a1);
    }

    @Override
    public void updateShort(int a0, short a1) throws java.sql.SQLException {
        rows.updateShort(a0, a1);
    }

    @Override
    public void updateString(java.lang.String a0, java.lang.String a1) throws java.sql.SQLException {
        rows.updateString(a0, a1);
    }

    @Override
    public void updateString(int a0, java.lang.String a1) throws java.sql.SQLException {
        rows.updateString(a0, a1);
    }

    @Override
    public void updateTime(java.lang.String a0, java.sql.Time a1) throws java.sql.SQLException {
        rows.updateTime(a0, a1);
    }

    @Override
    public void updateTime(int a0, java.sql.Time a1) throws java.sql.SQLException {
        rows.updateTime(a0, a1);
    }

    @Override
    public void updateTimestamp(java.lang.String a0, java.sql.Timestamp a1) throws java.sql.SQLException {
        rows.updateTimestamp(a0, a1);
    }

    @Override
    public void updateTimestamp(int a0, java.sql.Timestamp a1) throws java.sql.SQLException {
        rows.updateTimestamp(a0, a1);
    }

    @Override
    public boolean wasNull() throws java.sql.SQLException {
        return rows.wasNull();
    }
}
