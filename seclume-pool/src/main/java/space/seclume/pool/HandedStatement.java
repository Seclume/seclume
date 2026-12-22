package space.seclume.pool;

/**
 * A statement as the pool lends it: every call goes to the driver's statement,
 * and {@link #getConnection()} answers the pool's handle. The driver's own
 * connection behind it was what {@code statement.getConnection()} gave: closed
 * there, it closed under the pool; kept, it outlived the borrow and was the
 * next borrower's session.
 *
 * <p>Written out rather than proxied, as {@link CachedPreparedStatement} is and
 * for its reason: javac refuses a missing method. Generated from the
 * interface; {@code DelegationIsCompleteTest} counts it.
 */
final class HandedStatement implements java.sql.Statement {

    private final java.sql.Statement statement;
    private final java.sql.Connection handle;

    HandedStatement(java.sql.Statement statement, java.sql.Connection handle) {
        this.statement = statement;
        this.handle = handle;
    }

    /**
     * What the borrower gets of a result: it names this statement, not the driver's - see
     * {@link HandedResultSet}. The last one is kept so that the same driver result comes
     * back as the same object.
     */
    private HandedResultSet rows(java.sql.ResultSet rows) {
        HandedResultSet handed = HandedResultSet.of(rows, last, this, handle);
        last = handed;
        return handed;
    }

    private HandedResultSet last;

    /** The driver's statement - for the pool's own bookkeeping. */
    java.sql.Statement delegate() {
        return statement;
    }

    /**
     * Refuses once the connection it came from is back in the pool. Kept past the return,
     * the driver's statement ran on a connection that was the next borrower's - in their
     * transaction, with their context (review, 15.12.2026).
     */
    private void open() throws java.sql.SQLException {
        if (handle.isClosed()) {
            throw new java.sql.SQLException(
                    "this statement's connection was returned to the pool", "08003");
        }
    }

    @Override
    public void addBatch(java.lang.String a0) throws java.sql.SQLException {
        open();
        statement.addBatch(a0);
    }

    @Override
    public void cancel() throws java.sql.SQLException {
        open();
        statement.cancel();
    }

    @Override
    public void clearBatch() throws java.sql.SQLException {
        open();
        statement.clearBatch();
    }

    @Override
    public void clearWarnings() throws java.sql.SQLException {
        open();
        statement.clearWarnings();
    }

    @Override
    public void close() throws java.sql.SQLException {
        statement.close();
    }

    @Override
    public void closeOnCompletion() throws java.sql.SQLException {
        open();
        statement.closeOnCompletion();
    }

    @Override
    public java.lang.String enquoteIdentifier(java.lang.String a0, boolean a1) throws java.sql.SQLException {
        open();
        return statement.enquoteIdentifier(a0, a1);
    }

    @Override
    public java.lang.String enquoteLiteral(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.enquoteLiteral(a0);
    }

    @Override
    public java.lang.String enquoteNCharLiteral(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.enquoteNCharLiteral(a0);
    }

    @Override
    public boolean execute(java.lang.String a0, int[] a1) throws java.sql.SQLException {
        open();
        return statement.execute(a0, a1);
    }

    @Override
    public boolean execute(java.lang.String a0, java.lang.String[] a1) throws java.sql.SQLException {
        open();
        return statement.execute(a0, a1);
    }

    @Override
    public boolean execute(java.lang.String a0, int a1) throws java.sql.SQLException {
        open();
        return statement.execute(a0, a1);
    }

    @Override
    public boolean execute(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.execute(a0);
    }

    @Override
    public int[] executeBatch() throws java.sql.SQLException {
        open();
        return statement.executeBatch();
    }

    @Override
    public long[] executeLargeBatch() throws java.sql.SQLException {
        open();
        return statement.executeLargeBatch();
    }

    @Override
    public long executeLargeUpdate(java.lang.String a0, int[] a1) throws java.sql.SQLException {
        open();
        return statement.executeLargeUpdate(a0, a1);
    }

    @Override
    public long executeLargeUpdate(java.lang.String a0, java.lang.String[] a1) throws java.sql.SQLException {
        open();
        return statement.executeLargeUpdate(a0, a1);
    }

    @Override
    public long executeLargeUpdate(java.lang.String a0, int a1) throws java.sql.SQLException {
        open();
        return statement.executeLargeUpdate(a0, a1);
    }

    @Override
    public long executeLargeUpdate(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.executeLargeUpdate(a0);
    }

    @Override
    public java.sql.ResultSet executeQuery(java.lang.String a0) throws java.sql.SQLException {
        open();
        return rows(statement.executeQuery(a0));
    }

    @Override
    public int executeUpdate(java.lang.String a0, int[] a1) throws java.sql.SQLException {
        open();
        return statement.executeUpdate(a0, a1);
    }

    @Override
    public int executeUpdate(java.lang.String a0, java.lang.String[] a1) throws java.sql.SQLException {
        open();
        return statement.executeUpdate(a0, a1);
    }

    @Override
    public int executeUpdate(java.lang.String a0, int a1) throws java.sql.SQLException {
        open();
        return statement.executeUpdate(a0, a1);
    }

    @Override
    public int executeUpdate(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.executeUpdate(a0);
    }

    @Override
    public java.sql.Connection getConnection() throws java.sql.SQLException {
        return handle;
    }

    @Override
    public int getFetchDirection() throws java.sql.SQLException {
        open();
        return statement.getFetchDirection();
    }

    @Override
    public int getFetchSize() throws java.sql.SQLException {
        open();
        return statement.getFetchSize();
    }

    @Override
    public java.sql.ResultSet getGeneratedKeys() throws java.sql.SQLException {
        open();
        return rows(statement.getGeneratedKeys());
    }

    @Override
    public long getLargeMaxRows() throws java.sql.SQLException {
        open();
        return statement.getLargeMaxRows();
    }

    @Override
    public long getLargeUpdateCount() throws java.sql.SQLException {
        open();
        return statement.getLargeUpdateCount();
    }

    @Override
    public int getMaxFieldSize() throws java.sql.SQLException {
        open();
        return statement.getMaxFieldSize();
    }

    @Override
    public int getMaxRows() throws java.sql.SQLException {
        open();
        return statement.getMaxRows();
    }

    @Override
    public boolean getMoreResults() throws java.sql.SQLException {
        open();
        return statement.getMoreResults();
    }

    @Override
    public boolean getMoreResults(int a0) throws java.sql.SQLException {
        open();
        return statement.getMoreResults(a0);
    }

    @Override
    public int getQueryTimeout() throws java.sql.SQLException {
        open();
        return statement.getQueryTimeout();
    }

    @Override
    public java.sql.ResultSet getResultSet() throws java.sql.SQLException {
        open();
        return rows(statement.getResultSet());
    }

    @Override
    public int getResultSetConcurrency() throws java.sql.SQLException {
        open();
        return statement.getResultSetConcurrency();
    }

    @Override
    public int getResultSetHoldability() throws java.sql.SQLException {
        open();
        return statement.getResultSetHoldability();
    }

    @Override
    public int getResultSetType() throws java.sql.SQLException {
        open();
        return statement.getResultSetType();
    }

    @Override
    public int getUpdateCount() throws java.sql.SQLException {
        open();
        return statement.getUpdateCount();
    }

    @Override
    public java.sql.SQLWarning getWarnings() throws java.sql.SQLException {
        open();
        return statement.getWarnings();
    }

    @Override
    public boolean isCloseOnCompletion() throws java.sql.SQLException {
        open();
        return statement.isCloseOnCompletion();
    }

    @Override
    public boolean isClosed() throws java.sql.SQLException {
        return statement.isClosed();
    }

    @Override
    public boolean isPoolable() throws java.sql.SQLException {
        open();
        return statement.isPoolable();
    }

    @Override
    public boolean isSimpleIdentifier(java.lang.String a0) throws java.sql.SQLException {
        open();
        return statement.isSimpleIdentifier(a0);
    }

    @Override
    public boolean isWrapperFor(java.lang.Class<?> a0) throws java.sql.SQLException {
        open();
        return a0.isInstance(this) || statement.isWrapperFor(a0);
    }

    @Override
    public void setCursorName(java.lang.String a0) throws java.sql.SQLException {
        open();
        statement.setCursorName(a0);
    }

    @Override
    public void setEscapeProcessing(boolean a0) throws java.sql.SQLException {
        open();
        statement.setEscapeProcessing(a0);
    }

    @Override
    public void setFetchDirection(int a0) throws java.sql.SQLException {
        open();
        statement.setFetchDirection(a0);
    }

    @Override
    public void setFetchSize(int a0) throws java.sql.SQLException {
        open();
        statement.setFetchSize(a0);
    }

    @Override
    public void setLargeMaxRows(long a0) throws java.sql.SQLException {
        open();
        statement.setLargeMaxRows(a0);
    }

    @Override
    public void setMaxFieldSize(int a0) throws java.sql.SQLException {
        open();
        statement.setMaxFieldSize(a0);
    }

    @Override
    public void setMaxRows(int a0) throws java.sql.SQLException {
        open();
        statement.setMaxRows(a0);
    }

    @Override
    public void setPoolable(boolean a0) throws java.sql.SQLException {
        open();
        statement.setPoolable(a0);
    }

    @Override
    public void setQueryTimeout(int a0) throws java.sql.SQLException {
        open();
        statement.setQueryTimeout(a0);
    }

    @Override
    public <T> T unwrap(java.lang.Class<T> a0) throws java.sql.SQLException {
        open();
        return PooledConnection.unwrapStatement(handle, this, statement, a0);
    }
}
