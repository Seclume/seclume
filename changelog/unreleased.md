# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

- **Inside a distributed transaction the connection no longer ends the branch itself.** `commit()`, `rollback()`,
  `setAutoCommit(true)` and `setSavepoint()` on a connection whose XA resource has a branch open (started, not
  yet prepared or ended by the transaction manager) throw `SQLException` with state `2D000` - on the driver's
  connection itself and on the handle an `XAConnection` hands out, on all four drivers (JDBC 4.3, 12.4). Before,
  they went through: on PostgreSQL, where the branch is the session's own transaction, a `commit()` committed it
  outside two-phase commit. Code that does this was already wrong under any transaction manager; there is no
  opt-out.

## Changed

- **An XA branch can be carried on where its session went.** `AbstractXaResource.branch()` describes the open
  branch (its Xid and whether it was ended), `continueBranch(Branch)` takes it up on a resource over the session
  after a hand-over, and each driver's XA data source builds that resource over an open connection
  (`SeclumeXaDataSource.resource(Connection)`, `MyXaDataSource`, `OraXaDataSource`; SQL Server's
  `TdsXaDataSource.resource(Connection, Connection control)`). SQL Server hands over a session joined to a
  branch when the caller carries the branch on - `TdsSession.detach(true)` / `snapshot(true)`, with
  `Detached.enlisted()`; `detach()` refuses it as before.

- **SQL Server: a session with a server-side cursor open can be handed over.** `TdsSession.detach()` and
  `snapshot()` refused while a cursor was open - a result set read with a fetch size and not closed was enough
  to keep its session where it was, or to leave it without a copy. The cursors now go along by handle
  (`Detached.cursors()`), and the session that continues closes them on the server before its first request: no
  row travels for them - a server cursor sends rows only when fetched - and nothing is left holding resources or
  locks. The result sets themselves stay where they were read and end with that session, as every result set of
  a session handed over does. `TdsSession.cursorsOpen()` says how many there are.
