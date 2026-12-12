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

- **MongoDB: `commandOption(name, value)` on aggregations and change streams** (MongoDB Java driver 5.17,
  which seclume-mongodb-driver now builds against). A field set by name reaches the `aggregate` command,
  encoded through the codec registry as the official driver encodes it - on `AggregateIterable`,
  `ChangeStreamIterable` and their reactive publishers.

- **XA branch state can be read and restored.** `AbstractXaResource.branch()` describes the open branch (its
  Xid and whether it was ended), and `continueBranch(Branch)` restores it on a resource over a resumed session.
  Each driver's XA data source builds that resource over an open connection
  (`SeclumeXaDataSource.resource(Connection)`, `MyXaDataSource`, `OraXaDataSource`; SQL Server's
  `TdsXaDataSource.resource(Connection, Connection control)`). On SQL Server, `TdsSession.detach(true)` /
  `snapshot(true)` accept a session enlisted in an XA branch, with `Detached.enlisted()`; `detach()` refuses it
  as before.

- **SQL Server: `detach()` and `snapshot()` accept a session with server-side cursors open.** Before, they
  refused it - a result set read with a fetch size and not closed was enough. The cursor handles are now
  recorded in `Detached.cursors()`, and `resume()` closes them on the server with `sp_cursorclose` before the
  first request, so nothing is left holding resources or locks. The result sets themselves end with the
  detached session, as every result set of a detached session does. `TdsSession.cursorsOpen()` says how many
  cursors are open.

## Fixed

- **Spring: a closed context's data source no longer blocks heap dump redaction.** Its secret stayed on
  the redaction's list until the next garbage collection; once its source was gone (a deleted file),
  redaction refused every dump, as it does for any secret it cannot read. A data source now leaves the
  list when its context closes.
