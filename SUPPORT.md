# Support, and what you may rely on

For bug reports, feature requests and pull requests, see
[CONTRIBUTING.md](CONTRIBUTING.md). Report suspected vulnerabilities privately
through the process in [SECURITY.md](SECURITY.md).
The threat model is [THREAT-MODEL.md](THREAT-MODEL.md); seclume has not been reviewed externally
yet, and [AUDIT.md](AUDIT.md) is the guide for whoever does.

seclume is written and maintained by one person, in the time that person has. It is used in
earnest, it is kept working, and issues do get read. But there is **no company behind it, no
support contract, and no promise that anything is answered within any particular time, or at
all**. Nor is there a promise of a next release. Please plan as though the version you are
using now is the last one you will get. If a later one arrives, treat it as a gift rather than
as the plan.

That matters more than usual here, because this is a **driver**, the piece everything else
sits on. So it is built to be survivable without its author:

- The **licence is Apache-2.0**, so you may keep using, patching and shipping what is here,
  whatever happens to this project.
- **Nothing is hidden.** Every byte on the wire is written in this repository. There is no
  vendor driver underneath to fall back to and no service to call home to.
- The **tests are the specification**, and they run against real PostgreSQL, MySQL, MariaDB,
  SQL Server and Oracle servers. They are the thing to read first if you ever have to take
  this over, and the reason you could.
- **Security reports** are taken seriously and handled as fast as one person can, which is
  not the same as an SLA.

If seclume matters to something you are paid to keep running, budget for owning it rather than
for being supported. That is the honest arrangement, and saying so up front seems better than
letting anyone find out at the wrong moment.
