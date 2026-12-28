# Review notes for the open pull request

What this pull request changes, why, and what shows that it works. It is kept up to date while the
pull request is open, and it is rewritten for the next one. The user-facing account is
`changelog/unreleased.md`, the findings are Round 26 in `REVIEWS.md`.

Each test was seen to fail on the code before. Those marked * need Spring, `r2dbc-spi` or the Kubernetes client, which the
machine of this round did not have: they ran with small stand-ins, and CI is the first to run them as they are.

| Change | Evidence |
|---|---|
| **JDBC URLs**: `tlsPin`, `tlsRootCert` and what weakens a connection are found behind a `#` as well. | `TrustChoicePinTest`, `PrintPinTest`, `WeakenedSettingsTest`*, `ResultLimitDefaultTest`*. |
| **Client URLs**: read in one place, `ClientUrl`, which quotes nothing and refuses a `#`. | `ClientUrlTest`, `NatsUrlTest`, `RabbitUrlTest`, `RefusedRedisUrlTest`, `LdapUrlTest`, `MailUrlTest`, `ApiUrlTest`, `SearchUrlWordsTest`, `RefusedMongoUrlTest`, `ApiServerUrlTest`*. |
| **Vendors' URLs** in a message or a report: no rest of a password. | `JdbcUrlRedactEdgeTest`, `VerifyTest`, `MigrateNeverPrintsAPasswordTest`. |
| **LDAP**: whether there was a bind is asked after the read, not before it. | `EchoedBindPasswordTest`, with the JDK's own LDAP client. |
| **What a server says** is one line; MONGODB-AWS signs for a host name only. | `ServerWordsTest` (mail, MongoDB), `LdapWordsTest`. |
| **SPIFFE**: an empty `peer-ids=` is refused. | `SpiffeTest`. |
| **Admission**: at most 256 containers and names. | `InjectionTest`. |
| **R2DBC**: `options` takes no setting of a secret provider. | `ProviderTest`*. |
| **Heap dumps**: the search for further places of a token goes through a sorted list. | `ManyEchoesTest`: every place is still found, and 60 s are enough. |
| **Starter**: containers without a password, Spring's own passwords, the masker's schedule, span names. | `ConnectionDetailsTest`*, `DataServicesAutoConfigurationTest`*, `IntegrationsAutoConfigurationTest`, `LogRedactionRetryTest`*, `TracingTest`*. |

## Worth a look

- The admission webhook lets a pod it does not look at through unchanged, with a warning. It refused none before either.
- `ResultLimitDefaultTest` said that a limit on results goes in front of a `#`. The drivers refused
  the URL that came of it.
- A `#` in a client URL was no error before. It is one now, and not a part of its value as in a JDBC URL: `java.net.URI`
  reads these, and it ends the query there.
- `IntegrationsAutoConfigurationTest` has a new case for `spring.ldap.password` that did not run here at all, and the new
  refusals in `DataServicesAutoConfigurationTest` ran as a small program of their own, without a Spring context.
- Sessions, their hand-over and the pool's `detach` and `adopt` are not touched.
