# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Upgrading

- **Seventeen integration modules are now five.** Same classes, same package names; only the artifact to depend
  on changed. The old artifacts are published once more, for this release, as poms that relocate to the new one,
  so Maven, Gradle and dependency updaters move over on their own; from the next release on they are gone.
  - `seclume-cloud`: `seclume-aws`, `seclume-azure`, `seclume-gcp`.
  - `seclume-messaging`: `seclume-kafka`, `seclume-rabbitmq`, `seclume-nats`, `seclume-redis`.
  - `seclume-protocols`: `seclume-ssh`, `seclume-mail`, `seclume-ldap`.
  - `seclume-http` takes in `seclume-jwt`, `seclume-grpc`, `seclume-elasticsearch` and `seclume-jgit`.
  - `seclume-mongodb-driver` takes in `seclume-mongodb-reactive`; `mongodb-driver-reactivestreams` is now
    optional there, so an application on the reactive API declares it (Spring Boot's reactive MongoDB starter
    brings it). The Spring Boot starter makes the reactive client only when it is on the class path.
  - Why: a release puts every module's jar, sources, javadoc, pom and SBOM into Maven Central, each signed and
    with checksums - 844 files for 0.18.0, past the monthly limit that held 0.18.0 back. With these modules
    merged, the one SBOM below and the tools off Central, a release has 448 (508 with the relocations of this
    one). Each client library stays the application's own (`provided` or `optional`), as it was in the
    separate modules.
- **One SBOM for the release instead of one per module.** It lists every published module and its
  dependencies, without test scope, and is attached to `seclume-parent`
  (`seclume-parent-<version>-cyclonedx.json`) and to the GitHub release (`seclume-<version>-cyclonedx.json`).
  An application's own SBOM is made from its resolved dependencies and is unchanged by this.
- **`seclume-verify` and `seclume-admission` are no longer on Maven Central.** Nobody depends on them as a
  library: the runnable jars are attached to each GitHub release, each with its `.asc` signature, and
  `reproducible.yml` compares the rebuilt jars with those. The admission image is still built with
  `seclume-admission/deploy/build-image.sh`. The BOM no longer manages the two.

## Build

- **The release builds again on Linux.** `release-in-linux.sh` installs `unzip`: without it the Maven wrapper
  fetched the `.tar.gz`, whose checksum is not the `.zip`'s it names. The trusted-checksums check in it and in
  `reproducible.yml` no longer sets `failIfMissing`, which refused the build's own modules (`seclume-core` for the
  TCK); every artifact with an entry in `.mvn/checksums` is still checked against it.
