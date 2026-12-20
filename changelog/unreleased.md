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
    merged a release has 604 (664 with the relocations of this one). Each client library stays the
    application's own (`provided` or `optional`), as it was in the separate modules.
  - The Central bundle count (`central_bundle.py`) leaves out the SBOM of a module that sets `cyclonedx.skip`,
    as the relocation poms do.

## Build

- **The release builds again on Linux.** `release-in-linux.sh` installs `unzip`: without it the Maven wrapper
  fetched the `.tar.gz`, whose checksum is not the `.zip`'s it names. The trusted-checksums check in it and in
  `reproducible.yml` no longer sets `failIfMissing`, which refused the build's own modules (`seclume-core` for the
  TCK); every artifact with an entry in `.mvn/checksums` is still checked against it.
