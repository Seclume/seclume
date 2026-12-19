# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Build

- **The release builds again on Linux.** `release-in-linux.sh` installs `unzip`: without it the Maven wrapper
  fetched the `.tar.gz`, whose checksum is not the `.zip`'s it names. The trusted-checksums check in it and in
  `reproducible.yml` no longer sets `failIfMissing`, which refused the build's own modules (`seclume-core` for the
  TCK); every artifact with an entry in `.mvn/checksums` is still checked against it.
