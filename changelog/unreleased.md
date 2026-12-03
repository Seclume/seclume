# Unreleased

Everything merged since the last release, in full - each pull request adds its entry here. At a release this file becomes `<version>.md` and [CHANGELOG.md](../CHANGELOG.md) gets the summary.

## Build

- **Releases are built on Linux from a fresh clone of the tag** (`release-in-linux.sh`), so
  that the jars on Maven Central are byte for byte what `reproducible.yml` rebuilds. Up to
  0.16.0 releases were built on Windows: their contents rebuild identically, but the files a
  jar takes straight from the source tree (license texts, `pom.xml`, the sources jars) carry
  the executable bit (0755) where a Linux build gives 0644, so their rebuild reports them as
  different. The rebuild's report now names a differing file mode.
