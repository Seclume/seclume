#!/bin/bash
# Builds a release the way reproducible.yml rebuilds it: on Linux, from a fresh
# clone of the tag, with the Temurin release .github/release-jdk names - so that
# what goes to Maven Central is byte for byte what anybody rebuilds from the tag.
#
# Why not on the maintainer's machine: a jar records each entry's Unix mode,
# and a build on Windows marks every file it takes straight from the source
# tree executable (LICENSE, NOTICE, the license texts, pom.xml, every file of a
# sources jar). The contents of 0.16.0 rebuilt identically; 68 of its jars did
# not, for that bit alone.
#
#   release-in-linux.sh <tag> check    build without signing; the jars land in
#                                      release-<tag>/ to compare (the default)
#   release-in-linux.sh <tag> deploy   sign and deploy (-Prelease,central)
#
# deploy needs, each mounted read-only and never printed:
#   GNUPG_DIR            the signing key's GnuPG home (copied inside, so the
#                        agent can write its sockets)
#   GPG_PASSPHRASE_FILE  its passphrase
#   MAVEN_SETTINGS       a settings.xml with the "central" server's token
# Docker on the machine running it; nothing else of the machine is used.
set -euo pipefail

tag="${1:?a tag, like v0.17.0}"
mode="${2:-check}"
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "not a release tag: $tag"; exit 1 ;;
esac
case "$mode" in
  check | deploy) ;;
  *) echo "check or deploy, not $mode"; exit 1 ;;
esac
repo="${REPO:-https://github.com/Seclume/seclume.git}"
out="${OUT:-$PWD/release-$tag}"

# The JDK the tag names, as Temurin's image of exactly that build. The image is
# taken by its tag; what it built is held to account afterwards - reproducible.yml
# rebuilds with the tarball Adoptium's checksum vouches for, and every jar has to
# be the same.
jdk="$(git show "$tag:.github/release-jdk" | tr -d '[:space:]')"
case "$jdk" in
  jdk-[0-9]*+[0-9]*) ;;
  *) echo "$tag names no Temurin release in .github/release-jdk"; exit 1 ;;
esac
image="eclipse-temurin:${jdk#jdk-}"
image="${image/+/_}-jdk"

mkdir -p "$out"
mounts=(-v "$out:/out")
if [ "$mode" = deploy ]; then
  for need in GNUPG_DIR GPG_PASSPHRASE_FILE MAVEN_SETTINGS; do
    [ -e "${!need:-}" ] || { echo "deploy needs $need"; exit 1; }
  done
  mounts+=(-v "$GNUPG_DIR:/run/gnupg:ro" -v "$GPG_PASSPHRASE_FILE:/run/passphrase:ro"
           -v "$MAVEN_SETTINGS:/run/settings.xml:ro")
fi

echo "building $tag in $image ($mode)"
# MSYS_NO_PATHCONV: Git Bash would rewrite the container's paths.
MSYS_NO_PATHCONV=1 docker run --rm "${mounts[@]}" -e TAG="$tag" -e MODE="$mode" -e REPO="$repo" \
  "$image" bash -euo pipefail -c '
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git gnupg python3-minimal unzip >/dev/null
    # unzip: without it mvnw fetches the .tar.gz, whose checksum is not the
    # checksum of the .zip that maven-wrapper.properties names.
    git clone --quiet --depth 1 --branch "$TAG" "$REPO" /build
    cd /build
    # As in reproducible.yml: every artifact with an entry in .mvn/checksums
    # against it. Not failIfMissing: that refuses the modules of the reactor itself.
    export MAVEN_ARGS="--strict-checksums \
      -Daether.artifactResolver.postProcessor.trustedChecksums=true \
      -Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256 \
      -Daether.trustedChecksumsSource.summaryFile=true \
      -Daether.trustedChecksumsSource.summaryFile.basedir=/build/.mvn/checksums"
    # Read from the pom, not with help:evaluate: that would resolve a plugin
    # before MAVEN_ARGS puts the trusted checksums in force.
    version="$(python3 -I .github/scripts/central_bundle.py --version .)"
    [ "v$version" = "$TAG" ] || { echo "the tag builds $version, not ${TAG#v}"; exit 1; }
    if [ "$MODE" = check ]; then
      ./mvnw -B -ntp -Prelease -DskipTests -Dgpg.skip=true package
    else
      mkdir -m 700 /root/.gnupg
      cp -r /run/gnupg/. /root/.gnupg/
      # Lock files of gpg processes on the host come along with the copy; gpg
      # here would wait for their holders, which do not exist in this container.
      find /root/.gnupg \( -name "*.lock" -o -name ".#lk*" \) -delete
      chmod -R go-rwx /root/.gnupg
      MAVEN_GPG_PASSPHRASE="$(cat /run/passphrase)" ./mvnw -B -ntp -s /run/settings.xml \
        -Prelease,central -DskipTests deploy
    fi
    # The same list the rebuild compares: every jar module, also two
    # directories down, from the module tree of this checkout.
    python3 -I .github/scripts/central_bundle.py --jars "$version" . > /tmp/expected.tsv
    # The tools are not deployed; their runnable jars are only in the GitHub
    # release, and so only in this output.
    python3 -I .github/scripts/central_bundle.py --tools "$version" . >> /tmp/expected.tsv
    # The one SBOM of the release, which is also attached to the parent POM.
    cp target/bom.json "/out/seclume-$version-cyclonedx.json"
    missing=0
    while IFS="$(printf "\t")" read -r jar module name; do
      # With its signature, when the deploy made one: a tool jar has no other.
      if [ -f "$jar" ]; then cp "$jar" /out/; if [ -f "$jar.asc" ]; then cp "$jar.asc" /out/; fi; else echo "not built: $jar"; missing=$((missing + 1)); fi
    done < /tmp/expected.tsv
    echo "$(ls /out/*.jar | wc -l) of $(wc -l < /tmp/expected.tsv) expected jars in the output"
    [ "$missing" -eq 0 ] || { echo "$missing expected jar(s) were not built"; exit 1; }
  '
