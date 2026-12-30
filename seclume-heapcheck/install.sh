#!/bin/sh
# Installs heapcheck for the current user: the jar from Maven Central, its signature checked
# against the release key below, and a command "heapcheck" that starts it.
#
#   sh install.sh [version]          into ~/.local (or $PREFIX): lib/seclume/ and bin/heapcheck
#   sh install.sh --uninstall        removes both again
#
# Nothing is installed if the signature cannot be checked. Needs curl, gpg and, to run it, Java 25.
# Heapcheck itself makes no connection: only this script downloads, from repo1.maven.org.
set -eu

version=0.18.0
prefix=${PREFIX:-"$HOME/.local"}
fingerprint=F23256B65A0A24B7082AFEE65A49F7C92B09AFF5

if [ "${1:-}" = --uninstall ]; then
  rm -f "$prefix/bin/heapcheck" "$prefix/lib/seclume/seclume-heapcheck.jar"
  rmdir "$prefix/lib/seclume" 2>/dev/null || true
  echo "heapcheck removed from $prefix"
  exit 0
fi
[ $# -eq 0 ] || version=$1
case "$version" in
  *[!0-9.]* | '') echo "a version is digits and dots, like 0.18.0" >&2; exit 2 ;;
esac
for tool in curl gpg; do
  command -v "$tool" >/dev/null || { echo "$tool is needed, and was not found" >&2; exit 2; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
jar=seclume-heapcheck-$version.jar
from=https://repo1.maven.org/maven2/space/seclume/seclume-heapcheck/$version/$jar
curl --proto '=https' -fsSL -o "$work/heapcheck.jar" "$from"
curl --proto '=https' -fsSL -o "$work/heapcheck.jar.asc" "$from.asc"

# A keyring of its own, with this one key: another key's good signature is not good here.
mkdir -m 700 "$work/keys"
cat > "$work/key.asc" <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEasJ1NBYJKwYBBAHaRw8BAQdAYKxap4R5Ei0P3O2HzpRDLAuv2xkTuEnwwMnD
RJvuEry0G3NlY2x1bWUgPGRldkBzZWNsdW1lLnNwYWNlPoiZBBMWCgBBFiEE8jJW
tloKJLcIKv7mWkn3ySsJr/UFAmrCdTQCGwMFCQWjmoAFCwkIBwICIgIGFQoJCAsC
BBYCAwECHgcCF4AACgkQWkn3ySsJr/XEjQEA9VSnnFfajXnqacMFxSl5VNxrAGME
48p4291lhNVn/NoA+wVv+T3jAq+n4fmcIXpEtl+JfGfr+X4GRPYxm241PAQM
=dIEb
-----END PGP PUBLIC KEY BLOCK-----
KEY
gpg --homedir "$work/keys" --batch --quiet --import "$work/key.asc" 2>/dev/null
gpg --homedir "$work/keys" --batch --status-fd 1 --verify "$work/heapcheck.jar.asc" "$work/heapcheck.jar" \
  > "$work/status" 2>/dev/null || { echo "the signature of $jar is not good - nothing installed" >&2; exit 1; }
grep -q "^\[GNUPG:\] VALIDSIG .*$fingerprint" "$work/status" \
  || { echo "$jar is not signed with the release key - nothing installed" >&2; exit 1; }

mkdir -p "$prefix/lib/seclume" "$prefix/bin"
cp "$work/heapcheck.jar" "$prefix/lib/seclume/seclume-heapcheck.jar"
cat > "$prefix/bin/heapcheck" <<'RUN'
#!/bin/sh
exec java --enable-native-access=ALL-UNNAMED \
  -jar "$(dirname "$0")/../lib/seclume/seclume-heapcheck.jar" "$@"
RUN
chmod 755 "$prefix/bin/heapcheck"
echo "heapcheck $version installed, signature good: $prefix/bin/heapcheck"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) echo "add $prefix/bin to PATH, or call it by its path" ;;
esac
