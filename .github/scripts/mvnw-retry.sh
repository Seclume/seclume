#!/usr/bin/env bash
# mvnw-retry.sh <mvnw arguments>: ./mvnw, again - up to three more times - when
# it failed for the network and not for the code.
#
# Two such failures are retried after a pause and reported as a warning with
# Maven's last lines:
#
# - one before the build has started: a runner that could not fetch Maven
#   itself or a plugin at that moment, ended after 0 seconds before the
#   reactor was even listed;
# - one after it, when the log says a download failed on the way - a 429 from
#   Maven Central, a reset connection, a server error - and says nothing of a
#   test or the compiler. Between 25.11. and 02.12.2026 such 429s were 30 of
#   the 60 failed jobs that were started again by hand.
#
# Anything else - a compiler error, a failing test, an artifact that does not
# exist - is passed on untouched, the first time.
#
# Inside one attempt Maven itself retries a download three times, 5, 10 and 15
# seconds apart (.mvn/maven.config). It was eight times, 10 to 80 seconds
# apart: six minutes on one artifact while Central answered 429, and a job
# that looked hung. Waiting longer at Central does not help; the next attempt
# here, at the mirror, does.
#
# The pauses grow and carry a random part: when the flake hunt starts three
# copies of every job at once, they all ask Maven Central in the same second,
# and retrying in step would only ask again together.
#
# Maven itself comes from the wrapper (distributionType=only-script: no jar in
# the repository), checked against distributionSha256Sum. From the second
# attempt on it is asked for at Google's mirror of Maven Central instead - the
# same path, the same bytes, the same checksum - unless MVNW_REPOURL names a
# source already.
#
# The dependencies follow on every second attempt - the second and the fourth -
# through a mirror of "central" in the global settings: Central's 429 is a
# limit on the runner's address, and the mirror does not share it. The
# trusted checksums in .mvn/checksums are kept under the repository they were
# recorded from, and the mirror is another one: nothing it sent was checked.
# For its attempts they are given under no repository's name, and hold for
# whatever is asked. The third attempt asks
# Central again, for a release so new that the mirror has not copied it yet;
# on a mirror attempt an artifact "not found" is therefore retried as well,
# and only Central's "not found" is final.
set -uo pipefail

MIRROR=${MVNW_MIRROR:-https://maven-central.storage-download.googleapis.com/maven2}

# A download that failed for the network, said in Maven's [ERROR] lines - not
# an artifact that is absent everywhere (a 404), and not the 429 warnings
# about repository metadata that successful builds print as well.
network_failure() {
  grep -E '^\[ERROR\]' "$1" | grep -qE 'Could not transfer|Could not (resolve|collect) dependencies|Non-resolvable (import|parent) POM|Failed to collect dependencies|could not be resolved' &&
    grep -E '^\[ERROR\]' "$1" | grep -qE '(status code|HTTP Status|response code)[: ]+(429|50[0-9])|Transfer failed|Connection reset|Connect(ion)? timed out|Read timed out|Remote host terminated|Premature end of'
}

# What only the code can be blamed for.
code_failure() {
  grep -qE 'Tests run:.*(Failures|Errors): [1-9]|<<< (FAILURE|ERROR)!|COMPILATION ERROR|There (are|were) test failures' "$1"
}

started() {
  grep -q "Reactor Build Order\|Building seclume\|BUILD FAILURE\|Tests run:" "$1"
}

# An artifact the repository asked did not have - final at Central, not yet
# at a mirror that copies Central.
not_found() {
  grep -E '^\[ERROR\]' "$1" | grep -qE 'could not be resolved|was not found in|Could not find artifact'
}

# The global settings that send "central" to the mirror, for the attempts
# that use it.
settings=$(mktemp)
checksums=$(mktemp -d)
trap 'rm -f "$settings" "$checksums/checksums.sha256"; rmdir "$checksums"' EXIT
cat .mvn/checksums/checksums-central*.sha256 > "$checksums/checksums.sha256" 2> /dev/null || true
cat > "$settings" <<XML
<settings>
  <mirrors>
    <mirror>
      <id>central-mirror</id>
      <name>A mirror of Maven Central (mvnw-retry.sh)</name>
      <url>${MIRROR}</url>
      <mirrorOf>central</mirrorOf>
    </mirror>
  </mirrors>
</settings>
XML
# Java on Windows reads C:/..., not the /tmp/... of Git Bash.
settings_path=$settings
checksums_path=$checksums
if command -v cygpath > /dev/null 2>&1; then
  settings_path=$(cygpath -m "$settings")
  checksums_path=$(cygpath -m "$checksums")
fi

pause=${MVNW_RETRY_PAUSE:-20}
attempts=${MVNW_RETRY_ATTEMPTS:-4}
code=1
for attempt in $(seq 1 "$attempts"); do
  log=$(mktemp)
  start=$(date +%s)
  mirrored=0
  maven_args=${MAVEN_ARGS:-}
  if [ $(( attempt % 2 )) = 0 ]; then
    mirrored=1
    maven_args="${maven_args:+$maven_args }-gs $settings_path"
    maven_args="$maven_args -Daether.trustedChecksumsSource.summaryFile.originAware=false"
    maven_args="$maven_args -Daether.trustedChecksumsSource.summaryFile.basedir=$checksums_path"
  fi
  if [ "$attempt" -gt 1 ] && [ -z "${MVNW_REPOURL:-}" ]; then
    MAVEN_ARGS=$maven_args MVNW_REPOURL=$MIRROR ./mvnw "$@" 2>&1 | tee "$log"
  else
    MAVEN_ARGS=$maven_args ./mvnw "$@" 2>&1 | tee "$log"
  fi
  code=${PIPESTATUS[0]}
  elapsed=$(( $(date +%s) - start ))
  if [ "$code" = 0 ]; then
    rm -f "$log"
    exit 0
  fi
  if code_failure "$log"; then
    rm -f "$log"
    exit "$code"
  fi
  if network_failure "$log"; then
    why="a download failed after ${elapsed}s"
  elif [ "$mirrored" = 1 ] && not_found "$log"; then
    why="the mirror lacked an artifact after ${elapsed}s"
  elif [ "$elapsed" -lt 60 ] && ! started "$log"; then
    why="exited ${code} after ${elapsed}s before building anything"
  else
    rm -f "$log"
    exit "$code"
  fi
  tail=$(grep -E '^\[ERROR\]' "$log" | head -8 | cut -c1-300 | sed 's/%/%25/g' | tr '\n' ' ')
  [ -n "$tail" ] || tail=$(tail -c 1200 "$log" | sed 's/%/%25/g' | tr '\n' ' ')
  rm -f "$log"
  echo "::warning title=mvnw attempt ${attempt}::${why}: ${tail}"
  if [ "$attempt" != "$attempts" ]; then
    sleep $(( attempt * pause + RANDOM % (pause + 1) ))
  fi
done
exit "$code"
