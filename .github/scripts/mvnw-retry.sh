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
# The pauses grow and carry a random part: when the flake hunt starts three
# copies of every job at once, they all ask Maven Central in the same second,
# and retrying in step would only ask again together.
#
# Maven itself comes from the wrapper (distributionType=only-script: no jar in
# the repository), checked against distributionSha256Sum. From the second
# attempt on it is asked for at Google's mirror of Maven Central instead - the
# same path, the same bytes, the same checksum - unless MVNW_REPOURL names a
# source already.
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

pause=${MVNW_RETRY_PAUSE:-20}
attempts=${MVNW_RETRY_ATTEMPTS:-4}
code=1
for attempt in $(seq 1 "$attempts"); do
  log=$(mktemp)
  start=$(date +%s)
  if [ "$attempt" -gt 1 ] && [ -z "${MVNW_REPOURL:-}" ]; then
    MVNW_REPOURL=$MIRROR ./mvnw "$@" 2>&1 | tee "$log"
  else
    ./mvnw "$@" 2>&1 | tee "$log"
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
