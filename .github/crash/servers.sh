#!/usr/bin/env bash
# The database server killed under a seclume client - in the middle of a query
# and in the middle of logins: a clean SQLException within a minute, no hang,
# no password in anything the client wrote, and a working connection once the
# server is back.
#
#   servers.sh CLASSPATH NAME CONTAINER URL SECRET_FILE "SLOW SQL"
#
# CONTAINER is the docker container of the server; it is killed with
# docker kill and started again with docker start. Writes into
# ${CRASH_OUT:-/tmp/crash}/NAME.
set -euo pipefail

CP=$1; NAME=$2; CONTAINER=$3; URL=$4; SECRET=$5; SLOW=$6
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN="python3 $HERE/../scripts/crash_scan.py"
OUT=${CRASH_OUT:-/tmp/crash}/$NAME
mkdir -p "$OUT"
FAILED=0
# The URL picks the file provider, which the JVM has to allow; CRASH_JAVA_OPTS
# adds what a server needs (SQL Server's test certificate, say).
JAVA_OPTS="-Dseclume.secret.providers=file ${CRASH_JAVA_OPTS:-}"

fail() { echo "FAIL [$NAME] $*"; FAILED=1; }
ok() { echo "ok   [$NAME] $*"; }

# wait_for LOG PATTERN SECONDS PID
wait_for() {
  local log=$1 pattern=$2 seconds=$3 pid=$4
  for _ in $(seq 1 $((seconds * 2))); do
    grep -aq "$pattern" "$log" && return 0
    kill -0 "$pid" 2>/dev/null || { grep -aq "$pattern" "$log"; return; }
    sleep 0.5
  done
  return 1
}

# Until the server answers its own client again.
server_back() {
  for _ in $(seq 1 300); do
    if docker exec "$CONTAINER" true 2>/dev/null && [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" = true ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# case NAME MODE READY_PATTERN FAILED_PATTERN ARGS...
run_case() {
  local case=$1 mode=$2 ready=$3 failed=$4; shift 4
  local log="$OUT/$case.log"
  # shellcheck disable=SC2086 # the options are words
  java $JAVA_OPTS -Dcrash.hang=90 -cp "$CP" "$HERE/CrashHarness.java" "$mode" "$URL" "$@" >"$log" 2>&1 &
  local pid=$!
  if ! wait_for "$log" "$ready" 120 "$pid"; then
    fail "$case: the harness never got going"; tail -n 20 "$log"; kill -9 "$pid" 2>/dev/null || true; return
  fi
  sleep "1.$((RANDOM % 1000))"
  docker kill "$CONTAINER" >/dev/null
  local killed=$SECONDS
  if wait_for "$log" "^$failed " 60 "$pid"; then
    ok "$case: $(grep -a -m1 "^$failed " "$log" | cut -d' ' -f2-) after $((SECONDS - killed)) s"
  else
    fail "$case: no SQLException within 60 s of the kill"; tail -n 40 "$log"
  fi
  docker start "$CONTAINER" >/dev/null
  server_back || fail "$case: the server did not come back"
  if wait_for "$log" '^RECONNECTED' 300 "$pid"; then
    ok "$case: $(grep -a -m1 '^RECONNECTED' "$log")"
  else
    fail "$case: no working connection within 300 s of the restart"; tail -n 20 "$log"
  fi
  if grep -aq '^HANG' "$log"; then fail "$case: a call hung"; sed -n '/^HANG/,$p' "$log" | head -n 60; fi
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  local got=0
  $SCAN file "$log" "$SECRET" >"$OUT/scan.txt" 2>&1 || got=$?
  if [ "$got" = 0 ]; then ok "$case: no password in what the client wrote"
  else fail "$case: scan of the client's output gave $got"; cat "$OUT/scan.txt"; fi
}

run_case query query '^RUNNING' FAILED "$SLOW" 60
run_case login logins '^LOGIN 25$' LOGIN-FAILED

exit $FAILED
