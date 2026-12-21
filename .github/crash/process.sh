#!/usr/bin/env bash
# The seclume process killed in the middle of a login: is the password anywhere
# it could be read - the process's memory, its core dump, its hs_err file, its
# output?
#
#   process.sh CLASSPATH NAME URL SECRET_FILE
#
# NAME is only for the output directory; URL names SECRET_FILE through the
# file provider. Needs sudo (root reads /proc/PID/mem and sets the core
# pattern) and python3. Writes into ${CRASH_OUT:-/tmp/crash}/NAME.
#
# Three runs, each against the same server:
#   1. The positive control: a harness that holds the password as a String,
#      with -Dseclume.dumpable=true. The scans MUST find it - in its memory and
#      in its core dump - or they prove nothing.
#   2. The real thing, with seclume.secretmem=required: the same user cannot
#      read the process at all; root can read it, at forty moments in the
#      middle of logins, and must not find the password; the hs_err file and
#      any core dump the kill leaves must not hold it either.
#   3. Where the kernel has no memfd_secret, run 2 is refused at the first
#      secret - said, and repeated with the default, where root's reads are
#      reported but cannot fail the run (pages pinned with mlock are readable
#      by root by design).
set -euo pipefail

CP=$1; NAME=$2; URL=$3; SECRET=$4
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN="python3 $HERE/../scripts/crash_scan.py"
OUT=${CRASH_OUT:-/tmp/crash}/$NAME
mkdir -p "$OUT"
chmod 777 "$OUT"
FAILED=0
# The URL picks the file provider, which the JVM has to allow; CRASH_JAVA_OPTS
# adds what a server needs (SQL Server's test certificate, say).
JAVA_OPTS="-Dseclume.secret.providers=file ${CRASH_JAVA_OPTS:-}"

fail() { echo "FAIL [$NAME] $*"; FAILED=1; }
ok() { echo "ok   [$NAME] $*"; }

# Core dumps into the output directory, whatever the distribution's handler.
sudo sysctl -q -w kernel.core_pattern="$OUT/core.%p"
ulimit -c unlimited
echo "fs.suid_dumpable=$(cat /proc/sys/fs/suid_dumpable) kernel=$(uname -r)"

# start LOG "JVM OPTIONS" MODE ARGS... - waits for the 25th login, prints the pid.
start() {
  local log=$1 options=$2; shift 2
  # shellcheck disable=SC2086 # the options are words
  java $JAVA_OPTS $options -XX:ErrorFile="$OUT/hs_err_%p.log" -cp "$CP" "$HERE/CrashHarness.java" "$@" \
    >"$log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 120); do
    if grep -aq '^LOGIN 25$' "$log"; then echo "$pid"; return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.5
  done
  echo "the harness did not get to 25 logins:" >&2
  tail -n 20 "$log" >&2
  kill -9 "$pid" 2>/dev/null || true
  return 1
}

# A crash signal at a random moment: the JVM writes hs_err, the kernel the core.
crash() {
  local pid=$1
  sleep "0.$((RANDOM % 1000))"
  kill -SEGV "$pid" 2>/dev/null || true
  for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  kill -9 "$pid" 2>/dev/null || true
  sleep 1
}

scan_file() { # expect (0 = not found, 10 = found), file
  local expect=$1 file=$2 got=0
  sudo $SCAN file "$file" "$SECRET" >"$OUT/scan.txt" 2>&1 || got=$?
  if [ "$got" = "$expect" ]; then ok "$(basename "$file"): $(head -n 1 "$OUT/scan.txt")"
  else fail "$(basename "$file"): expected $expect, got $got"; cat "$OUT/scan.txt"; fi
}

# ---- 1. positive control ---------------------------------------------------
pid=$(start "$OUT/leak.log" -Dseclume.dumpable=true leak "$URL" "$SECRET") || { fail "control: the harness did not start"; exit 1; }
got=0; sudo $SCAN mem "$pid" "$SECRET" >"$OUT/scan.txt" 2>&1 || got=$?
if [ "$got" = 10 ]; then ok "control: the leaked String is found in memory"
else fail "control: the scan did not find the leaked String in memory ($got)"; cat "$OUT/scan.txt"; fi
crash "$pid"
core=$(ls "$OUT"/core."$pid"* 2>/dev/null | head -n 1 || true)
if [ -n "$core" ]; then scan_file 10 "$core"; sudo rm -f "$core"
else fail "control: no core dump was written - the core scan below would prove nothing"; fi
[ -f "$OUT/hs_err_$pid.log" ] && ok "control: hs_err written" || fail "control: no hs_err file"
rm -f "$OUT/hs_err_$pid.log"

# ---- 2./3. the real thing --------------------------------------------------
strict=1
if ! pid=$(start "$OUT/real.log" -Dseclume.secretmem=required logins "$URL"); then
  if grep -qi 'secret pages\|memfd_secret\|secretmem' "$OUT/real.log"; then
    echo "note [$NAME] no memfd_secret on this kernel - root's reads are reported, not required"
    strict=0
    pid=$(start "$OUT/real.log" "" logins "$URL")
  else
    fail "the harness did not start"; exit 1
  fi
fi

# The same user: refused outright, because the process closed itself.
got=0; $SCAN mem "$pid" "$SECRET" >"$OUT/scan.txt" 2>&1 || got=$?
if [ "$got" = 2 ]; then ok "the same user cannot read the process: $(head -n 1 "$OUT/scan.txt")"
else fail "the same user could read the process ($got)"; cat "$OUT/scan.txt"; fi

# Root, forty times, in the middle of logins.
found=0
for i in $(seq 1 40); do
  got=0; sudo $SCAN mem "$pid" "$SECRET" >"$OUT/scan-root-$i.txt" 2>&1 || got=$?
  if [ "$got" = 10 ]; then found=$((found + 1)); cat "$OUT/scan-root-$i.txt"; fi
  if [ "$got" = 2 ]; then fail "root could not read the process"; break; fi
done
logins=$(grep -ac '^LOGIN ' "$OUT/real.log" || true)
if [ "$found" = 0 ]; then ok "root read the process 40 times during logins: password not found ($(head -n 1 "$OUT/scan-root-1.txt"))"
elif [ "$strict" = 1 ]; then fail "root found the password in $found of 40 reads"
else echo "note [$NAME] root found the password in $found of 40 reads (no memfd_secret)"; fi

for round in 1 2 3; do
  crash "$pid"
  if [ ! -f "$OUT/hs_err_$pid.log" ]; then
    # A signal that met the JVM where it writes no error file leaves nothing
    # to search - no leak, and no answer either. One more process, then a failure.
    echo "note [$NAME] round $round: no hs_err file from $pid, once more with a new process"
    for core in "$OUT"/core."$pid"*; do
      if [ -e "$core" ]; then scan_file 0 "$core"; sudo rm -f "$core"; fi
    done
    if [ "$strict" = 1 ]; then pid=$(start "$OUT/real.log" -Dseclume.secretmem=required logins "$URL")
    else pid=$(start "$OUT/real.log" "" logins "$URL"); fi
    crash "$pid"
  fi
  if [ -f "$OUT/hs_err_$pid.log" ]; then scan_file 0 "$OUT/hs_err_$pid.log"
  else fail "round $round: no hs_err file"; fi
  for core in "$OUT"/core."$pid"*; do
    [ -e "$core" ] || { ok "round $round: no core dump (the process is not dumpable)"; continue; }
    scan_file 0 "$core"; sudo rm -f "$core"
  done
  scan_file 0 "$OUT/real.log"
  [ "$round" = 3 ] && break
  if [ "$strict" = 1 ]; then pid=$(start "$OUT/real.log" -Dseclume.secretmem=required logins "$URL")
  else pid=$(start "$OUT/real.log" "" logins "$URL"); fi
done

exit $FAILED
