#!/usr/bin/env bash
# docker-retry.sh <docker arguments>: runs docker, and again - up to four times
# in all, 15, 45 and 90 s apart - when it failed because the registry did not
# answer: Docker Hub's token service or a mirror refusing for a moment, a
# rate limit, a connection reset during the pull. CI lost runs to exactly that
# ("failed to fetch oauth token", "authentication required - incorrect username
# or password" for a public image). Any other failure - a wrong option, a
# container that exits, a name already taken - is the job's own and fails at
# once, with docker's exit code.
#
# A `run` that failed in the pull leaves no container behind, so the same
# --name works on the next attempt.
set -uo pipefail
[ $# -gt 0 ] || { echo "usage: docker-retry.sh <docker arguments>" >&2; exit 2; }
REGISTRY='failed to resolve reference|failed to authorize|failed to fetch oauth token|authentication required|toomanyrequests|TLS handshake timeout|i/o timeout|connection reset by peer|unexpected EOF|Service Unavailable|Bad Gateway|Gateway Timeout|net/http: request canceled'
err=$(mktemp)
trap 'rm -f "$err"' EXIT
delays=(15 45 90)
attempt=1
while true; do
  docker "$@" 2> >(tee "$err" >&2)
  code=$?
  wait  # the tee above
  [ "$code" = 0 ] && exit 0
  if [ "$attempt" -gt "${#delays[@]}" ] || ! grep -qE "$REGISTRY" "$err"; then
    exit "$code"
  fi
  pause=${delays[$((attempt - 1))]}
  echo "::warning title=docker $1::the registry did not answer (attempt $attempt) - again in $pause s"
  sleep "$pause"
  attempt=$((attempt + 1))
done
