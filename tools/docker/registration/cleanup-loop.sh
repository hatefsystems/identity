#!/bin/sh
set -eu
case "${2:-registration}" in
  registration)
    marker=/tmp/registration-cleanup.last-success
    worker() { /usr/local/bin/registration-cleanup "$1"; }
    ;;
  contact-admission)
    marker=/tmp/contact-admission-cleanup.last-success
    worker() { CONTACT_ADMISSION_CLEANUP_MODE="$1" /usr/local/bin/server; }
    ;;
  *) exit 1;;
esac
if [ "${1:-}" = healthcheck ]; then
  last=$(cat "$marker" 2>/dev/null) || exit 1
  case "$last" in ''|*[!0-9]*) exit 1;; esac
  age=$(($(date +%s)-last))
  [ "$age" -ge 0 ] && [ "$age" -lt 120 ]
  exit $?
fi
[ "${1:-run}" = run ] && [ "$#" -le 2 ] && [ "${APP_ENV:-}" = development ] || exit 1
rm -f "$marker"
trap 'rm -f "$marker"; exit 0' TERM INT
worker check
while :; do
  worker once || { rm -f "$marker"; exit 1; }
  date +%s > "$marker"
  sleep 60 &
  wait "$!"
done
