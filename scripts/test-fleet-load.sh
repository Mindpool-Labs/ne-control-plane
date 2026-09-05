#!/bin/sh
# The release-only fleet load harness is deliberately separate from the normal
# integration suite. It must never allocate containers without an exact opt-in.
set -eu

if [ "${RUN_FLEET_LOAD:-}" != "1" ]; then
  printf '%s\n' 'fleet load is disabled; set RUN_FLEET_LOAD=1 to run it' >&2
  exit 64
fi

case "${FLEET_LOAD_PROFILE:-release}" in
  release|smoke) ;;
  *)
    printf '%s\n' 'fleet load profile is invalid' >&2
    exit 64
    ;;
esac

if [ "${FLEET_LOAD_PROFILE:-release}" = "release" ]; then
  hard_open_files=$(ulimit -Hn 2>/dev/null || true)
  case "$hard_open_files" in
    unlimited) ;;
    ''|*[!0-9]*)
      printf '%s\n' 'release fleet load requires a hard open-file limit of unlimited or at least 4096' >&2
      exit 1
      ;;
    *)
      if [ "$hard_open_files" -lt 4096 ]; then
        printf '%s\n' 'release fleet load requires a hard open-file limit of unlimited or at least 4096' >&2
        exit 1
      fi
      ;;
  esac

  if ! ulimit -Sn 4096 2>/dev/null; then
    printf '%s\n' 'release fleet load requires a soft open-file limit of at least 4096 after raising it' >&2
    exit 1
  fi
  soft_open_files=$(ulimit -Sn 2>/dev/null || true)
  case "$soft_open_files" in
    ''|*[!0-9]*|0)
      printf '%s\n' 'release fleet load requires a soft open-file limit of at least 4096 after raising it' >&2
      exit 1
      ;;
    *)
      if [ "$soft_open_files" -lt 4096 ]; then
        printf '%s\n' 'release fleet load requires a soft open-file limit of at least 4096 after raising it' >&2
        exit 1
      fi
      ;;
  esac
fi

# The integration foundation provisions the real PostgreSQL 17/OpenBao pair.
# CP_TEST_FLEET_LOAD selects only the ignored shared load target; normal
# integration neither invokes it nor receives the load-only compose override.
load_log=$(mktemp "${TMPDIR:-/tmp}/fleet-load-wrapper.XXXXXX")
trap 'rm -f "$load_log"' EXIT HUP INT TERM
if ! CP_TEST_FLEET_LOAD=1 \
  sh "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/test-integration.sh" >"$load_log" 2>&1; then
  failure_class=$(grep -E '^FLEET_LOAD_FAILED [-A-Za-z0-9_=,. ]+$' "$load_log" | tail -n 1 || true)
  case "$failure_class" in
    FLEET_LOAD_FAILED*) printf '%s\n' "fleet load status: $failure_class" >&2 ;;
    *) printf '%s\n' 'fleet load failed; scoped cleanup completed' >&2 ;;
  esac
  exit 1
fi

printf '%s\n' 'profile             status'
if [ "${FLEET_LOAD_PROFILE:-release}" = smoke ]; then
  printf '%s\n' 'smoke               PLUMBING-PASS-NOT-RELEASE'
else
  printf '%s\n' 'release             PASS'
fi
printf '%s\n' 'report: temporary fleet-load-report.json verified and removed by cleanup'
