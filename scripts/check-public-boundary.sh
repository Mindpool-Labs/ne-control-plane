#!/bin/sh
# SPDX-FileCopyrightText: 2026 Mindpool, Inc.
# SPDX-License-Identifier: BUSL-1.1

# Fail when tracked public text or active paths cite private strategy documents
# or paths.
set -eu

patterns='MindpoolLabs/Commercial|Commercial/neuronedge\.ai|neuronedge\.ai/docs/(PRD|ARCHITECTURE|PSF-PMF)\.md|docs/(PRD|ARCHITECTURE|PSF-PMF)\.md|PSF-PMF\.md|PRD[[:space:]]*(§|:|FR-|NFR-)|ARCH(ITECTURE)?[[:space:]]*§|STANDARDS[[:space:]]*§|(spec(ification)?|design|research note)[[:space:]]*([^§[:space:]]+[[:space:]]*)?§|internal task report|task [0-9]+[a-z]?[^[:cntrl:]]{0,40}(report|bring-up)|risk R[0-9]+([.][0-9]+)?|prior[[:space:]]+typescript[[:space:]]+implementation|typescript[[:space:]]+implementation[[:space:]]+could|reference[[:space:]]+typescript[[:space:]]+implementation|reference[[:space:]]+implementation[[:space:]]+could|reference[[:space:]]+implementation.?s?[[:space:]].*(took|had|documented|did|preserved|shipped|get-then-put|sixth)|dek_b64[[:space:]]+that[[:space:]]+is[[:space:]]+not[[:space:]]+32[[:space:]]+bytes:[[:space:]]+the[[:space:]]+reference[[:space:]]+wrapped[[:space:]]+this[[:space:]]+silently|freshness_seconds:[[:space:]]*0[[:space:]]+disabled[[:space:]]+replay[[:space:]]+protection[[:space:]]+in[[:space:]]+the[[:space:]]+reference|audited[[:space:]].*defect|typescript[[:space:]]+worker.?s?[[:space:]]+independent|typescript[[:space:]]+port[[:space:]]+would[[:space:]]+emit|worker.?s[[:space:]]+aws[[:space:]]+kms|mock-tested[[:space:]]+only|never[[:space:]]+(exercised|live-tested)[[:space:]]+against[[:space:]]+a[[:space:]]+live|previous[[:space:]]+version[[:space:]]+of[[:space:]]+this[[:space:]]+test|(^|[^[:alnum:]_])wedge([^[:alnum:]_]|$)'
workflow_patterns='superpowers:|For[[:space:]]+agentic[[:space:]]+workers([^[:alnum:]_]|$)|REQUIRED[[:space:]-]+SUB[[:space:]-]+SKILL([^[:alnum:]_]|$)|ROLE:[[:space:]]*(TERRA([^[:alnum:]_]|$)|SOL[[:space:]]+REVIEW([^[:alnum:]_]|$))|user-approved[[:space:]]+routing[[:space:]]+exception([^[:alnum:]_]|$)|Approved[[:space:]]+in[[:space:]]+chat([^[:alnum:]_]|$)'

for sample in 'prd §1' 'Architecture §2' 'Internal Task Report' 'Task 6a report' 'Task 6 bring-up report' 'read `PSF-PMF.md`' 'spec §5.4' 'design §7' 'research note §2' 'risk r1.1' 'WEDGE 7'; do
  if ! printf '%s\n' "$sample" | grep -Eiq "$patterns"; then
    printf '%s\n' "public-boundary: scanner self-test missed: $sample" >&2
    exit 2
  fi
done
for sample in 'prior TypeScript implementation' 'TypeScript implementation could return a false verdict' 'reference TypeScript implementation' 'reference implementation could reach this state' 'reference implementation took this value' "reference implementation's get-then-put pair" 'dek_b64 that is not 32 bytes: the reference wrapped this silently.' 'freshness_seconds: 0 disabled replay protection in the reference.' 'audited and seven defects' "TypeScript Worker's independent canonical implementation" 'TypeScript port would emit this value' "Worker's AWS KMS path" 'mock-tested only' 'never exercised against a live KMS' "reference implementation's sixth defect" 'previous version of this test'; do
  if ! printf '%s\n' "$sample" | grep -Eiq "$patterns"; then
    printf '%s\n' "public-boundary: scanner self-test missed: $sample" >&2
    exit 2
  fi
done
for sample in 'product requirements' 'CPU architecture' 'wedged socket' 'The field is defined in the reference manual.' 'The public SDK includes a TypeScript port.' 'A TypeScript Worker handles the public route.'; do
  if printf '%s\n' "$sample" | grep -Eiq "$patterns"; then
    printf '%s\n' "public-boundary: scanner self-test rejected safe text: $sample" >&2
    exit 2
  fi
done

set +e
git grep --untracked -q -I -i -E "$workflow_patterns" -- . ':!scripts/check-public-boundary.sh' ':!scripts/test-public-boundary.sh'
workflow_status=$?
set -e

if [ "$workflow_status" -eq 0 ]; then
  printf '%s\n' 'public-boundary: forbidden internal workflow reference found' >&2
  exit 1
fi
if [ "$workflow_status" -ne 1 ]; then
  printf '%s\n' "public-boundary: workflow scan failed with status $workflow_status" >&2
  exit "$workflow_status"
fi

set +e
matches=$(git grep -n -I -i -E "$patterns" -- . ':!scripts/check-public-boundary.sh')
grep_status=$?
set -e

if [ "$grep_status" -eq 0 ]; then
  printf '%s\n' 'public-boundary: private strategy reference found:' "$matches" >&2
  exit 1
fi
if [ "$grep_status" -ne 1 ]; then
  printf '%s\n' "public-boundary: git grep failed with status $grep_status" >&2
  exit "$grep_status"
fi

# Path names are public data too. Scan tracked and active untracked paths after
# content has passed. The guard excludes only itself because its self-test corpus
# contains forbidden examples. Omit deleted paths so a pending rename is checked
# without inspecting a name that is leaving the working tree.
tracked_paths=$(git ls-files)
paths_status=$?
if [ "$paths_status" -ne 0 ]; then
  printf '%s\n' "public-boundary: git ls-files failed with status $paths_status" >&2
  exit "$paths_status"
fi

deleted_paths=$(git ls-files --deleted)
paths_status=$?
if [ "$paths_status" -ne 0 ]; then
  printf '%s\n' "public-boundary: git ls-files --deleted failed with status $paths_status" >&2
  exit "$paths_status"
fi

untracked_paths=$(git ls-files --others --exclude-standard)
paths_status=$?
if [ "$paths_status" -ne 0 ]; then
  printf '%s\n' "public-boundary: git ls-files --others failed with status $paths_status" >&2
  exit "$paths_status"
fi

active_paths=$(printf '%s\n%s\n' "$tracked_paths" "$untracked_paths" | while IFS= read -r candidate_path; do
  if [ "$candidate_path" = 'scripts/check-public-boundary.sh' ]; then
    continue
  fi
  if ! printf '%s\n' "$deleted_paths" | grep -F -x "$candidate_path" >/dev/null; then
    printf '%s\n' "$candidate_path"
  fi
done)

workflow_path_found=
if [ -L docs/superpowers ]; then
  if ! git check-ignore -q -- docs/superpowers; then
    workflow_path_found=found
  fi
elif [ -d docs/superpowers ]; then
  workflow_path_found=$(find docs/superpowers \( -type f -o -type l \) -exec sh -c '
    for candidate_path do
      if ! git check-ignore -q -- "$candidate_path"; then
        printf %s found
        exit 0
      fi
    done
  ' sh {} + 2>/dev/null)
fi

if [ -n "$workflow_path_found" ]; then
  printf '%s\n' 'public-boundary: forbidden internal workflow reference found' >&2
  exit 1
fi

set +e
printf '%s\n' "$active_paths" | grep -E -i "$patterns"
path_status=$?
set -e
case "$path_status" in
  0)
    printf '%s\n' 'public-boundary: private strategy reference found in active path' >&2
    exit 1
    ;;
  1)
    ;;
  *)
    printf '%s\n' "public-boundary: path scan failed with status $path_status" >&2
    exit "$path_status"
    ;;
esac

printf '%s\n' 'public-boundary: OK'
