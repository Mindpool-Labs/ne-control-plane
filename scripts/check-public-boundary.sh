#!/bin/sh
# SPDX-FileCopyrightText: 2026 Mindpool, Inc.
# SPDX-License-Identifier: BUSL-1.1

# Fail when tracked release source cites private strategy documents or paths.
set -eu

patterns='MindpoolLabs/Commercial|Commercial/neuronedge\.ai|neuronedge\.ai/docs/(PRD|ARCHITECTURE|PSF-PMF)\.md|docs/(PRD|ARCHITECTURE|PSF-PMF)\.md|PSF-PMF\.md|PRD[[:space:]]*(§|:|FR-|NFR-)|ARCH(ITECTURE)?[[:space:]]*§|STANDARDS[[:space:]]*§|(spec(ification)?|design|research note)[[:space:]]*([^§[:space:]]+[[:space:]]*)?§|internal task report|task [0-9]+[a-z]?[^[:cntrl:]]{0,40}(report|bring-up)|risk R[0-9]+([.][0-9]+)?|(^|[^[:alnum:]_])wedge([^[:alnum:]_]|$)'

for sample in 'prd §1' 'Architecture §2' 'Internal Task Report' 'Task 6a report' 'Task 6 bring-up report' 'read `PSF-PMF.md`' 'spec §5.4' 'design §7' 'research note §2' 'risk r1.1' 'WEDGE 7'; do
  if ! printf '%s\n' "$sample" | grep -Eiq "$patterns"; then
    printf '%s\n' "public-boundary: scanner self-test missed: $sample" >&2
    exit 2
  fi
done
for sample in 'product requirements' 'CPU architecture' 'wedged socket'; do
  if printf '%s\n' "$sample" | grep -Eiq "$patterns"; then
    printf '%s\n' "public-boundary: scanner self-test rejected safe text: $sample" >&2
    exit 2
  fi
done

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

printf '%s\n' 'public-boundary: OK'
