#!/bin/sh
# SPDX-FileCopyrightText: 2026 Mindpool, Inc.
# SPDX-License-Identifier: BUSL-1.1

# Exercise the public-boundary guard in disposable Git repositories. These
# fixtures test the guard as a user invokes it; they do not inspect its source.
set -eu

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
boundary_source="$script_dir/check-public-boundary.sh"
fixture_root=$(mktemp -d "${TMPDIR:-/tmp}/cp-public-boundary.XXXXXX")
trap 'rm -rf "$fixture_root"' EXIT HUP INT TERM

make_fixture() {
    fixture=$1

    mkdir -p "$fixture/scripts" "$fixture/docs"
    cp "$boundary_source" "$fixture/scripts/check-public-boundary.sh"
    chmod +x "$fixture/scripts/check-public-boundary.sh"
    printf '%s\n' '# Job intake lifecycle' 'Technical contract only.' \
        >"$fixture/docs/job-intake-lifecycle.md"

    (
        cd "$fixture"
        git init -q
        git config --local core.hooksPath /dev/null
        git config --local commit.gpgSign false
        git config --local user.email boundary-test@example.invalid
        git config --local user.name boundary-test
        git add scripts/check-public-boundary.sh docs/job-intake-lifecycle.md
        git -c core.hooksPath=/dev/null -c commit.gpgSign=false commit -qm baseline
    )
}

write_fixture_file() {
    fixture=$1
    relative_path=$2
    content=$3

    mkdir -p "$(dirname "$fixture/$relative_path")"
    printf '%s\n' "$content" >"$fixture/$relative_path"
}

commit_fixture_file() {
    fixture=$1
    relative_path=$2
    message=$3

    (
        cd "$fixture"
        git add -- "$relative_path"
        git -c core.hooksPath=/dev/null -c commit.gpgSign=false commit -qm "$message"
    )
}

make_fixture_symlink() {
    fixture=$1
    relative_path=$2
    target=$3

    mkdir -p "$(dirname "$fixture/$relative_path")"
    ln -s "$target" "$fixture/$relative_path"
}

run_boundary() {
    fixture=$1

    set +e
    boundary_output=$(cd "$fixture" && TMPDIR=/tmp sh scripts/check-public-boundary.sh 2>&1)
    boundary_status=$?
    set -e
}

expect_pass() {
    case_name=$1
    fixture=$2

    run_boundary "$fixture"
    if [ "$boundary_status" -ne 0 ] || [ "$boundary_output" != 'public-boundary: OK' ]; then
        printf '%s\n' "public-boundary test: $case_name should pass" >&2
        printf '%s\n' "$boundary_output" >&2
        exit 1
    fi
}

expect_rejection() {
    case_name=$1
    fixture=$2

    run_boundary "$fixture"
    if [ "$boundary_status" -ne 1 ]; then
        printf '%s\n' "public-boundary test: $case_name should exit 1" >&2
        printf '%s\n' "$boundary_output" >&2
        exit 1
    fi
    if [ "$boundary_output" != 'public-boundary: forbidden internal workflow reference found' ]; then
        printf '%s\n' "public-boundary test: $case_name returned unsafe or unstable output" >&2
        printf '%s\n' "$boundary_output" >&2
        exit 1
    fi
}

tracked_marker_case() {
    case_name=$1
    content=$2
    fixture="$fixture_root/$case_name"

    make_fixture "$fixture"
    write_fixture_file "$fixture" docs/operator-notes.md "$content"
    commit_fixture_file "$fixture" docs/operator-notes.md marker
    expect_rejection "$case_name" "$fixture"
}

safe_marker_case() {
    case_name=$1
    content=$2
    fixture="$fixture_root/$case_name"

    make_fixture "$fixture"
    write_fixture_file "$fixture" docs/operator-notes.md "$content"
    commit_fixture_file "$fixture" docs/operator-notes.md safe
    expect_pass "$case_name" "$fixture"
}

safe_fixture="$fixture_root/safe"
make_fixture "$safe_fixture"
expect_pass 'safe technical document' "$safe_fixture"

tracked_path_fixture="$fixture_root/tracked-path"
make_fixture "$tracked_path_fixture"
write_fixture_file "$tracked_path_fixture" docs/superpowers/active.md 'Technical contract only.'
commit_fixture_file "$tracked_path_fixture" docs/superpowers/active.md tracked-forbidden-path
expect_rejection 'tracked docs/superpowers path' "$tracked_path_fixture"

untracked_path_fixture="$fixture_root/untracked-path"
make_fixture "$untracked_path_fixture"
write_fixture_file "$untracked_path_fixture" docs/superpowers/active.md 'Technical contract only.'
expect_rejection 'active untracked docs/superpowers path' "$untracked_path_fixture"

untracked_marker_fixture="$fixture_root/untracked-marker"
make_fixture "$untracked_marker_fixture"
write_fixture_file "$untracked_marker_fixture" docs/operator-notes.md 'ROLE: TERRA'
expect_rejection 'active untracked workflow marker' "$untracked_marker_fixture"

ignored_marker_fixture="$fixture_root/ignored-marker"
make_fixture "$ignored_marker_fixture"
printf '%s\n' 'docs/ignored-notes.md' >"$ignored_marker_fixture/.gitignore"
commit_fixture_file "$ignored_marker_fixture" .gitignore ignored-marker-path
write_fixture_file "$ignored_marker_fixture" docs/ignored-notes.md 'ROLE: TERRA'
expect_pass 'ignored workflow marker' "$ignored_marker_fixture"

tab_name=$(printf 'tab\tentry.md')
tab_path="docs/superpowers/$tab_name"
tab_path_fixture="$fixture_root/tracked-tab-path"
make_fixture "$tab_path_fixture"
write_fixture_file "$tab_path_fixture" "$tab_path" 'Technical contract only.'
commit_fixture_file "$tab_path_fixture" "$tab_path" tracked-tab-path
expect_rejection 'tracked docs/superpowers tab path' "$tab_path_fixture"

newline_name=$(printf 'line\nentry.md')
newline_path="docs/superpowers/$newline_name"
newline_path_fixture="$fixture_root/tracked-newline-path"
make_fixture "$newline_path_fixture"
write_fixture_file "$newline_path_fixture" "$newline_path" 'Technical contract only.'
commit_fixture_file "$newline_path_fixture" "$newline_path" tracked-newline-path
expect_rejection 'tracked docs/superpowers newline path' "$newline_path_fixture"

tracked_symlink_fixture="$fixture_root/tracked-symlink-path"
make_fixture "$tracked_symlink_fixture"
write_fixture_file "$tracked_symlink_fixture" safe-target.md 'Technical contract only.'
make_fixture_symlink "$tracked_symlink_fixture" docs/superpowers/linked.md ../../safe-target.md
commit_fixture_file "$tracked_symlink_fixture" docs/superpowers/linked.md tracked-symlink-path
expect_rejection 'tracked docs/superpowers symlink path' "$tracked_symlink_fixture"

untracked_symlink_fixture="$fixture_root/untracked-symlink-path"
make_fixture "$untracked_symlink_fixture"
write_fixture_file "$untracked_symlink_fixture" safe-target.md 'Technical contract only.'
make_fixture_symlink "$untracked_symlink_fixture" docs/superpowers/linked.md ../../safe-target.md
expect_rejection 'active untracked docs/superpowers symlink path' "$untracked_symlink_fixture"

root_symlink_fixture="$fixture_root/root-symlink-path"
make_fixture "$root_symlink_fixture"
mkdir "$root_symlink_fixture/safe-target-dir"
make_fixture_symlink "$root_symlink_fixture" docs/superpowers ../safe-target-dir
commit_fixture_file "$root_symlink_fixture" docs/superpowers tracked-root-symlink-path
expect_rejection 'tracked docs/superpowers root symlink path' "$root_symlink_fixture"

ignored_root_symlink_fixture="$fixture_root/ignored-root-symlink-path"
make_fixture "$ignored_root_symlink_fixture"
printf '%s\n' 'docs/superpowers' >"$ignored_root_symlink_fixture/.gitignore"
commit_fixture_file "$ignored_root_symlink_fixture" .gitignore ignored-root-symlink-path
mkdir "$ignored_root_symlink_fixture/safe-target-dir"
make_fixture_symlink "$ignored_root_symlink_fixture" docs/superpowers ../safe-target-dir
expect_pass 'ignored docs/superpowers root symlink path' "$ignored_root_symlink_fixture"

tracked_marker_case superpowers-marker 'superpowers:executing-plans'
safe_marker_case superpowers-near-miss 'superpowers executing plans'

tracked_marker_case agentic-workers-marker 'For agentic workers'
safe_marker_case agentic-workers-near-miss 'For agentic worker'

tracked_marker_case required-sub-skill-marker 'REQUIRED SUB-SKILL'
tracked_marker_case required-sub-skill-hyphen-marker 'REQUIRED-SUB-SKILL'
tracked_marker_case required-sub-skill-space-marker 'REQUIRED SUB SKILL'
safe_marker_case required-sub-skill-near-miss 'REQUIRED SUB_SKILL'

tracked_marker_case terra-role-marker 'ROLE: TERRA'
tracked_marker_case sol-review-role-marker 'ROLE: SOL REVIEW'
safe_marker_case role-near-miss 'ROLE: TERRAN'

tracked_marker_case routing-exception-marker 'user-approved routing exception'
safe_marker_case routing-exception-near-miss 'user approved routing exception'

tracked_marker_case chat-approval-marker 'Approved in chat'
safe_marker_case chat-approval-near-miss 'Approved in chats'

printf '%s\n' 'public-boundary test: OK'
