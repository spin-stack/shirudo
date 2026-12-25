#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/run-tests.sh [-j <n>] [-t <regex>] [unit[/<suite>]|ci-checks|functional[/<family>]|end2end]...
# -- the tests of each tier named, all of them without an argument, that
# run on the build host: the unit tests and the operator tests (t?0??) in
# number order. The target tests run in the test VM through
# run-target-tests.sh. -j <n>, or TEST_JOBS=<n>, runs n scripts at a time,
# one per CPU by default, and prints each one's output in that order once
# it has finished. CI-friendly; the exit status counts the suites that
# failed.

set -eu

cd "$(dirname "$0")"
test_options=j:t:
. ./test-filter.sh

# Every status call opens the TPM, and on a host without one tpm2-tss before
# 4.2.0, as Ubuntu 26.04's 4.1.3 in the build container, leaks the TCTI
# loader's context. LeakSanitizer then fails each such call over memory
# shirudo never gets a pointer to.
if ! pkg-config --atleast-version=4.2.0 tss2-tctildr 2>/dev/null; then
	LSAN_OPTIONS="suppressions=$PWD/lsan-tss2.supp${LSAN_OPTIONS:+:$LSAN_OPTIONS}"
	export LSAN_OPTIONS
fi

[ $# -gt 0 ] || set -- unit ci-checks functional end2end
units=
dirs=
for what; do
	case "$what" in
	unit) units="$units ../build/unit/*" ;;
	unit/*) units="$units ../build/unit/${what#unit/}" ;;
	functional) dirs="$dirs functional/*" ;;
	*) dirs="$dirs $what" ;;
	esac
	[ "$what" = unit ] || [ -e "$what" ] || [ -e "../build/$what" ] || {
		printf 'no tests %s\n' "$what" >&2
		exit 2
	}
done

unit_tests()
{
	for t in $units; do
		[ -f "$t" ] && [ -x "$t" ] && printf '%s\n' "$t"
	done
}

operator_tests()
{
	for d in $dirs; do
		for t in "$d"/t*.sh; do
			case "${t##*/}" in
			t[0-9]0[0-9][0-9]-*.sh) printf '%s %s\n' "${t##*/}" "$t" ;;
			esac
		done
	done | sort | cut -d' ' -f2
}

jobs=${TEST_JOBS:-$(nproc 2>/dev/null || echo 1)}
[ "$jobs" -ge 1 ] 2>/dev/null || {
	printf 'test jobs must be a count of at least 1: %s\n' "$jobs" >&2
	exit 2
}

selected=$(for t in $(unit_tests) $(operator_tests); do
	test_matches "$t" && printf '%s\n' "$t"
done) || :

run_one() {
	case "$1" in
	*.sh) sh "$1" ;;
	*) "$1" ;;
	esac
}

fail=0
: "${SHIRUDO_TEST_SUITE_FAILURES_FILE:=}"
failed() {
	fail=$((fail + 1))
	if [ -n "$SHIRUDO_TEST_SUITE_FAILURES_FILE" ]; then
		printf '%s\n' "$1" >>"$SHIRUDO_TEST_SUITE_FAILURES_FILE" 2>/dev/null || :
	fi
}

if [ "$jobs" -eq 1 ]; then
	for t in $selected; do
		run_one "$t" || failed "$t"
	done
	exit "$fail"
fi

# Each script's output and status go to <n>.out and <n>.rc, and are
# printed in the order the scripts would have run in.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$selected" | awk 'NF { print NR, $0 }' |
	xargs -r -n 2 -P "$jobs" sh -c '
		case "$2" in
		*.sh) sh "$2" ;;
		*) "$2" ;;
		esac >"$0/$1.out" 2>&1 </dev/null
		echo $? >"$0/$1.rc"' "$work"
n=0
for t in $selected; do
	n=$((n + 1))
	cat "$work/$n.out"
	[ "$(cat "$work/$n.rc")" = 0 ] || failed "$t"
done
exit "$fail"
