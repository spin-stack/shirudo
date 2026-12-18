# SPDX-License-Identifier: BSD-2-Clause
# shellcheck shell=sh
# Copyright (c) 2026 Authors of shirudo

: "${TEST_FILTER:=}"
# A runner that takes -j as well, run-tests.sh, sets test_options=j:t:.
while getopts "${test_options:-t:}" opt; do
	case "$opt" in
	j) TEST_JOBS=$OPTARG && export TEST_JOBS ;;
	t) TEST_FILTER=$OPTARG ;;
	*) exit 2 ;;
	esac
done
shift "$((OPTIND - 1))"
export TEST_FILTER

printf '\n' | LC_ALL=C grep -Eq -- "$TEST_FILTER" ||
	[ "$?" -eq 1 ] || exit 2

test_matches() {
	[ -z "$TEST_FILTER" ] ||
		printf '%s\n' "${1##*/}" | LC_ALL=C grep -Eq -- "$TEST_FILTER"
}
