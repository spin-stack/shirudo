#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/fuzz-changed.sh -- name the fuzz targets a change since
# <base> reaches: those whose sources, the files the target's <target>.d
# lists, or seed corpus it touches, and every target when it touches what
# all of them build or run with. Run after the targets are built, from
# anywhere in the checkout.
#
#   .github/spin/fuzz-changed.sh <base>

set -eu

base=${1:?usage: fuzz-changed.sh <base>}
cd "$(git rev-parse --show-toplevel)"

targets() {
	for c in testing/fuzz/fuzz-*.c; do
		t=${c##*/fuzz-}
		echo "${t%.c}"
	done
}

changed=$(git diff --name-only "$base" HEAD)
for f in $changed; do
	case $f in
	Makefile.shirudo | testing/Makefile | testing/fuzz/run.sh | \
	vendor/libbpf/* | .github/spin/ci-image/*)
		targets
		exit 0
		;;
	esac
done

for t in $(targets); do
	d=testing/fuzz/fuzz-$t.d
	# A target with no list was not built: take it as reached.
	if [ ! -s "$d" ]; then
		echo "$t"
		continue
	fi
	deps=$(sed 's/^[^:]*://; s/\\$//' "$d" | xargs realpath -m --relative-to=.)
	for f in $changed; do
		case $f in
		testing/fuzz/corpus/"$t"/*)
			echo "$t"
			continue 2
			;;
		esac
		for dep in $deps; do
			if [ "$dep" = "$f" ]; then
				echo "$t"
				continue 3
			fi
		done
	done
done
