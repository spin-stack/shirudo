#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/sanitizers.sh -- one job of the fork's Sanitizers workflow,
# run as root in the fork's CI image (.github/spin/ci-image) with the
# checkout at /host:
#
#   address,undefined | thread   the host-side suite under those
#                                sanitizers, CC naming the compiler
#   memory <seconds> <base>      the unit tests under MSan, and the fuzz
#                                targets as fuzz does
#   fuzz <seconds> <base>        every fuzz target under libFuzzer, its
#                                corpus kept in build/fuzz-corpus
#
# Every fuzz target runs the inputs of its corpora once; then the targets
# whose sources differ from <base> fuzz for <seconds>, all of them when
# <base> is empty.
#
# Every CPU is used: make -j, and TEST_JOBS test scripts at a time, one
# per CPU. Fuzz targets run one per CPU too, except with a <base>, for a
# pull request, which runs them all at once so the job keeps to its time
# however many a change reaches. ccache keeps the compiler's output in
# build/ccache, for the workflow to cache between runs.
#
#   .github/spin/sanitizers.sh <job> [<seconds> [<base>]]

set -eu

job=${1:?usage: sanitizers.sh <job> [<seconds> [<base>]]}
seconds=${2:-60}
base=${3:-}
opt=/opt/shirudo-ci

cd /host
git config --global --add safe.directory /host
jobs=$(nproc)
export TEST_JOBS="$jobs"
FUZZ_JOBS=$jobs
if [ -n "$base" ]; then
	FUZZ_JOBS=$(find testing/fuzz -name 'fuzz-*.c' | wc -l)
fi
export FUZZ_JOBS
export PATH="/usr/lib/ccache:$PATH"
export CCACHE_DIR=/host/build/ccache
export CCACHE_MAXSIZE=2G
ccache -z >/dev/null
mkdir -p artifacts/bpf-next-kernel-debs
cp "$opt/vmlinux.btf" artifacts/bpf-next-kernel-debs/vmlinux.btf

# OpenSSL >= 3.5, which the distribution's predates; MSan links its own.
use_openssl() {
	export PATH="$opt/openssl/bin:$PATH"
	export PKG_CONFIG_PATH="$opt/openssl/lib/pkgconfig${1:+:$1/lib/pkgconfig}"
	export LD_LIBRARY_PATH="$opt/openssl/lib${1:+:$1/lib}"
}

# The targets to fuzz for <seconds>: all, or those a change reaches.
changed_fuzzers() {
	if [ -n "$base" ]; then
		sh .github/spin/fuzz-changed.sh "$base"
	else
		for c in testing/fuzz/fuzz-*.c; do
			t=${c##*/fuzz-}
			echo "${t%.c}"
		done
	fi
}

case $job in
address,undefined | thread)
	use_openssl
	sh .github/scripts/check-style.sh --types >/dev/null ||
		echo 'no checkpatch.pl fetched; t0003 skips' >&2
	# Each goal in parallel and one goal after another: two goals at
	# once would both write util/version_id.c. make tests then finds them
	# built.
	make -j"$jobs" SANITIZE="$job" all shirudo-build
	make -j"$jobs" -C testing SANITIZE="$job" build-unit
	make -j"$jobs" -C testing SANITIZE="$job" build-operator
	ccache -s
	make tests VM=0 BACKEND=0 SANITIZE="$job"
	;;
memory)
	fuzzers=$(changed_fuzzers)
	[ -n "$fuzzers" ] || seconds=0
	# shellcheck disable=SC2086 # one word per target
	MSAN_PREFIX="$opt/msan" sh .github/scripts/msan-tests.sh "$seconds" \
		$fuzzers
	ccache -s
	;;
fuzz)
	use_openssl "$opt/libtpms"
	corpus=/host/build/fuzz-corpus
	make -j"$jobs" -C testing fuzz FUZZ_SECONDS=0 FUZZ_CORPUS="$corpus"
	fuzzers=$(changed_fuzzers)
	if [ -n "$fuzzers" ]; then
		make -j"$jobs" -C testing fuzz FUZZ_SECONDS="$seconds" \
			FUZZ_CORPUS="$corpus" FUZZERS="$(echo "$fuzzers" | xargs)"
	fi
	;;
*)
	echo "sanitizers.sh: unknown job $job" >&2
	exit 2
	;;
esac
