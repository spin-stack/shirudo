#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/proofs/cbmc/run.sh -- check with CBMC that shirudo's parsers keep the
# properties the harnesses in this directory state, for every input within
# the bounds each harness names, and fail when one does not hold. Each
# harness defines harness() and includes the source it proves; proofs.list
# gives its CBMC options, and LEN=<a>-<b>,<c> there runs it once for each
# length the list of lengths and ranges names, as CBMC handles a fixed
# length far faster than one it has to keep symbolic. -v prints the whole
# CBMC output and the trace of a failed check. -c takes what git diff
# takes, a range of commits or one to compare the working tree with, and
# runs only the proofs whose harness reads a file changed there, as the
# compiler lists what each harness includes; a change to this script or
# to proofs.list runs them all. -r proves nothing: it has CBMC look for
# an input that reaches each assertion the harnesses state, and fails
# on one that no input reaches, which holds whatever the code does.
# With it, a proof named brings along every proof that compiles one of
# its harness files, as an assertion of such a file counts as reached
# when one of them reaches it.
#
#   testing/proofs/cbmc/run.sh [-v] [-r] [-c <rev-range>] [<proof>...]

set -eu

verbose=
range=
reach=
while getopts vrc: opt; do
	case $opt in
	v) verbose=--trace ;;
	r) reach=1 ;;
	c) range=$OPTARG ;;
	*) exit 2 ;;
	esac
done
shift $((OPTIND - 1))

cd "$(dirname "$0")"
root=$(cd ../../.. && pwd)
command -v cbmc >/dev/null 2>&1 || {
	printf 'proofs: cbmc not found; install cbmc\n' >&2
	exit 2
}

# The build's include paths, so that a harness reads the headers the code
# is built with: the libbpf and UAPI headers of vendor/libbpf, not the
# host's.
includes='-I ../../.. -I ../../../include -I ../../../util
	-I ../../../vendor/libbpf -I ../../../vendor/libbpf/include/uapi'

# --unsigned-char as the build's -funsigned-char.
checks='--unsigned-char --bounds-check --pointer-check
	--pointer-primitive-check --div-by-zero-check --signed-overflow-check
	--undefined-shift-check --pointer-overflow-check --conversion-check
	--unwinding-assertions'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "$range" ]; then
	git diff --name-only "$range" >"$work/changed"
	if grep -qxE 'testing/proofs/cbmc/(run\.sh|proofs\.list)' "$work/changed"; then
		range=
	fi
fi

# The files a harness reads, built with the -D options and the first
# length of its line, as the compiler lists them.
reads() {
	name=$1
	shift
	flags=
	for o in "$@"; do
		case $o in
		-D*) flags="$flags $o" ;;
		LEN=*)
			o=${o#LEN=}
			flags="$flags -DLEN=${o%%[-,]*}"
			;;
		esac
	done
	# shellcheck disable=SC2086
	"${CC:-cc}" -MM $includes -D_GNU_SOURCE $flags "$name.c" \
		>"$work/deps" 2>/dev/null || return 1
	sed 's/\\$//' "$work/deps" | tr -s ' ' '\n' | grep -v ':$' | grep . |
		xargs realpath --relative-to="$root"
}

# Whether a harness reads a changed file. One the compiler cannot list
# counts as changed.
touched() {
	reads "$@" >"$work/reads" || return 0
	grep -qxF -f "$work/changed" "$work/reads"
}

wanted() {
	name=$1
	shift 2
	[ $# -eq 0 ] && return 0
	for p in "$@"; do
		[ "$p" = "$name" ] && return 0
	done
	return 1
}

# One CBMC run; a function CBMC has no body for returns anything, which
# proves nothing about the code that calls it. A built-in library model
# that does not parse, as a C library's macro can make one, leaves its
# function without a body too, and the run goes on to a formula that can
# outgrow any memory limit: the run stops as soon as CBMC reports it.
prove() {
	log=$1
	shift
	# shellcheck disable=SC2086
	cbmc --function harness $includes -D_GNU_SOURCE $checks "$@" \
		$verbose >"$log" 2>&1 &
	pid=$!
	while kill -0 "$pid" 2>/dev/null; do
		if model_broken "$log"; then
			kill "$pid" 2>/dev/null
			wait "$pid"
			return 1
		fi
		sleep 0.2
	done
	wait "$pid" && ! model_broken "$log" &&
		! grep -q 'no body for function' "$log"
}

model_broken() {
	grep '^file <builtin-library-[^>]*> line [0-9]*: ' "$1" |
		grep -qv 'warning'
}

# One CBMC run that lists each assertion of the harness files with
# whether some input reaches it. The checks CBMC adds are left out: they
# would be listed too, for every line of the code.
reached() {
	log=$1
	shift
	# shellcheck disable=SC2086
	cbmc --function harness $includes -D_GNU_SOURCE --unsigned-char "$@" \
		--cover assertion >"$log" 2>&1 || return 1
	awk -v OFS="$tab" '$2 == "file" && $4 == "line" && $6 == "function" &&
		$3 !~ /[\/<]/ && $3 != "proof.h" && /: (SATISFIED|FAILED)$/ {
		text = $8
		for (i = 9; i < NF; i++)
			text = text " " $i
		sub(/:$/, "", text)
		print $3, $7, text, $NF, $5
	}' "$log" >>"$work/goals"
}

# What the runs of -r found, read from the lines reached() kept: the file,
# the function, the assertion's text, the verdict and the line. An
# assertion several proofs compile is reached when one of them reaches
# it. One whose condition is false says that nothing gets there, and
# unreached.list names the others no input can reach, each with why; an
# entry of it that is reached after all, or that names no assertion of
# the files read, fails the run as well.
report_reached() {
	LC_ALL=C sort -u "$work/goals" >"$work/all"
	grep "${tab}SATISFIED$tab" "$work/all" | cut -f1-3 |
		LC_ALL=C sort -u >"$work/hit" || true
	cut -f1-3 "$work/all" | LC_ALL=C sort -u >"$work/stated"
	grep -v '^[[:space:]]*\(#\|$\)' unreached.list | cut -f1-3 |
		LC_ALL=C sort -u >"$work/listed"
	cut -f1 "$work/all" | LC_ALL=C sort -u >"$work/files"
	never=0
	bad=0
	while IFS=$tab read -r file fn text verdict line; do
		[ "$verdict" = FAILED ] || continue
		key=$file$tab$fn$tab$text
		grep -qxF "$key" "$work/hit" && continue
		# A check CBMC adds for a library call on a harness line.
		sed -n "${line}p" "$file" | grep -q '__CPROVER_assert' || continue
		if sed -n "$line,$((line + 1))p" "$file" | tr -d ' \t\n' |
		   grep -q '__CPROVER_assert(\(false\|0\),' ||
		   grep -qxF "$key" "$work/listed"; then
			never=$((never + 1))
			continue
		fi
		bad=$((bad + 1))
		printf 'UNREACHED %s:%s %s: %s\n' "$file" "$line" "$fn" "$text"
	done <"$work/all"
	while IFS=$tab read -r file fn text; do
		grep -qxF "$file" "$work/files" || continue
		key=$file$tab$fn$tab$text
		if grep -qxF "$key" "$work/hit"; then
			printf 'REACHED   %s %s: %s, which unreached.list names\n' \
				"$file" "$fn" "$text"
		elif ! grep -qxF "$key" "$work/stated"; then
			printf 'MISSING   %s %s: %s, which unreached.list names\n' \
				"$file" "$fn" "$text"
		else
			continue
		fi
		bad=$((bad + 1))
	done <"$work/listed"
	reached_n=$(wc -l <"$work/hit")
	if [ "$bad" -gt 0 ]; then
		printf 'proofs: %d assertions differ from unreached.list\n' \
			"$bad" >&2
		return 1
	fi
	printf 'proofs: %d assertions reached, %d unreachable as stated\n' \
		"$reached_n" "$never"
}

tab=$(printf '\t')
failed=0
ran=0
grep -v '^[[:space:]]*\(#\|$\)' proofs.list >"$work/list"

# With -r, the harness files of the proofs named: every proof that
# compiles one of them runs too.
family=
if [ -n "$reach" ] && [ $# -gt 0 ]; then
	family=1
	while read -r name opts; do
		wanted "$name" -- "$@" || continue
		# shellcheck disable=SC2086
		reads "$name" $opts | grep '^testing/proofs/cbmc/' |
			grep -vxF testing/proofs/cbmc/proof.h >>"$work/changed" || true
	done <"$work/list"
fi

while read -r name opts; do
	if [ -n "$family" ]; then
		# shellcheck disable=SC2086
		touched "$name" $opts || continue
	else
		wanted "$name" -- "$@" || continue
		# shellcheck disable=SC2086
		[ -z "$range" ] || touched "$name" $opts || continue
	fi
	ran=$((ran + 1))
	lens=-
	rest=
	for o in $opts; do
		case $o in
		LEN=*) lens=${o#LEN=} ;;
		*) rest="$rest $o" ;;
		esac
	done
	[ "$lens" = - ] ||
		lens=$(printf '%s\n' "$lens" | tr ',' '\n' |
			while IFS=- read -r from to; do
				seq "$from" "${to:-$from}"
			done)
	start=$(date +%s)
	checked=0
	bad=
	for len in $lens; do
		log=$work/$name.$len.log
		define=
		[ "$len" = - ] || define="-DLEN=$len"
		# shellcheck disable=SC2086
		if [ -n "$reach" ]; then
			reached "$log" $define $rest "$name.c" && continue
		elif prove "$log" $define $rest "$name.c"; then
			n=$(grep -o 'of [0-9]* failed' "$log" | tail -1 | tr -dc '0-9')
			checked=$((checked + ${n:-0}))
			continue
		fi
		bad=${define:-all}
		break
	done
	if [ -z "$bad" ] && [ -n "$reach" ]; then
		printf 'ran     %-28s %ss\n' "$name" "$(($(date +%s) - start))"
		continue
	fi
	if [ -z "$bad" ]; then
		printf 'ok      %-28s %6d checks, %ss\n' "$name" "$checked" \
			"$(($(date +%s) - start))"
		continue
	fi
	failed=$((failed + 1))
	printf 'FAILED  %s (%s)\n' "$name" "$bad"
	if [ -n "$verbose" ]; then
		cat "$log"
	else
		grep -E 'FAILURE|ERROR|error|no body for function|out of memory' \
			"$log" | head -20 | sed 's/^/        /'
	fi
done <"$work/list"

[ "$ran" -gt 0 ] || {
	[ -z "$range" ] || {
		printf 'proofs: none reads a file changed in %s\n' "$range"
		exit 0
	}
	printf 'proofs: no proof named %s\n' "$*" >&2
	exit 2
}
if [ "$failed" -gt 0 ]; then
	printf 'proofs: %d of %d failed\n' "$failed" "$ran" >&2
	exit 1
fi
if [ -n "$reach" ]; then
	report_reached
	exit
fi
printf 'proofs: %d hold\n' "$ran"
