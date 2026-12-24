#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Cuts testing/proofs/cbmc/proofs.list, in this checkout, down to shard <k>
# of <n>, for .github/scripts/proofs.sh to run as its shard 1 of 1. Upstream
# deals the proofs out in the list's order, and its slowest shard takes twice
# the average. Here the longest proof left goes to the shard with the least
# to do, by the times in proofs.times.
#
# The proofs ci-skip.list names stay in every shard: proofs.sh wants them in
# proofs.list, and leaves them out itself.
#
#   .github/spin/proofs-shard.sh <k> <n>
set -eu

k=${1:?usage: proofs-shard.sh <k> <n>}
n=${2:?usage: proofs-shard.sh <k> <n>}
cd "$(git rev-parse --show-toplevel)"
list=testing/proofs/cbmc/proofs.list
skip=testing/proofs/cbmc/ci-skip.list
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

grep -v '^[[:space:]]*\(#\|$\)' "$list" >"$work/list"
awk '
	/^[[:space:]]*(#|$)/ { next }
	FILENAME == ARGV[1] { time[$2] = $1; next }
	FILENAME == ARGV[2] { skip[$1] = 1; next }
	!($1 in skip) { print ($1 in time) ? time[$1] : 600, $1 }
' .github/spin/proofs.times "$skip" "$work/list" |
	sort -k1,1nr -k2,2 |
	awk -v k="$k" -v n="$n" '
		{
			least = 1
			for (i = 2; i <= n; i++)
				if (load[i] + 0 < load[least] + 0)
					least = i
			load[least] += $1
			if (least == k)
				print $2
		}
		END { printf "shard %d of %d: about %d minutes\n", k, n, load[k] / 60 >"/dev/stderr" }
	' >"$work/names"
awk '
	/^[[:space:]]*(#|$)/ { next }
	FILENAME != ARGV[3] { keep[$1] = 1; next }
	$1 in keep
' "$work/names" "$skip" "$work/list" >"$list"
