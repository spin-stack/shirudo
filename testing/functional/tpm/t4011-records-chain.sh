#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The chain of sealed records against a simulated TPM: what an exporter
# leaves in the index, what a receiver makes of the envelopes that reach
# it, and what attest says of the index.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

[ -x helper/tpmsim-cmd ] || test_skip_all "tpmsim-cmd not built (libtpms required)"
[ -x helper/test-records ] || test_skip_all "test-records not built"
[ -x ../shirudo ] || test_skip_all "shirudo not built"
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT

R=$(pwd)/helper/test-records
CHECK="python3 $(pwd)/helper/records_check.py"
SEED=$(printf '%064d' 7)
KEY=$WORK/key

"$R" key "$SEED" "$KEY" || exit 1

# A machine: its TPM, its state and the envelopes that left it.
machine() {
	M=$WORK/$1
	mkdir -p "$M/tpm" "$M/state" "$M/out"
	export SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $M/tpm"
}

run() {
	local mode="$1"
	shift
	"$R" "$mode" "$M/state" "$KEY" "$M/out" "$@"
}

verdict() {
	$CHECK "$("$R" value)" "$@" | tr '\n' ' ' | sed 's/ $//'
}

# expect <verdict> <envelope>...
expect() {
	local want="$1" got
	shift
	got=$(verdict "$@")
	[ "$got" = "$want" ] || {
		echo "got: $got, want: $want" >&2
		return 1
	}
}

test_expect_success 'a TPM without an export has no records index' '
	machine none &&
	[ "$("$R" value)" = undefined ]
'

machine honest
test_expect_success 'the envelopes of an exporter fold to the index' '
	run export exec-1 net-1 &&
	run export exec-2 &&
	expect "holds 3" "$M"/out/*.env &&
	[ "$("$R" open "$SEED" "$M/out/00000002.env")" = "2 net-1" ]
'

test_expect_success 'no records are in an envelope in the clear' '
	! grep -aq "exec-1" "$M"/out/*.env
'

test_expect_success 'an envelope opens under its own key alone' '
	! "$R" open "$(printf "%064d" 8)" "$M/out/00000001.env"
'

test_expect_success 'the newest envelope sent after the evidence is not a cut' '
	value=$("$R" value) &&
	run export exec-3 &&
	[ "$($CHECK "$value" "$M"/out/*.env)" = "holds 3" ] &&
	expect "holds 4" "$M"/out/*.env
'

test_expect_success 'a dropped envelope is a cut, the newest one included' '
	expect "cut 2" "$M/out/00000001.env" "$M/out/00000003.env" \
		"$M/out/00000004.env" &&
	expect "cut 4" "$M/out/00000001.env" "$M/out/00000002.env" \
		"$M/out/00000003.env"
'

test_expect_success 'a repeated or a reordered envelope is a cut' '
	expect "cut 5" "$M"/out/*.env "$M/out/00000002.env" &&
	expect "cut 2" "$M/out/00000001.env" "$M/out/00000003.env" \
		"$M/out/00000002.env" "$M/out/00000004.env"
'

test_expect_success 'an altered or a forged envelope is a cut' '
	mkdir "$M/bad" &&
	cp "$M"/out/*.env "$M/bad" &&
	python3 - "$M/bad/00000004.env" <<-\EOF &&
	import sys
	data = bytearray(open(sys.argv[1], "rb").read())
	data[-1] ^= 1
	open(sys.argv[1], "wb").write(data)
	EOF
	expect "cut 5" "$M"/bad/*.env &&
	! "$R" open "$SEED" "$M/bad/00000004.env"
'

test_expect_success 'an envelope of another machine is a cut' '
	(machine other && run export exec-1 net-1) &&
	expect "cut 2" "$M/out/00000001.env" "$WORK/other/out/00000002.env" \
		"$M/out/00000003.env" "$M/out/00000004.env"
'

machine stopped
test_expect_success 'a run stopped after its drain names its interval' '
	run export exec-1 &&
	run drained exec-2 &&
	expect "lost 2 holds 1" "$M"/out/*.env &&
	run export exec-3 &&
	expect "lost 2 holds 3" "$M"/out/*.env
'

test_expect_success 'a run stopped before its seal names its interval' '
	run unsealed exec-4 &&
	expect "lost 2 lost 4 holds 4" "$M"/out/*.env &&
	run export exec-5 &&
	expect "lost 2 lost 4 holds 5" "$M"/out/*.env
'

test_expect_success 'an interval that never reached the TPM keeps its number' '
	cp -r "$M/tpm" "$M/before" &&
	run drained exec-6 &&
	rm -r "$M/tpm" &&
	mv "$M/before" "$M/tpm" &&
	run export exec-6 &&
	expect "lost 2 lost 4 holds 6" "$M"/out/*.env
'

machine reset
test_expect_success 'a TPM reset clears the index and the numbers go on' '
	run export exec-1 exec-2 &&
	rm "$M/tpm/volatile" &&
	run export exec-3 &&
	expect "reset 3 holds 3" "$M"/out/*.env
'

test_expect_success 'what is dropped before a TPM reset is a gap after it' '
	expect "cut 2" "$M/out/00000001.env" "$M/out/00000003.env"
'

machine restored
test_expect_success 'a restored checkpoint opens an interval where one was' '
	run export exec-1 exec-2 &&
	mkdir "$M/checkpoint" "$M/later" &&
	cp -r "$M/tpm" "$M/state" "$M/checkpoint" &&
	run export exec-3 exec-4 &&
	mv "$M/out/00000003.env" "$M/out/00000004.env" "$M/later" &&
	rm -r "$M/tpm" "$M/state" &&
	cp -r "$M/checkpoint/tpm" "$M/checkpoint/state" "$M" &&
	run export exec-5 &&
	expect "forks 3 holds 3" "$M/out/00000001.env" "$M/out/00000002.env" \
		"$M"/later/*.env "$M/out/00000003.env"
'

test_expect_success 'what is withheld before a restore shows in nothing' '
	expect "holds 3" "$M"/out/*.env
'

test_expect_success 'the disk or the TPM restored without the other is a cut' '
	for only in tpm state; do
		(machine "restored-$only" &&
		 run export exec-1 exec-2 &&
		 cp -r "$M/$only" "$M/checkpoint" &&
		 run export exec-3 exec-4 &&
		 mkdir "$M/later" &&
		 mv "$M/out/00000003.env" "$M/out/00000004.env" "$M/later" &&
		 rm -r "$M/$only" &&
		 mv "$M/checkpoint" "$M/$only" &&
		 run export exec-5 &&
		 expect "cut 5" "$M/out/00000001.env" "$M/out/00000002.env" \
			"$M"/later/*.env "$M"/out/0000000[345].env) ||
			return 1
	done
'

test_expect_success 'a clone on a new TPM starts at interval 1' '
	source=$M &&
	(machine clone &&
	 rmdir "$M/state" &&
	 cp -r "$source/state" "$M/state" &&
	 run export exec-1 &&
	 expect "holds 1" "$M"/out/*.env)
'

test_expect_success 'a state that does not parse starts the numbers again' '
	machine corrupt &&
	run export exec-1 exec-2 &&
	echo damaged >"$M/state/state" &&
	mv "$M/out" "$M/first" && mkdir "$M/out" &&
	run export exec-3 &&
	expect "cut 3" "$M"/first/*.env "$M"/out/*.env
'

# verified <evidence>: what attest verify makes of it, in $M/report. It
# fails as a whole, since the simulator has no init record to replay.
verified() {
	! ../shirudo attest verify --evidence="$M/$1" \
		--nonce="$(printf "06%.0s" 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)" \
		>"$M/report" 2>&1 &&
		grep -q "OK    quote: carries the nonce" "$M/report"
}

machine attested
test_expect_success 'attest certifies the records index from its first extension on' '
	SHIRUDO_EVENTLOG_PATH="$M/none.log" \
	SHIRUDO_EVENTLOG_PENDING_PATH="$M/none.log.pending" \
		./helper/test-tpm-session keys "$M" &&
	! grep -q records_index "$M/defined.json" &&
	verified defined.json &&
	! grep -q "records index" "$M/report" &&
	verified written.json &&
	[ "$(grep -c "OK    records index: " "$M/report")" -eq 5 ] &&
	! grep -q "FAIL  records index" "$M/report" &&
	grep -q "records index: the envelopes received must fold to $("$R" value)$" \
		"$M/report"
'

# The register's closing certification is over the same nonce by the same
# key: only the name in it tells it from one of the records index.
test_expect_success 'attest verify refuses what is not a certification of the records index' '
	python3 - "$M" <<-\EOF &&
	import json, sys
	work = sys.argv[1]
	doc = json.load(open(work + "/written.json"))
	register, index = doc["register"], doc["records_index"]
	flip = lambda text, at: text[:at] + "%x" % (int(text[at], 16) ^ 1) + text[at + 1:]
	cases = {
	    "value": dict(index, value=flip(index["value"], 0)),
	    "signature": dict(index, signature=flip(index["signature"], 40)),
	    "register": dict(index, value=register["value"],
	                     attest=register["after_attest"],
	                     signature=register["after_signature"]),
	    "opening": dict(index, value=register["value"],
	                    attest=register["attest"],
	                    signature=register["signature"]),
	}
	for name, changed in cases.items():
	    json.dump(dict(doc, records_index=changed),
	              open("%s/%s.json" % (work, name), "w"), separators=(",", ":"))
	EOF
	verified value.json &&
	grep -q "FAIL  records index: certified name and contents" "$M/report" &&
	verified signature.json &&
	grep -q "FAIL  records index: ECDSA signature" "$M/report" &&
	verified register.json &&
	grep -q "OK    records index: ECDSA signature" "$M/report" &&
	grep -q "OK    records index: carries the nonce" "$M/report" &&
	grep -q "FAIL  records index: certified name and contents" "$M/report" &&
	verified opening.json &&
	grep -q "FAIL  records index: carries the nonce" "$M/report"
'

test_done
