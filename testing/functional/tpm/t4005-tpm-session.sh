#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh

[ -x helper/tpmsim-cmd ] || test_skip_all "tpmsim-cmd not built (libtpms required)"
WORK=$(mktemp -d) || exit 1
cleanup() {
	for mode in unsalted-control nv-extend nv-replay nv-stale-read \
		    nv-stale-info nv-stale-certify nv-stale-extend \
		    nv-stale-sign nv-unkept-sign nv-stale-nvpcr pcr-extend \
		    nv-read pcr-read clock policy-digest identity evidence \
		    keys challenge lockout; do
		rm -f "$WORK/$mode/permanent" "$WORK/$mode/volatile" "$WORK/$mode/NVChip"
		rmdir "$WORK/$mode"
	done
	rm -f "$WORK/eventlog" "$WORK/keys.log" "$WORK/challenge.log" \
		"$WORK/challenge.err" "$WORK/lockout.log"
	rmdir "$WORK"
}
trap cleanup EXIT

for mode in unsalted-control nv-extend nv-replay nv-stale-read \
	    nv-stale-info nv-stale-certify nv-stale-extend nv-stale-sign \
	    nv-unkept-sign nv-stale-nvpcr pcr-extend nv-read pcr-read clock \
	    policy-digest identity; do
	export SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $WORK/$mode"
	test_expect_success "TPM session: $mode" '
		./helper/test-tpm-session "$mode"
	'
done

test_expect_success 'attest fails on an eventlog it cannot read to the end' '
	SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $WORK/evidence" \
	SHIRUDO_EVENTLOG_PATH="$WORK/eventlog" \
	SHIRUDO_EVENTLOG_PENDING_PATH="$WORK/eventlog.pending" \
		./helper/test-tpm-session evidence
'

test_expect_success 'the attestation key is on P-384 and signs with SHA-384, and attest verify takes its evidence' '
	SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $WORK/keys" \
	SHIRUDO_EVENTLOG_PATH="$WORK/keys.log" \
	SHIRUDO_EVENTLOG_PENDING_PATH="$WORK/keys.log.pending" \
		./helper/test-tpm-session keys
'

test_expect_success 'attest answers a challenge for its endorsement key, and none made for another' '
	SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $WORK/challenge" \
	SHIRUDO_EVENTLOG_PATH="$WORK/challenge.log" \
	SHIRUDO_EVENTLOG_PENDING_PATH="$WORK/challenge.log.pending" \
		./helper/test-tpm-session challenge 2>"$WORK/challenge.err" &&
	grep -q "the challenge was made for another endorsement key" "$WORK/challenge.err"
'

test_expect_success 'the NV writer extends the register and attest answers a challenge while the TPM is in dictionary-attack lockout' '
	SHIRUDO_TPM_TCTI="cmd:exec $(pwd)/helper/tpmsim-cmd $WORK/lockout" \
	SHIRUDO_EVENTLOG_PATH="$WORK/lockout.log" \
	SHIRUDO_EVENTLOG_PENDING_PATH="$WORK/lockout.log.pending" \
		./helper/test-tpm-session lockout
'

test_done
