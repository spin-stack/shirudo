#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4102 -- measured operations and attestation through the installed
# binary, real kernel-held writer and the VM's TPM device.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

tpm_chain() {
	"$SHIRUDO_BIN" status --json 2>/dev/null | python3 -c '
import sys, json
d = json.load(sys.stdin)
t = d.get("tpm") or {}
print(t.get(sys.argv[1], "") if t.get(sys.argv[1], None) is not None else "")
' "$1"
}

[ -n "$(tpm_chain chain)" ] ||
	test_skip_all "no bound register (init not run / no usable TPM)"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-lifecycle
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
CERT="$FIXTURES/cert.der"
PREDICT=./helper/test-register-cli
NONCE=0102030405060708090a0b0c0d0e0f10
W=$(mktemp -d) || exit 1

cleanup() {
	result=$?
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" || result=1
	fi
	rm -f "$W"/* || result=1
	rmdir "$W" || result=1
	exit "$result"
}
trap cleanup EXIT HUP INT TERM

evidence_field() {
	python3 - "$W/evidence.json" "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
keys = sys.argv[2].split(".")
if keys[0] == "init":
    d = next(r for r in d["eventlog"] if r.get("type") == "init")
    keys = keys[1:]
for key in keys:
    d = d[key]
print(d)
PY
}

PAYLOAD=$("$SHIRUDO_BIN" upatch info "$LOAD" --json | report_field payload_sha256) || exit 1

check_status_eventlog() {
	"$SHIRUDO_BIN" status --json >"$W/default.json" &&
	"$SHIRUDO_BIN" status --json --include-eventlog >"$W/events.json" &&
	python3 functional/tpm/t4102-tpm-chain.py /var/lib/shirudo/eventlog \
		"$W/default.json" "$W/events.json" "$@"
}

test_expect_success 'eventlog replay reproduces the live register value' '
	[ "$(tpm_chain chain_matches_eventlog)" = "True" ]
'

test_expect_success 'status counts the saved eventlog and lists its records on request' '
	check_status_eventlog
'

test_expect_success 'initialization reuses the kernel writer and register without another event' '
	before=$(tpm_chain chain) &&
	lines=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" init &&
	[ "$(tpm_chain chain)" = "$before" ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$lines" ]
'

test_expect_success 'a real signed load extends the register by exactly its measured event' '
	before=$(tpm_chain chain) &&
	expected=$(python3 -c "import hashlib; event=hashlib.sha256(b\"shirudo-upatch\0\" + bytes.fromhex(\"$PAYLOAD\") + b\"$NAME\").digest(); print(hashlib.sha256(bytes.fromhex(\"$before\") + event).hexdigest())") &&
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ -e "$PIN" ] &&
	[ "$(tpm_chain chain)" = "$expected" ] &&
	[ "$(tpm_chain chain_matches_eventlog)" = "True" ] &&
	check_status_eventlog upatch_load "$NAME" "$PAYLOAD"
'

test_expect_success 'a real signed unload extends the register and remains replayable' '
	before=$(tpm_chain chain) &&
	expected=$(python3 -c "import hashlib; event=hashlib.sha256(b\"shirudo-unload\0\" + bytes.fromhex(\"$PAYLOAD\") + b\"$NAME\").digest(); print(hashlib.sha256(bytes.fromhex(\"$before\") + event).hexdigest())") &&
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" &&
	[ ! -e "$PIN" ] &&
	[ "$(tpm_chain chain)" = "$expected" ] &&
	[ "$(tpm_chain chain_matches_eventlog)" = "True" ] &&
	check_status_eventlog upatch_unload "$NAME" "$PAYLOAD"
'

test_expect_success 'the installed binary emits evidence that verifies against the live register' '
	"$SHIRUDO_BIN" attest --nonce="$NONCE" --output="$W/evidence.json" &&
	AK=$(evidence_field ak.name) &&
	EK=$(evidence_field ek.name) &&
	CHAIN=$(tpm_chain chain) &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence.json" --nonce="$NONCE" \
		--ak-name="$AK" --ek-name="$EK" --expect-chain="$CHAIN" \
		--strict-anchor >"$W/report" &&
	grep -qx "Verdict: *OK" "$W/report" &&
	grep -q "^  OK    register: public area is bound to PCRs 9 and 11" "$W/report"
'

test_expect_success '--output=- writes the evidence to standard output' '
	(cd "$W" && "$SHIRUDO_BIN" attest --nonce="$NONCE" -o - >stdout.json) &&
	[ ! -e "$W/-" ] &&
	python3 -c "import json, sys; d = json.load(open(sys.argv[1])); assert d[\"kind\"] == \"shirudo-attestation\", d" \
		"$W/stdout.json"
'

AK=$(evidence_field ak.name) || exit 1
EK=$(evidence_field ek.name) || exit 1
CHAIN=$(tpm_chain chain) || exit 1
WRITER=$(evidence_field init.nv_writer_public) || exit 1
PCR_BEFORE=$(evidence_field init.pcr_before) || exit 1
PHASE_BEFORE=$(evidence_field init.phase_before) || exit 1
NV_NAME=$(evidence_field init.nv_name) || exit 1

test_expect_success 'prediction reconstructs the certified name from the real writer and binding' '
	[ "${#WRITER}" = 128 ] &&
	"$PREDICT" attest predict --json --cert="$CERT" --writer-public="$WRITER" \
		--bind-pcr=9="$PCR_BEFORE" --bind-pcr=11="$PHASE_BEFORE" >"$W/predict" &&
	[ "$(report_field nv_name <"$W/predict")" = "$NV_NAME" ] &&
	[ "$(report_field pcr_after_anchor <"$W/predict")" = \
		"$(tr A-F a-f </sys/class/tpm/tpm0/pcr-sha256/9)" ]
'

test_expect_success 'prediction requires the public key and rejects invalid encodings' '
	! "$PREDICT" attest predict --cert="$CERT" \
		--bind-pcr=9="$PCR_BEFORE" --bind-pcr=11="$PHASE_BEFORE" &&
	! "$PREDICT" attest predict --cert="$CERT" --writer-public=00 \
		--bind-pcr=9="$PCR_BEFORE" --bind-pcr=11="$PHASE_BEFORE" &&
	area=$(./helper/test-tpm-wire writer-public "$WRITER") &&
	! "$PREDICT" attest predict --cert="$CERT" --writer-public="$area" \
		--bind-pcr=9="$PCR_BEFORE" --bind-pcr=11="$PHASE_BEFORE"
'

test_expect_success 'a fabricated positive event cannot establish an expected register state' '
	python3 - "$W/evidence.json" "$W/forged.json" "$PAYLOAD" >"$W/forged-chain" <<"PY"
import hashlib, json, sys
d = json.load(open(sys.argv[1]))
event = hashlib.sha256(b"shirudo-upatch\0" + bytes.fromhex(sys.argv[3]) + b"absent-fix").digest()
d["eventlog"].append({"type": "upatch_load", "digest": event.hex(),
                     "upatch": {"name": "absent-fix", "payload_sha256": sys.argv[3]}})
print(hashlib.sha256(bytes.fromhex(d["register"]["value"]) + event).hexdigest())
json.dump(d, open(sys.argv[2], "w"))
PY
	! "$SHIRUDO_BIN" attest verify --evidence="$W/forged.json" --nonce="$NONCE" \
		--ak-name="$AK" --expect-chain="$(cat "$W/forged-chain")" \
		>"$W/forged-report" &&
	grep -q "^  FAIL  eventlog:" "$W/forged-report" &&
	grep -q "^  FAIL  state:" "$W/forged-report"
'

test_expect_success 'the certified name binds the writer public key and its exact encoding' '
	python3 - "$W/evidence.json" "$W" <<"PY"
import copy, json, struct, sys
d = json.load(open(sys.argv[1]))
record = next(r for r in d["eventlog"] if r.get("type") == "init")
key = bytes.fromhex(record["nv_writer_public"])
header = struct.pack(">HHIHHHHHHH", 0x23, 11, 0x40472, 0, 0x10, 0x18, 11, 3, 0x10, 32)
changed = bytearray(key)
changed[25] ^= 1
cases = [("swapped", bytes(changed)), ("header", header + key), ("short", key[:-1]),
         ("parity", key[:-1] + bytes([key[-1] ^ 1])), ("zero", bytes(64)), ("missing", None)]
for name, public in cases:
    doc = copy.deepcopy(d)
    init = next(r for r in doc["eventlog"] if r.get("type") == "init")
    if public is None:
        del init["nv_writer_public"]
    else:
        init["nv_writer_public"] = public.hex()
    json.dump(doc, open(f"{sys.argv[2]}/writer-{name}.json", "w"))
PY
	failed=0 &&
	for kind in swapped header short parity zero missing; do
		rc=0
		"$SHIRUDO_BIN" attest verify --evidence="$W/writer-$kind.json" \
			--nonce="$NONCE" --ak-name="$AK" --allow-runtime-events \
			>"$W/writer-$kind.report" || rc=$?
		case "$kind" in
		header|short|missing)
			[ "$rc" = 2 ] || failed=1
			;;
		*)
			[ "$rc" = 1 ] &&
			grep -q "^  FAIL  register: public area" "$W/writer-$kind.report" || failed=1
			;;
		esac
	done &&
	[ "$failed" = 0 ]
'

test_expect_success 'a challenge requires the correct pinned endorsement and attestation keys' '
	! "$SHIRUDO_BIN" attest challenge --evidence="$W/evidence.json" \
		--output="$W/challenge-none.json" >"$W/challenge-none.out" &&
	grep -q "^  FAIL  no endorsement certificate: pin the key" "$W/challenge-none.out" &&
	[ ! -e "$W/challenge-none.json" ] &&
	! "$SHIRUDO_BIN" attest challenge --evidence="$W/evidence.json" \
		--ek-name=000c$(printf "%096d" 0) --output="$W/challenge-wrong.json" \
		>"$W/challenge-wrong.out" &&
	grep -q "^  FAIL  endorsement key: the pinned key" "$W/challenge-wrong.out" &&
	! "$SHIRUDO_BIN" attest challenge --evidence="$W/evidence.json" \
		--ak-name=000b$(printf "%064d" 0) --trust-presented-ek \
		--output="$W/challenge-wrong.json" >"$W/challenge-wrong-ak.out" &&
	grep -q "^  FAIL  attestation key: the pinned key" "$W/challenge-wrong-ak.out"
'

test_expect_success 'the production target activates an ECC endorsement-key challenge' '
	"$SHIRUDO_BIN" attest challenge --evidence="$W/evidence.json" \
		--ak-name="$AK" --ek-name="$EK" --output="$W/challenge.json" >"$W/challenge.out" &&
	credential=$(sed -n "s/^Credential: *//p" "$W/challenge.out") &&
	[ "${#credential}" = 64 ] &&
	"$SHIRUDO_BIN" attest --nonce=1112 --challenge="$W/challenge.json" \
		--output="$W/evidence-credential.json" &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence-credential.json" --nonce=1112 \
		--ak-name="$AK" --ek-name="$EK" --allow-runtime-events \
		--expect-credential="$credential" >"$W/credential.report" &&
	grep -qx "Verdict: *OK" "$W/credential.report"
'

test_expect_success 'wrong credentials, corrupted blobs and foreign challenges are rejected' '
	! "$SHIRUDO_BIN" attest verify --evidence="$W/evidence-credential.json" --nonce=1112 \
		--ak-name="$AK" --allow-runtime-events --expect-credential=$(printf "%064d" 0) \
		>"$W/wrong-credential.report" &&
	grep -q "^  FAIL  attestation key: activated the credential" "$W/wrong-credential.report" &&
	python3 - "$W/challenge.json" "$W" <<"PY"
import copy, json, sys
d = json.load(open(sys.argv[1]))
corrupt = copy.deepcopy(d)
blob = bytearray.fromhex(corrupt["credential_blob"])
blob[-1] ^= 1
corrupt["credential_blob"] = blob.hex()
json.dump(corrupt, open(sys.argv[2] + "/challenge-corrupt.json", "w"))
foreign = copy.deepcopy(d)
foreign["ak_name"] = "000b" + "00" * 32
json.dump(foreign, open(sys.argv[2] + "/challenge-foreign.json", "w"))
other = copy.deepcopy(d)
name = bytearray.fromhex(other["ek"]["name"])
name[-1] ^= 1
other["ek"]["name"] = name.hex()
json.dump(other, open(sys.argv[2] + "/challenge-other-ek.json", "w"))
PY
	! "$SHIRUDO_BIN" attest --nonce=1112 --challenge="$W/challenge-corrupt.json" \
		--output="$W/corrupt-evidence.json" &&
	! "$SHIRUDO_BIN" attest --nonce=1112 --challenge="$W/challenge-foreign.json" \
		--output="$W/foreign-evidence.json" &&
	! "$SHIRUDO_BIN" attest --nonce=1112 --challenge="$W/challenge-other-ek.json" \
		--output="$W/other-ek-evidence.json" 2>"$W/other-ek.err" &&
	grep -q "the challenge was made for another endorsement key" "$W/other-ek.err"
'

# On a target every shirudo command takes the config operation lock, and
# attest reads its standard input before it does: otherwise a stage would
# hold the lock waiting for its input while the stage writing it waits for
# the lock.
test_expect_success 'a challenge goes through a pipe into attest, its evidence into attest verify' '
	"$SHIRUDO_BIN" attest challenge --evidence=- --ak-name="$AK" --ek-name="$EK" \
		--output=- <"$W/evidence.json" 2>"$W/pipe.report" |
	"$SHIRUDO_BIN" attest --nonce=1113 --challenge=- |
	tee "$W/evidence-pipe.json" |
	"$SHIRUDO_BIN" attest verify --evidence=- --nonce=1113 --ak-name="$AK" \
		--ek-name="$EK" --allow-runtime-events >"$W/pipe-verify.report" &&
	grep -qx "Verdict: *OK" "$W/pipe-verify.report" &&
	grep -qx "Challenge: *-" "$W/pipe.report" &&
	credential=$(sed -n "s/^Credential: *//p" "$W/pipe.report") &&
	[ "${#credential}" = 64 ] &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence-pipe.json" \
		--nonce=1113 --ak-name="$AK" --ek-name="$EK" \
		--allow-runtime-events --expect-credential="$credential" \
		>"$W/pipe-credential.report" &&
	grep -qx "Verdict: *OK" "$W/pipe-credential.report"
'

test_expect_success 'attest challenge --output=- writes the challenge alone to stdout' '
	"$SHIRUDO_BIN" attest challenge --evidence="$W/evidence.json" \
		--ak-name="$AK" --ek-name="$EK" --output=- \
		>"$W/stdout-challenge.json" 2>"$W/stdout-challenge.report" &&
	python3 -c "import json, sys; assert json.load(open(sys.argv[1]))[\"ak_name\"] == sys.argv[2]" \
		"$W/stdout-challenge.json" "$AK" &&
	grep -q "^Credential: " "$W/stdout-challenge.report" &&
	! grep -q "^Credential: " "$W/stdout-challenge.json"
'

test_expect_success 'standard input that is no challenge, or too long a one, is refused' '
	! printf "not a challenge" |
		"$SHIRUDO_BIN" attest --nonce=1114 --challenge=- \
		--output="$W/no-challenge.json" 2>"$W/no-challenge.err" &&
	grep -q "attest: standard input is not a shirudo credential challenge" \
		"$W/no-challenge.err" &&
	[ ! -e "$W/no-challenge.json" ] &&
	! head -c 17000 /dev/zero |
		"$SHIRUDO_BIN" attest --nonce=1114 --challenge=- \
		--output="$W/long-challenge.json" 2>"$W/long-challenge.err" &&
	grep -q "attest: --challenge standard input: File too large" \
		"$W/long-challenge.err" &&
	! "$SHIRUDO_BIN" attest challenge --evidence=- --ak-name="$AK" \
		--ek-name="$EK" --output=- </dev/null >/dev/null 2>"$W/no-evidence.err" &&
	grep -q "attest challenge: evidence standard input: " "$W/no-evidence.err"
'

test_expect_success 'the evidence carries the endorsement key tpm2_createek -G ecc384 makes, and it activates the challenge' '
	tpm2_createek -T device:/dev/tpmrm0 -G ecc384 -c "$W/ek.ctx" -u "$W/ek-public" &&
	python3 - "$W/ek-public" "$W/evidence.json" "$W/ek.json" <<"PY" &&
import hashlib, json, sys
encoded = open(sys.argv[1], "rb").read()
assert int.from_bytes(encoded[:2], "big") == len(encoded) - 2
public = encoded[2:]
d = json.load(open(sys.argv[2]))
name = (b"\x00\x0c" + hashlib.sha384(public).digest()).hex()
assert d["ek"] == {"type": "ecc-p384", "public": public.hex(), "name": name}, d["ek"]
doc = {"ak": {"name": d["ak"]["name"]},
       "ek": {"type": "ecc-p384", "public": public.hex(), "name": name}}
json.dump(doc, open(sys.argv[3], "w"))
PY
	"$SHIRUDO_BIN" attest challenge --evidence="$W/ek.json" --trust-presented-ek \
		--output="$W/challenge-ek.json" >"$W/challenge-ek.out" &&
	credential=$(sed -n "s/^Credential: *//p" "$W/challenge-ek.out") &&
	"$SHIRUDO_BIN" attest --nonce=1314 --challenge="$W/challenge-ek.json" \
		--output="$W/evidence-ek.json" &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence-ek.json" --nonce=1314 \
		--ak-name="$AK" --allow-runtime-events --expect-credential="$credential" \
		>"$W/ek.report" &&
	grep -qx "Verdict: *OK" "$W/ek.report"
'

test_expect_success 'an RSA endorsement key activates the challenge through the production target' '
	tpm2_createek -T device:/dev/tpmrm0 -G rsa -c "$W/rsa.ctx" -u "$W/rsa-public" &&
	python3 - "$W/rsa-public" "$W/evidence.json" "$W/rsa.json" <<"PY"
import hashlib, json, sys
encoded = open(sys.argv[1], "rb").read()
assert int.from_bytes(encoded[:2], "big") == len(encoded) - 2
public = encoded[2:]
d = json.load(open(sys.argv[2]))
doc = {"ak": {"name": d["ak"]["name"]},
       "ek": {"type": "rsa", "public": public.hex(),
              "name": (b"\x00\x0b" + hashlib.sha256(public).digest()).hex()}}
json.dump(doc, open(sys.argv[3], "w"))
PY
	"$SHIRUDO_BIN" attest challenge --evidence="$W/rsa.json" --trust-presented-ek \
		--output="$W/challenge-rsa.json" >"$W/challenge-rsa.out" &&
	credential=$(sed -n "s/^Credential: *//p" "$W/challenge-rsa.out") &&
	"$SHIRUDO_BIN" attest --nonce=1314 --challenge="$W/challenge-rsa.json" \
		--output="$W/evidence-rsa.json" &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence-rsa.json" --nonce=1314 \
		--ak-name="$AK" --allow-runtime-events --expect-credential="$credential" \
		>"$W/rsa.report" &&
	grep -qx "Verdict: *OK" "$W/rsa.report"
'

test_expect_success 'a non-endorsement public key cannot establish endorsement trust' '
	python3 - "$W/evidence.json" "$W/fake-ek.json" "$W/ecc-ek.json" <<"PY" &&
import hashlib, json, os, struct, sys
d = json.load(open(sys.argv[1]))
pub = struct.pack(">HHIHHHHHHH", 0x0023, 0x000c, 0x00030072, 0, 0x0006,
                  256, 0x0043, 0x0010, 0x0004, 0x0010)
pub += struct.pack(">H", 48) + os.urandom(48) + struct.pack(">H", 48) + os.urandom(48)
d["ek"] = {"type": "ecc-p384", "public": pub.hex(),
           "name": "000c" + hashlib.sha384(pub).hexdigest()}
json.dump(d, open(sys.argv[2], "w"))
d["ek"] = {"type": "rsa", "public": d["ak"]["public"], "name": d["ak"]["name"]}
json.dump(d, open(sys.argv[3], "w"))
PY
	! "$SHIRUDO_BIN" attest challenge --evidence="$W/fake-ek.json" --trust-presented-ek \
		--output="$W/challenge-fake.json" >"$W/fake-ek.out" &&
	grep -q "^  FAIL  endorsement key: TCG high-range P-384 template" "$W/fake-ek.out" &&
	[ ! -e "$W/challenge-fake.json" ] &&
	! "$SHIRUDO_BIN" attest challenge --evidence="$W/ecc-ek.json" --trust-presented-ek \
		--output="$W/challenge-fake.json" >/dev/null 2>"$W/ecc-ek.err" &&
	grep -q "carries no endorsement key" "$W/ecc-ek.err" &&
	[ ! -e "$W/challenge-fake.json" ]
'

test_done
