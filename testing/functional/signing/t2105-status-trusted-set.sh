#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t2105 -- status reports the set a load is checked against. The copy
# under /var/lib/shirudo/keys holds the own-keyring certificate, the
# runtime image holds the primary alone, and the two part as soon as no
# config image answers for the set: status is the one command that still
# runs there, and it reports the runtime image's set. The primary it
# reports present is that set's, and stays so with the copy out of sight.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
command -v mountpoint >/dev/null 2>&1 || test_skip_all "no mountpoint"
mountpoint -q /run/shirudo/config || test_skip_all "no config image mounted"

[ "$(keyring_mode)" = bpf ] ||
	test_skip_all "certificate staged in the user keyring; the set is enrolled in the bpf keyring only"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
OWN_CERT="$FIXTURES/own.der"
[ -s "$OWN_CERT" ] || test_skip_all "missing own-keyring fixtures"
OWN_FP=$("$SHIRUDO_BIN" bpm key fingerprint "$OWN_CERT" 2>/dev/null)
[ -n "$OWN_FP" ] || test_skip_all "cannot read the own-keyring fingerprint"
SUB=$(find /run/shirudo/config -mindepth 1 -maxdepth 1 -type d \
	! -name lost+found | head -1)
[ -n "$SUB" ] || test_skip_all "the config image has no directory"
RUNTIME=$(runtime_binary)
W=$(mktemp -d)

# Removing a tree that still holds a bind of /run empties the real /run.
cleanup() {
	if ! mountpoint -q "$W/run" 2>/dev/null; then
		rm -rf "$W" || true
	fi
}
trap cleanup EXIT

mkdir -p "$W/run"
cat >"$W/run.sh" <<EOF
set -e
mount -t tmpfs none "$W/run"
mkdir -p "$W/run/shirudo/bpffs" "$W/run/shirudo/runtime" "$W/run/shirudo/config"
mount --bind /run/shirudo/bpffs "$W/run/shirudo/bpffs"
mount --bind /run/shirudo/runtime "$W/run/shirudo/runtime"
mount --bind "$SUB" "$W/run/shirudo/config"
mount --rbind "$W/run" /run
test -e "/var/lib/shirudo/keys/trusted/$OWN_FP.der"
[ "\$1" != no-copy ] || mount -t tmpfs none /var/lib/shirudo/keys
"$RUNTIME" status --json >"$W/\$1.json" 2>"$W/\$1.err"
EOF

test_expect_success 'the writable copy holds a member the runtime image does not' '
	[ -s /run/shirudo/runtime/keys/cert.der ] &&
	[ -e "/var/lib/shirudo/keys/trusted/$OWN_FP.der" ] &&
	[ ! -e "/run/shirudo/runtime/keys/trusted/$OWN_FP.der" ]
'

test_expect_success 'status reports the config image set while it is mounted' '
	"$SHIRUDO_BIN" status --json >"$W/mounted.json" &&
	python3 - "$W/mounted.json" "$OWN_FP" <<"PY"
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    status = json.load(report)
certs = status["certs"]
assert len(certs) == 2, certs
assert any(cert["fingerprint"] == sys.argv[2] for cert in certs), certs
assert status["certs_enrolled"] == 2, status["certs_enrolled"]
assert status["cert_present"] is True, status["cert_present"]
PY
'

test_expect_success 'status reports the runtime image set with no readable config' '
	unshare -m sh "$W/run.sh" unreadable &&
	python3 - "$W/unreadable.json" "$OWN_FP" <<"PY"
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    status = json.load(report)
assert status["config"]["error"] == "Structure needs cleaning", status["config"]
certs = status["certs"]
assert len(certs) == 1, certs
assert certs[0]["primary"] is True, certs
assert all(cert["fingerprint"] != sys.argv[2] for cert in certs), certs
assert status["certs_unvouched"] == 0, status["certs_unvouched"]
assert status["certs_enrolled"] == 2, status["certs_enrolled"]
assert status["cert_present"] is True, status["cert_present"]
PY
'

test_expect_success 'status reports the primary of that set present without the writable copy' '
	unshare -m sh "$W/run.sh" no-copy &&
	python3 - "$W/no-copy.json" <<"PY"
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    status = json.load(report)
assert status["config"]["error"] == "Structure needs cleaning", status["config"]
certs = status["certs"]
assert len(certs) == 1, certs
assert certs[0]["primary"] is True, certs
assert status["cert_present"] is True, status["cert_present"]
assert status["assets"]["cert"] is True, status["assets"]
PY
'

test_done
