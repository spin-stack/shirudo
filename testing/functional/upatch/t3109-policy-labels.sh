#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3109 -- a signed policy section labels executables and ordinary files,
# ORing multiple declarations with an existing file xattr, and a pattern
# labels the regular files of its directory that it matches. A upatch of
# another signer, whose scope in the boot config gives it policy slot 1,
# labels in that slot and clears its own policy state alone: the
# confinement of slot 0 holds. Without a slot its signer cannot load it.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
LOAD="$FIXTURES/shirudo-test-policy-labels.upatch"
UNLOAD="$FIXTURES/shirudo-test-policy-labels.unload.upatch"
PROBE=/run/shirudo/runtime/usr/bin/shirudo-policy-probe
WORK=/tmp/shirudo-policy-label-test
PIN=/run/shirudo/bpffs/upatches/policy-labels/link
IMAGES=${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}
OTHER="$IMAGES/shirudo-test-policy-unsandbox.upatch"
OTHER_UNLOAD="$IMAGES/shirudo-test-policy-unsandbox.unload.upatch"
OTHER_PIN=/run/shirudo/bpffs/upatches/policy-unsandbox/link

restore()
{
	"$SHIRUDO_BIN" image update "$IMAGES/config-boot-keys" >/dev/null 2>&1 ||
		true
	if [ -e "$OTHER_PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$OTHER_UNLOAD" >/dev/null 2>&1 ||
			true
	fi
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing policy-label fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing policy-label unload fixture"
[ -x "$PROBE" ] || test_skip_all "runtime policy probe is missing"
for fixture in "$OTHER" "$OTHER_UNLOAD" "$IMAGES/config-policy-unslotted.img"
do
	[ -s "$fixture" ] || test_skip_all "missing policy slot fixture: $fixture"
done
rm -rf "$WORK"
mkdir -p "$WORK"
printf '#!/bin/sh\n/bin/true\n' >"$WORK/executable"
printf '#!/bin/sh\npython3 -c '\''import socket; s=socket.socket();\ntry: s.connect(("127.0.0.1", 9))\nexcept PermissionError: raise SystemExit(0)\nexcept OSError: raise SystemExit(1)\nraise SystemExit(2)'\''\n' \
	>"$WORK/socket-executable"
printf 'ordinary file\n' >"$WORK/ordinary"
printf 'other signer\n' >"$WORK/unsandbox-own"
chmod 0755 "$WORK/executable" "$WORK/socket-executable"
"$PROBE" set-policy "$WORK/ordinary" 0x8 ||
	test_skip_all "scratch filesystem cannot store policy xattrs"
# What the fixture's pattern, match-*, meets in its directory.
printf 'first\n' >"$WORK/match-a"
printf 'second\n' >"$WORK/match-b"
printf 'other\n' >"$WORK/unmatched"
mkdir "$WORK/match-dir"
ln -s ordinary "$WORK/match-link"
"$PROBE" set-policy "$WORK/match-b" 0x40 ||
	test_skip_all "scratch filesystem cannot store policy xattrs"

test_expect_success 'policy section binds task and socket maps and labels files' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	{ ! "$WORK/executable" >/dev/null 2>&1 || {
		echo "policy executable was allowed" >&2; false;
	}; } &&
	{ "$WORK/socket-executable" >/dev/null 2>&1 || {
		echo "socket policy executable failed" >&2; false;
	}; } &&
	python3 - "$WORK/executable" "$WORK/ordinary" <<'"'"'PY'"'"'
import os
import sys

def policy(path):
    value = os.getxattr(path, "security.bpf.shirudo.policy")
    assert len(value) == 8, (path, len(value))
    return int.from_bytes(value, byteorder=sys.byteorder)

assert policy(sys.argv[1]) == 0x1
assert policy(sys.argv[2]) == 0xe
PY
'

# The symbolic link names a file the pattern does not: its target keeps
# the bits of the test above.
test_expect_success 'a pattern labels the regular files it matches and nothing else' '
	python3 - "$WORK" <<'"'"'PY'"'"'
import errno
import os
import sys

def policy(name):
    try:
        value = os.getxattr(os.path.join(sys.argv[1], name),
                            "security.bpf.shirudo.policy")
    except OSError as error:
        assert error.errno == errno.ENODATA, (name, error)
        return None
    assert len(value) == 8, (name, len(value))
    return int.from_bytes(value, byteorder=sys.byteorder)

assert policy("match-a") == 0x20
assert policy("match-b") == 0x60
assert policy("unmatched") is None
assert policy("match-dir") is None
assert policy("ordinary") == 0xe
PY
'

# The other upatch clears its own state at every open, so the Python of
# socket-executable would connect if that state were slot 0's.
test_expect_success 'a upatch of policy slot 1 labels and clears its own slot alone' '
	"$SHIRUDO_BIN" upatch load "$OTHER" &&
	{ ! "$WORK/executable" >/dev/null 2>&1 || {
		echo "policy executable was allowed beside slot 1" >&2; false;
	}; } &&
	{ "$WORK/socket-executable" >/dev/null 2>&1 || {
		echo "slot 1 cleared the socket policy of slot 0" >&2; false;
	}; } &&
	python3 - "$WORK" <<'"'"'PY'"'"'
import os
import sys

def slots(name):
    value = os.getxattr(os.path.join(sys.argv[1], name),
                        "security.bpf.shirudo.policy")
    assert len(value) % 8 == 0, (name, len(value))
    return [int.from_bytes(value[i:i + 8], byteorder=sys.byteorder)
            for i in range(0, len(value), 8)]

assert slots("unsandbox-own") == [0, 0x8], slots("unsandbox-own")
assert slots("executable") == [0x1], slots("executable")
PY
'

test_expect_success 'a policy-label upatch whose signer has no slot is refused' '
	"$SHIRUDO_BIN" upatch unload "$OTHER_UNLOAD" >/dev/null &&
	"$SHIRUDO_BIN" image update "$IMAGES/config-policy-unslotted" \
		>/dev/null 2>&1 &&
	! "$SHIRUDO_BIN" upatch load "$OTHER" --report="$WORK/report" \
		>/dev/null 2>"$WORK/err" &&
	grep -q "whose scope in the config image names no policy slot" \
		"$WORK/err" &&
	[ "$(report_field category <"$WORK/report")" = scope_rejected ] &&
	[ ! -e "$OTHER_PIN" ] &&
	"$SHIRUDO_BIN" image update "$IMAGES/config-boot-keys" >/dev/null 2>&1
'

test_done
