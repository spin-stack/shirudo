#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3124 -- upatches/app-sandbox confines exec in the policy slot of its
# signer: loaded in slot 0 and in slot 1, each time with the rules the
# same key signed, a sandboxed task executes the file its sandbox allows
# and is refused the one it does not, and the label another slot holds on
# the same file changes neither result.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

IMAGES=${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}
PROBE=/run/shirudo/runtime/usr/bin/shirudo-policy-probe
PINS=/run/shirudo/bpffs/upatches
# The paths fixtures/app-sandbox/probe.Beefile labels: app enters the
# sandbox, and helper-a is a file it may execute.
DIR=/tmp/shirudo-app-sandbox

# The file $3 of the package $1 the signer of slot $2 signed.
fixture()
{
	printf '%s/shirudo-test-%s-slot-%s.%s' "$IMAGES" "$1" "$2" "$3"
}

# The programs, then the rules, a config upatch of theirs.
load_slot()
{
	"$SHIRUDO_BIN" upatch load "$(fixture app-sandbox "$1" upatch)" \
		>/dev/null &&
	"$SHIRUDO_BIN" upatch load \
		"$(fixture app-sandbox-policy "$1" upatch)" >/dev/null
}

unload_slot()
{
	"$SHIRUDO_BIN" upatch unload \
		"$(fixture app-sandbox-policy "$1" unload.upatch)" >/dev/null &&
	"$SHIRUDO_BIN" upatch unload \
		"$(fixture app-sandbox "$1" unload.upatch)" >/dev/null
}

restore()
{
	for slot in 0 1; do
		for package in app-sandbox-policy app-sandbox; do
			[ ! -e "$PINS/$package" ] ||
				"$SHIRUDO_BIN" upatch unload \
					"$(fixture "$package" "$slot" unload.upatch)" \
					>/dev/null 2>&1 || true
		done
	done
	rm -rf "$DIR"
}
trap restore EXIT HUP INT TERM

[ -x "$PROBE" ] || test_skip_all "runtime policy probe is missing"
for slot in 0 1; do
	for file in "$(fixture app-sandbox "$slot" upatch)" \
		"$(fixture app-sandbox "$slot" unload.upatch)" \
		"$(fixture app-sandbox-policy "$slot" upatch)" \
		"$(fixture app-sandbox-policy "$slot" unload.upatch)"
	do
		[ -s "$file" ] || test_skip_all "missing fixture $file"
	done
done

# The files of the sandbox, unlabeled; other carries the label $@ gives
# it before the load, which names helper-a's bit in another slot.
setup()
{
	rm -rf "$DIR" &&
	mkdir "$DIR" &&
	cp -L /bin/sh "$DIR/app" &&
	cp -L /bin/true "$DIR/helper-a" &&
	cp -L /bin/true "$DIR/other" &&
	"$PROBE" set-policy "$DIR/other" "$@"
}

# The sandboxed shell executes $1: 0 when the exec passes.
sandboxed()
{
	"$DIR/app" -c "exec $DIR/$1"
}

# Fails, naming what $1 holds when it is not $2.
label_is()
{
	got=$(label "$1") || return 1
	[ "$got" = "$2" ] || {
		printf '%s is labeled %s, not %s\n' "$1" "$got" "$2" >&2
		return 1
	}
}

# The policy label of $1, one hexadecimal word per slot.
label()
{
	python3 - "$DIR/$1" <<'PY'
import os
import sys

value = os.getxattr(sys.argv[1], "security.bpf.shirudo.policy")
print(" ".join(hex(int.from_bytes(value[i:i + 8], sys.byteorder))
               for i in range(0, len(value), 8)))
PY
}

test_expect_success 'slot 0: the sandbox allows helper-a, which slot 1 also labels' '
	setup 0 0x2 &&
	"$PROBE" set-policy "$DIR/helper-a" 0 0x4 &&
	load_slot 0 &&
	label_is app 0x1 &&
	label_is helper-a "0x2 0x4" &&
	sandboxed helper-a
'

test_expect_success 'slot 0: other is refused, though slot 1 gives it the allowed bit' '
	label_is other "0x0 0x2" &&
	! sandboxed other &&
	"$DIR/other"
'

test_expect_success 'slot 1: the sandbox allows helper-a, which slot 0 labels too' '
	unload_slot 0 &&
	setup 0x2 &&
	"$PROBE" set-policy "$DIR/helper-a" 0x4 &&
	load_slot 1 &&
	label_is app "0x0 0x1" &&
	label_is helper-a "0x4 0x2" &&
	sandboxed helper-a
'

test_expect_success 'slot 1: other is refused, though slot 0 gives it the allowed bit' '
	label_is other 0x2 &&
	! sandboxed other &&
	"$DIR/other"
'

test_done
