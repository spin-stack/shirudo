#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t2104 -- a .scope file beside a vouched certificate in the config image
# limits the names the key may sign. config-scope lets the boot signer
# sign shirudo-test-scoped alone: its load and unload of that name pass,
# a load or an unload directive it signed for any other name is refused,
# and an upatch the primary signed is not touched by the scope.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

IMAGES=${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SCOPED=shirudo-test-scoped
OUTSIDE=shirudo-test-revoked-key
PRIMARY=shirudo-test-basic
PINS=/run/shirudo/bpffs/upatches
for fixture in "$IMAGES/config-scope.img" "$IMAGES/config-boot-keys.img" \
	"$IMAGES/$SCOPED.upatch" "$IMAGES/$SCOPED.unload.upatch" \
	"$IMAGES/$OUTSIDE.upatch" "$IMAGES/$OUTSIDE.unload.upatch" \
	"$FIXTURES/$PRIMARY.upatch" "$FIXTURES/$PRIMARY.unload.upatch"
do
	[ -s "$fixture" ] || test_skip_all "missing scope fixture: $fixture"
done
W=$(mktemp -d)

cleanup() {
	"$SHIRUDO_BIN" image update "$IMAGES/config-boot-keys" >/dev/null 2>&1 ||
		true
	for name in $SCOPED $OUTSIDE; do
		[ ! -e "$PINS/$name" ] ||
			"$SHIRUDO_BIN" upatch unload "$IMAGES/$name.unload.upatch" \
				--no-precheck >/dev/null 2>&1 || true
	done
	[ ! -e "$PINS/$PRIMARY" ] ||
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$PRIMARY.unload.upatch" \
			--no-precheck >/dev/null 2>&1 || true
	rm -rf "$W"
}
trap cleanup EXIT

scoped_config() {
	"$SHIRUDO_BIN" image update "$IMAGES/config-scope" >/dev/null 2>&1
}

full_config() {
	"$SHIRUDO_BIN" image update "$IMAGES/config-boot-keys" >/dev/null 2>&1
}

# The refusal names the signer's scope and reports the phase and category.
refused_by_scope() {
	grep -q "whose scope in the config image leaves out that name" "$W/err" &&
	[ "$(report_field phase <"$W/report")" = signer_scope ] &&
	[ "$(report_field category <"$W/report")" = scope_rejected ]
}

test_expect_success 'the boot signer loads and unloads a name its scope allows' '
	scoped_config &&
	"$SHIRUDO_BIN" upatch load "$IMAGES/$SCOPED.upatch" >/dev/null &&
	[ -e "$PINS/$SCOPED" ] &&
	"$SHIRUDO_BIN" upatch unload "$IMAGES/$SCOPED.unload.upatch" >/dev/null &&
	[ ! -e "$PINS/$SCOPED" ]
'

test_expect_success 'a load the boot signer signed for another name is refused' '
	scoped_config &&
	! "$SHIRUDO_BIN" upatch load "$IMAGES/$OUTSIDE.upatch" \
		--report="$W/report" >/dev/null 2>"$W/err" &&
	refused_by_scope &&
	[ ! -e "$PINS/$OUTSIDE" ]
'

test_expect_success 'an unload directive the boot signer signed for another name is refused' '
	full_config &&
	"$SHIRUDO_BIN" upatch load "$IMAGES/$OUTSIDE.upatch" >/dev/null &&
	scoped_config &&
	! "$SHIRUDO_BIN" upatch unload "$IMAGES/$OUTSIDE.unload.upatch" \
		--report="$W/report" >/dev/null 2>"$W/err" &&
	refused_by_scope &&
	[ -e "$PINS/$OUTSIDE" ] &&
	full_config &&
	"$SHIRUDO_BIN" upatch unload "$IMAGES/$OUTSIDE.unload.upatch" >/dev/null &&
	[ ! -e "$PINS/$OUTSIDE" ]
'

test_expect_success 'the primary is not scoped by the boot signer scope' '
	scoped_config &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$PRIMARY.upatch" >/dev/null &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$PRIMARY.unload.upatch" >/dev/null &&
	[ ! -e "$PINS/$PRIMARY" ]
'

test_done
