#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3016 -- the signed mark of a confidential upatch, from shirudo build
# and from a Beefile, and the uses of it that are refused. Needs clang,
# shirudo-build and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(pwd)/../shirudo
SHB=$(pwd)/../tools/shirudo-build/shirudo-build
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
export SHIRUDO_BUILD="$SHB"
"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

build() {
	(cd .. && "$SHB" "$@" --vmlinux vendor/linux/vmlinux.h \
		--keys-dir "$WORK/keys") >"$WORK/log" 2>&1
}

# info <upatch> <key>
info() {
	"$S" upatch info --json "$1" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"
}

refused() {
	build "$@" -o "$WORK/refused.upatch"
	[ $? -eq 2 ] && [ ! -e "$WORK/refused.upatch" ]
}

SRC=testing/fixtures/basic.bpf.c

test_expect_success 'a build is not confidential unless it is told so' '
	build $SRC -o "$WORK/plain.upatch" --emit-artifacts &&
	[ "$(info "$WORK/plain.upatch" confidential)" = False ] &&
	! "$S" upatch info "$WORK/plain.upatch" | grep -q Confidential &&
	! grep -q CONF "$WORK/plain.upatch"
'

test_expect_success 'build --confidential signs the mark' '
	build $SRC -o "$WORK/marked.upatch" --confidential &&
	[ "$(info "$WORK/marked.upatch" confidential)" = True ] &&
	"$S" upatch info "$WORK/marked.upatch" |
		grep -qx "  Confidential: *yes" &&
	[ "$(info "$WORK/marked.upatch" payload_sha256)" != \
	  "$(info "$WORK/plain.upatch" payload_sha256)" ]
'

test_expect_success 'a mark on what brings no maps to show is a usage error' '
	refused $SRC --confidential --bpf &&
	refused testing/fixtures/config.bpf.c --confidential \
		--config-base base --config-map config_slots --config-key 0 &&
	: >"$WORK/agent.jar" &&
	refused "$WORK/agent.jar" --confidential &&
	(cd .. && "$SHB" --unload basic --confidential \
		--payload-sha256 "$(printf "%064d" 0)" \
		-o "$WORK/refused.upatch" --keys-dir "$WORK/keys") \
		>"$WORK/log" 2>&1
	[ $? -eq 2 ]
'

# package <key and value> [<table>]: builds a package of the object above.
package() {
	rm -rf "$WORK/pkg" "$WORK"/pkg-*.bee &&
	mkdir "$WORK/pkg" &&
	cp "$WORK/plain.o" "$WORK/pkg/basic.o" &&
	printf '[package]\nname = "pkg"\n\n[[upatches]]\nsource = "basic.o"\n%s\n%s\n' \
		"$1" "${2:-}" >"$WORK/pkg/Beefile" &&
	(cd "$WORK" && "$S" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys") >"$WORK/log" 2>&1
}

packaged() {
	mkdir -p "$WORK/out" &&
	tar -xzf "$WORK/pkg-1.0.0.bee" -C "$WORK/out" &&
	info "$(find "$WORK/out" -name basic.upatch)" confidential
}

test_expect_success 'a Beefile marks the upatch it says is confidential' '
	package "confidential = true" &&
	[ "$(packaged)" = True ] &&
	package "confidential = false" &&
	[ "$(packaged)" = False ]
'

# The Beefile is refused as it is read, before a source is looked at.
unreadable() {
	! package "$@" && grep -q "Beefile is not a valid Beefile" "$WORK/log"
}

test_expect_success 'a Beefile marks no config and takes no other value' '
	unreadable "confidential = \"true\"" &&
	unreadable "confidential = 1" &&
	unreadable "confidential = true" "
[upatches.config]
base = \"base\"
map = \"config_slots\"
key = 0"
'

test_done
