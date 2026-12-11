#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7117 -- a package bpm import signed again loads on a target whose
# .bpf keyring holds the import key and not the publisher's: the
# publisher's own package is refused and leaves no directory, the import
# installs, the loaded upatch carries the publisher's payload sha256 and
# attaches at the function the import's report names, and the unload
# directive the import signed takes it away. The bundle builds
# both packages and the import's report (build-bundle-payload.sh,
# build_import_fixture).

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

WORK=$(mktemp -d)
PKG=import-fixture
NAME=shirudo-test-import
VERSION=1.0.0
REGISTRY=$WORK/registry
BPM=/var/lib/shirudo/bpm
PIN=/run/shirudo/bpffs/upatches/$NAME/link
REPORT=$SHIRUDO_TEST_FIXTURES_DIR/import-report.json
TREE_SERVER_PID=

for f in import-fixture-1.0.0.bee import-publisher-1.0.0.bee \
	 import-report.json; do
	[ -s "$SHIRUDO_TEST_FIXTURES_DIR/$f" ] ||
		test_skip_all "no $f in the bundle"
done

cleanup() {
	"$SHIRUDO_BIN" bpm uninstall "$PKG" >/dev/null 2>&1 || true
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT

# $1 the package file, served at <$2>/$PKG:$VERSION. A package installed
# by reference takes the name of its repository.
serve() {
	repo=$REGISTRY/$2/$PKG
	digest=sha256:$(sha256sum "$1" | cut -d' ' -f1)
	size=$(wc -c <"$1")
	mkdir -p "$repo/manifests" "$repo/blobs" &&
	cp "$1" "$repo/blobs/$digest" &&
	printf '{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.shirudo.bpm.package.v1+gzip","digest":"%s","size":%s}]}\n' \
		"$digest" "$size" >"$repo/manifests/$VERSION"
}

serve "$SHIRUDO_TEST_FIXTURES_DIR/import-publisher-1.0.0.bee" publisher
serve "$SHIRUDO_TEST_FIXTURES_DIR/import-fixture-1.0.0.bee" installation
tree_registry_start "$REGISTRY" "$WORK"
export BPM_OCI_SCHEME=http NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

publisher_payload=$(tar -xzOf "$SHIRUDO_TEST_FIXTURES_DIR/import-publisher-1.0.0.bee" \
	"$PKG-$VERSION/upatches/$NAME.upatch" >"$WORK/publisher.upatch" &&
	"$SHIRUDO_BIN" upatch info "$WORK/publisher.upatch" --json |
	python3 -c 'import json, sys; print(json.load(sys.stdin)["payload_sha256"])')

test_expect_success 'the target refuses the package of the publisher it does not trust' '
	! "$SHIRUDO_BIN" bpm install "oci://127.0.0.1:5443/publisher/$PKG:$VERSION" \
		2>"$WORK/publisher.err" &&
	cat "$WORK/publisher.err" >&2 &&
	test ! -e "$PIN"
'

test_expect_success 'the refused package leaves no directory once bpm resumes' '
	"$SHIRUDO_BIN" bpm upgrade &&
	test ! -e "$BPM/packages/$PKG"
'

test_expect_success 'the import loads with the payload the publisher signed' '
	test -n "$publisher_payload" &&
	"$SHIRUDO_BIN" bpm install "oci://127.0.0.1:5443/installation/$PKG:$VERSION" &&
	test -e "$PIN" &&
	"$SHIRUDO_BIN" upatch list --json >"$WORK/list.json" &&
	python3 - "$WORK/list.json" "$REPORT" "$NAME" "$publisher_payload" <<-\PY
	import json, sys
	listed, report, name, publisher = sys.argv[1:]
	loaded = [u for u in json.load(open(listed))["upatches"]
	          if u["name"] == name]
	reported = [u for u in json.load(open(report))["upatches"]
	            if u["name"] == name]
	assert len(loaded) == 1 and len(reported) == 1, (loaded, reported)
	assert loaded[0]["payload_sha256"] == publisher, (loaded, publisher)
	assert reported[0]["payload_sha256"] == publisher, (reported, publisher)
	assert reported[0]["attach"] == [
	    {"kind": "fentry", "target": "do_nanosleep", "path": None,
	     "offset": 0, "symbols": [], "device_classes": 0}], reported
	PY
'

test_expect_success 'the unload directive the import signed takes it away' '
	"$SHIRUDO_BIN" bpm uninstall "$PKG" &&
	test ! -e "$PIN" &&
	test ! -e "$BPM/packages/$PKG"
'

test_done
