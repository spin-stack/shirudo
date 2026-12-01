#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7118 -- a member of the signer set whose scope in the config image does
# not say tree cannot publish a tree. The fixture registry serves the
# stable publication again under the reference scoped, signed by the boot
# signer, which config-tree-scoped lets sign one upatch name and nothing
# else: tree sync refuses it before it applies anything.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
IMAGES=${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}
REGISTRY="$FIXTURES/tree-oci"
STATE=/var/lib/shirudo/bpm/upatch-tree
WORK=$(mktemp -d)

for fixture in \
	"$REGISTRY/shirudo/upatch-tree/manifests/scoped" \
	"$IMAGES/config-tree-scoped.img" \
	"./helper/test-oci-registry.py"
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

cleanup()
{
	tree_registry_stop
	tree_cleanup_config
	rm -rf "$WORK"
}
trap cleanup EXIT

tree_configure scoped >/dev/null
tree_registry_start "$REGISTRY" "$WORK"

# What a sync records, which a refused publication must leave as it was.
tree_snapshot() {
	{ find "$STATE" -type f -exec sha256sum {} + 2>/dev/null || :; } |
		sort >"$1"
}

test_expect_success 'tree sync refuses a publication the scope allows no trees' '
	tree_snapshot "$WORK/before" &&
	! BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/report.json" >/dev/null 2>"$WORK/err" &&
	grep -q "whose scope in the config image allows no tree publications" \
		"$WORK/err" &&
	grep -q "/v2/shirudo/upatch-tree/manifests/scoped" "$WORK/requests.log" &&
	tree_snapshot "$WORK/after" &&
	cmp "$WORK/before" "$WORK/after"
'

test_done
