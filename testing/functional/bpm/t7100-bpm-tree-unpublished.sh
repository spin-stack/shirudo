#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7100 -- a tree that has not published yet: the registry holds nothing at
# the tag, and a node that has processed nothing syncs with nothing to
# apply and records no state. It runs before t7101, which starts the tree.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

WORK=$(mktemp -d)

[ -s ./helper/test-oci-registry.py ] ||
	test_skip_all "missing tree fixture: ./helper/test-oci-registry.py"

[ ! -e /var/lib/shirudo/bpm/upatch-tree ] ||
	test_skip_all "tree state already exists"

cleanup()
{
	tree_registry_stop
	tree_cleanup_config
	rm -rf "$WORK"
}
trap cleanup EXIT

mkdir "$WORK/registry"
tree_configure stable
tree_registry_start "$WORK/registry" "$WORK"

test_expect_success 'a sync of a tree with nothing at the tag succeeds' '
	tree_sync "$WORK/report.json" &&
	grep -q "/v2/shirudo/upatch-tree/manifests/stable" "$WORK/requests.log"
'

test_expect_success 'and records no state, so the first publication starts the node' '
	[ ! -e "$TREE_STATE_FILE" ]
'

test_done
