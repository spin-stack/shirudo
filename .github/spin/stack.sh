#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Rebuilds spinbox: the fork's main, which follows shirudo-dev/shirudo's main,
# with each patch branch merged on it in the order below. A patch that suits
# everyone also goes upstream as a pull request; once upstream takes it, its
# branch is deleted and leaves this list. Run it from a clone of the fork with
# every patch/* branch at hand, read from git rather than the tree it switches
# away from:
#
#   git show origin/patch/stack:.github/spin/stack.sh | sh -s origin/main
#
# To follow upstream, rebase each patch onto the new main first: tcx onto
# cgroup-device, bpm-import onto tcx, scoped-signers onto bpm-import,
# key-descriptor onto scoped-signers and
# config-tpm-boot onto tpm-session,
# the others onto main.
# A patch that conflicts with another stops the stack: resolve it, commit, and
# run again; with rerere on, git replays the resolution next time.
set -eu
base=${1:?usage: stack.sh <base, origin/main>}
patches="stack pcr11-warning tpm-session eventlog-adoption initrd-handover
agents-signoff tpm2-tss-libctx libbpf-core-btf cgroup-device tcx
test-kernel-clang23 config-tpm-boot lockdown-preflight gen-runtime-ldd
bpm-import scoped-signers key-descriptor"

git config rerere.enabled true
git switch -C spinbox "$base"
for p in $patches; do
	git merge --no-ff --no-edit -m "spinbox: stack patch/$p" "origin/patch/$p"
done
