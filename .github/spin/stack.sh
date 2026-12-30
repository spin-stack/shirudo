#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Rebuilds spinbox: the fork's main, which follows shirudo-dev/shirudo's main,
# with each patch branch merged on it in the order below. A patch branch holds
# one area's changes; a change goes on the branch of its area, so a new one
# changes no list here. A change that suits everyone also goes upstream as a
# pull request, cherry-picked from its branch; once upstream takes it, the fork's
# main brings it and the next rebase of the branch drops it. Run it from a clone
# of the fork with every patch/* branch at hand, read from git rather than the
# tree it switches away from:
#
#   git show origin/patch/fork:.github/spin/stack.sh | sh -s origin/main \
#       [origin/resolve/<branch>...]
#
#   fork      this script and the fork's own process: never goes upstream
#   tpm       TPM sessions, the config's TPM-bound boot, the event log, TPM2-TSS
#   boot      the initrd's handover and the lockdown pre-flight
#   bpf       libbpf, the cgroup device filters container runtimes load, tcx
#   registry  bpm import, signer scopes, the key on a descriptor, gen-runtime;
#             rests on bpf
#   test      the test kernel's build
#
# After a pull request into a patch branch, sync.sh regenerate runs this and
# publishes spinbox. To follow upstream, run sync.sh beside this script, which rebases registry
# onto bpf and the others onto main, runs this one and publishes the result.
# A branch that conflicts with another stops the stack: resolve it, commit, and
# run again. rerere replays the resolution and the stack goes on, but only in
# the clone that recorded it, so keep two branches' edits of one file apart
# where they can be, as the unit LDFLAGS lines of Makefile.shirudo.
#
# A pull request whose change cannot keep apart supplies its resolution on
# resolve/<its branch>, a merge of the stack the way shirudo-ci's check
# builds it (shirudo-ci's README). Once that pull request merges, name the
# branch after the base: rerere learns its resolution first, and the stack
# takes it.
#
# SPIN_PATCHES names other refs to merge than origin/patch/<area>, for
# sync.sh, which tries a stack before it publishes the branches.
set -eu
base=${1:?usage: stack.sh <base, origin/main> [<resolution>...]}
shift
patches="fork tpm boot bpf registry test"
from=${SPIN_PATCHES:-origin/patch}

git config rerere.enabled true
git config rerere.autoUpdate true
for r; do
	git switch -q --detach "$r^1"
	if ! git merge -q --no-ff --no-edit "$r^2"; then
		git rerere
		git checkout "$r" -- .
		git rerere
	fi
	git reset -q --hard
done
git switch -C spinbox "$base"
for p in $patches; do
	git merge --no-ff --no-edit -m "spinbox: stack patch/$p" "$from/$p" &&
		continue
	git rev-parse -q --verify MERGE_HEAD >/dev/null || exit 1
	test -z "$(git diff --name-only --diff-filter=U)" || exit 1
	git commit --no-edit
done
