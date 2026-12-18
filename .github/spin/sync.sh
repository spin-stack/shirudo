#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/sync.sh -- bring the fork up to shirudo-dev/shirudo's main:
# merge it into spinbox, check the result and publish it. The
# sync-upstream skill says what to review between the steps.
#
#   sync.sh status    what upstream brings, and how far the sync is
#   sync.sh merge     merge upstream's main into spinbox, as the branch sync
#   sync.sh check     shirudo-ci's jobs here, the CI suite on GitHub
#   sync.sh publish   move main and spinbox on GitHub, both or neither
#
# Each step starts from what the one before left and can run again: after
# a conflict or after a fix committed on sync. Only merge takes what
# upstream or spinbox has gained since; check and publish stay on the
# commits it took. Nothing but sync/spinbox reaches GitHub before publish,
# which refuses a merge that check did not pass and moves both branches
# forward, never back.
#
# It works in a clone of its own, SPIN_SYNC_DIR (~/.cache/spin-sync), and
# never in a checkout.
set -eu

fork=spin-stack/shirudo
dir=${SPIN_SYNC_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/spin-sync}
jobs="spdx shellcheck unused btf sparse gcc clang scan-build coccinelle msan fuzz asan"

die() {
	printf 'sync.sh: %s\n' "$*" >&2
	exit 1
}

fetch() {
	mkdir -p "$dir"
	[ -d "$dir/shirudo" ] ||
		git clone -q "https://github.com/$fork.git" "$dir/shirudo"
	cd "$dir/shirudo"
	git remote get-url upstream >/dev/null 2>&1 ||
		git remote add upstream https://github.com/shirudo-dev/shirudo.git
	git fetch -q --prune origin
	git fetch -q --no-tags upstream main

	own=$(git log --format='  %h %s' upstream/main..origin/main)
	[ -z "$own" ] || die "main holds commits upstream does not have:
$own
main only follows upstream: bring each one to spinbox in a pull request, then run this again"
}

merging() {
	git rev-parse -q --verify MERGE_HEAD >/dev/null
}

cmd_status() {
	fetch
	echo "upstream brings $(git rev-list --count origin/spinbox..upstream/main) commits; files the fork changes too:"
	base=$(git merge-base origin/spinbox upstream/main)
	git diff --name-only "$base" upstream/main | sort >"$dir/theirs"
	git diff --name-only "$base" origin/spinbox | sort |
		comm -12 - "$dir/theirs" | sed 's/^/  /'
	if merging; then
		echo "stopped at a conflict in $PWD"
	elif is_merged; then
		echo "merged: $top in $PWD"
	fi
}

# sync is spinbox with upstream's main merged in, and any fix committed on
# it since. One that spinbox already holds was published, so it starts over.
cmd_merge() {
	fetch
	! merging || die "a conflict is still open in $PWD: finish it first"
	git update-ref refs/sync/upstream upstream/main
	if ! git rev-parse -q --verify refs/heads/sync >/dev/null ||
		git merge-base --is-ancestor sync origin/spinbox; then
		git switch -q --no-track -C sync origin/spinbox
	else
		git switch -q sync
	fi
	message="Merge shirudo-dev/shirudo's main $(git rev-parse --short=9 upstream/main)"
	for ref in origin/spinbox refs/sync/upstream; do
		git merge -q --no-ff --no-edit -m "$message" "$ref" ||
			die "$ref conflicts. In $PWD, resolve it, git add, git commit, then run sync.sh merge again"
	done
	echo "merged: $(git rev-parse sync) in $PWD"
}

# One job of shirudo-ci on commit $2, whose commits start at $3, in a
# clone of its own; a job that passed on that commit is not run again.
ci_job() {
	job=$1 head=$2 base=$3
	log=$dir/log/$job-$head
	[ ! -e "$log.passed" ] || return 0
	src=$(mktemp -d "$dir/src.XXXXXX")
	git clone -q --no-hardlinks --no-checkout "$dir/shirudo" "$src"
	git -C "$src" fetch -q "$dir/shirudo" "$head" "$base"
	git -C "$src" checkout -q --detach "$head"
	git -C "$src" diff --name-only "$base" "$head" >"$src/.git/ci-changed"
	if PR_BASE=$base PR_HEAD=$head sh "$dir/ci/bin/run.sh" \
		"$src" "$dir/ccache/$job" "$job" >"$log.log" 2>&1; then
		touch "$log.passed"
		echo "pass $job"
	else
		echo "FAIL $job: $log.log"
	fi
	drop "${src##*/}"
}

# Remove clones under $dir. The jobs write in them as root, so a container
# of the same image removes them.
drop() {
	docker run --rm -v "$dir:/sync" -w /sync \
		"ghcr.io/spin-stack/shirudo-ci/image@$(cat "$dir/ci/image.digest")" \
		rm -rf "$@"
}

cmd_check() {
	fetch
	merged
	main=$(git rev-parse refs/sync/upstream)
	mkdir -p "$dir/log" "$dir/ccache"
	[ -d "$dir/ci" ] ||
		git clone -q https://github.com/spin-stack/shirudo-ci.git "$dir/ci"
	git -C "$dir/ci" pull -q --ff-only
	# What a check that was stopped left.
	for src in "$dir"/src.*; do
		[ ! -d "$src" ] || drop "${src##*/}"
	done

	# The VM tiers run on GitHub while the jobs run here.
	git push -q --force origin "$top:refs/heads/sync/spinbox"
	run=$(suite_run)
	if [ -z "$run" ]; then
		gh workflow run tests.yml -R "$fork" --ref sync/spinbox
		while [ -z "$run" ]; do
			sleep 5
			run=$(suite_run)
		done
	fi
	echo "CI suite: https://github.com/$fork/actions/runs/$run"

	for j in $jobs; do
		ci_job "$j" "$top" "$main"
	done

	gh run watch "$run" -R "$fork" --interval 60 --exit-status >/dev/null ||
		die "the CI suite failed on $top: gh run view $run -R $fork --log-failed"
	for j in $jobs; do
		[ -e "$dir/log/$j-$top.passed" ] || die "$j did not pass on $top"
	done
	git update-ref refs/sync/checked "$top"
	echo "passed: $top"
}

suite_run() {
	gh run list -R "$fork" -w tests.yml -e workflow_dispatch -c "$top" \
		--json databaseId --jq '.[0].databaseId // empty'
}

# Sets top to sync, and fails unless it holds spinbox and the upstream
# commit merge took.
is_merged() {
	top=$(git rev-parse -q --verify refs/heads/sync) || return 1
	git merge-base --is-ancestor origin/spinbox "$top" &&
		git merge-base --is-ancestor refs/sync/upstream "$top"
}

merged() {
	! merging || die "a conflict is still open in $PWD: finish it first"
	is_merged ||
		die "sync does not hold spinbox and upstream as they are: run sync.sh merge"
}

cmd_publish() {
	fetch
	merged
	[ "$(git rev-parse -q --verify refs/sync/checked)" = "$top" ] ||
		die "$top has not passed sync.sh check"
	git push --atomic origin refs/sync/upstream:refs/heads/main \
		"$top:refs/heads/spinbox" ||
		die "GitHub took neither. A branch that moved there since merge needs sync.sh merge again; a rule violation is a ruleset, which takes this push only from someone on its bypass list"
	git push -q origin --delete sync/spinbox
	echo "published: spinbox is $top"
}

case ${1:-} in
status | merge | check | publish) "cmd_$1" ;;
*)
	echo "usage: sync.sh status|merge|check|publish" >&2
	exit 2
	;;
esac
