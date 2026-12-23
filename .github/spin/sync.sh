#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/sync.sh -- bring the fork up to shirudo-dev/shirudo's main:
# rebase every patch/* branch, rebuild spinbox with stack.sh, check the
# result and publish it. The sync-upstream skill says what to review
# between the steps.
#
#   sync.sh regenerate  after a pull request into a patch/* branch: rebuild
#                       spinbox from GitHub's main and patch/* and publish it;
#                       after it, origin/resolve/<branch> for a pull request
#                       that supplied its conflict's resolution there
#
#   sync.sh status    what upstream brings, and how far the sync is
#   sync.sh rebase    rebase the branches, as sync/<area>, and stack them
#   sync.sh check     shirudo-ci's jobs here, the CI suite on GitHub
#   sync.sh publish   move main, patch/* and spinbox on GitHub, all or none
#
# Each step starts from what the one before left and can run again: after
# a conflict or after a fix committed on sync/<area>. Only rebase takes
# what upstream has gained since; check and publish stay on the commit it
# took. Nothing but sync/spinbox reaches GitHub before publish, and publish
# refuses a stack that check did not pass.
#
# regenerate needs none of the others and moves spinbox alone. spinbox takes
# commits in no other way: what is not on main or a patch/* branch is lost.
#
# It works in a clone of its own, SPIN_SYNC_DIR (~/.cache/spin-sync), and
# never in a checkout: the clone also keeps rerere's resolutions from one
# sync to the next.
set -eu

fork=spin-stack/shirudo
dir=${SPIN_SYNC_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/spin-sync}
jobs="spdx shellcheck unused btf sparse gcc clang scan-build coccinelle msan fuzz asan"
here=$(cd "$(dirname "$0")" && pwd)
patches=$(sed -n 's/^patches="\(.*\)"$/\1/p' "$here/stack.sh")

die() {
	printf 'sync.sh: %s\n' "$*" >&2
	exit 1
}

# The ref a branch rests on: $1 the area, $2 and $3 the main and the
# patch namespace to read it in.
base_of() {
	case $1 in
	registry) echo "$3/bpf" ;;
	*) echo "$2" ;;
	esac
}

fetch() {
	mkdir -p "$dir"
	[ -d "$dir/shirudo" ] ||
		git clone -q "https://github.com/$fork.git" "$dir/shirudo"
	cd "$dir/shirudo"
	git config rerere.enabled true
	git config rerere.autoUpdate true
	git remote get-url upstream >/dev/null 2>&1 ||
		git remote add upstream https://github.com/shirudo-dev/shirudo.git
	git fetch -q --prune origin
	git fetch -q --no-tags upstream main

	own=$(git log --format='  %h %s' upstream/main..origin/main)
	[ -z "$own" ] || die "main holds commits upstream does not have:
$own
main only follows upstream: move each one to the patch/<area> of its area, then run this again"
}

stopped() {
	[ -d "$(git rev-parse --git-path rebase-merge)" ] ||
		git rev-parse -q --verify MERGE_HEAD >/dev/null
}

cmd_status() {
	fetch
	echo "upstream brings $(git rev-list --count origin/main..upstream/main) commits"
	git diff --name-only origin/main...upstream/main | sort >"$dir/theirs"
	for p in $patches; do
		old=$(base_of "$p" origin/main origin/patch)
		new=$(base_of "$p" upstream/main sync)
		state="to rebase"
		if git rev-parse -q --verify "sync/$p" >/dev/null &&
			git merge-base --is-ancestor "$new" "sync/$p"; then
			state=rebased
		fi
		if git merge-base --is-ancestor upstream/main "origin/patch/$p"; then
			state="up to date"
		fi
		echo "patch/$p: $(git rev-list --count "$old..origin/patch/$p") commits, $state; files upstream changes too:"
		git diff --name-only "$old...origin/patch/$p" | sort |
			comm -12 - "$dir/theirs" | sed 's/^/  /'
	done
	stopped && echo "stopped at a conflict in $PWD"
	return 0
}

rebase_one() {
	p=$1
	new=$(git rev-parse "$(base_of "$p" refs/sync/upstream sync)")
	tip=$(git rev-parse "origin/patch/$p")
	old=$(git rev-parse -q --verify "refs/sync/old/$p" || :)

	# sync/<area> starts at the published branch. refs/sync/old is the
	# branch it started from, refs/sync/base what it rests on now.
	if ! git rev-parse -q --verify "refs/heads/sync/$p" >/dev/null ||
		[ "$(git rev-parse "refs/heads/sync/$p")" = "$old" ]; then
		git update-ref "refs/sync/base/$p" \
			"$(base_of "$p" origin/main origin/patch)"
		git update-ref "refs/sync/old/$p" "$tip"
		git update-ref "refs/heads/sync/$p" "$tip"
	elif [ "$old" != "$tip" ]; then
		die "patch/$p moved on GitHub since sync/$p was taken from it. Cherry-pick what it gained onto sync/$p in $PWD, then: git update-ref refs/sync/old/$p $tip"
	fi

	if ! git merge-base --is-ancestor "$new" "sync/$p"; then
		git rebase -q --empty=drop --onto "$new" "refs/sync/base/$p" \
			"sync/$p" ||
			die "patch/$p conflicts. In $PWD, resolve it, git add, git rebase --continue until it ends, then run sync.sh rebase again"
	fi
	git update-ref "refs/sync/base/$p" "$new"

	echo "patch/$p: $(git rev-list --count "$new..sync/$p") commits rebased; below, any changed (!), dropped (<) or added (>)"
	git range-diff -s --no-color \
		"$(base_of "$p" origin/main origin/patch)..$tip" "$new..sync/$p" |
		grep -v '^ *[0-9]*: *[0-9a-f]* = ' | sed 's/^/  /' || :
}

cmd_rebase() {
	fetch
	! stopped || die "a conflict is still open in $PWD: finish it first"
	git update-ref refs/sync/upstream upstream/main
	git switch -q --detach refs/sync/upstream
	for p in $patches; do
		rebase_one "$p"
	done

	if is_stacked; then
		echo "already stacked: $top in $PWD"
		return 0
	fi

	# The merges of the published spinbox teach rerere their resolutions.
	# shellcheck disable=SC2046
	SPIN_PATCHES=sync sh "$here/stack.sh" refs/sync/upstream \
		$(git rev-list --merges --first-parent origin/main..origin/spinbox) ||
		die "the stack conflicts. In $PWD, resolve it, git add, git commit, then run sync.sh rebase again"
	echo "stacked: $(git rev-parse spinbox) in $PWD"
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
	stacked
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

	# Two lanes at once: the commits of each branch one by one, and the
	# jobs on the stack.
	for p in $patches; do
		base=$(git rev-parse "$(base_of "$p" refs/sync/upstream sync)")
		ci_job commits "$(git rev-parse "sync/$p")" "$base"
	done &
	for j in $jobs; do
		ci_job "$j" "$top" "$main"
	done
	wait

	gh run watch "$run" -R "$fork" --interval 60 --exit-status >/dev/null ||
		die "the CI suite failed on $top: gh run view $run -R $fork --log-failed"
	for j in $jobs; do
		[ -e "$dir/log/$j-$top.passed" ] || die "$j did not pass on $top"
	done
	for p in $patches; do
		[ -e "$dir/log/commits-$(git rev-parse "sync/$p").passed" ] ||
			die "a commit of sync/$p does not build on its own"
	done
	git update-ref refs/sync/checked "$top"
	echo "passed: $top"
}

suite_run() {
	gh run list -R "$fork" -w tests.yml -e workflow_dispatch -c "$top" \
		--json databaseId --jq '.[0].databaseId // empty'
}

# Whether commit $1 is main $2 with every branch of the patch namespace $3
# merged on it in turn, as they are, and nothing else.
is_stack_of() {
	want=$(for p in $patches; do git rev-parse "$3/$p"; done)
	have=$(git rev-list --reverse --first-parent \
		--format='%P -' --no-commit-header "$2..$1" | cut -d' ' -f2)
	[ "$want" = "$have" ]
}

# Sets top to the stack, and fails unless it is the upstream commit and
# every sync/<area> as they are.
is_stacked() {
	top=$(git rev-parse -q --verify refs/heads/spinbox) || return 1
	is_stack_of "$top" refs/sync/upstream sync
}

stacked() {
	! stopped || die "a conflict is still open in $PWD: finish it first"
	is_stacked ||
		die "the stack does not hold every sync/<area> as it is: run sync.sh rebase"
}

cmd_regenerate() {
	fetch
	! stopped || die "a conflict is still open in $PWD: finish it first"
	if is_stack_of origin/spinbox origin/main origin/patch; then
		echo "spinbox is already main and every patch/*: $(git rev-parse origin/spinbox)"
		return 0
	fi
	# shellcheck disable=SC2086
	stray=$(git log --no-merges --format='  %h %s' origin/main..origin/spinbox \
		--not $(for p in $patches; do echo "origin/patch/$p"; done))
	[ -z "$stray" ] || echo "dropped, as no patch/* branch holds them:
$stray"

	# The published merges teach rerere their resolutions, as in rebase.
	# shellcheck disable=SC2046
	sh "$here/stack.sh" origin/main "$@" \
		$(git rev-list --merges --first-parent origin/main..origin/spinbox) ||
		die "the stack conflicts in $PWD. Keep the two branches' edits apart, in a pull request to one of them, or name the resolution of the one that merged, origin/resolve/<branch>. First git merge --abort there"
	top=$(git rev-parse refs/heads/spinbox)
	is_stack_of "$top" origin/main origin/patch ||
		die "$top is not main and every patch/*: nothing was published"
	git push -q "--force-with-lease=spinbox:$(git rev-parse origin/spinbox)" \
		origin "$top:refs/heads/spinbox" ||
		die "GitHub took nothing. \"stale info\" is a spinbox that moved since: run this again"
	echo "published: spinbox is $top"
}

cmd_publish() {
	fetch
	stacked
	[ "$(git rev-parse -q --verify refs/sync/checked)" = "$top" ] ||
		die "$top has not passed sync.sh check"
	set -- "--force-with-lease=main:$(git rev-parse origin/main)" \
		"--force-with-lease=spinbox:$(git rev-parse origin/spinbox)"
	refs="refs/sync/upstream:refs/heads/main $top:refs/heads/spinbox"
	for p in $patches; do
		set -- "$@" "--force-with-lease=patch/$p:$(git rev-parse "refs/sync/old/$p")"
		refs="$refs sync/$p:refs/heads/patch/$p"
	done
	# shellcheck disable=SC2086
	git push --atomic "$@" origin $refs ||
		die "GitHub took none of it. \"stale info\" is a branch that moved there since rebase; a rule violation is the ruleset of patch/*, which takes this push only from someone on its bypass list"
	for p in $patches; do
		git update-ref "refs/sync/old/$p" "sync/$p"
	done
	git push -q origin --delete sync/spinbox
	echo "published: spinbox is $top"
}

case ${1:-} in
regenerate | status | rebase | check | publish)
	cmd=$1
	shift
	"cmd_$cmd" "$@"
	;;
*)
	echo "usage: sync.sh regenerate|status|rebase|check|publish" >&2
	exit 2
	;;
esac
