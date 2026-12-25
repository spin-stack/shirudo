---
name: sync-upstream
description: Brings the fork spin-stack/shirudo up to shirudo-dev/shirudo's main, rebases its patch/* branches, rebuilds and publishes spinbox, and moves spin-stack/machine to it. Use when asked to sync with upstream, to update or rebase the patch branches, to regenerate spinbox, or to take a new shirudo into machine.
---

# Sync with upstream

`.github/spin/sync.sh` does the mechanical part and says what stopped
it. This page is the part it cannot do: what to review, and what comes
after it. Its header and the one of `stack.sh` describe the branches.

Run it from a checkout of `spinbox` or `patch/fork`. It works in its own
clone, `~/.cache/spin-sync/shirudo`, so no checkout changes.

To regenerate `spinbox` after a pull request merged into a `patch/*`
branch, `sh .github/spin/sync.sh regenerate` is all it takes. The steps
below are for following upstream.

## Steps

1. `sh .github/spin/sync.sh status` lists the files each branch and
   upstream both changed. It refuses when the fork's `main` holds a
   commit of its own: move that commit to its area's branch first, and
   ask the owner before `main` is moved back.
2. `sh .github/spin/sync.sh rebase`. At a conflict, read the upstream
   commit before resolving (`git log -p origin/main..refs/sync/upstream --
   <file>`), continue the rebase in the clone, and run it again.
3. Review what it lists as changed, dropped or added. A dropped commit
   must be one upstream took. Then go through "What a clean merge hides".
4. Commit each adaptation on the `sync/<area>` branch it belongs to, as
   the `commits` skill says, and run `rebase` again. Run `check-style.sh`
   on those commits and the proofs they reach (the `proofs` skill):
   `check` does neither, since the branches hold published commits whose
   trailers checkpatch refuses.
5. `sh .github/spin/sync.sh check` runs shirudo-ci's jobs in its image
   here, and the CI suite, with the VM tiers, and every proof on GitHub. A
   job that passed is not run again on the same commit.
6. Test the checked commit in machine, as below, before publishing.
7. `sh .github/spin/sync.sh publish` moves `main`, every `patch/*` and
   `spinbox` in one atomic push. It rewrites shared branches: it needs
   the owner's word for this sync. Never change or disable a ruleset to
   get it through; report the refusal.

## What a clean merge hides

Each of these merged without a conflict or built cleanly, and broke
something at run time:

- A number both sides gave out. Upstream took attach kind 14, which the
  fork had used for tcx, and an archived upatch no longer loaded at boot.
  Compare every enum, record type, tag and section identifier the fork
  adds with what upstream added. The fork's kinds start at 128 for this
  reason; a number that has to move keeps being read under its old value.
- A format that became stricter. Upstream began to refuse JSON that is
  not in RFC 8785 form, and trees published before that stopped
  verifying. For each changed parser or verifier, ask whether what is
  already on a target or in a registry still passes.
- A file machine or spin copies or checks: the units under `systemd/`,
  the options they pass, the paths under `/run/shirudo`.
- A fixture or a test double the fork added, which upstream's new check
  now refuses.

## machine

In spin-stack/machine, in a worktree of its own, following its
`AGENTS.md`:

1. Before publish, set `pin:` of shirudo in `versions.yaml` to the commit
   `check` pushed as `sync/spinbox`, and do not commit that. Build shirudo
   and run `boot:shirudo` and `boot:shirudo-upgrade`: a machine the newest
   release installed, its upatches archived, boots on the new build. A
   fresh root cannot show a broken upgrade.
2. Publish starts `.github/workflows/machine.yml`, as every push of
   `spinbox` does, which has machine's `refresh.yml` propose the new
   commit. The pull request merges itself once its checks pass. One it
   leaves open has a kernel patch that moved or a check that failed:
   finish it and merge it. To start it by hand:

   ```sh
   gh workflow run refresh.yml -R spin-stack/machine -f shirudo=true
   ```

3. A release of machine is a deployment: leave it to the owner.

## Report

Say which commit of upstream the fork is on, the commits dropped and
adapted, what `check` and the machine boots showed, the proofs that did
not run or finish, and anything already published that the new version
refuses.
