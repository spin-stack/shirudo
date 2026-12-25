---
name: commits
description: "Writes shirudo's commit messages and shapes a series of commits. Covers one logical change per commit, the subject `area: imperative summary` in at most about 70 characters, a body of about ten lines for most commits that says what was wrong before what the change does and leaves out what the diff shows, charts for races and call chains, the Fixes:, Link:, Co-developed-by: and Signed-off-by: trailers, and the checks a message passes. Use before every git commit in shirudo, for code, documentation, tests, scripts and CI alike, and when rewording, splitting, reordering or squashing commits."
---

# Commits

Load this skill before you commit anything.
`Documentation/contribute/code/contributing.rst` is the reference for
the message, the sign-off and the tags; this skill is how to apply it.
A message is short and says why the change is needed. It gives the
problem and its impact first, then what the change does about it, at a
high level. The diff shows the rest, so leave it out.

## Before you commit

When a change adds or moves an external dependency or its manifest, check
`.github/dependabot.yml`. Add uncovered manifest directories for
supported ecosystems, and give unsupported dependency sources an
explicit update path in the relevant skill or documentation.

Pin every new container image reference as
`<image>:<tag>@sha256:<digest>`. Use the image index digest for a
multi-architecture image. Apply this to Dockerfiles, Containerfiles,
workflow `container:` fields and `docker run` commands.

1. One logical change per commit, and each commit builds and passes on
   its own, so the history bisects. A refactor, a mechanical change and
   a behavior change are separate commits, the refactor first. A copy
   or a bug found along the way is fixed in a separate commit before
   the change that needed it.
2. The same commit updates the pages, the skills and the proofs that
   describe what it changes (AGENTS.md), and makes no other change.
3. Read `git log --format=%s -- <the files>` for the area prefix the
   files take and how recent messages there read.
4. Write the message as "The message" below says, and read it through
   the `writing` skill and its check.
5. Add the tags of "Tags". In this fork (spin-stack/shirudo) an agent
   signs off as the repository's configured user, with `git commit -s`,
   on the owner's authorization in AGENTS.md ("Commits"); it never
   signs off as anyone else, and never as itself.
6. Check the commits, and reword until `check-style.sh`, the `awk`
   line and `check-dco.sh` all pass:

   ```sh
   git log --reverse --format='--- %h%n%B' origin/main..HEAD |
   	awk '/^--- /{c=$2; next} length > 75 && !/^  / && !/^[A-Z][a-z]+(-[a-z]+)*: / {print c": "$0}'
   .github/scripts/check-style.sh origin/main..HEAD
   .github/scripts/check-dco.sh origin/main..HEAD
   ```

   `check-style.sh` refuses a subject past 75 characters but not a long
   body line, so the `awk` line is the only check of the body's width;
   indented lines are quoted output and tags are never wrapped: both are
   exempt. After editing a message by script, rewrap the whole
   paragraph, not the line that changed. `check-dco.sh` fails until the
   person who submits the series signs it off.

   Then count the lines of prose in each body. Past 12, reread the
   message against "Leave out" in "The message", and check whether it
   holds two changes:

   ```sh
   git log --reverse --format='--- %h%n%b' origin/main..HEAD |
   	awk '/^--- /{if (n > 12) print c": "n" lines"; c=$2; n=0; next}
   		/^[^ \t]/ && !/^[A-Z][a-z]+(-[a-z]+)*: / {n++}
   		END {if (n > 12) print c": "n" lines"}'
   ```

   A hit is a question, not a failure. A race or a design change can
   need more.

## The message

`Documentation/contribute/code/contributing.rst` sets the form: the
subject `area: imperative summary` and the body wrapped at 75 columns,
the problem and its impact before the change.

The subject names one change, specifically ("seal: refuse the runtime
to a task that shares its file system context", not "seal: fixes").
It takes at most about 70 characters, and `check-style.sh` refuses
more than 75. A subject that does not fit usually holds two changes, or
details of one that belong in the body.

Write the body for a reviewer who reads it once. Most commits need
about ten lines of prose, in two parts:

1. What was wrong or missing before, and who sees it: the refused load,
   the wrong output, the warning a user gets for nothing. Quote what
   the program printed.
2. What the change does about it, at the level the reviewer checks the
   diff against, not line by line. Start with the verb: "Remove the
   option.", "Return NULL for such a value."

Ten lines is an approximation. A complex change takes more, as long as
each added line is reasoning the reviewer lacks. A race can need a
chart and four paragraphs, and deleting dead code one sentence.

Leave out what the diff, the pages and the tags already say:

- The tests and pages the commit changes. The diff lists them.
- A list of the tiers or VM families that passed. CI runs them all.
- Each command, file or output the change reaches, where a word for
  their class covers them: "every JSON writer", not each by name.
- More than one comparison with what another command does. Keep the
  one that justifies the change.
- Details that the help, the page or the code states: each JSON key,
  each edge case and its value.
- History past the commit that brought the bug, which `Fixes:` names.
- A second change. A paragraph about another fix, or one that starts
  with "Also", is a separate commit.

Add only what the reviewer needs and the diff does not show:

- A short reproducer: the command or the small program, and what it
  printed.
- A chart, where it explains a race or a call chain faster than prose
  ("Charts").
- An alternative that was rejected, and why.
- For code that changes or goes, why it once made sense and why that
  reason is gone, citing the commits that added it and that broke it.
- For an interface change, the old and the new call in a short snippet.
- For a mechanical change, the exact command that made it, `git grep
  -l ... | xargs sed -i ...`, how to review it, for instance with
  `git show -w`, and the cases fixed by hand.
- What the change leaves alone where a reviewer would expect more, and
  what the full fix would be and why it waits.
- What was tested that CI does not run, such as a manual run on
  hardware, and what could not be tested.

Write short, plain sentences, one idea each, in plain paragraphs
without headings, and drop any sentence the reviewer would not miss.
Quote what a program printed, an error, a log line or a call trace, as
it printed it. Quoted text has no column limit and is never folded. A
side note, such as advice for a backport or a nit outside the change,
goes in a `[ ... ]` paragraph after the main text.

A revert has the subject `Revert "<subject>"` and starts with `This
reverts commit <hash> ("<subject>").`, then gives the symptom as
reported, why it is reverted rather than fixed now, and what comes
next. A partial revert says what it keeps.

A message at the length most commits need:

```
upatch: remove --no-precheck from load and unload

bpm skips the pre-flight when it loads or unloads the upatches of a
package. It asked for that with --no-precheck, so every bpm install,
upgrade, removal and tree sync printed a warning about an option its
user never gave:

  upatch load: --no-precheck, pre-flight state check skipped

No other caller passes it. The tests did, on nearly every load and
unload, so the pre-flight a real load runs was almost never tested.

Remove the option. bpm keeps the skip as a field of the options
struct, and the tests run their loads with the pre-flight.
```

## Tags

The tags go in one block at the end, one per line, as
`contributing.rst` defines them under "Tags".

- `Fixes:` names the commit that brought the bug, by its first twelve
  hash characters and its subject, both filled in by git, never typed:

  ```sh
  c=<commit>
  git cat-file -e "$c" &&
  	printf 'Fixes: %s ("%s")\n' "$(git rev-parse --short=12 "$c")" \
  		"$(git log -1 --format=%s "$c")"
  ```

  Use it on every fix whose origin is known, documentation fixes
  included. Before amending or folding a fix into an earlier commit,
  check that the commit is not on `origin/main` yet
  (`git merge-base --is-ancestor <commit> origin/main` exits 1): a
  published commit gets the fix on top, with `Fixes:`.
- `Link:` points at a report or a discussion; the message still makes
  sense without following it. `Closes:` follows a `Reported-by:` when
  the commit fixes the whole report.
- `Co-developed-by:` is followed at once by that person's
  `Signed-off-by:`, and the sign-offs keep the order of the work. A
  contributor's commit taken over keeps its author, and a rework is
  said in the message, not in a note between the sign-offs.
- Every name in the author, a `Signed-off-by:` or a `Co-developed-by:`
  is a person's full name, a given name and a surname, capitalized,
  with an address the person answers at: `check-dco.sh` refuses a
  handle, a given name alone, a name in lowercase, a noreply address
  and anything called `[bot]`.
- `Reported-by:`, `Suggested-by:` and `Cc:` may credit someone who
  acted in public; every other tag needs that person's permission.

## Charts

An ASCII chart earns its place for:

- a race: show the window, side by side, rather than describe it;
- an error path seen from several callers, where one cleans up what
  another already did;
- a call chain across layers where the bug shows on one path only;
- the order of steps, as in a load's pins, archive and extend, or
  `init`'s phases.

Function names only, no file paths or line numbers, and only the
functions that matter. A state or an outcome goes in plain words under
the function name. A race takes one column per racing context: a
command, root, a CPU, a kworker.

A race, a load that root stops between its pins and its extend:

```
 shirudo upatch load                root
 upatch_load()
 |-upatch_apply()
 | \-attach_and_pin_progs()
 |   The links are attached
 |                                  kill -9 <pid>
 |                                  The load ends here
 \-upatch_chain_event_locked()
   Never runs: pins without a record in the register.
```

A call chain where the bug shows on one path, an exec that fails past
its point of no return:

```
 load_elf_binary()
 |-begin_new_exec()
 | \-security_bprm_committed_creds()
 |   The task now holds runtime authority
 |
 \-create_elf_tables()
   Fails: SIGSEGV, and the core dump runs as the task
   \-coredump_file()
     Unlinks the core_pattern path with that authority.
```
