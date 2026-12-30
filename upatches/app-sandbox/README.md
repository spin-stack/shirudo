# app-sandbox

The `app-sandbox` package installs the `app-sandbox` upatch, which puts
applications in sandboxes. A sandbox restricts every task that executed
one of its files, and the tasks those start, in three things:

- what it executes: its own files and those of the policies it names;
- where it connects and sends: the networks it names;
- which files it creates, renames and opens for writing or truncates:
  none whose name matches a pattern it denies.

The upatch holds the programs and the files that put a task in each
sandbox. The rules of the sandboxes come from config upatches in the
eight slots of the programs' `sandbox_slots` map: the
`app-sandbox-policy` package of `policy/` fills slot 0, and slots 1 to
7 take a config upatch each, as "Add the rules of one application"
below says. Slot k holds the rules of policy bits 8k to 8k + 7, 0x1
to 0x80 in slot 0 and 0x100 to 0x8000 in slot 1, so up to eight
sandboxes in each slot, and a task in sandboxes of two slots is held to
the rules of both.
Rules change more often than programs, and a new version of a config
upatch replaces its rules on a target without a load of the programs,
which stay attached. A sandbox that no loaded rules name, before their
load and between their unload and the next load, is restricted in
nothing.

The packages ship sandboxes for Apache httpd and PHP-FPM that keep a
web application from writing the PHP files it serves, from starting
other programs and from reaching beyond private networks: what an
attacker who found a hole in the application does first. Replace them
with sandboxes for your own applications.

The tree entry of `app-sandbox-policy` names the PHP2Shell advisories,
CVE-2026-109618 and CVE-2026-109619, as `fixes`, so that a backend that
reads the tree counts a node that loaded the rules as shielded against
them: a node loads them only after the programs, and keeps the programs
while the rules are loaded. The sandboxes do not close the hole in PHP:
a request can still run the attacker's code in the application. They
keep that code from leaving a PHP file behind, from running another
program and from connecting out. Upgrade PHP as well.

A sandbox restricts and never grants: a task in it keeps every limit it
had. It is not a boundary against root outside the sandbox, and a file
replaced after the load is a new file without the label, see "Limits".

## Define a sandbox

A sandbox has two parts. The `Beefile` of this package gives it a name,
a policy bit of the slot of its rules and the executables that put a
task in it, as a
`[[upatches.policy]]` table (see
`Documentation/reference/formats/beefile.rst`):

```toml
[[upatches.policy]]
id = "apache"
bit = 0x1
paths = ["/usr/sbin/apache2", "/usr/sbin/httpd"]
```

The last component of a path may be a pattern, as in
`/usr/sbin/php-fpm*` for the PHP-FPM of any version: the target labels
every regular file of the directory that matches it.

`policy/sandbox.toml` names the same bit under `[policies]` and gives
the rules of the sandbox, as the `README.md` of `policy/` describes.
`bpm build` of `policy/` fails when a bit there is not the one this
`Beefile` gives the policy of that name.

The rules hold up to 32 sandboxes with `exec`, 128 networks and 64
patterns. A task in two sandboxes, one that executed files of both, is
held to the rules of each.

## Build and publish

Build in a directory that holds shirudo's BPF headers and a `vmlinux.h`
(see `Documentation/start/guides/publish-package.rst`), the programs
before the rules:

```sh
shirudo bpm build upatches/app-sandbox --version 1.0.0 --keys-dir <keys>
shirudo bpm build upatches/app-sandbox/policy --version 1.0.0 --keys-dir <keys>
shirudo bpm push app-sandbox-1.0.0.bee oci://<registry>/<namespace>/app-sandbox --keys-dir <keys>
shirudo bpm push app-sandbox-policy-1.0.0.bee oci://<registry>/<namespace>/app-sandbox-policy --keys-dir <keys>
shirudo bpm tree append app-sandbox-1.0.0.bee oci://<registry>/<tree> --keys-dir <keys>
shirudo bpm tree append app-sandbox-policy-1.0.0.bee oci://<registry>/<tree> --keys-dir <keys>
```

Sign both with the same key: a target refuses rules that another key
signed than the programs. Append the programs first and delete them
last, because a target refuses rules whose programs are not loaded and
the unload of programs whose rules are; `tree sync` stops at either.

The tree entries have no selector, and the rules' entry has the
advisories above as its `fixes`, so every node that syncs the tree loads
the programs and the rules; on a node without the applications they
label no file and restrict no process. Add the same selector to both to
load them only where the applications run:

```toml
[upatches.tree.selector.labels]
role = ["web"]
```

`tools/put-shields`, and `make shields` with it, publishes both
packages with the other shields of `upatches/`, the programs first.

## Change the rules

Build a new version of `policy/` with the new rules, or sign them into
the package already built with `shirudo bpm config update`, then
replace the old rules in the tree:

```sh
shirudo bpm tree append app-sandbox-policy-1.0.0.bee oci://<registry>/<tree> --op delete --keys-dir <keys>
shirudo bpm tree append app-sandbox-policy-1.1.0.bee oci://<registry>/<tree> --keys-dir <keys>
```

A target unloads the old rules and loads the new ones in one `tree
sync`. The sandboxes restrict nothing between the two, and the
programs, their labels and the tasks' policy bits stay as they are.

## Upgrade the programs

The programs cannot be unloaded while the rules are loaded, so a new
version of `app-sandbox` goes in between a delete and an add of the
rules:

```sh
shirudo bpm tree append app-sandbox-policy-1.0.0.bee oci://<registry>/<tree> --op delete --keys-dir <keys>
shirudo bpm tree append app-sandbox-1.0.0.bee oci://<registry>/<tree> --op delete --keys-dir <keys>
shirudo bpm tree append app-sandbox-1.1.0.bee oci://<registry>/<tree> --keys-dir <keys>
shirudo bpm tree append app-sandbox-policy-1.0.0.bee oci://<registry>/<tree> --keys-dir <keys>
```

A target that syncs past the first append and not yet past the last
restricts no process. A delete of `app-sandbox` alone, with the rules
loaded, stops `tree sync` at that operation on every target. On a
target without a tree, `bpm uninstall app-sandbox-policy`, then `bpm
upgrade` and `bpm install <source>/app-sandbox-policy` do the same;
`bpm upgrade` with the rules installed stops at `app-sandbox` with
`base_in_use`.

## Add the rules of one application

A config upatch in slots 1 to 7 holds the rules of the sandboxes of
one application, so that they come and go without the rules of the
others. Its sandboxes are declared in the `Beefile` of this package
like every other, with a bit of the slot and their paths, because the
load of `app-sandbox` labels the files. `gen_policy.py` fails the build
of rules that restrict a sandbox with a bit of another slot, and the
programs ignore such rules on a target. An `exec` list may name a
sandbox of any slot, so that one application may start another. Build it as a copy of `policy/` with a
`sandbox.toml` that gives only its sandboxes, `app-sandbox-policy.bpf.c`
renamed for it, as the file name is the upatch's name, and in its
`Beefile` that source, another package name and tree id, and the slot
as the key:

```toml
[upatches.config]
base = "app-sandbox"
map = "sandbox_slots"
key = 1
```

A target refuses a config whose slot another config holds. Append it
to the tree after `app-sandbox`, as `policy/`, and delete it before.

## What a load does

The load of `app-sandbox` labels each path of the Beefile that exists
on the target with its policy bit, in the `security.bpf.shirudo.policy`
xattr, in the policy slot of the key that signed the package: slot 0 for
the installation's own keys, the slot its scope names for another
publisher's. The exec rule reads a file's bits in that slot alone, so
another publisher's labels on the same file change nothing. A policy
slot is not one of the eight slots of `sandbox_slots`, whose rules the
same key signs. shirudo
gives a task the bits of every file it executes, and its children
inherit them, so a task enters a sandbox at its next `execve()` of a
labeled file: restart the application after the first load. The load
of a config upatch puts its rules in its slot, and they apply from the
next hook a task reaches. An unload leaves the labels,
which restrict nothing once the upatch is gone.

Every refusal is `EACCES`.

## Try it with Apache

`demo/` in the source of this package holds a web server to try the
`apache` sandbox on: Apache httpd with PHP from the official
`php:8.4-apache` image, a site on port 8443 and `attack.php`, which
does from inside PHP what an attacker would next. `demo/build.sh` writes
the image's file system to an archive, and `demo/apache.sh` unpacks it
on a target and runs Apache from it in a chroot, with `/usr/sbin/apache2`
a hard link to its binary. `Documentation/start/guides/system-hardening.rst`
walks through it.

## Limits

- A path that does not exist at the load is not labeled, and a file
  that replaces a labeled one, as a package upgrade does, is a new file
  without the label, whether a path or a pattern named it. Load
  `app-sandbox` again after the application is installed or upgraded:
  unload the rules, then the programs, and load them in the other order.
- While the rules are replaced, between the unload of the old ones and
  the load of the new ones, a task in a sandbox is restricted in
  nothing.
- The file rules name files, not their contents: a descriptor that was
  open for writing before the task entered the sandbox, or that another
  process passes to it, still writes.
- The network rules cover `connect()` and the address of `sendmsg()`
  and `sendto()` on IPv4 and IPv6 sockets. Other address families pass,
  and so does what a task receives or accepts.
- Root outside a sandbox can remove nothing of it, as only shirudo's
  runtime sets the label, but a task that root starts from an unlabeled
  file is in no sandbox.

## Kernels and cost

The programs keep no state of their own: they read the task's policy
bits and the rules in each slot. A run takes the rules of each config
upatch whole, the old ones or the new ones, because the kernel keeps a
map taken from a slot until the run ends, so the programs are right on
every preemption model.

A task without a policy bit pays one task-storage lookup at each hook,
and none when it opens a file for reading; a task with one pays two
lookups on top for each slot that holds one of its bits, a slot and its
rules. The hooks are the LSM hooks of
`execve()`, `connect()`, `sendmsg()`, `socket()`, the creation, linking
and renaming of a directory entry, an open for writing and a change of
size. A task in a sandbox pays a scan of the rules on top: at most 128
networks, or 64 patterns of at most 64 bytes.
