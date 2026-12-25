..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Operators, security reviewers

upatch trees and tenants
========================

A upatch tree is a signed, append-only list of operations, each of which
loads or unloads one upatch on the targets its selector matches. The
operator publishes it to an OCI registry, and every target that follows
it applies the operations meant for it, in order, and measures each.
This page explains why a target follows a tree, how a tree grows and
serves targets that differ, how a target learns which tree it follows
and moves to a different tree, and what a tenant is.
:doc:`/reference/formats/upatch-tree` gives the documents and the
target's records, :doc:`/upatches/publish/publishing` and
:doc:`/operate/run/deliver-packages` the commands, and
:doc:`/internals/upatch-trees` how a target syncs a tree.

Why a tree
----------

A package reaches a target by name. ``shirudo bpm install`` installs the
package an operator names on one target, and ``shirudo bpm upgrade``
moves each installed package to the highest version its signed index
lists. What a target runs is then the set of packages installed on it,
target by target. The index says which versions exist, not which target
should run which upatch, or in which order.

A tree says both. The operator appends operations to one signed list,
and each target works out from its architecture, its kernel and its
labels which of them apply to it. Nothing is installed by hand:
``shirudo-bpm-tree-sync.timer`` runs ``shirudo bpm tree sync`` every 60
seconds, which fetches the newest publication and applies the operations
the target has not processed yet. Targets that apply the same
operations in the same order fold them into the same projection root,
which the next boot's ``init`` event covers, so the operator can predict
the register of a target from the tree
(:doc:`/concepts/measurement-register`).

Operations and generations
--------------------------

Each operation has a sequence number, ``seq``, that counts from 1 across
the whole tree, and is an ``add`` or a ``delete`` of one upatch, which
its ``id`` names. An ``add`` names the load artifact and a ``delete`` the
unload directive, each by the digests of its manifest, its layer and its
payload, so a registry cannot serve a different artifact in its place.
The operation digest, a SHA-256 over the ``seq``, the kind, the ``id``,
the selector and the artifact, is what the target measures when it
applies the operation.

There is no replace operation. A new build of a loaded upatch is a
``delete`` of the old build followed by an ``add`` of the new build,
because a target cannot load a second upatch under a name that is
loaded already. Nothing is ever removed from a tree either. A upatch is
withdrawn by a ``delete`` appended after its ``add``.

An ``add`` can carry ``fixes``, the IDs of the advisories its upatch
addresses, from the package's Beefile. The signature covers the list and
the operation digest does not, and the target never reads it. The
keepalive backend reads it to report which nodes a upatch shields from
which advisory (:doc:`/operate/backend/read/exposure`).

Every ``bpm tree append``, and every run of ``bpm tree merge`` that
appends, writes two generations of the tree, each numbered one above the
generation before it and naming that generation's manifest digest as
its parent. The first is the next generation of the open segment, the
part of the tree that holds the newest operations, and the second a
head, which holds no operations and which the tag moves to. Only the
head is signed: it names the segment by digest, and a target checks a
signature only on the publication the tag names. The
operations already published stay as they are, in the open segment or
in the sealed segments behind it (`Segments and snapshots`_). ``bpm
tree create`` signs a first generation without operations, which
targets can follow before the tree holds any.

A target records the generation it accepted and refuses an older
generation. It also keeps a history root, a hash over the digest of
every operation up to its cursor, whatever the outcome of each, which is
the same on every target at the same ``seq``. A publication whose
operations up to the cursor do not fold to that root is refused. A
registry can withhold the newest generation, but it cannot take a target
back to an older generation or give it operations other than those it
already processed (:ref:`R8 <tm-r8>` in :doc:`/security/threat-model`).

Selectors and node labels
-------------------------

A selector says which targets apply an operation. It can name
architectures, kernel release prefixes, kernel build IDs, kernel
configuration values and node labels, each as a list of values. A target
applies the operation when every key the selector names matches, and an
empty selector matches every target. The target evaluates the selector
itself, from ``uname``, ``/sys/kernel/notes``, its kernel configuration
and its node labels, so one tree serves targets of different kernels and
roles.

Node labels are ``<key>=<value>`` lines in ``etc/shirudo/node.labels`` of
the config image. The config image is signed, so root on the target
cannot change the labels an operation selects on. A target without
labels matches no selector that names a label.

A target processes each operation once, in ``seq`` order, and moves its
cursor past an operation whose selector does not match. A later change
of its kernel or its labels does not bring that operation back, so the
way to reach the target is a new operation. A selector the target cannot
evaluate, because its kernel configuration or its labels cannot be read,
stops the sync with the cursor before the operation, and the next sync
tries again. Figure 1 shows a target going through a publication.

.. figure:: /images/operate-tree-selectors.svg
   :alt: A target with kernel 7.4.0 on x86_64 and the label env=prod
         applies the operations with no selector or a matching
         kernel release, skips those for aarch64 and for env=canary,
         and ends with last_seq at the last operation.

   Figure 1. A target going through a tree publication. Skipped
   operations stay skipped.

Segments and snapshots
----------------------

A publication document holds at most 512 operations, and every append
signs it again whole. A tree therefore grows as a chain of segments.
``bpm tree append`` adds operations to the open segment until it holds
64, or the number ``--segment-ops`` gives, and then seals it. The
sealed segment's manifest stays as it is, under a ``segment-<k>`` tag
that only keeps registry garbage collection from removing it, and the
new operations start the next segment. Each segment names the sealed
segment before it by manifest digest, with the ``seq`` it ends at and
the history root there. The reference, ``stable`` by default, names the
head, which names the open segment the same way. Every generation of
the open segment is tagged ``segment-<hex>`` by its digest, for the
same reason, and a target reaches every segment by digest.

A target behind the head walks back from it through the open segment,
segment by segment, to the segment its cursor lies in, and then applies
the segments oldest first. The walk is refused past 65,536 operations
from the target's cursor, so a registry cannot keep a target walking
without end.

A target that has applied no operation of a tree would walk back to
``seq`` 1, fetching every segment twice, and its join would grow with
the length of the tree, up to the 1,048,576 operations a joining target
is allowed to walk. A snapshot shortens that join. An append that seals
a segment writes the tree's snapshot where the sealed segment ends: the
operations still in effect there. Those are each ``add`` that no later
``delete`` withdrew from every target it reaches, and each ``delete`` of
a upatch whose ``add`` the snapshot still holds. The segment the seal
starts names the snapshot's manifest by digest at its base, and so does
each later generation of it; the head names none. A target without a
state for the tree walks back from the head to the newest segment that
names a snapshot, applies that snapshot and then that segment's
operations, so its join costs what the operations in effect cost, at
most 4,096 of them, and at most one segment's operations. Once a target
has joined, it walks when it is behind and reads no snapshot. Figure 2
compares the three cases.

.. figure:: /images/concepts-tree-join.svg
   :alt: A tree of three segments, segment-1 with seq 1 to 64,
         segment-2 with seq 65 to 128 and the open segment with seq 129
         to 150, each naming the one before it as its base, and the
         signed head tagged stable at seq 150, which names the open
         segment.
         segment-2 names the snapshot at seq 64 and the open segment the
         snapshot at seq 128; the head names none. A target without a
         state fetches stable, the open segment and the snapshot at 128
         by digest, applies the snapshot, then 129 to 150. A
         target without a state in a tree without snapshots fetches
         stable, walks back through the open segment to segment-1 by
         digest, fetches each segment again and applies 1 to 128, then
         129 to 150. A target at seq 70 fetches stable, walks back
         through the open segment to segment-2, fetches both again,
         applies 71 to 128 and then 129 to 150, and reads no snapshot.

   Figure 2. What a target fetches and applies to reach seq 150 through
   a snapshot, by a walk from seq 0 and by a walk from seq 70.

The operator's signature on the publication the tag names, and the
digests from it through the open segment to the snapshot, are what
vouch for it. A target that joins
through a snapshot never sees the operations it leaves out, so its
projection root and its ``tree_op`` events differ from those of a target
that processed every operation, with the same upatches loaded. No
target compares a snapshot with the segments before it, so a wrong
snapshot reaches only the targets that join through it
(:ref:`R30 <tm-r30>` in :doc:`/security/threat-model`). A target fetches segments and snapshots
by digest, so the
registry has to keep them: :doc:`/upatches/publish/publishing` lists the
tags to keep.

Merged trees
------------

A target follows one tree. To give a group of targets the upatches of
several trees, such as a base tree and a network tree, the operator
publishes a merged tree. ``bpm tree create --merge-from`` names its
sources, each by repository and tree ID, and ``bpm tree merge`` brings
it to the union of what they hold. A run reads the operations in effect
at each source's head, which are the operations a snapshot there would
hold, and appends the operations that bring the merged tree to their
union. Figure 3 shows two runs.

Most of what a run appends are copies. A copy keeps the source
operation's kind, ``id``, selector, artifact and ``fixes``, takes the
merged tree's next ``seq`` and a new operation digest, and names the
original in ``from``. Its artifact stays in the source's repository,
where the target fetches it. When the sources no longer hold an ``add``
the merged tree holds, or hold a different build of its upatch, the run
appends a ``delete`` of that ``add`` first. Such a ``delete`` has no
``from``, and its artifact is the unload directive ``bpm tree append``
published beside the ``add``.

.. figure:: /images/concepts-tree-merge.svg
   :alt: Two source trees signed by one key, base with add kernel-obs,
         add xfs-fix, delete xfs-fix, then delete kernel-obs and add
         kernel-obs build 2, and net with add net-guard and add
         rpl-detector. The first merge run copies add kernel-obs from
         base 1, add net-guard from net 1 and add rpl-detector from net
         2 as seq 1 to 3 of the merged tree, and copies no operation of
         xfs-fix, which base deleted for every target. The second run,
         after base replaced kernel-obs, appends seq 4 delete kernel-obs
         without from, whose artifact is the unload directive tagged
         unload-kernel-obs-payload16, and seq 5 add kernel-obs from base
         5. The cursors in merge.sources move to base 3 and net 2, then
         to base 5 and net 2.

   Figure 3. Two runs of ``bpm tree merge`` over two sources. The first
   copies what they hold, and the second replaces the build that a
   source replaced.

A run fails before it publishes anything when two sources hold
different operations of one upatch for a target both select. The
merged tree keeps a cursor for each source, the ``seq`` it read the
source up to and the source's history root there. A run refuses a
source that ends before its cursor or whose history root there is
different, because the source was then replaced or rewritten below what
the merged tree copied. Until the next run, the merged tree lags its
sources.

The sources are signed by the key that signs the merged tree and
published at the same reference. A merged tree can be a source as well,
up to 8 deep, and no tree merges itself through its sources. ``bpm tree
append`` refuses a merged tree, so operations reach it only through its
sources.

To a target, a merged tree is a tree like any other. It has its tree ID,
sequence numbers, segments and signature, and the target never reads
``merge`` or ``from``.

Which tree a target follows
---------------------------

The config image names the tree a target follows in
``etc/shirudo/bpm/upatch-tree.conf``: the tree's repository, its
reference and, with ``tree_id``, the tree the publication there must be.
With many groups of targets, that takes one config image per tree. A
tree service takes the choice out of the image. The file names the
service with a ``shirudo://`` endpoint and, with ``ca_file``, the
authority that issued its TLS certificate, and at every sync the target
asks the service which tree it follows.
:doc:`/operate/run/deliver-packages` shows both setups and
:doc:`/reference/formats/tree-service` the messages.

The target's query carries the name of its attestation key and its
tenant's token, and the answer names a tree ID, a repository and a
reference, or no tree. The answer is not signed. The target fetches the
tree it names from the registry, verifies it against the signer set of
its config and holds it to the tree ID, the checks a tree the config
names gets too. A service can therefore name only trees the operator
signed. Among those, the target takes the service's answer. A target
that follows no tree yet takes whichever tree the service names, and a
target that follows a tree moves to any tree whose publication accepts
it (:ref:`R28 <tm-r28>` in :doc:`/security/threat-model`). A
publication can also name the one target it is for, by the name of that
target's attestation key, and every other target refuses it, whichever
service or config led there.

An ``unassigned`` answer leaves the target where it is, with what it
loaded. A service that does not answer leaves it there too, and the
target applies no operation appended to its tree until a later sync gets
an answer.

Tenants
-------

A tenant is a group of targets, such as those of one organization,
that the services beside shirudo keep apart from other groups. The
target knows no tenant. It reads a token from the file that the setting
``tenant.token_file`` names and sends it unchanged: to the enrollment
service with its enrollment request, to the tree service with its query,
and to the OTLP collector as ``Authorization: Bearer``
(:doc:`/reference/configuration`). Each service decides what the token
means. An enrollment service enrolls the target's attestation key into
the tenant the token names (:doc:`/reference/formats/enroll`), a tree
service answers by the token and the key's name, and a collector can
route records by the token.

In the example backend of :src:`tools/backend`, a tenant has a name,
which :doc:`/operate/backend/run/jobs/tenants-put` adds, and the backend
files each keepalive under the tenant its attestation key enrolled into.
Label sets, trees and SBOMs are kept per tenant as well, so two tenants
can each have a tree with the same tree ID, and the backend keeps them
apart as two trees.

The token belongs to a tenant, not to a target. Every config image of
the tenant holds the same token, and whoever can read one of those
images can read it. A query that carries the token and an attestation
key name does not show that the sender holds that key.
:doc:`/reference/configuration` says how to keep the token file in an
image.

When tenants sign their trees under different keys, a target cannot take
a tree of a different tenant whatever a tree service answers, because it
verifies every tree against the signer set of its config. Tenants whose
trees share a signing key rely on the tree service and on the
``accepts`` lists of their trees to keep their targets apart.

When a tree service names the tree, which tree a target follows is state
of the service, never of the ``shirudo`` binary. These parties learn it:

- the tree service, which decides it
- anyone who can reach the service and holds the tenant's token, from
  any config image of the tenant, and the name of one of the tenant's
  attestation keys, when the service answers by those two
  (:ref:`R28 <tm-r28>`)
- the registry, which serves the tree's publications and artifacts to
  the target
- the collector of the target's keepalive, which names the tree, its
  generation and the target's cursor
- a verifier of the target's evidence, which holds a ``tree_op`` event
  for every operation the target applied and a ``tree_leave`` event for
  every tree it left

Joining and leaving a tree
--------------------------

A target follows one tree at a time, the tree its ``state.json`` names.
It joins a tree with nothing of it applied, and takes the tree from
``seq`` 1 or through the snapshot of the newest segment that names one.
It leaves
that tree only when it is told to follow a different tree, in one of two
ways:

- A new signed config image names the other tree with ``tree_id``. The
  config's signature allows the leave.
- A tree service names the other tree. Its answer is not signed, so the
  target leaves only when that tree's signed publication lists the tree
  it follows in ``accepts``.

A subscription with an ``oci://`` endpoint and no ``tree_id`` never
makes a target leave. The target refuses a publication of a different
tree there.

``accepts`` is part of the publication. ``--accept-from`` of ``bpm tree
create`` and ``bpm tree append`` adds a tree ID to it, every later
generation carries the list, and ``--accept-none`` drops it. It is how
the operator says, under the signing key, which moves a tree service may
make. A canary tree that accepts the stable tree lets the service move
stable targets to the canary, and a stable tree that accepts the canary
tree lets them come back. Between two trees that accept each other, the
service can move a target back and forth, and each move unloads the
upatches of the tree the target leaves and measures the leave.

A target checks that it can join the new tree before it changes
anything. It then unloads every upatch the old tree loaded, each
measured as an unload with the reason ``tree_leave``, extends the
register with a ``tree_leave`` event over the old tree's ID and the
target's cursor and projection root in it, and records the new tree as
the tree it follows, with nothing applied. The same sync then applies
the new tree. A upatch both trees carry is unloaded and loaded again, so
the target runs without it for the length of one sync.
:doc:`/internals/upatch-trees` gives the order of the steps and what a
stop between them leaves.

Figure 4 shows a tree service moving a target from tree A to tree B.

.. figure:: /images/internals-tree-leave.svg
   :alt: A sequence of messages between a tree service, a registry, the
         target's bpm tree sync, the files under /var/lib/shirudo/bpm
         and the TPM. The sync sends its query with the AK name and the
         tenant token and gets the assignment of tree B. It fetches B,
         which is signed and accepts A, checks that B can be joined and
         scans what A loaded, writing no file. In a marked span it then
         writes tree-leaving.json, unloads each upatch of A with a
         upatch_unload event of reason tree_leave, extends the register
         with the tree_leave event, writes tree-left.json, renames
         upatch-tree away and removes it, writes the state.json of B
         with cursor 0 and removes tree-leaving.json. A stop in that
         span is finished by the next sync before it reads its
         subscription. The same run then fetches B and measures a
         tree_op event for each operation it applies.

   Figure 4. A tree service moves a target from tree A to tree B.

A target can come back to a tree it left, at a publication whose
generation is not below the generation it left at and whose head is not
below its cursor then. It keeps that mark for the 64 trees it left
last, in ``/var/lib/shirudo/bpm/tree-left.json``.

What a target records and measures
----------------------------------

A target keeps its state of the tree in sealed files under
``/var/lib/shirudo/bpm/upatch-tree/``:

- ``state.json``, with the publication it accepted last, its cursor
  ``last_seq`` and its projection root
- ``outcomes``, one line for every operation it processed, applied or
  passed over, with the history root after it
- ``tree-eventlog``, one line for every operation it applied, with the
  projection root after it
- ``pending.json`` while an operation is in progress, and the fetched
  artifacts under ``artifacts/``

When a target applies an operation, the load or unload of its upatch is
measured as any load or unload is, and the operation follows as a
``tree_op`` event over its ``seq`` and its operation digest. An ``add``
whose attach target is in a kernel module that is not loaded gets the
``tree_op`` event without a load, and the target records it as
``skipped: module not loaded``. An operation the selector passes over is
not measured. The projection root is a hash chain over the digest of
every operation the target measured, from 32 zero bytes.

``init`` does not sync the tree at boot. It restores the upatches the
tree loaded from their archives, like every archived upatch, and puts
the projection root of ``state.json`` into the ``init`` event. ``shirudo
attest predict --tree-root`` takes the same root, so the operator
predicts the register at boot of a target that follows a tree from that
root and the archived upatches (:doc:`/operate/run/attest`).

The keepalive reports where the target is in its tree: the tree ID, the
generation, the cursor, the projection root and a mask of two bits for
each operation of a window of up to 512, which tells applied, passed
over, not loaded and not reached apart
(:doc:`/reference/formats/keepalive`). The example backend compares the
targets at the same place of a tree. The TPM quotes the keepalive, but
root on the target can have it quote a body of root's choosing, so the
evidence that ``shirudo attest verify`` checks is what shows which
operations a target applied (:ref:`R17 <tm-r17>` in
:doc:`/security/threat-model`).

Limits
------

The registry decides what a target sees of a tree. It can withhold the
newest generation or a segment, which stops the target where it is, and
keep serving a stale tag, which the target takes for current until a
later one reaches it (:ref:`R8 <tm-r8>`).

A tree service decides which of the signed trees each target follows,
within the ``accepts`` lists, and can move a target between trees that
accept each other as often as it answers (:ref:`R28 <tm-r28>`).

A snapshot is checked against the signature of the publication that
names it, not against the segments it stands for (:ref:`R30 <tm-r30>`).

The ``tree_op`` and ``tree_leave`` events do not check
``eventlog.max_bytes`` (:ref:`U6 <tm-u6>`).
:doc:`/security/threat-model` describes each of these.

Related
-------

- :doc:`/reference/formats/upatch-tree` for the publication, the
  snapshot and the target's records
- :doc:`/reference/formats/tree-service` for the tree service messages
- :doc:`/internals/upatch-trees` for how a target syncs and leaves a
  tree
- :doc:`/upatches/publish/publishing` to publish to a tree and merge
  trees
- :doc:`/operate/run/deliver-packages` to have targets follow a tree
- :doc:`/concepts/upatches-and-packages` for packages and indexes
