..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Kernel developers, security reviewers

upatch tree sync
================

``shirudo bpm tree sync`` brings a target up to the tree it follows. It
fetches the publication, applies the operations meant for the target and
measures each, and moves the target to a different tree when it is told
to. This page explains how a sync orders its writes so that it can stop
at any point, how the next sync finishes what a stopped one left, how a
target joins and leaves a tree, and what keeps a target on one tree.
:doc:`/concepts/upatch-trees` explains trees, and
:doc:`/reference/formats/upatch-tree` gives the documents, the checks
and the target's records. :src:`builtin-bpm.c` and
:src:`util/bpm_tree_state.c` are the reference.

Problem
-------

A sync changes three things that do not commit together: the upatches
loaded in the kernel, the measurement register in the TPM and the
target's records under ``/var/lib/shirudo/bpm``. It can stop between
any two of its writes, because the unit is killed, the machine loses
power or a write fails. An extend of the register cannot be taken back,
and the register has to hold each applied operation exactly once, in
order, for ``shirudo attest verify`` to fold it from the tree. The next
sync therefore has to tell an operation that was measured from one that
was not, from what the stopped sync left on disk.

A move to a different tree has the same problem across many steps. The
target unloads what the old tree loaded and measures the leave, and a
stop in between must not leave it on both trees, on none, or with the
old tree's upatches restored at the next boot.

Why the obvious approaches fail
-------------------------------

Committing the cursor before the operation loses the operation. A stop
after the commit leaves a cursor past an operation that never ran, and
the target never applies it.

Committing the cursor after the operation repeats it. A stop between the
extend and the commit makes the next sync apply the operation again, and
its second ``tree_op`` event leaves a register that no longer folds from
the tree, although no one tampered with the target.

Writing everything at once is not possible. A rename can make a set of
file writes atomic, but the extend happens in the TPM, and no file
system operation commits with it.

A sync therefore writes an intent record before it acts, and records
each extend in this boot's eventlog and then in its tree eventlog, in an
order that tells every stop point apart.

Steps of a sync
---------------

``tree_follow()`` runs one sync in this order:

#. It finishes a leave that an earlier sync recorded in
   ``tree-leaving.json``, see `Leaving a tree`_, whatever
   ``upatch-tree.conf`` names by then.
#. It reads ``upatch-tree.conf``, and exits 0 without one. With a
   ``shirudo://`` endpoint it asks the tree service, and an
   ``unassigned`` answer ends the run with exit status 0.
#. When the file or the service names a tree other than the one
   ``state.json`` names, it leaves that tree.
#. It fetches the publication at the reference and runs the checks of
   :ref:`upatch-tree-format`: signature, form, tree ID, the node it is
   for, generation, parent and head, and the mark of an earlier leave of
   the tree.
#. A target with no state for the tree walks back from the publication
   to the first one that names a snapshot and joins through it, and one
   whose state records a join it did not finish goes on with it, see
   `Joining through a snapshot`_.
#. It cuts the ``outcomes`` record back to ``last_seq``.
#. It walks back from the publication to the segment ``last_seq`` lies
   in, then forward through the segments, oldest first, each fetched by
   the digest the publication after it names and held to that digest,
   not to a signature. For each, it
   checks that the segment follows the state and starts from the
   target's history, completes an operation the stopped sync left in
   ``pending.json`` (the oldest segment only), records the segment in
   ``state.json`` and applies its operations.
#. It writes ``state.json`` once more, for a run of unmatched
   operations at the end.

Order of an operation's writes
------------------------------

:ref:`upatch-tree-format` lists the writes of an applied operation in
order. Table 1 gives what a stop after each leaves and what the next
sync does with it. The register extend and its eventlog record are one
step under the register lock (:ref:`register-lock`). The sync builds the
record once before the extend, so that a record too long for its buffer
fails before the register moves.

.. list-table:: Table 1. A stop after each write of an applied operation
   :header-rows: 1
   :widths: 24 34 42

   * - Stopped after
     - What it leaves
     - What the next sync does
   * - ``pending.json``
     - The operation's ``seq``, ``id`` and digest
     - Finds the operation in neither the tree eventlog nor this boot's
       eventlog, and applies it from the start
   * - Fetch of the artifact
     - The artifact under ``artifacts/``
     - The same, with the cached artifact while it still hashes to its
       name
   * - Load or unload
     - The upatch loaded or unloaded with its ``upatch_load`` or
       ``upatch_unload`` event, no ``tree_op`` event
     - The same. The load finds the payload loaded and counts it as
       done, and the unload finds no pin and returns
       ``already_unloaded``
   * - Register extend and eventlog record
     - The ``tree_op`` event in the register and in this boot's
       eventlog, the tree eventlog a line short
     - Finds the event among this boot's records, appends the tree
       eventlog line without a second extend, and writes the rest
   * - ``tree-eventlog`` line
     - A tree eventlog that replays to the root after the operation
     - Counts the operation as applied and writes the rest
   * - ``outcomes`` line
     - A line past ``last_seq``
     - Cuts it off, and writes it again while it completes the operation
   * - ``status/<id>``
     - The upatch's status
     - Writes it again
   * - ``state.json``
     - The cursor at the operation, ``pending.json`` still there
     - Removes a ``pending.json`` at or below the cursor

When the stop came inside the load, between its pins and its extend, the
next upatch command undoes the load before it acts, and the install that
applies the operation again is such a command
(:doc:`/internals/measurement-register`). A stop between the extend and
its eventlog record, inside one step of the table, leaves the register a
record ahead of the eventlog. Every later upatch load and unload, the
sync's among them, refuses with ``tampered`` until the next boot, as
after a load stopped there.

An operation whose selector does not match gets its ``outcomes`` line,
outcome 2, and moves the cursor in memory only. ``state.json`` commits
it with the next applied operation, the next segment recorded or the
write at the end of the sync. A stop before then leaves ``outcomes``
lines past ``last_seq``, which the next sync cuts off before it
evaluates those operations again. The passed-over operations before a
pending one are the exception. The stopped sync would have committed
the cursor at the pending operation, so recovery writes outcome 2 for
each of them without evaluating their selectors again.

Completing a stopped operation
------------------------------

``tree_recover_pending()`` completes the operation of ``pending.json``.
It asks two records whether the operation was measured, because each
answers for a different span. The tree eventlog under
``/var/lib/shirudo/bpm/upatch-tree/`` survives a reboot and is appended
after the extend. The eventlog of this boot is appended with the extend,
under the same lock, and starts over with the register.

#. A ``pending.json`` at or below the cursor is removed, because the
   cursor was committed past it and the publication may since have
   moved on to a segment that no longer holds it.
#. The operation has to be in the segment the state names, which is
   the oldest of the walk, because a sync records a segment before it
   processes any of its operations. Otherwise recovery refuses with
   ``ERANGE``.
#. The tree eventlog is replayed. A replay that ends at the root after
   the operation means that it was applied. A replay that ends at
   neither that root nor the root of ``state.json`` refuses with
   ``EKEYREJECTED``.
#. When the tree eventlog does not hold it, recovery looks for its
   ``tree_op`` record among this boot's records. Without the record
   the operation was not measured in this register, and the sync
   applies it again from the start. With the record, recovery appends
   the tree eventlog line and does not extend again.
#. Recovery then writes outcome 2 for the operations between the cursor
   and the pending operation, then that operation's outcome, its status
   and the state, and removes ``pending.json``. The answer of the install
   went with the stopped process, so an ``add`` whose upatch is not
   loaded gets outcome 3, the outcome of a module that is not loaded.

After a reboot the eventlog of the new boot holds no ``tree_op`` record,
so an operation measured in the old boot but missing from the tree
eventlog is applied again and measured in the new register. That
register started from the ``init`` event, which carries the projection
root of ``state.json``, the root before the operation, so the new boot
holds the operation once. An ``add`` whose upatch ``init`` restored
from its archive counts as done.

Joining through a snapshot
--------------------------

A target with no state for a tree finds the snapshot it joins through
by walking back from the publication at the reference: each segment is
fetched by the digest its successor names, until one names a snapshot
at its base. A head without operations names none, so the walk usually
takes one fetch, of the open segment. A publication that names a
snapshot itself is joined at once. The walk is refused past 1,048,576
operations back from the publication's base, and one that reaches
``seq`` 0 without a snapshot leaves the target to walk the tree from
its first segment. A snapshot that cannot be fetched, or is not the one
named, stops the sync under ``snapshot_fetch``: the target joins
through no other snapshot, and the next sync fetches the same one
again. The join is at the base of the segment that names the snapshot,
and the sync then applies that segment's operations and the ones after
it, as :ref:`upatch-tree-format` describes. The join
records ``join_seq``, ``join_history_root`` and
``join_manifest_digest`` in ``state.json`` before it applies the first
operation of the snapshot, and moves ``join_cursor`` in place of
``last_seq``. Each of its operations gets an ``outcomes`` line without
a history root, and the line the join writes when it is done, outcome 4
at ``join_seq``, follows them. The target's history starts at that
line. From then on ``last_seq`` is ``join_seq`` and the target syncs as
any target does.

A join that stops goes on with the snapshot ``state.json`` names, even
when the reference has moved to a publication that names a later
snapshot. ``join_cursor`` is a ``seq`` within that snapshot. A later
snapshot leaves out an ``add`` and its ``delete`` once the ``delete``
has withdrawn it from every target the ``add`` reaches, so a join that
switched snapshots partway could keep a upatch it loaded from the first
snapshot after the tree withdrew it. Recovery of an operation in flight
runs against the snapshot too.

A target with no state for a tree whose segments name no snapshot walks
back to ``seq`` 0, within the 1,048,576 operations of
``TREE_MAX_JOIN_OPS``. A target that has processed an operation walks
within the 65,536 of ``TREE_MAX_WALK_OPS``, because it holds the bpm
lock while it walks, and the lock stops its keepalive.

Leaving a tree
--------------

A target leaves its tree in the sync that finds a different tree named.
Figure 1 shows a tree service moving a target from tree A to tree B.
:ref:`upatch-tree-format` lists the steps and the records.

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

   Figure 1. A tree service moves a target from tree A to tree B.

Three rules set the order. A target never unloads for a tree it cannot
join, so the check walks B back to the newest segment that names a
snapshot and reads that snapshot, or walks B back to its first segment,
before anything is written. A recorded leave is finished
first by every sync, whatever the subscription names by then, so the
leave is recorded only once the checks that could stop it have passed.
The scan of what A loaded, which lists the archives that record A, runs
before the record for that reason. A reboot during the leave must not
bring A back, so each unload removes the upatch's archive, and an
archive the tree left without a load is removed too.

The record holds the start of the join of B that the check read: the
publication and, for a join through a snapshot, the snapshot with its
``seq`` and history root. The state of B is written from the record,
not from what the reference names later, so the join starts where it
was checked.

Each step can be made again, and Table 2 gives what the next sync does
after a stop. The rename takes the whole of A's state away at once and
the state of B is written after it, so a sync finds the target on one
tree or the other. ``init`` in between finds no ``state.json`` and
starts from a zero tree root.

.. list-table:: Table 2. A stop during a leave
   :header-rows: 1
   :widths: 34 66

   * - Stopped after
     - What the next sync does
   * - ``tree-leaving.json``
     - Makes the whole leave from the record
   * - Some of the unloads
     - Unloads the rest; an unload made before the stop finds the
       upatch unloaded
   * - The ``tree_leave`` event
     - Does not measure it again when it is the last tree record of this
       boot. After a reboot it unloads what ``init`` restored of A and
       measures the event again, in a register that started from A's
       root
   * - ``tree-left.json``
     - Writes the same mark
   * - The rename
     - Removes what is left of ``upatch-tree.left/`` and writes the
       state of B
   * - The state of B
     - Finds the target on B and only removes the record
   * - The removal of the record
     - Finds no leave to finish, because the run that stopped had left A

Rules that keep a target on one tree
------------------------------------

- One ``state.json`` names one tree. A sync refuses a publication of a
  tree other than the one its state names (``EINVAL``), so it never
  applies the operations of two trees to one state.
- A sync refuses a publication whose ``node`` is not the name of the
  target's attestation key (``EPERM``), so two targets with one
  ``state.json``, a clone and its source, do not take each other's. The
  check reads the TPM only for a publication that has ``node``.
- A target leaves its tree only when ``tree_id`` of
  ``upatch-tree.conf`` or a tree service names a different tree. A
  subscription with an ``oci://`` endpoint and no ``tree_id`` never
  does.
- The answer of a tree service moves a target only to a tree whose
  signed publication lists the target's tree in ``accepts``
  (``EPERM``).
- A leave is checked to the join before it is recorded, and a recorded
  leave is finished before the subscription is read.
- The leave unloads what the old tree loaded and removes its archives,
  so ``init`` never restores a upatch of a tree the target left.
- ``tree-left.json`` keeps the generation and cursor at which the
  target left each of its last 64 trees, and every sync refuses an
  older publication of such a tree (``ERANGE``).

Limits
------

A stop between the extend of a ``tree_op`` or ``tree_leave`` event and
its eventlog record leaves the target refusing every upatch load and
unload as ``tampered`` until the next boot.

The ``tree_op`` and ``tree_leave`` events do not check
``eventlog.max_bytes`` (:ref:`U6 <tm-u6>` in
:doc:`/security/threat-model`).

A recorded leave that cannot finish, because an artifact of the old tree
is damaged and the registry no longer serves it, fails every sync until
it can, and the target applies no operation of either tree meanwhile.

A sync that fails is not retried before the next run of
``shirudo-bpm-tree-sync.timer``, 60 to 75 seconds after the run that
failed started.

The Lean model and the CBMC harnesses of the sync leave out the join
through a snapshot and the syncs after such a join, whose history in
the ``outcomes`` record starts at the snapshot's ``seq``. The functional and end-to-end
tests below cover it.

Proofs and tests
----------------

The Lean 4 model ``Shirudo.TreeSync``
(:src:`testing/proofs/lean4/Shirudo/TreeSync.lean`) proves for any
history of syncs, stops after any write and reboots that the generation,
the cursor and the tree eventlog never go back, that each operation is
applied at most once and in order, in the tree eventlog and in this
boot's records, and that recovery appends an operation exactly when it
was measured or appended. The CBMC harnesses ``bpm-tree-sync-model``,
``bpm-tree-sync-application``, ``bpm-tree-sync-pending``,
``bpm-tree-sync-unpublished``, ``bpm-tree-sync-walk`` and
``bpm-tree-recovery-model`` check the C
against a restatement of the model's writes, and
``bpm-tree-leave-model`` and ``bpm-tree-leave-point`` the order of a
leave's steps and where it leaves the tree.
:doc:`/contribute/testing/proof-coverage` gives the bounds and
assumptions.

``t7106`` kills a sync after the register extend, ``t7108`` walks back
from a head to the segment that names a snapshot, stops a join in its
snapshot and a walk between and inside segments, and ``t7113``
passes a pending operation the target no longer matches. ``t7118``,
``t7121`` and ``t7122`` leave a tree for a tree joined from its first
segment or through a snapshot, the last from a tree the target cannot go
on in. ``t7119`` stops a move after the leave, and ``t7124`` refuses a
publication from before a leave when the target comes back. ``t7126``
joins through the snapshot of a segment the reference names in place of
a head. ``t9111``, ``t9122`` and ``t9125`` join through the snapshot of
the open segment, and ``t9122`` moves to another tree through the
snapshot of each.

Related
-------

- :doc:`/concepts/upatch-trees` for trees, tree services and tenants
- :doc:`/reference/formats/upatch-tree` for the documents, the checks
  and the target's records
- :doc:`/internals/measurement-register` for the register lock and the
  undo pass
- :doc:`/reference/eventlog` for the ``tree_op`` and ``tree_leave``
  events
- :doc:`/operate/run/deliver-packages` to have targets follow a tree
