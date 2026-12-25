..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo bpm tree sync
=====================

Load and unload upatches on a target as the operations of the signed
upatch tree it follows say, and measure each change.

Runs on: target, as root with the runtime binary. It takes the BPM lock.
Requires: a ``upatch-tree.conf``, or a leave that an earlier sync
recorded; without either it exits with 0. Changes measured state: yes.

Usage
-----

.. code-block:: none

   shirudo bpm tree sync [--dry-run] [--report <path>]

Description
-----------

``tree sync`` applies the signed upatch tree that
``etc/shirudo/bpm/upatch-tree.conf`` of the config image, or
``/etc/shirudo/bpm/upatch-tree.conf`` without one, names (``endpoint``
and ``reference``), or the one a tree service names when the file's
``endpoint`` is ``shirudo://``. Without that file it finishes a leave
that an earlier sync recorded, as step 1 says, and otherwise exits with
0 without reading its options. It exits with 0 as well, and applies
nothing, when the registry answers 404 for the manifest at the
reference, or for a layer that manifest names, and the node has no
``state.json``: the tree has not published yet, as ``tree append`` takes
it, and there is nothing to apply. With ``state.json``, the node was
shown a publication there, and either 404 fails the sync.

#. It finishes a leave that an earlier sync recorded in
   ``/var/lib/shirudo/bpm/tree-leaving.json`` and did not finish, also
   without a ``upatch-tree.conf``.
#. Unless ``--dry-run``, it loads each archive boot restore held,
   ``/var/lib/shirudo/upatches/<name>.upatch.held``, that records the
   tree ID of the node's state, as that tree's add: a measured load that
   checks its uprobe targets and removes the held archive. That comes
   before it asks the tree service or the registry, so neither can put
   off a upatch boot restore left for this sync (:ref:`only-observes`). It loads one only for an add
   ``state.json`` still holds with the payload the held archive carries,
   and reads it from one file it opens below the sealed archive directory,
   refusing a mount on the way. One that fails to load stays held,
   ``status`` lists it under ``BinariesCovered``, and the sync goes on.
#. When the file's ``tree_id`` names
   another tree than the state does, it leaves the tree of the state: it
   unloads what that tree loaded, measures the leave, drops the tree's
   state and records the tree named as the one it follows, with nothing
   applied, as "Leaving a tree" in :doc:`/reference/formats/upatch-tree`
   has it. It stays on its tree when it cannot join the tree named.

   With a tree service, it first sends the name of the target's
   attestation key and the token of its tenant, which
   ``tenant.token_file`` of ``shirudo.conf`` names
   (:doc:`/reference/configuration`), to the service and reads the tree
   ID, the repository and the reference from the answer
   (:doc:`/reference/formats/tree-service`). They take the place of the
   file's from there on, with one difference: the target leaves its tree
   for the one the service names only when that tree's publication lists
   the target's tree in ``accepts``. A service that answers
   ``unassigned`` ends the sync with exit status 0, a message and a
   report whose ``assigned`` is false, and the target unloads no upatch.
   A service that cannot be reached fails the sync, and the target keeps
   what it has loaded.
#. It fetches the publication, refuses one of another tree than the
   file's ``tree_id`` names, when it names one, one whose ``node`` is
   not the TPM name of the target's attestation key and, with
   ``node_bound = yes`` in the file, one without ``node``, and checks the
   publication's tree ID, generation, parent and sequence numbers
   against the state in ``/var/lib/shirudo/bpm/upatch-tree/state.json``.
   A node that has applied no operation of the tree is refused a
   publication from before it left that tree.
#. It drops from ``upatch-tree/outcomes`` what a sync that stopped left
   past the recorded ``last_seq`` and refuses a record that does not
   cover it.
#. When the publication starts past the recorded ``last_seq``, as a
   head does once the node is behind it, it walks back through the
   segments by their digests to the one ``last_seq`` lies in, and
   refuses the walk when a publication on the way starts more than
   65,536 operations past ``last_seq``, or 1,048,576 when the node has
   processed none. A head starts at its own ``seq``. It then takes the
   segments oldest first, the publication last.
#. It refuses a segment that does not start from the node's
   ``history_root`` at its base, or whose operations up to ``last_seq``
   are not the ones the node processed. It completes an operation a
   sync left in progress and records the segment in ``state.json``.
#. For each new operation whose selector matches the node labels
   (``etc/shirudo/node.labels`` of the config image, or
   ``/etc/shirudo/node.labels``), it fetches and verifies the artifact,
   loads (``add``) or unloads (``delete``) it, extends the register with
   a tree event and records the new projection root. It measures an
   ``add`` whose kprobe target module is not loaded without loading it,
   records it as ``skipped: module not loaded`` and counts it in
   ``module_skipped`` of the report. Every new operation, matched or
   not, gets its line in ``outcomes``. An ``add`` records the node's
   tree ID on the upatch's archive, also when it finds the payload
   already loaded, and a ``delete`` unloads only a upatch whose archive
   records no tree or that ID. ``upatch load``, ``upatch unload`` and
   package installs and removals are refused with ``tree_bound`` for a
   upatch a tree loaded, also while boot restore holds its archive.
#. It prints a JSON report to standard output, or to ``--report``,
   also when it fails.

A failure names its phase as :doc:`/reference/failure-categories` lists
them, and the sync applies no operation past it. The walk, its limits
and the time a joining node takes, which grows linearly with the tree,
are in :doc:`/reference/formats/upatch-tree`; both limits are to be
revisited on live clusters.

With ``--dry-run``, it reports which operations would apply and applies
none of them. It fetches and checks every segment of a walk, but records
no segment, writes no line for a new operation and reports the recorded
``last_seq``. It still drops the leftovers in ``outcomes`` and completes
an operation left in progress. It reports a leave it would make or
finish in a message and under ``leaving`` of the report, without making
the leave. That report counts no operation, because the dry run does
not go on to the tree the target would join.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success, or ``tree sync`` without a configured tree.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.
       Also a ``--report`` path that is too long.

Files and environment
---------------------

- ``/etc/shirudo/bpm/upatch-tree.conf``, ``/etc/shirudo/node.labels``,
  or the same paths in the config image
- ``/var/lib/shirudo/bpm/upatch-tree/`` and
  ``/var/lib/shirudo/bpm/tree-leaving.json``, and
  ``/var/lib/shirudo/locks/bpm.lock``
- ``tenant.token_file`` of ``shirudo.conf``, with a tree service
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. The timer services read them from
  ``/etc/shirudo/bpm/environment``. See :doc:`/reference/environment`.

Examples
--------

Preview a tree sync:

.. code-block:: console

   target# shirudo bpm tree sync --dry-run --report=/tmp/tree.json

Related
-------

- :doc:`bpm`
- :doc:`bpm-tree-show`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/reference/formats/tree-service`
- :doc:`/reference/failure-categories`
- :doc:`/reference/systemd-units`
- :doc:`/concepts/upatch-trees`
