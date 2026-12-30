..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm tree merge
======================

Bring a merged upatch tree to the union of what its source trees hold,
and publish the next generation.

Runs on: operator host, through the ``shirudo-build`` helper.
Requires: the signing key and certificate. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm tree merge oci://<registry>/<repository> --tree-id <id> [<merge-options>]

Description
-----------

``tree merge`` brings the merged tree at ``<repository>:<reference>`` to
the union of what its sources hold, writes the next generation of its
open segment and the signed head after it, as an append does, and prints
``oci://<registry>/<repository>:<reference> <digest>``. When the tree
already holds the union, the run publishes no generation, prints no line
and exits 0. The tree keeps the ``node`` that ``tree create`` or ``tree
append`` named in it, and takes none from a source.
:doc:`/reference/formats/upatch-tree` has the keys it writes.

The run reads the sources from the ``merge`` key of the tree's own
publication, and each source with the certificate of the merged tree. Of
each source it takes the operations in effect at its head, as a snapshot
holds them: the snapshot the source's open segment names and that
segment's operations. For a segment that names no snapshot it walks
back through the sealed segments to the last one that names one,
or to ``seq`` 0, and applies every segment after it; a source with more
than 4096 operations in effect is refused. The order the tree names its
sources in does not change what the run appends.

The union is taken one upatch name at a time. The operations a source
holds of a name are its block, and two operations are the same when
their ``op``, ``id``, ``selector`` and payload digest are. The selectors
of the name's operations in every source cut the nodes into classes,
each of nodes they all select alike. A node's class is set by the
longest release prefix they name that its kernel release continues, by
its architecture, its build ID and its value of each ``kconfig`` option
and label key where they name that value, and a node ``uname()`` fails
on is one more class. A name whose selectors tell at most 4096
classes apart is taken by its classes, any other by its selectors.

By its classes, a block leaves out a ``delete`` that, after the
operations before it that the block keeps, finds the upatch loaded on no
class it selects. A snapshot keeps the ``delete`` that took a canary
back from some nodes of an ``add``, behind the ``delete`` that made room
for the canary there, and the later of the two unloads the upatch from
no node. A block is cut into parts after each operation where no class
is selected by an operation up to it and an operation after it. Two
builds of a upatch for nodes no selector shares are two parts, and an
``add`` with a ``delete`` that takes it from some of its nodes is one.
The parts are taken in the order of the sources' tree IDs:

- A part is taken when no class it selects is selected by a part taken
  before it.
- A part that selects the classes of a part taken before it, and leaves
  each of them with the same payload or with none, is not taken. A
  canary one source ran and took back, or a build it added again after
  a ``delete``, loads on every node what another source's single
  ``add`` loads, and the source with the lower tree ID gives the
  operations.
- Any other pair is refused with ``bpm tree merge: tree <id> at seq <n>
  and tree <id> at seq <n> both hold <name> for a node both select, and
  not the same operations of it; nothing is published``, the lower tree
  ID first whichever source is named first. One of the two trees has to
  delete the upatch or narrow its selector.

An ``add`` for two architectures in one source and an ``add`` for each
of them in another are refused: neither part of the second selects the
classes of the first.

By its selectors, a block is cut into parts after each operation where
no operation up to it selects a node that an operation after it selects,
by the rule of the XDP class check of ``tree append``; a snapshot holds
no ``delete`` whose selector every ``add`` before it excludes. A part
several sources hold alike is taken once, as a copy from the source
with the lowest tree ID among them, parts that differ are all taken
when no operation of one selects a node an operation of another
selects, and any other pair is refused with the same message. A canary
taken back and a build added again are refused there.

A merged tree named as a source holds the parts of its sources, so
the run refuses or takes it as it would those sources in its place.

The union counts what it compares, so that a run ends in bounded time
whatever its sources hold. By its classes, a name counts each value its
selectors compare with the values that set the classes, and each class
each of its operations is tested on. By its selectors, a comparison of
two selectors counts the product of their sizes, a selector's size
being 1, plus 1 for each architecture, build ID, ``kconfig`` or label
key and value it names, and 2 for each release prefix. A union that
counts more than 4,294,967,296 is refused with ``bpm tree merge: the
union reaches its limit of 4294967296 comparisons at <name>; nothing is
published``.

The run then compares the union with what the merged tree holds, by
name in byte order and, of a name, part by part. No node is selected by
two parts of a union, so the run changes one part and leaves the nodes
of the others alone. Each part of the union's block, in the union's
order, claims the operations the tree holds of it: the longest start of
the part that the operations no part before it claimed hold in the
part's order. A part is in place when no operation left unclaimed
selects a node that an operation the part claimed selects, by the rule
of the XDP class check of ``tree append``. The run appends, of each
name:

- A ``delete`` of each ``add`` the tree holds that no part in place
  claimed, under that ``add``'s selector, from the newest ``add`` to the
  oldest. A node holds the newest ``add`` that selects it, and a
  ``delete`` whose directive unloads another payload stops its sync, so
  the first ``delete`` to reach a node unloads what it holds.
- The operations of each part in place that follow the start the tree
  holds. A part the tree holds whole adds no operation.
- Every other part whole.

With a build of a upatch for the site ``east`` from one source and a
build for the site ``west`` from another, a run after the first source
deleted its build appends the ``delete`` of that build alone, and no
node of ``west`` gets an operation. A part that is not in place is
deleted and taken again whole: an unclaimed ``delete`` may have taken
it from a node the two select, and the ``delete`` of an unclaimed
``add`` reaches that node too.

A comparison of an unclaimed operation with a claimed one counts the
product of their selectors' sizes, as above, toward a limit of
4,294,967,296 that the run keeps apart from the union's. Past it no part
the run still has to compare is in place: the run deletes and takes it
again, and its nodes unload the upatch and load the same build. The run
then warns ``bpm tree merge: finding the parts of the union that tree
<tree-id> holds in place reaches the limit of 4294967296 comparisons at
<name>; every part still to compare is deleted and taken again, and its
nodes unload the upatch and load the same build`` and publishes the
generation.

A copy has the same ``op``, ``id``, ``selector``, ``artifact`` and
``fixes`` as the source's operation, the merged tree's next ``seq``, a
new digest and a ``from`` that names the source's operation; the
artifact stays in the source's repository. A ``delete`` the run makes
has no ``from``. Its artifact is the unload directive ``tree append``
published with the ``add``, which the run fetches from the ``add``'s
repository under the tag ``unload-<id>-<payload16>`` and holds to the
``add``'s name and whole payload digest; a tag that is missing or names
another directive fails the run with ``bpm tree merge:
<repository>:<tag> is not the directive that unloads <name> as tree
<id> holds it at seq <n>; `shirudo bpm tree append` publishes it with
the add``.
An ``add`` passes the XDP device class check of ``tree append`` against
the merged tree.

Every source is read and every pair of parts compared before the first
operation is appended, so a refusal of the union publishes no
generation. A generation appends every ``delete`` the run makes before
any copy, so that an ``add`` a source gave the XDP device class of a
upatch it deleted is checked after that upatch is gone from the merged
tree.

A generation holds one segment, 512 operations at most, and takes the
operations of whole names only: a node that syncs between two
generations never has a upatch unloaded with nothing in its place. A
run with more than fit publishes the generation and plans again from
what the tree then holds, and seals a started segment first when the
next name does not fit beside what it holds. Only a name with more
than 512 operations to append is parted. An operation that fails a
check of ``tree append`` in a later generation leaves the ones before
it published. Each generation moves every source's cursor to the head
the run read.

The run also fails, with nothing published, on a reference that holds
no publication, another tree or a tree that merges none, on a source it
cannot read or verify, on one that ends before its cursor (``the source
was replaced``) and on one whose history root at the cursor is another
(``the source was rewritten``).

Options
-------

Options take the value as the next argument or after ``=``:

.. list-table::
   :header-rows: 1
   :widths: 20 30 50

   * - Option
     - Default
     - Description
   * - ``--keys-dir``
     - ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``
     - Keys directory.
   * - ``--key``, ``--cert``
     - from the keys directory
     - Signing key and certificate.
   * - ``--previous-cert``
     - ``--cert``
     - Certificate the merged tree and its sources were signed with so
       far.
   * - ``--tree-id``
     - none
     - Required. The merged tree's ID, which the reference has to hold.
   * - ``--parent-digest``
     - none
     - The manifest digest the reference has to hold, as for ``tree
       append``.
   * - ``--reference``
     - ``stable``
     - Tag of the merged tree and of every source.
   * - ``--segment-ops``
     - ``64``
     - Operations a segment holds before the run seals it, 1 to 512, as
       for ``tree append``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.
   * - 127
     - A helper subcommand cannot execute ``shirudo-build``.

Files and environment
---------------------

- The signing key and certificate, ``--key`` and ``--cert`` or
  ``signing_key.pem`` and ``cert.der`` of the keys directory
- ``SHIRUDO_KEYS_DIR``: the default keys directory
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Related
-------

- :doc:`bpm`
- :doc:`bpm-tree-create`
- :doc:`bpm-tree-append`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/concepts/upatch-trees`
- :doc:`/upatches/publish/publishing`
