..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm tree append
=======================

Publish the tree entries of a built package as the next operations of
a signed upatch tree.

Runs on: operator host, through the ``shirudo-build`` helper.
Requires: the signing key and certificate. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm tree append <package> oci://<registry>/<repository> [<append-options>]
   shirudo bpm tree append oci://<registry>/<repository> --tree-id <id> --node <ak-name> [<append-options>]

Description
-----------

``tree append`` publishes the ``[upatches.tree]`` entries of a built
package as the next operations of the signed tree at
``<repository>:<reference>`` and prints
``oci://<registry>/<repository>:<reference> <digest>``.

``<package>`` is a ``.bee`` file, or
``oci://<registry>/<repository>:<tag>`` with ``--package-digest``. The
append downloads that package to a file under ``/tmp``, which it removes
when it ends, and refuses it with ``bpm tree append: <package> serves
manifest sha256:<hex>, not <digest>`` when the tag names another
manifest: a registry can point a tag at any package the key ever signed,
an older one included. Either form without the other is a usage error.

Without ``<package>``, ``--node`` names the node of a tree that exists,
and the append adds no operation. It writes the next generation of the
open segment with the operations it has, and the head after it. A tree
without operations gets one signed publication and no head, as from
:doc:`tree create <bpm-tree-create>`. The append never seals the
segment, takes a merged tree as well, and is refused with ``bpm tree
append: <repository>:<reference> holds no publication; bpm tree create
makes a tree without operations`` where there is no tree. ``--op``,
``--entry``, ``--segment-ops`` and ``--package-digest`` are usage errors
there.

The operations follow the order of the entries in the Beefile, with
those of config upatches after the others in an ``add`` and before them
in a ``delete``: a target applies them in ``seq`` order, and refuses a
config whose base is not loaded and the unload of a base whose config
is (:doc:`/upatches/write/config-upatches`).

The existing publication must pass the checks ``tree sync`` makes before
it applies anything: the sequence numbers, the ``base`` keys and every
operation's digest. Otherwise the append is refused with ``bpm tree
append: the publication at <repository>:<reference> does not verify``
and nothing is published. A tree is new only where the reference holds
no manifest. A registry that serves the manifest and not one of its
layers is refused with ``bpm tree append: cannot read the publication at
<repository>:<reference>``, as a first generation published there would
replace the tree under its own tag.

A tree is a chain of segments, each one publication document of at most
512 operations, and ``<reference>`` names its head, a publication that
holds none; :doc:`/reference/formats/upatch-tree` has the ``base`` keys
that link them. Each append writes two generations: the next one of the
open segment, which holds the new operations, without a signature,
uploaded under the tag ``segment-<hex>``, the 64 hex digits of its
manifest's digest, and then the head that names it, which it signs and
``<reference>`` moves to. The digest the append prints is the head's. A
``<reference>`` that names a signed segment in place of a head, the
first publication at ``seq`` 0, which ``tree create`` signs, or one with
operations that a publisher that signed every segment left there, names
the open segment itself. An append never splits its operations across
segments. Before it adds its ``n`` operations to the open
segment, which holds ``c``, it seals that segment when ``c`` is at least
``--segment-ops`` or ``c + n`` exceeds 512, so a segment can hold up to
``n - 1`` operations more than ``--segment-ops``. A package holds at most
128 tree entries, so one append always fits in a segment. Figure 1 shows
both cases.

.. figure:: /images/reference-tree-append.svg
   :alt: Two cases of appending three operations to a tree whose head,
         tagged stable at generation g+1, names the open segment of
         generation g. When the open segment, seq 129 to 150, has room,
         its new generation g+2 holds seq 129 to 153, names the old head
         as its parent and keeps segment-2 as its base, and the new head
         of generation g+3 at 153 names it. When the open segment holds
         seq 129 to 192 and is full, its manifest is tagged segment-3
         unchanged, a new segment of generation g+2 holds only seq 193
         to 195, names segment-3 as its base and the old head as its
         parent, and the new head of generation g+3 at 195 names it.
         Each open segment is tagged segment-hex.

   Figure 1. What an append of three operations does to a segment with
   room and to a full one.

Sealing leaves the open segment's manifest and document unchanged and
tags the manifest ``segment-<k>``, where ``k`` counts the sealed
segments from 1. The ``segment-`` and ``snapshot-`` tags only keep
registry garbage collection from deleting what they name: a target
follows ``<reference>`` and reaches the segments and snapshots by
digest. The append finds ``k`` by doubling it and then
halving the gap, about 2 log\ :sub:`2` ``k`` manifest requests, never
moves an existing tag, and adds none when the last tag already names the
sealed manifest, left by an append that failed after tagging. The new
segment's ``base.seq`` is the sealed ``head.seq``, and its
``base.history_root`` is the sealed segment's ``base.history_root``, 64
zeros for the first segment, folded over the sealed operations.

Every tag is written after every check has passed and just before
``<reference>`` moves, so a refused append leaves no tag.

A seal writes the tree's snapshot where the sealed segment ends, the
operations still in effect there, and names it in the new segment's
``base.snapshot``; each later generation of that segment names it
again, and a head names none. :doc:`/reference/formats/upatch-tree` has
the document and the rule. The seal reads the snapshot the sealed
segment names, one manifest and one blob by digest, adds the segment's
operations and uploads the result under the tag ``snapshot-<hex>``, the
64 hex digits of the snapshot manifest's digest, before ``<reference>``
moves. An append that seals no segment writes no snapshot. A snapshot that cannot be
fetched, or that is not the one named, stops the append with ``bpm tree append: the
snapshot <digest> of tree <id> at seq <n> cannot be read or is not the
one its segment names``. A tree whose open segment starts past ``seq``
0 and names no snapshot gets none from a seal.

A tree holds at most 4096 operations in effect. An append that would
leave more is refused with ``bpm tree append: tree <id> would have <n>
operations in effect, past the limit of 4096; delete upatches it no
longer needs from every node they reach first``, and nothing is
published. A ``delete`` whose selector is empty takes every ``add`` of
its upatch, and the earlier deletes of it, out of the count. The count
is that of the snapshot the open segment names and the segment's own
operations, so an append that seals no segment reads that snapshot too.

The snapshot is one JSON document of at most 8 MiB, about 2 KiB for
each of 4096 operations, and operations with long selectors fill it
sooner: one whose selector names 64 labels of 16 values of 255 bytes
takes 275 KiB. An append that would leave the tree with a longer
snapshot is refused with ``bpm tree append: tree <id> would have a
snapshot longer than 8388608 bytes; delete upatches it no longer needs
from every node they reach first``, and nothing is published.

A tree that another writer left past either limit cannot seal its
segment. The append that would seal it stops with ``bpm tree append:
tree <id> has more than 4096 operations in effect at seq <n>, so the
segment after it cannot name a snapshot`` or ``bpm tree append: the
snapshot of tree <id> at seq <n> is longer than 8388608 bytes, so the
segment after it cannot name one``.

``tree append`` works out every operation of the package, checks each
as a target will and signs the head before it uploads anything:
when it refuses, the registry is as it was. An entry no target could
take, one with a control character in its id or in a selector value,
fails with ``bpm tree append: the tree entry of <id> makes an operation
no target takes``.

An ``add`` is refused when an XDP program of the upatch selects a device
class that an XDP program of another upatch in the tree selects, and the
selectors of the two operations do not exclude each other. A device runs
one native XDP program, so the second upatch would fail its load on every
node with such a device and ``tree sync`` would stop there. The message
names both upatches, the sequence number of the earlier operation and the
shared classes, and nothing is published. A Java upatch selects no class.

- Only an ``add`` that no later ``delete`` withdrew counts. A ``delete``
  withdraws it when its selector reaches every node the ``add`` reaches:
  it is empty, or it names no key the ``add``'s selector leaves out and
  allows every value the ``add`` allows.
- Two selectors exclude each other when both name architectures, kernel
  build IDs or kernel release prefixes and have none in common, or when
  both name the same label or kernel option and share no value for it.
  Selectors that name different labels do not: one node can carry both.
- The classes of the earlier upatches are read from their artifacts in
  the registry, so the append fails when one of them cannot be fetched.
  Two upatches of the package being appended are compared as well.
- The earlier upatches are those of every segment back to ``seq`` 1.
  For an ``add`` whose XDP programs select a class, the append reads
  those of the sealed segments from the snapshot the open segment
  names (:doc:`/reference/formats/upatch-tree`), which holds every
  operation in effect at the segment's base, and fetches no sealed
  segment. A ``delete`` in the open segment withdraws an ``add`` of
  the snapshot as it does one of the open segment.
- A tree whose segments name no snapshot is walked instead: the append
  fetches each sealed segment by its digest, as a target that joins
  such a tree does, and checks that it hashes to that digest, that it
  ends where its successor starts and has a lower generation, and that
  it passes the checks of the open segment above. Only the publication
  at ``<reference>`` is checked against ``--previous-cert``. A segment
  that fails is refused with ``bpm tree append: the sealed segment
  <digest>, which ends at seq <n>, does not verify``. The walk covers at
  most 1,048,576 operations, the limit of a joining target; past it the
  append is refused with ``bpm tree append: a joining node walks back
  <n> operations, past the limit of 1048576, so the XDP device classes
  of the sealed segments cannot be checked``.
- An ``add`` without XDP classes and a ``delete`` fetch no sealed
  segment.

An ``add`` carries the entry's ``fixes``, a ``delete`` none, and every
earlier operation keeps its own. The append is refused, and nothing is
published, when the existing publication holds a ``fixes`` list
``bpm tree append`` would not write; the message is ``bpm tree append:
the publication at <repository>:<reference> has a fixes list bpm tree
append would not write, so it cannot carry it into the next
generation``.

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
   * - ``--key-fd``
     - none
     - The signing key, read from the inherited descriptor ``<n>`` as
       :doc:`build` describes. Not with ``--key``.
   * - ``--previous-cert``
     - the signing certificate
     - Certificate that verifies the existing publication. Use the old
       certificate when the next publication will be signed by a new key.
       It does not change the certificate used to sign the new publication.
   * - ``--tree-id``
     - for a new tree, the package name at ``stable`` and
       ``<package>-<reference>`` at another reference
     - Tree ID. Required to extend an existing tree, and it must be that
       tree's: the registry chooses what the reference holds, so only the
       operator can say which tree the new generation belongs to.
   * - ``--parent-digest``
     - none
     - ``sha256:`` and 64 lowercase hex digits, the manifest digest of
       the publication to extend, as the last append printed it. The
       append is refused with ``bpm tree append: <repository>:<reference>
       holds publication <digest>, not <digest>; refusing to extend
       another generation`` when the reference holds another one, and
       with ``holds no publication, not <digest>`` when it holds none. A
       registry can serve an older generation that the key signed, and
       an append without the option extends whichever it is served.
   * - ``--reference``
     - ``stable``
     - Tag of the tree publication.
   * - ``--op``
     - ``add``
     - ``add`` or ``delete``.
   * - ``--entry``
     - every entry
     - The ``id`` of one ``[upatches.tree]`` entry of the package. The
       append publishes that entry's operation alone, and refuses a
       package without it with ``bpm tree append: <package> has no
       [upatches.tree] entry <id>``.
   * - ``--segment-ops``
     - ``64``
     - Operations after which a segment is sealed, 1 to 512. Any other
       value is refused with ``bpm tree append: --segment-ops takes a
       number from 1 to 512``. It may differ from one append to the next.
   * - ``--package-digest``
     - none
     - ``sha256:`` and 64 lowercase hex digits, the manifest digest of an
       ``oci://`` package, as ``bpm push`` prints it and the repository
       index lists it. Required with an ``oci://`` package and refused
       with a package file.
   * - ``--accept-from``
     - none
     - The ID of a tree whose nodes may leave it for this one, added to
       the ``accepts`` list of the publication. Repeatable, up to 16
       trees in the list. A new generation keeps the list of the one
       before it, so name a tree once. The tree's own ID is refused with
       ``bpm tree append: tree <id> cannot accept nodes from itself``,
       and a value that is no tree ID is a usage error.
   * - ``--accept-none``
     - off
     - Drop the list the last generation carried, before
       ``--accept-from`` adds to it.
   * - ``--node``
     - the node the last generation named, if any
     - ``<ak-name>``, the one node the tree is for from here on: the TPM
       name of its attestation key, 68 lowercase hex digits starting
       ``000b``, as ``ak.name`` of its :doc:`evidence
       </reference/formats/evidence>` holds it. The
       publication carries it in ``node``
       (:doc:`/reference/formats/upatch-tree`). Any other value is a
       usage error.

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
- An ``oci://`` package, downloaded to a file under ``/tmp``
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Related
-------

- :doc:`bpm`
- :doc:`bpm-build`
- :doc:`bpm-tree-create`
- :doc:`bpm-tree-show`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/reference/formats/beefile`
- :doc:`/upatches/publish/publishing`
