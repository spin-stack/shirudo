..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors, operators

.. _upatch-tree-format:

upatch tree
===========

A upatch tree is a signed, append-only list of ``add`` and ``delete``
operations in one OCI repository, ``oci://<registry>/<repository>``. The
operator publishes it with ``bpm tree append``, one operation per
``[upatches.tree]`` entry of a package or the one ``--entry`` names,
after ``bpm tree create`` where the tree is to exist before its first
operation. Every node reads it with ``bpm tree sync``, walks it in order
and applies the operations whose selector matches. The ``mask`` and
``projection_root`` of the keepalive (:ref:`keepalive-body-format`) are
a node's account of that walk.

CBMC proves the target's readers of the tree publication's selectors and
operations, and the checks that keep a publication from taking a node
back, within the bounds :doc:`/contribute/testing/proof-coverage` lists.
Lean 4 proves that across any history of syncs, stops and reboots a
node's generation, cursor and tree eventlog never go back and each
operation is applied at most once, between two leaves of a tree
(`Leaving a tree`_); CBMC shows that ``bpm tree sync`` makes exactly the
model's writes.

Overview
--------

A tree lives in its own repository of a registry namespace, beside the
packages and the index of :doc:`bpm-formats`, as Figure 1 shows. The
operations are in segments, each a document behind a manifest that
names the sealed segment before it by digest. The tag
``<reference>`` names the head, a signed publication without operations
that names the open segment, the one that holds the newest operations
and names the tree's snapshot at its base (`Head`_). Each operation pins the
artifact manifest of its ``.upatch`` by digest. The sections below
define the objects and keys: `Registry objects`_, `Publication
document`_, `Operation`_ and `Selector`_.

.. figure:: /images/reference-tree-registry.svg
   :alt: One registry namespace holds a package repository with its
         package manifest and certificate referrer, the bpm-index
         repository whose signed index document pins the package
         manifest and archive by digest, and the tree repository. In the
         tree, the sealed segments tagged segment-1 with seq 1 to 64 and
         segment-2 with seq 65 to 128, the open segment tagged
         segment-hex with seq 129 to 150, each hold a document, and the
         head tagged stable, which holds no operations and names no
         snapshot, holds a signed document and its signature.
         Each names the segment before it by
         base.segment_manifest_digest. The
         operations pin artifact manifests tagged upatch-id-payload16.
         Superseded heads are untagged and may be collected. A node at
         seq 70 walks back from stable through the open segment to
         segment-2 by digest and then applies seq 71 to 128 and 129 to
         150, oldest first.

   Figure 1. A tree and its namespace in the registry, with a node at
   seq 70 that is behind.

Digests in the tree carry a ``sha256:`` prefix, as OCI does; the
keepalive leaves it out.

What is signed
--------------

.. list-table::
   :header-rows: 1
   :widths: 24 40 36

   * - Object
     - Protection
     - Checked by
   * - Publication at ``<reference>``
     - Detached CMS signature over the exact document bytes.
     - ``bpm tree sync``, against the active config's non-revoked BPF
       signer set, by a member whose scope, if it has one, says ``tree``
       (:ref:`signer-scope`).
   * - Segment and snapshot
     - The digest of its manifest, which the publication after it
       names. ``bpm tree append`` and ``bpm tree merge`` sign no
       segment, and a signature layer of one is not read.
     - ``bpm tree sync``, against that digest.
   * - Artifact manifest and ``.upatch`` layer
     - Not signed. Each signed operation pins them by
       ``manifest_digest``, ``layer_digest`` and ``payload_sha256``.
     - ``bpm tree sync``.
   * - ``.upatch`` file
     - CMS signature, ML-DSA-87, over ``loader_insns || data``.
     - The kernel, at every load and unload.

A tree is a chain of publications, and a reader checks a signature only
where the chain starts, at the publication ``<reference>`` names. It
fetches every segment and snapshot past it by the digest that a
publication it already checked names, and holds it to that digest, so
the signature at ``<reference>`` covers them all, whichever key signed
them and whether they carry a signature at all. ``bpm tree show`` and
``bpm tree append`` read a tree the same way.

The detached signature uses the CMS profile of
:doc:`bpm-formats`: DER ``SignedData``, no encapsulated content, no
certificates, ML-DSA-87, signer named by subject key identifier, checked
without a validity-time check against any active, enrolled BPF signer.

Names
-----

.. list-table::
   :header-rows: 1
   :widths: 24 30 46

   * - Name
     - Source
     - Rule
   * - ``tree_id``
     - ``--tree-id``, else the package name of the first append
     - A package name (:doc:`bpm-formats`) of at most 127 bytes. Fixed
       for the life of the tree. Distinct from the operation ``id``.
   * - Operation ``id``
     - Beefile ``[upatches.tree] id``
     - Must equal the upatch name of the artifact it publishes, so the
       source file's basename. ``bpm tree append`` and ``bpm tree sync``
       both refuse a mismatch.

Registry objects
----------------

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Object
     - Content
   * - Publication manifest
     - The manifest of a head or a segment. The head's is at
       ``<repository>:<reference>``, ``stable`` unless ``--reference``
       names another tag. OCI image manifest,
       ``schemaVersion`` 2, ``artifactType``
       ``application/vnd.shirudo.upatch.tree.v1``, the empty config, and
       exactly one document layer and one signature layer, in that order,
       or in a segment the document layer alone. ``bpm tree append`` and
       ``bpm tree merge`` write a segment without a signature, and
       ``bpm tree create`` signs the one publication it writes. Its bytes
       are its JSON Canonicalization Scheme form, RFC 8785, which ``bpm
       tree append`` writes and any implementation of the RFC reproduces:
       the keys ``artifactType``, ``config``, ``layers``, ``mediaType``
       and ``schemaVersion``, and each descriptor's ``digest``,
       ``mediaType`` and ``size``, with no space. A target and ``bpm tree
       append`` refuse a manifest in any other form but the one of
       `Trees of an earlier form`_, so that the manifest digest a target
       records and a successor names as its parent or segment follows
       from its layers.
   * - Open segment
     - The publication manifest the head names in
       ``base.segment_manifest_digest``. Each append writes a generation
       of it and tags that generation ``segment-<hex>``, ``<hex>`` the 64
       hex digits of its digest, only so that registry garbage
       collection keeps it; targets fetch it by digest and never read the
       tag, and no tag moves.
   * - Sealed segment
     - A publication manifest that a later segment names in
       ``base.segment_manifest_digest``, unchanged since it was the
       open one. Tagged ``segment-<k>`` as well, ``k`` counting the
       sealed segments from 1, for the same reason.
   * - Snapshot manifest
     - One per head and one per segment after the first, named by its
       ``base.snapshot.manifest_digest``. OCI image manifest in the
       form of a publication manifest, ``artifactType``
       ``application/vnd.shirudo.upatch.tree.snapshot.v1``, the empty
       config and exactly one layer, the `Snapshot document`_, media
       type ``application/vnd.shirudo.upatch.tree.snapshot.v1+json``.
       It has no signature layer: the signed publication names its
       digest. Tagged ``snapshot-<hex>``, ``<hex>`` the 64 hex digits
       of that digest, only so that registry garbage collection keeps
       it. Two trees of one repository reach the same ``seq``, and
       each keeps the snapshots it names under such a tag.
   * - Document layer
     - The publication document, media type
       ``application/vnd.shirudo.upatch.tree.v1+json``.
   * - Signature layer
     - Detached CMS signature over the document layer's bytes, media type
       ``application/vnd.shirudo.upatch.tree.signature.v1``.
   * - Artifact manifest
     - One per operation, tagged ``upatch-<id>-<payload16>``, where
       ``<payload16>`` is the first 16 hex digits of the artifact's
       ``payload_sha256``. ``artifactType`` and layer media type
       ``application/vnd.shirudo.upatch.v1``, the empty config, one layer
       holding the ``.upatch`` file, annotation
       ``org.opencontainers.image.title`` ``<id>.upatch``. An ``add``
       publishes the load artifact, a ``delete`` the unload directive.
   * - Unload directive of an ``add``
     - The artifact manifest of the directive that unloads what an
       ``add`` loads, tagged ``unload-<id>-<payload16>``, where
       ``<payload16>`` is the first 16 hex digits of the ``add``'s
       ``artifact.payload_sha256``. ``bpm tree append`` publishes it
       with each ``add``, from the package, in the repository of the
       ``add``'s artifact, so that a reader of the ``add`` finds the
       directive without the package. The tag only locates it: the
       reader checks that the directive is signed for that ``id`` and
       the whole payload digest. A ``delete`` of the same build names
       the same manifest.
   * - Superseded generation
     - A head that ``<reference>`` named before an append, and an open
       segment that a later generation of the same segment replaced. A
       target never fetches one once the reference moves past it. The
       head is untagged then, and registry garbage collection may remove
       it; the segment keeps its ``segment-<hex>`` tag and the head's
       snapshot its ``snapshot-<hex>`` tag, which a retention policy may
       remove once the reference has moved on.

``bpm tree append`` adds to the open segment or seals it and starts the
next, as Figure 2 shows, then signs the head after it;
:doc:`/reference/cli/bpm-tree-append` gives the rule.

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

   Figure 2. What an append of three operations does to a segment with
   room and to a full one.

Publication document
--------------------

One JSON object per generation, a segment or a head. Every append writes
two: the open segment's next generation, which holds the segment's
operations so far, and the head after it, which holds none and is the
one it signs. ``bpm tree create`` signs a first one that holds none, at
``seq`` 0, and no head, and so does an append with ``--node`` alone
while the tree has no operation.

.. code-block:: text

   {"schema": 1,
    "tree_id": "<tree-id>",
    "generation": <n>,
    "parent_manifest_digest": "sha256:<hex>",
    "accepts": ["<tree-id>", ...],
    "node": "<ak-name>",
    "merge": {"sources": [{"tree_id": "<tree-id>",
                           "endpoint": "oci://<registry>/<repository>",
                           "seq": <n>,
                           "history_root": "<hex>",
                           "manifest_digest": "sha256:<hex>"}, ...]},
    "base": {"seq": <b>,
             "segment_manifest_digest": "sha256:<hex>",
             "history_root": "<hex>",
             "snapshot": {"manifest_digest": "sha256:<hex>",
                          "operations": <n>}},
    "operations": [<operation>, ...],
    "head": {"seq": <n>}}

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``schema``
     - ``1``. Required.
   * - ``tree_id``
     - A package name. Required.
   * - ``generation``
     - Required. 1 for the first publication and one more for each
       after it: an append writes the segment one above the publication
       ``<reference>`` named and the head one above the segment. From 0
       to 2\ :sup:`63` - 2.
   * - ``parent_manifest_digest``
     - Digest of the publication manifest before this one: for a segment
       the one ``<reference>`` named when the append read it, for a head
       the segment it names. Absent in the first publication.
   * - ``accepts``
     - Optional, and absent when empty. The IDs of the trees this tree
       accepts nodes from, at most 16, each a tree ID other than
       ``tree_id`` and named once; a publication with any other list is
       refused. ``--accept-from`` of ``bpm tree create`` and ``bpm tree
       append`` writes it and every later generation carries it until
       ``--accept-none``. A target
       that a tree service tells to follow this tree leaves the tree it
       follows only when that tree is in the list, see `Leaving a
       tree`_.
   * - ``node``
     - Optional, and absent for a tree of any node. The one node the
       publication is for: the TPM name of its attestation key, 68
       lowercase hex digits of which the first four are ``000b``, the
       algorithm identifier of SHA-256. A publication with any other
       string is refused. ``--node`` of ``bpm tree create`` and ``bpm
       tree append`` writes it, and every later generation carries it
       until another ``--node``. A merged tree takes none from its
       sources.
   * - ``merge``
     - Optional: the trees a merged tree takes its operations from, see
       `Merged trees`_. The CMS signature covers it and the target never
       reads it.
   * - ``base.seq``
     - Required. 0 for the first segment of the tree, otherwise the
       ``head.seq`` of the segment before it: the sealed one, or for a
       head the one it names.
   * - ``base.segment_manifest_digest``
     - Required when ``base.seq`` is above 0 and refused at 0. Digest of
       the publication manifest of that segment.
   * - ``base.history_root``
     - Required when ``base.seq`` is above 0 and refused at 0. 64 hex
       digits: the ``history_root`` every node's ``outcomes`` record
       holds at ``base.seq``, see `Node records`_.
   * - ``base.snapshot``
     - Optional when ``base.seq`` is above 0 and refused at 0: the
       tree's snapshot at ``base.seq``, the operations up to there that
       are still in effect. ``manifest_digest`` is
       the digest of the snapshot's manifest and ``operations`` the
       number of operations it holds, from 0 to 4096; both are
       required. The CMS signature covers the key. A target reads it
       only to join the tree, see `Join through a snapshot`_.
   * - ``operations``
     - Required. At most 512. Each ``seq`` is one more than the previous
       one, and the first is ``base.seq + 1``. May be empty, as in a
       head. A segment that a walk passes through holds at least one, see
       `Walk`_, so past ``base.seq`` 0 only the publication
       ``<reference>`` names can be empty.
   * - ``head.seq``
     - Required. The ``seq`` of the last operation, or ``base.seq`` when
       there is none. Below 2\ :sup:`63` - 1.

Unknown keys are ignored.

Head
----

``bpm tree append`` and ``bpm tree merge`` end every run with a head:
the publication ``<reference>`` names, without operations, at the
``seq`` where the open segment ends. It names that segment in both
``base.segment_manifest_digest`` and ``parent_manifest_digest``, carries
the history root there and the segment's ``accepts``, ``node`` and
``merge``, and names no snapshot. The snapshot is the open segment's: a
seal writes the tree's snapshot where the sealed segment ends, every
operation still in effect there, and the segment it starts names it in
``base.snapshot``, as each later generation of that segment does. An append that seals no
segment writes no snapshot.

A node at the head's ``seq`` has nothing to apply. One behind it walks
back to the open segment first (`Walk`_), and one that joins walks back
to the open segment and joins through the snapshot it names
(`Join through a snapshot`_). No segment names a
head in ``base.segment_manifest_digest``, so a walk never passes
through one.

The head is two generations after the head before it, the open
segment's generation lying between them, so a node that took the
previous head never sees a direct successor at the tag and the parent
check of `Target acceptance`_ does not apply to it. The base and prefix
checks hold the segment a walk reaches to the history the node
processed.

``<reference>`` may name a segment in place of a head: a publication
with operations, or the first one, at ``seq`` 0. A node reads it as the
open segment. It walks back from it, or joins through the snapshot the
segment names at its base and then applies the segment's operations.
``bpm tree append`` and ``bpm tree merge`` take it as the open segment
as well, and sign its next generation and a head after it.

Snapshot document
-----------------

The operations of a tree that are still in effect at one ``seq``, so
that a reader of the head or the segment that starts there need not
read the segments before it. ``bpm tree append`` writes one for each
head, and one for the segment it starts when it seals one, each from
the snapshot the open segment names and that segment's operations.

.. code-block:: text

   {"schema": 1,
    "tree_id": "<tree-id>",
    "seq": <b>,
    "history_root": "<hex>",
    "operations": [<operation>, ...]}

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``schema``
     - ``1``. Required.
   * - ``tree_id``
     - The tree's ID. Required.
   * - ``seq``
     - Required, above 0: the ``base.seq`` of the head or the segment
       that names the snapshot.
   * - ``history_root``
     - Required: that publication's ``base.history_root``.
   * - ``operations``
     - Required. At most 4096 operations as their segments hold them,
       ``fixes`` included, each with its own ``seq`` and
       ``operation_digest``, in rising ``seq``, none above the
       snapshot's. A node reads past ``fixes`` here as it does in a
       publication. The document is at most 8 MiB, see `Limits`_.

An ``add`` is in effect until a later ``delete`` of the same ``id``
reaches every node the ``add`` reaches, by the rule of the XDP class
check in :doc:`/reference/cli/bpm-tree-append`. A ``delete`` is in
effect while the snapshot holds an earlier ``add`` of its ``id`` whose
selector does not exclude its own, by the same rule: a node that the
``add`` selects and the ``delete`` selects too must not keep the upatch.
Every other operation is left out.

``bpm tree append`` refuses a snapshot whose manifest is not the one
the segment names or is not in the form above, or whose ``tree_id``,
``seq``, ``history_root`` or number of operations differs from the
segment's ``base``. A tree whose open segment starts past ``seq`` 0
and names no snapshot gets none from later seals either.

Operation
---------

One step of the tree: load or unload one upatch on the nodes its
selector matches. There is no replace: a new build of a loaded upatch is
a ``delete`` of the old one followed by an ``add`` of the new, since a
node cannot load a second upatch under a name already loaded.

.. code-block:: text

   {"artifact": {"layer_digest": "sha256:<hex>",
                 "manifest_digest": "sha256:<hex>",
                 "payload_sha256": "sha256:<hex>",
                 "repository": "oci://<registry>/<repository>"},
    "id": "<upatch-name>", "op": "add",
    "selector": {...},
    "seq": <n>,
    "fixes": ["<advisory-id>", ...],
    "from": {"tree_id": "<tree-id>", "seq": <n>,
             "operation_digest": "sha256:<hex>"},
    "operation_digest": "sha256:<hex>"}

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``seq``
     - Positive sequence number.
   * - ``op``
     - ``add`` or ``delete``.
   * - ``id``
     - The upatch name of the artifact. Must be a valid upatch name.
   * - ``selector``
     - Which nodes apply the operation, see `Selector`_. ``bpm tree
       append`` always writes it. Absent or ``{}``, it matches every node.
   * - ``artifact.repository``
     - ``oci://<registry>/<repository>`` the artifact manifest lives in.
   * - ``artifact.manifest_digest``
     - Digest of the artifact manifest.
   * - ``artifact.layer_digest``
     - Digest of the ``.upatch`` layer.
   * - ``artifact.payload_sha256``
     - ``sha256:`` and the artifact's header ``payload_sha256``.
   * - ``fixes``
     - Optional, on an ``add`` only: the IDs of the advisories the upatch
       fixes, 1 to 16 strings of 1 to 255 bytes of letters, digits,
       ``.``, ``_``, ``:`` and ``-``, each once, in byte order. A
       convention of the keepalive backend, not of shirudo: the CMS
       signature covers it, the operation digest does not, and the target
       never reads, checks or measures it, so a malformed one never makes
       a node refuse the publication. ``bpm tree append`` writes it after
       ``artifact`` from the Beefile's ``fixes``
       (:doc:`/reference/formats/beefile`), leaves it out when the list is
       empty, carries every earlier operation's list into the next
       generation unchanged, and refuses to append to a publication whose
       list breaks these rules.
   * - ``from``
     - In a merged tree, on every copy of a source's operation: the
       operation it copies, see `Merged trees`_. A ``delete`` the merge
       makes has none. The CMS signature covers it, the operation digest
       does not, and the target never reads it.
   * - ``operation_digest``
     - ``sha256:`` and the SHA-256 of the canonical operation, see
       `Operation digest`_.

Selector
--------

Every key present must match. A list matches when one value matches.
Lists hold at least one value, and an option or label appears once in
``kconfig`` and ``kernel_config`` together or in ``labels``: the node
refuses a publication otherwise.

.. list-table::
   :header-rows: 1
   :widths: 26 30 44

   * - Key
     - Type
     - Matches when
   * - ``architecture``
     - list of strings
     - One value equals ``uname`` machine, for example ``x86_64``.
   * - ``kernel_release_prefix``
     - list of strings
     - The kernel release starts with the value, followed by the end, a
       ``.`` or a ``-``.
   * - ``kernel_build_id``
     - list of strings
     - One value equals the kernel's GNU build ID from
       ``/sys/kernel/notes``, lowercase hex. A kernel without one never
       matches.
   * - ``kconfig``
     - object of lists
     - For each option, its value in ``/proc/config.gz``, else
       ``/boot/config-<release>``, is in the list. ``# CONFIG_<x> is not
       set`` reads as ``n``. ``kernel_config`` is accepted as an alias when
       parsing.
   * - ``labels``
     - object of lists
     - For each key, the node label's value is in the list. Node labels
       come from ``etc/shirudo/node.labels`` in the config image. A node
       without labels never matches.

Lists hold 1 to 16 strings of fewer than 256 bytes. ``kconfig`` and
``labels`` hold at most 64 keys each.

Operation digest
----------------

``operation_digest`` is the SHA-256 of the JSON Canonicalization Scheme
form, RFC 8785, of the operation without ``operation_digest``, ``fixes``
and ``from``: the object of ``artifact``, ``id``, ``op``, ``selector`` and
``seq``. A backend recomputes it from a published operation with any
implementation of the RFC. The form has no space, and every object's keys
in the order of their UTF-16 code units, which for ASCII keys is byte
order; it keeps lists in their published order. Beyond the RFC:

- ``selector`` leaves out an empty list.
- ``seq`` is at most 2^53 - 1, the largest integer the RFC writes as its
  digits. A target refuses an operation past it.
- No string holds a byte below 0x20, so none needs an escape
  but ``"`` and ``\``.
- ``bpm tree append`` sorts each list of a selector in byte order before
  it publishes.

The target recomputes the digest from the parsed operation and refuses the
publication when one is neither this digest nor the one of `Trees of an
earlier form`_. The digest of each applied operation enters
the measurement register as a ``tree_op`` event, see
:doc:`/reference/eventlog`.

Trees of an earlier form
------------------------

A tree published before the RFC 8785 form was adopted keeps the bytes it
was published with, because nodes recorded digests of them. Targets and
the ``bpm tree`` commands read it, and ``bpm tree append`` continues it:
the operations it holds keep their digests, and the appended operation
and the new manifest have the RFC 8785 form. The earlier form has the same
keys and values, without space, in this order:

- Publication manifest: ``schemaVersion``, ``mediaType``,
  ``artifactType``, ``config``, ``layers``, and in each descriptor
  ``mediaType``, ``digest``, ``size``.
- Digested operation: ``seq``, ``op``, ``id``, ``selector``,
  ``artifact``, and in ``artifact`` ``repository``, ``manifest_digest``,
  ``layer_digest``, ``payload_sha256``.

A snapshot has no earlier form. A backend that recomputes
``operation_digest`` accepts either digest. A shirudo from before the RFC
8785 form refuses every publication appended since.

From the Beefile
----------------

Operations come from a package's Beefile. Each ``[[upatches]]`` entry
with a ``[upatches.tree]`` table becomes one operation when ``bpm tree
append`` publishes the package: an ``add`` by default, a ``delete`` with
``--op delete``. :doc:`beefile` gives the keys; the selector tables
become ``selector``, with each list sorted in byte order.

.. code-block:: toml

   [[upatches]]
   source = "xfs-fix.bpf.c"

   [upatches.tree]
   id = "xfs-fix"

   [upatches.tree.selector]
   kernel_release_prefix = ["7.4"]

   [upatches.tree.selector.kconfig]
   CONFIG_XFS_FS = ["y", "m"]          # published as ["m", "y"]

publishes an operation with this selector:

.. code-block:: json

   {"kconfig": {"CONFIG_XFS_FS": ["m", "y"]}, "kernel_release_prefix": ["7.4"]}

Merged trees
------------

A merged tree takes its operations from other trees, its sources,
instead of from packages. It is a tree like any other to a target: it
has its own ``tree_id``, sequence numbers, segments and signature, and
``tree sync``, the measurement register and attestation treat it as
they treat every tree. ``merge`` is a key of the publisher: the target's
parser skips it, so a malformed one never makes a node refuse the
publication.

``bpm tree create --merge-from <repository>#<tree-id>`` writes
``merge.sources`` and every later generation carries it:

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``tree_id``
     - The source's tree ID, other than the merged tree's, named once.
       At most 16 sources.
   * - ``endpoint``
     - ``oci://<registry>/<repository>`` the source is published at,
       under the reference of the merged tree.
   * - ``seq``
     - The cursor: the ``head.seq`` of the source when the merged tree
       last read it for a generation, 0 before the first.
   * - ``history_root``
     - 64 hex digits: the source's history root at ``seq``. Absent at 0.
   * - ``manifest_digest``
     - Digest of the source's publication manifest the cursor was read
       from. Absent at 0.

A source is signed by the key that signs the merged tree, and may be a
merged tree itself, up to 8 deep. No tree merges itself through its
sources. ``bpm tree append`` refuses a merged tree.

``bpm tree merge`` appends the operations that bring the tree to the
union of what its sources hold; :doc:`/reference/cli/bpm-tree-merge`
gives the rule. Most are copies of one operation of a source: the same
``op``, ``id``, ``selector``, ``artifact`` and ``fixes``, with the
merged tree's next ``seq`` and the ``operation_digest`` that follows
from it. ``artifact.repository`` still names the source's repository,
where the target fetches the artifact. ``from`` names the original:

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``tree_id``
     - A tree of ``merge.sources``. When several sources hold the
       operation, the one with the lowest tree ID.
   * - ``seq``
     - The ``seq`` of the operation in that source.
   * - ``operation_digest``
     - Its ``operation_digest`` there.

The others are deletes the merge makes to unload an ``add`` the tree
holds, one the union no longer has or one of a part of the union the
run takes again. Such a ``delete`` has no ``from``, the selector of
that ``add`` and, as its artifact, the unload directive found under the
``add``'s ``unload-<id>-<payload16>`` tag.

A publication of a merged tree keeps these rules, and ``bpm tree merge``
refuses to extend one that does not:

- Every ``add`` has a ``from``, and no operation of another tree has
  one.
- A ``from`` names a source and a ``seq`` from 1 to that source's
  cursor, ``merge.sources[].seq``.
- Only a ``delete`` has no ``from``.

A run refuses a source that ends before its cursor, and one whose
history root at the cursor is not ``history_root``, which it finds by
walking the source back through its sealed segments under the limits of
`Walk`_: that source was replaced or rewritten below what the merged
tree read. A merged tree lags its sources until the next run.

Target acceptance
-----------------

``bpm tree sync`` applies a publication only when all of these hold:

#. The manifest has one document layer and one signature layer, each
   matching its descriptor's digest and size. A segment fetched by its
   digest may have the document layer alone.
#. The signature of the publication ``<reference>`` names verifies
   against the active config's non-revoked BPF signer set, under a
   member without a scope or whose scope says ``tree``. A segment
   fetched by its digest hashes to that digest instead, and the node
   reads no signature of it.
#. The document parses with the rules above, ``tree_id`` is a package
   name, and every operation has a valid ``id``, ``op`` and digests, and a
   correct ``operation_digest``.
#. ``tree_id`` equals the one ``upatch-tree.conf`` names, when it names
   one, and the one the node recorded. A node whose state names another
   tree than the file leaves that tree first, see `Leaving a tree`_.
#. The publication ``<reference>`` names is for this node: its ``node``
   is the TPM name of the node's attestation key, read from the TPM at
   each such sync, or it has no ``node`` and ``upatch-tree.conf`` does
   not say ``node_bound = yes``. The sync is refused under
   ``tree_node`` otherwise, before it writes to the tree's state. The
   ``node`` of a segment is not compared: the signature at
   ``<reference>`` says whom the tree is for now.
#. A node that left this tree before takes a publication whose
   ``generation`` is not below the one it left the tree at and whose
   ``head.seq`` is not below its cursor then, at every sync. A node
   that joins the tree again by a walk starts at the first segment, and
   its state names an older generation than the one it left at until it
   is back there. One that joins it again through a snapshot has a state
   of the generation its leave checked.
#. A publication other than the recorded one has a higher
   ``generation``. A direct successor that names a
   ``parent_manifest_digest`` names the recorded manifest.
#. ``head.seq`` is not below the node's last applied ``seq``.
#. When ``base.seq`` lies past the node's last applied ``seq``, 0 for a
   node without a state, the node walks back to it through the
   segments, see `Walk`_.
#. Base check: the ``history_root`` of the node's ``outcomes`` at
   ``base.seq``, 32 zero bytes at 0, equals ``base.history_root``. A
   node that joined through a snapshot past ``base.seq`` has no root
   there, and the prefix check alone holds the segment to the root it
   joined with: the segment's base root and its operations fold to that
   root only when they are the tree's.
#. Prefix check: the publication's operation digests, folded from
   ``base.history_root`` up to the node's last applied ``seq``, give the
   node's ``history_root`` there. This applies to every publication, so
   a registry that serves operations other than the ones a node already
   processed, inside a segment or at its base, is refused with
   ``EKEYREJECTED``.

The node then records the publication, see `Node records`_, and processes
the operations after its last applied ``seq``.

For each new operation whose selector matches, the target then fetches the
artifact manifest by ``manifest_digest``, takes the layer with
``layer_digest`` and media type ``application/vnd.shirudo.upatch.v1``,
checks its digest and size, and refuses the ``.upatch`` unless its header
``payload_sha256`` equals ``artifact.payload_sha256``, its ``name`` equals
``id`` and it is an unload directive exactly when ``op`` is ``delete``.
An artifact that ``artifacts/`` already holds under the layer digest is
taken from there without a fetch while its bytes still hash to that
digest. One that cannot be read or no longer does is fetched again and
replaced, with a warning that names the file.

An ``add`` records the ``tree_id`` of the node's state on the archive of
the upatch it loads, or finds loaded with the same payload, in the
``security.bpf.shirudo.tree`` xattr, and is refused (``already_loaded``)
when the archive records another. A ``delete`` unloads the upatch only
when its archive records that ``tree_id`` or no tree; from then on
nothing but a ``delete`` of the tree with that ``tree_id`` unloads it
(``tree_bound``), see :doc:`/reference/cli/upatch-unload`. Boot restore
keeps the record: it holds the archive of such a upatch, rather than
removing it, on a boot that does not find its uprobe target as built,
and each sync loads a held archive that records its ``tree_id`` again
before it fetches.
Two trees with one ``tree_id`` are one tree to this record, and which of
their publications a node takes is decided by the checks above alone. Of
a node and one forked from it under the same ``tree_id``, each refuses
the other's publications when they have ``node``, and takes the other's
deletes when they have none (R1 of :doc:`/security/threat-model`).

A clone whose disk is a copy of its source's, with an attestation key of
its own, applies nothing of a tree with ``node`` until ``<reference>``
names a publication for it. That publication is held to the state on the
disk as any other is: its ``generation`` is higher than the recorded one
and its operations up to the recorded ``last_seq`` are the ones the
source processed. A copy of the source's tree in a repository of the
clone's own, on which ``bpm tree append --node`` publishes the next
generation, is such a tree. The same append takes a tree along when the
attestation key of its node changes.

A runtime from before this key ignores ``node`` and ``node_bound`` and
takes a publication for any node.

Walk
----

A node behind the publication that ``<reference>`` names walks back to
the segment its last applied ``seq`` lies in and then applies the
segments forward, as Figure 1 shows. It keeps the manifest digest,
``base.seq``, ``head.seq`` and ``generation`` of each segment, not the
documents.

#. While the oldest publication so far, the head first, starts past the
   node's last applied ``seq``, the node refuses the sync when the
   distance between the two exceeds the walk limit (``E2BIG``), see
   `Limits`_, then fetches ``manifests/<base.segment_manifest_digest>``.
   A head starts where its open segment ends, so the distance from it
   counts the operations of the open segment too. The segment, sealed or
   the open one a head names, must pass checks 1 to 3 above, hash to
   that digest, have the same ``tree_id``, end at its successor's
   ``base.seq``, start before it and have a lower ``generation``
   (``ERANGE``). A segment the registry does not serve refuses the sync;
   the node never skips ahead.
#. Oldest first, the node fetches each segment again by its digest and
   checks it as before, then runs checks 4 to 10 and applies it as above.
   The publication ``<reference>`` names, which the walk holds, comes
   last; a head has no operation to apply.

An operation left in progress is completed against the oldest segment of
the walk alone: the node records a segment before it processes it, so the
operation lies in the segment its state names. ``state.json`` moves at
each applied operation and at each segment recorded, so a walk that stops
resumes with a shorter one. A reboot never walks: ``init`` reads
``state.json`` alone.

Join through a snapshot
-----------------------

A node without a state finds the publication it joins at by walking
back from the one ``<reference>`` names: each segment is fetched by the
digest its successor names, held to it and checked as the one before
its successor, until a publication names ``base.snapshot``. A
publication at ``<reference>`` that names one, as a segment there may,
is joined at once; a head without operations names none, so the walk
fetches the open segment and usually stops there. The walk is refused
(``E2BIG``, phase ``segment_walk``) once it would go more than
``TREE_MAX_JOIN_OPS`` operations back from the ``base.seq`` of the
publication at ``<reference>``. The node joins at the ``base.seq`` of
the publication found, through its snapshot, whatever the length of the
tree:

#. After checks 1 to 3 of the publication at ``<reference>``, the node
   fetches
   ``manifests/<base.snapshot.manifest_digest>`` and the document it
   names. The manifest must hash to that digest and be in the form
   `Registry objects`_ gives, the document must match its descriptor and
   pass the checks of a `Snapshot document`_, and its ``tree_id``,
   ``seq``, ``history_root`` and number of operations must be those of
   the publication's ``base`` (``EKEYREJECTED``). A snapshot the registry
   does not serve refuses the sync (``ENOENT``). Nothing is recorded
   before this, and the node takes no other snapshot in its place: the
   next sync fetches the same one again.
#. The node records the publication found and the snapshot in
   ``state.json``,
   with ``last_seq`` 0.
#. In rising ``seq``, the node applies each operation of the snapshot
   whose selector matches, as it applies an operation of a segment: the
   artifact is fetched and verified, loaded or unloaded, measured as a
   ``tree_op`` event with the operation's own ``seq`` and digest, and
   folded into the projection root, which starts from 32 zero bytes.
   ``join_cursor`` moves with each. Every operation of the snapshot,
   applied or not, gets a line in ``outcomes`` with its outcome and the
   projection root after it, and without a ``history_root``.
#. The node appends the line of the join to ``outcomes``, at
   ``join_seq`` with outcome 4, the projection root it has and the
   snapshot's ``history_root``, and sets ``last_seq`` to ``join_seq``.
#. The sync goes on from there as on any node: a walk from
   ``<reference>`` back to the publication found, checks 4 to 10, and the
   operations of each publication after ``join_seq``, the segment's own
   among them; a head holds none.

A join that stops before step 4 goes on at the next sync with the
snapshot ``state.json`` names, fetched by its digest and held to the
values recorded there, even when ``<reference>`` has moved to a later
publication with another snapshot. The sync first drops the ``outcomes``
lines after the one at ``join_cursor``, which the stopped sync did not
commit, and processes their operations again. An operation left in
progress is completed against the snapshot. A node that left another tree for this
one goes on the same way: its leave checked the snapshot and wrote the
state of step 2, see `Leaving a tree`_.

The operator's signature on the publication at ``<reference>``, and
the digests from it through the segments to the one that names the
snapshot, are what vouch for it.
A node that joins through one never sees the operations the snapshot
leaves out, so its projection root and its ``tree_op`` events differ
from those of a node that processed every operation, with the same
upatches loaded. No node compares a snapshot with the segments before
it.

A walk back that reaches ``seq`` 0 without a publication that names
``base.snapshot`` leaves the node to join by the walk above, from the
tree's first segment, within ``TREE_MAX_JOIN_OPS``.

Outcomes
--------

A node records one outcome for every operation it processes, in its
``outcomes`` record (`Node records`_). The keepalive reports the same
outcome as the operation's two bits of ``mask``.

.. list-table::
   :header-rows: 1
   :widths: 10 10 44 18 18

   * - ``outcomes``
     - ``mask``
     - Operation
     - Loads or unloads
     - Into the chain and register
   * - 1
     - ``01``
     - The selector matched and the operation was applied.
     - yes
     - yes
   * - 2
     - ``10``
     - The selector did not match: passed over for good.
     - no
     - no
   * - 3
     - ``11``
     - The selector matched, but an ``add``'s attach target was missing
       (``attach_target_missing``), or the ``add`` is of a config
       upatch whose base the node skipped so (``base_missing``):
       measured, not loaded, with ``status/<id>``.
     - no
     - yes
   * - none
     - ``00``
     - Not reached yet: past ``last_seq``.
     - no
     - no

For outcomes 1 and 3, ``projection_root`` becomes the SHA-256 of the
previous root followed by the raw ``operation_digest``, starting from 32
zero bytes, and the operation enters the measurement register as a
``tree_op`` event.

Node records
------------

The target keeps these under ``/var/lib/shirudo/bpm/upatch-tree/``. They
are not published. Each JSON object carries ``schema`` (1).

``state.json``
~~~~~~~~~~~~~~

The publication the node last accepted and how far it got.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``tree_id``, ``generation``, ``manifest_digest``
     - Of the publication the node last accepted.
   * - ``head_seq``, ``segment_base_seq``
     - The publication's ``head.seq`` and ``base.seq``.
   * - ``last_seq``
     - The last operation processed, applied or passed over because its
       selector does not match.
   * - ``projection_root``, ``projection_root_tpm``
     - The node's projection root, see ``tree-eventlog``.
   * - ``endpoint``, ``reference``
     - The repository and the reference the node last synced the tree
       from, as ``upatch-tree.conf`` or the tree service named them.
       Empty until the first sync.
   * - ``join_seq``, ``join_history_root``, ``join_manifest_digest``
     - Only on a node that joined the tree through a snapshot: the
       snapshot's ``seq`` and ``history_root`` and the digest of its
       manifest.
   * - ``join_cursor``
     - With them: the ``seq`` of the last operation of the snapshot the
       node processed, 0 before the first.
   * - ``adds``
     - The upatches the applied adds hold, each an object of ``id`` and
       ``payload_sha256``, the payload its add loaded, in hex. The write
       that applies an add sets its ``id``, and the one that applies a
       delete drops it. A sync loads a held archive again only for an
       ``id`` and payload this holds.

A sync records a publication, each segment of a walk in turn, once it
passes the checks above and an interrupted operation is completed, and
before it processes the first new operation of it. A sync that stops
among them leaves ``last_seq`` from ``segment_base_seq`` to ``head_seq``,
and the node refuses an older generation from then on. A state without
one of ``tree_id``, ``last_seq``, the two roots, ``head_seq`` and
``segment_base_seq`` is refused.

The four ``join`` keys come together or not at all. While the node
works through the snapshot ``last_seq`` is 0, and once it is done
``last_seq`` is ``join_seq`` or above: a state with ``last_seq`` from 1
to ``join_seq`` - 1, a ``join_cursor`` outside 0 to ``join_seq``, a
root that is not 64 hex digits or a digest that is not a ``sha256:``
one is refused.

``tree-eventlog``
~~~~~~~~~~~~~~~~~

One JSON object per line and applied operation, with ``seq``, ``digest``
(the ``operation_digest``) and ``projection_root``. ``projection_root``
is the SHA-256 of the previous root followed by the raw operation
digest, starting from 32 zero bytes. A last line without its newline is
an append that did not finish: the replay skips it and the next append
drops it.

``outcomes``
~~~~~~~~~~~~

One JSON object per line and processed operation, in order from ``seq`` 1.
On a node that joined through a snapshot, the file starts with one line
for each operation of the snapshot, in rising ``seq`` and without
``history_root``. The line of ``join_seq`` follows them, with outcome 4
and the roots there, and the lines after it run from ``join_seq`` + 1.
The node's history starts at ``join_seq``: the file then has no
``history_root`` for an earlier ``seq``, and a read of one fails with
``ERANGE``. Nothing rebuilds or prunes the file. The keepalive reads its
last 512 operations from it, whatever segments held them
(:doc:`/reference/cli/status`).

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``seq``
     - The operation.
   * - ``outcome``
     - 1 applied, 2 selector did not match, 3 an ``add`` measured but
       not loaded because of ``attach_target_missing``, 4 the join
       through a snapshot, on the line of ``join_seq`` alone.
   * - ``projection_root``
     - The node's projection root after the operation, which an
       unmatched one leaves where it was.
   * - ``history_root``
     - The SHA-256 of ``shirudo-tree-history``, a NUL byte, the previous
       history root and the raw operation digest, starting from 32 zero
       bytes. It counts every operation, whatever its outcome, so it is
       the same on every node at the same ``seq``. The line of a
       snapshot's operation has no such key: the snapshot leaves out
       operations of the history before ``join_seq``.

A line at or below ``last_seq`` is never rewritten. A sync refuses a
state with ``last_seq`` above 0 whose ``outcomes`` is missing
(``ENOENT``), or has a gap or a malformed line or ends before
``last_seq`` (``EBADMSG``). A join in progress is refused the same way
when ``join_cursor`` is above 0 and ``outcomes`` is missing or has no
line of a snapshot's operation at ``join_cursor``.

``pending.json``
~~~~~~~~~~~~~~~~

``seq``, ``id`` and ``operation_digest`` of the operation in progress.
A sync removes it once ``state.json`` records the operation applied. When
a later sync passes the operation without applying it, as one the
selector no longer matches, the record stays until the next sync, whose
recovery removes a record at or below the cursor whatever the
publication holds.

Other files
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - File
     - Content
   * - ``artifacts/<hex>.upatch``
     - Fetched artifacts, named by their layer digest.
   * - ``status/<id>``
     - ``skipped: module not loaded`` for an ``add`` whose attach target
       was missing, ``skipped: base not loaded`` for the ``add`` of a
       config upatch whose base has a status file.

Order of the writes
~~~~~~~~~~~~~~~~~~~

The order in which a sync writes is what makes it safe to stop at any
point. An operation whose selector does not match gets its ``outcomes``
line, outcome 2, and moves ``last_seq``. One that matches is applied in
this order:

#. ``pending.json`` is written.
#. The artifact is fetched and checked, then loaded for an ``add`` or
   unloaded for a ``delete``.
#. The measurement register is extended.
#. The ``tree-eventlog`` line is appended.
#. The ``outcomes`` line is appended and synced to disk.
#. ``status/<id>`` is written for an ``add`` whose module is not loaded,
   and removed otherwise.
#. ``state.json`` moves to the operation.
#. ``pending.json`` is removed.

The next sync does this with what a stopped one left:

- It drops ``outcomes`` lines past ``last_seq`` and a last line without
  its newline before it appends.
- With a ``pending.json``, it completes the operation, without applying
  it again when the tree eventlog or this boot's eventlog already
  records it, and applies it again otherwise. An ``add`` applied again
  whose upatch the stopped sync already loaded with its payload counts
  as installed.
- Completing it writes the ``outcomes`` lines the stopped sync did not
  commit: outcome 2 for each operation between ``last_seq`` and the
  pending one, which that sync passed over, then the pending
  operation's, 3 when it is an ``add`` whose upatch is not loaded, with
  its ``status/<id>``, and 1 otherwise. If recovery cannot read the
  cached artifact or check for its base's status file, it keeps
  ``pending.json`` and the cursor for the next sync.

A join writes the lines of a snapshot's operations in the same order,
with ``join_cursor`` in place of ``last_seq``. An operation of the
snapshot whose selector does not match moves ``join_cursor`` in memory
alone, and ``state.json`` records it with the next operation applied or
at the end of the join.

Leaving a tree
--------------

A node follows one tree at a time. It leaves the tree its ``state.json``
names when it is told to follow another one:

- ``upatch-tree.conf`` names the other tree with ``tree_id``, which a
  new signed config image brings. The config's signature is what allows
  the leave.
- A tree service the file names with a ``shirudo://`` endpoint answers
  with the other tree. The answer is not signed, so the leave needs the
  operator's word from elsewhere: the publication of the other tree has
  to list the node's tree in ``accepts``. Otherwise the sync is refused
  under ``leave_check`` with ``EPERM`` and the node stays.

A file with an ``oci://`` endpoint and no ``tree_id`` never makes a node
leave: a publication of another tree is then refused, as before.

Before it unloads or loads a upatch, ``bpm tree sync`` checks that it
can join the tree it is told to follow: the publication verifies, is of
that tree, is for this node as `Target acceptance`_ has it, accepts the
node's tree when a service named it, is not older than the node left
that tree at if it did, and the snapshot it names is
served and is the one named or, for a tree without snapshots, the walk
back to its first operation is within the limit and every segment of it
is served. It then scans ``artifacts/`` for what the tree loaded, as the
unload step does. A check or a scan that fails leaves the node on its
tree, with what the tree loaded still loaded and no leave recorded, so
the next sync reads ``upatch-tree.conf`` again. The sync then makes
these steps, in this order:

#. It writes ``/var/lib/shirudo/bpm/tree-leaving.json``: the tree it
   leaves, the generation, cursor and projection root it leaves it at,
   the tree it leaves it for, and the generation, manifest digest and
   ``head.seq`` of the publication its join of that tree starts at, as
   the check read it. That is the tree's first segment, which the check
   walked back to, or the publication that names a snapshot, found by
   the walk back of `Join through a snapshot`_. The record's
   ``join_seq``, ``join_history_root`` and ``join_snapshot_digest`` are
   the snapshot's ``seq``, ``history_root`` and manifest digest, and 0
   and two empty strings for a join from the first segment. An
   operation a stopped sync left in
   ``pending.json`` counts when the tree eventlog or this boot's eventlog
   records it; the cursor and the root are then the ones after it. On
   a node whose own join through a snapshot is not finished the cursor
   is the 0 of its ``state.json``, and such an operation moves the
   root alone, unless ``join_cursor`` is at or past it: the root in
   ``state.json`` then holds it already.
#. It unloads every upatch the tree loaded that is still loaded as the
   tree loaded it, the loaded config upatches first and each part in
   name order: one whose archive records that tree's ID
   (``security.bpf.shirudo.tree``). A upatch of the same name and
   payload loaded by hand, or by another tree, stays. Each unload is
   measured as a ``upatch_unload`` or a ``java_unload`` with the reason
   ``tree_leave``, before the detach, without an unload directive.
#. It extends the register with a ``tree_leave`` event
   (:doc:`/reference/eventlog`).
#. It records the tree, the generation and the cursor in
   ``/var/lib/shirudo/bpm/tree-left.json``.
#. It renames ``upatch-tree/`` to ``upatch-tree.left/`` and removes
   that directory.
#. It writes the ``state.json`` of the tree it joins: that tree's ID,
   the generation, manifest digest and ``head.seq`` the record of the
   leave holds, a cursor of 0 and, for a record that names a snapshot,
   its ``join_seq`` as the publication's ``base.seq`` and the ``join_``
   keys of a join that has processed no operation. It then removes
   ``tree-leaving.json``.

A node that left its tree is on the tree it joined from that step on,
with nothing of it applied. The same run then syncs that tree from its
first operation, or goes on with the join through the snapshot its state
names, and a sync stopped before it, or one that fails, leaves the node
on the new tree. The rules of `Target acceptance`_ then hold for it
as for any node: it takes no older generation of the tree than the one
the leave checked, and a tree service moves it on only to a tree whose
publication accepts the one it joined. A upatch both trees carry is
unloaded by the leave and loaded again by the join.

The node keeps no record of which command loaded a upatch. What the tree
loaded is read from the sealed archive directory,
``/var/lib/shirudo/upatches``, below the state root and without crossing
a mount: each archive whose ``security.bpf.shirudo.tree`` records the
tree's ID. The tree's ``artifacts/`` cache names nothing here. A upatch
loaded by hand, or by another tree, records no tree or another one and
stays. An archive of the tree that is not loaded with its payload, as
after a load or an upgrade cut short, loses its archive without an
unload event, so that the next boot does not restore a upatch of a tree
the node has left.

A leave whose scan cannot tell what the tree loaded fails under
``leave_unload`` before it records or unloads anything, and the node
stays on its tree: a mount over the archive directory or an archive
(``EXDEV``), an archive whose tree record cannot be read, or an archive
of the tree that is no upatch. A line before the failure names the
archive. A leave that an earlier sync recorded scans again, and one
whose scan fails then keeps its record and fails every sync until the
archive can be read.

A sync that finds ``tree-leaving.json`` finishes that leave before it
reads ``upatch-tree.conf``, whatever the file names by then. Every step
can be made again: an unload finds the upatch unloaded already, the
``tree_leave`` event is not measured twice in one boot when it is the
last tree record of the eventlog, the mark is the same, and the rename
and the removals take away what is left. A sync that finds the state of
the tree joined beside the record only removes the record. After a
reboot in between, the event is measured again in the new boot. ``bpm
tree sync --dry-run`` reports a leave it would make or finish, in a
message and under ``leaving`` of its report, and makes none.

``tree-left.json`` holds one mark for each tree the node left,
``tree_id``, ``generation`` and ``last_seq``, the highest of each when it
left a tree more than once, in the order of each tree's last leave. It
holds at most 64 trees: a node that leaves a 65th drops the mark of the
tree it left longest ago, with a line that names that tree and the
generation and seq it was left at, and joins that tree later as one it
was never on, at whichever signed publication it is served. The node
keeps the file for good: without the state it dropped, the mark is what
refuses a publication from before the leave when the node joins the tree
again, at the check of the leave and at every sync after it.

:doc:`/reference/files` lists every file shirudo keeps.

.. _upatch-tree-limits:

Limits
------

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Item
     - Limit
   * - Operations per publication
     - 512
   * - Operations in effect, ``TREE_MAX_LIVE_OPS``
     - 4,096, in a snapshot and in the tree a generation leaves
   * - Values per selector list
     - 16, of fewer than 256 bytes
   * - Sources of a merged tree
     - 16, merged trees among them up to 8 deep
   * - ``kconfig`` and ``labels`` keys
     - 64 each
   * - Walk of a node that has processed an operation,
       ``TREE_MAX_WALK_OPS``
     - 65,536 operations from its last applied ``seq``
   * - Walk of a node that has processed none, ``TREE_MAX_JOIN_OPS``
     - 1,048,576 operations from ``seq`` 0
   * - JSON document
     - 8 MiB, a publication and a snapshot alike. Operations with long
       selectors fill a snapshot before they number 4,096, and ``bpm
       tree append`` refuses a generation that would leave the tree
       with a longer one
   * - Detached signature
     - 64 KiB (writer)

A walk past its limit refuses the sync with ``E2BIG`` before it fetches
a segment, see `Walk`_. The bound is on the distance from the
node's last applied ``seq``, not on the size of the tree. Every segment
the walk fetches starts before the one after it, so the walk fetches at
most one segment per ``seq`` of that distance, whatever the registry
serves. A node that has applied no operation of the tree holds no upatch
of it yet and is
joining, so it gets the higher limit; a running node walks holding the
bpm lock, which stops its keepalive, and gets the lower one. A higher
limit only allows more checked fetches and never makes a node accept
what it would otherwise refuse. A join through a snapshot walks back to
the newest segment that names one, usually the open segment, and its
cost follows the operations in effect, at most 4,096, and that
segment's operations, not the tree's length. The join of a tree without snapshots grows linearly
with the tree: each segment of a walk costs two fetches of its manifest
and its document and no signature check, so a node that joins at the
limit with the default 64 operations per segment walks 16,384 segments,
about 65,000 registry requests, besides fetching, loading and measuring
each operation its selectors match. Both limits are
compile-time defines, settled for now and to be revisited by experiment
on live clusters; a node further behind than its limit is refused every
sync of the tree.

Example
-------

The segment of a tree ``fleet-base`` after five appends: three packages
published, then ``kernel-obs`` replaced by a new build, a ``delete`` of
the old one and an ``add`` of the new. The segment is generation 9, and
the head at ``stable``, generation 10, names it. ``artifact`` objects
and digests are left out.

.. code-block:: text

   {"schema": 1, "tree_id": "fleet-base", "generation": 9,
    "parent_manifest_digest": "sha256:<hex>",
    "base": {"seq": 0},
    "operations": [
     {"seq": 1, "op": "add", "id": "kernel-obs", "selector": {}, ...},
     {"seq": 2, "op": "add", "id": "net-guard",
      "selector": {"architecture": ["x86_64"], "labels": {"role": ["edge"]}}, ...},
     {"seq": 3, "op": "add", "id": "xfs-fix",
      "selector": {"kconfig": {"CONFIG_XFS_FS": ["m", "y"]},
                   "kernel_release_prefix": ["7.4"]}, ...},
     {"seq": 4, "op": "delete", "id": "kernel-obs", "selector": {}, ...},
     {"seq": 5, "op": "add", "id": "kernel-obs", "selector": {}, ...}],
    "head": {"seq": 5}}

How three nodes walk it, with the outcome of each operation as its
``mask`` bits:

.. list-table::
   :header-rows: 1
   :widths: 22 26 26 26

   * - Operation
     - Node A: ``x86_64``, 7.4.2, ``role=edge``, XFS ``m``, ``xfs``
       loaded
     - Node B: ``aarch64``, 7.3.9, ``role=core``, XFS ``y``
     - Node C: ``x86_64``, 7.4.2, ``role=core``, XFS ``m``, ``xfs`` not
       loaded
   * - 1 ``add kernel-obs``
     - ``01``
     - ``01``
     - ``01``
   * - 2 ``add net-guard``
     - ``01``
     - ``10``, architecture
     - ``10``, label
   * - 3 ``add xfs-fix``
     - ``01``
     - ``10``, release
     - ``11``, module not loaded
   * - 4 ``delete kernel-obs``
     - ``01``
     - ``01``
     - ``01``
   * - 5 ``add kernel-obs``
     - ``01``
     - ``01``
     - ``01``
   * - Loaded
     - ``kernel-obs`` (new), ``net-guard``, ``xfs-fix``
     - ``kernel-obs`` (new)
     - ``kernel-obs`` (new)
   * - Chained
     - 1 to 5
     - 1, 4, 5
     - 1, 3, 4, 5
   * - ``mask``
     - ``"VUA="``
     - ``"aUA="``
     - ``"bUA="``

Each node's keepalive reports ``last_seq`` 5, its ``mask`` and its
``projection_root``, folded from the digests of the operations it
chained.

Related
-------

- :doc:`/concepts/upatch-trees` for why a target follows a tree, and
  for snapshots, merged trees and tenants
- :doc:`/internals/upatch-trees` for why a sync writes in this order
  and how a target leaves a tree
- :doc:`beefile` for the ``[upatches.tree]`` keys
- :doc:`bpm-formats` for packages and the repository index
- :doc:`keepalive` for what a node reports of its walk
- :doc:`/upatches/publish/publishing`
- :doc:`/reference/cli/bpm-tree-create`
- :doc:`/reference/cli/bpm-tree-append`
- :doc:`/reference/cli/bpm-tree-sync`
- :doc:`/reference/cli/bpm-tree-show`
- :doc:`/reference/configuration` for the tree settings
