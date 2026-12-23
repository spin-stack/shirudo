..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm tree show
=====================

Fetch a tree publication, verify it as a target does, and print it as
JSON.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
the certificate that signed the tree. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm tree show oci://<registry>/<repository> --cert <cert.der>
                         [--reference <ref>] [--walk] [--snapshots]

Description
-----------

``tree show`` fetches the tree publication at
``<repository>:<reference>`` (``reference`` defaults to ``stable``) and
verifies it as ``tree sync`` does, against the certificate ``--cert``
names instead of a config image: each layer against its descriptor, the
signature, then the tree ID, the sequence numbers and each operation's
digest. It reads no node state, writes no file and leaves the registry
as it was. It prints one JSON object and a newline:

.. code-block:: none

   {"schema":1,"manifest_digest":"sha256:<hex>","document":<document>}

``schema`` is ``1``, the version of this object's format, and the
document starts with the ``schema`` of the publication format.
``manifest_digest`` is the digest of the publication's manifest, and
``document`` the signed document's bytes as published, not emitted
again, so keys a node ignores, such as ``fixes``, appear as signed.
``node`` there names the one node the tree is for, by the TPM name of
its attestation key, and is absent from a tree of any node. The document
may hold newlines; read the output as a JSON value, not as a line.

With ``--walk``, it prints every segment of the tree that way, one
object and a newline per segment, oldest first: the segment at
``base.seq`` 0 first and the publication ``<reference>`` names last,
after the open segment it names. It walks back from that publication
through the segments by the ``base.segment_manifest_digest`` each names,
and checks each one as a target walking back does: fetched by its digest
and held to it, of the same tree, ending at its successor's ``base.seq``
and of a lower generation. Only the publication at ``<reference>`` is
checked against ``--cert``. It keeps only their digests and fetches each
again, by digest, to print it, so it fetches every segment twice. A tree
never sealed prints its one segment and the head. Like a joining target,
it refuses a tree whose publication starts more than 1,048,576
operations in before it fetches a segment, with ``bpm tree show: the
publication starts after seq <n>, more than the 1048576 operations a
joining node walks`` and ``Argument list too long``. A segment it cannot
fetch or that does not check is refused with ``bpm tree show: the
segment <digest>, which ends at seq <n>, cannot be fetched or does not
verify``, then the errno: ``No such file or directory`` for one the
registry no longer holds, and ``Numerical result out of range`` for one
that is not the segment before its successor. Nothing is printed before
the whole walk back checks; a segment that the registry no longer
serves, or serves with other bytes, when it is fetched again stops the
output after the segments before it, with ``bpm tree show: the segment
<digest> cannot be fetched again or changed`` and the errno.

With ``--snapshots``, every object has a fourth key:

.. code-block:: none

   {"schema":1,"manifest_digest":"sha256:<hex>","document":<document>,"snapshot":<snapshot>}

``snapshot`` holds the bytes, as published, of the snapshot document
that the publication names in ``base.snapshot``
(:doc:`/reference/formats/upatch-tree`): the operations of the tree
still in effect at ``base.seq``, each with its own ``seq``. ``tree
show`` fetches the snapshot by the digest the publication names and
checks it as a joining target does: the manifest and the document
against their digests, and the snapshot's ``tree_id``, ``seq``,
``history_root`` and number of operations against the publication's
``base``. ``snapshot`` is ``null`` in two cases:

- The publication names no snapshot, as the first segment and a head do.
- The registry no longer holds the snapshot, which a retention policy
  can remove once the segment that names it is sealed. ``tree show``
  then also prints ``bpm tree show: the registry does not hold the
  snapshot <digest> at seq <n>, printed as null`` and continues.

A snapshot that fails a check stops the output after the objects before
it, with ``bpm tree show: the snapshot <digest> at seq <n> does not
verify or is not the one its publication names`` and the errno.

A refusal prints ``bpm tree show: <error>`` with the errno ``tree sync``
reports for the same publication: ``Key was rejected by service`` for a
signature that does not verify under the certificate, a layer that does
not match its digest or an operation digest that does not match its
operation, ``Bad message`` for a publication without a signature, such
as a segment ``tree append`` wrote, at ``<reference>``, ``No such file or
directory`` for a reference that does not exist, and ``Invalid
argument`` for a document that is not a tree publication.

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

- The certificate ``--cert`` names
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Examples
--------

Print the tree publication a target would sync, verified with the
operator certificate:

.. code-block:: console

   operator$ shirudo bpm tree show oci://quay.io/example/tree --cert ~/shirudo-keys/cert.der

Print every segment of that tree, oldest first:

.. code-block:: console

   operator$ shirudo bpm tree show oci://quay.io/example/tree --cert ~/shirudo-keys/cert.der --walk

Print every segment with the snapshot it names, which is what
``jobs/tree-ingest`` of the example backend reads:

.. code-block:: console

   operator$ shirudo bpm tree show oci://quay.io/example/tree --cert ~/shirudo-keys/cert.der --walk --snapshots

A tree of one ``add``, published to a test registry on the operator
host that serves plain HTTP, prints this, with each digest cut to its
first 8 hex digits:

.. code-block:: console

   operator$ export BPM_OCI_SCHEME=http
   operator$ shirudo bpm tree show oci://127.0.0.1:5000/shirudo/tree --cert ~/shirudo-keys/cert.der
   {"schema":1,"manifest_digest":"sha256:daabc6e8...","document":{"schema":1,"tree_id":"local-tree","generation":2,"parent_manifest_digest":"sha256:ec334a64...","base":{"seq":1,"segment_manifest_digest":"sha256:ec334a64...","history_root":"b6ab80be...","snapshot":{"manifest_digest":"sha256:386b42cf...","operations":1}},"operations":[],"head":{"seq":1}}}

The document is the head the tree's first append signed, generation 2.
It holds no operation, names the segment that holds the ``add``,
generation 1, as its parent and its ``base.segment_manifest_digest``,
and names the snapshot at ``seq`` 1, which holds the ``add`` as well.
``--walk`` prints that segment, whose operation carries the ``fixes`` of
the package's Beefile. :doc:`/reference/formats/upatch-tree` describes
each key.

A tree of an ``add`` and its ``delete``, each appended with
``--segment-ops 1``, holds two segments and the head:

.. code-block:: console

   operator$ shirudo bpm tree show oci://127.0.0.1:5000/shirudo/segs --cert ~/shirudo-keys/cert.der --walk
   {"schema":1,"manifest_digest":"sha256:552ca1c0...","document":{"schema":1,"tree_id":"local-segs","generation":1,"base":{"seq":0},"operations":[{"seq":1,"op":"add","id":"cve-2026-31431-alg-splice-block","selector":{"kconfig":{"CONFIG_CRYPTO_USER_API_AEAD":["m","y"]}},"artifact":{"repository":"oci://127.0.0.1:5000/shirudo/segs","manifest_digest":"sha256:2c79ed90...","layer_digest":"sha256:6356a5d0...","payload_sha256":"sha256:79e070e3..."},"fixes":["CVE-2026-31431"],"operation_digest":"sha256:e1a67b3b..."}],"head":{"seq":1}}}
   {"schema":1,"manifest_digest":"sha256:6cfbd1ff...","document":{"schema":1,"tree_id":"local-segs","generation":3,"parent_manifest_digest":"sha256:5e3e26d0...","base":{"seq":1,"segment_manifest_digest":"sha256:552ca1c0...","history_root":"f60d1c6f...","snapshot":{"manifest_digest":"sha256:d7ce8b90...","operations":1}},"operations":[{"seq":2,"op":"delete","id":"cve-2026-31431-alg-splice-block","selector":{"kconfig":{"CONFIG_CRYPTO_USER_API_AEAD":["m","y"]}},"artifact":{"repository":"oci://127.0.0.1:5000/shirudo/segs","manifest_digest":"sha256:424e8bbb...","layer_digest":"sha256:d7366049...","payload_sha256":"sha256:0a5d5697..."},"operation_digest":"sha256:e17a7fad..."}],"head":{"seq":2}}}
   {"schema":1,"manifest_digest":"sha256:3e987dfa...","document":{"schema":1,"tree_id":"local-segs","generation":4,"parent_manifest_digest":"sha256:6cfbd1ff...","base":{"seq":2,"segment_manifest_digest":"sha256:6cfbd1ff...","history_root":"775a7478...","snapshot":{"manifest_digest":"sha256:00ca7194...","operations":0}},"operations":[],"head":{"seq":2}}}

The third object is the head ``stable`` names, generation 4. Its
``base.segment_manifest_digest`` and its parent are the
``manifest_digest`` of the second object, the open segment, which holds
the ``delete``. That segment names the first object, the sealed segment
that ends at its ``base.seq`` 1, and has as its parent generation 2, the
head the first append signed, which no tag names any more.

Related
-------

- :doc:`bpm`
- :doc:`bpm-tree-sync`
- :doc:`bpm-tree-append`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/upatches/publish/publishing`
