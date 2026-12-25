..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm import and index list
=================================

Check a package another publisher pushed and sign it again with your
key, and list what a publisher's signed index offers.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
the publisher's index certificate and, for ``import``, its signing
certificate and your signing key and certificate. Changes measured
state: no.

Usage
-----

.. code-block:: none

   shirudo bpm import oci://<registry>/<repository>:<version> --package-digest sha256:<manifest>
                      --index-cert <cert.der> --signer-cert <cert.der> --output <file.bee>
                      [--keys-dir <dir>] [--key-fd <n>] [--report <path>]
   shirudo bpm index list oci://<registry>/<namespace> --index-cert <cert.der>

``-o`` is ``--output``.

Description
-----------

import
~~~~~~

``import`` takes a package another publisher pushed, checks it against
that publisher's signed index and certificate, and signs its upatches
again with your key, so that a target that trusts only your key loads
them. Each upatch keeps its loader and data, and so the payload sha256
the publisher signed. It runs as a normal user and changes nothing in
the registry. In order, it:

#. Fetches ``<namespace>/bpm-index:stable`` of the reference, refuses it
   unless ``--index-cert`` signed it, and takes the entry of the
   repository and version. The entry's ``manifest_digest`` must be
   ``--package-digest``.
#. Fetches the manifest by that digest and the package layer the entry
   pins, of its ``package_digest`` and ``package_size``.
#. Refuses the package unless its name and version are the entry's and
   its ``cert.der`` has the public key of ``--signer-cert``, then
   verifies every ``upatches/<x>.upatch`` and
   ``upatches/<x>.unload.upatch`` against that certificate. Each load
   needs its unload directive beside it, and the other way round. A load
   must carry a signed name, its header must name it as the signed one
   does, since a target refuses a load whose two names differ, and no
   two loads of the package may carry one name. A load whose policy
   labels are of a format this ``shirudo-build`` does not take is
   refused with both formats named. It reads the helpers and
   kfuncs the programs of each load call, and refuses a load that calls
   a helper this ``shirudo-build`` has no name for or a kfunc that its
   loader looks up by no name.
#. Signs each load again with the key on ``--key-fd`` or the key of
   ``--keys-dir``, else ``$SHIRUDO_KEYS_DIR``, else
   ``/var/lib/shirudo/keys``, and signs a new unload directive for the
   name and payload of each, as read from the bytes that were verified.
   It replaces ``cert.der`` with that key's certificate and the
   publisher's fingerprint in ``build-environment.json`` with its
   fingerprint. Every other member is copied as it is.
#. Writes the package to ``-o`` and, with ``--report``, the JSON report
   of :ref:`bpm-import-report` to that path, or to standard output for
   ``-``. Without ``--report`` it prints the path of the package. A
   ``--report`` that names the file ``-o`` names, under any spelling of
   its directory, is a usage error.

Nothing is signed until every check has passed, and a refused import
writes neither the package nor the report. A refusal exits with 1: an
index the certificate did not sign or without its signature, an index
that does not list the reference or pins another manifest, a manifest,
package or upatch that does not match the index or the certificates, and
a package whose archive holds a member other than a file or a directory,
a path out of the package, two members on one path or more than a
package holds. Every member is read before the package is extracted. Any
other failure exits with 3: a registry out of reach, one that answers
with an error or has no index at the namespace, a file or key that
cannot be read, and a system call that fails. The keys you import with
are yours to choose: a key of their own keeps imported upatches apart
from the ones you build. The policy state of a upatch with policy labels
belongs to the policy slot of the key that signed it, so give each
publisher a key whose scope names a slot of its own
(:ref:`signer-scope`). Options take the value as the next argument or
after ``=``.

index list
~~~~~~~~~~

``index list`` prints what a publisher's signed index lists, so that you
can choose the version and the ``--package-digest`` of an ``import``
before you run it. It fetches ``<namespace>/bpm-index:stable`` of
``oci://<registry>/<namespace>`` and refuses it unless ``--index-cert``
signed it, as the first step of ``import`` does. It takes no key, runs
as a normal user and writes nothing, to the registry or to a file. It
reads the registry variables that ``import`` reads.

It prints one JSON object and a newline, the listing of
:ref:`bpm-index-listing`. A failure prints nothing on standard output
and ``bpm index list: <error>`` on standard error, after a message that
names it. A refusal exits with 1: ``the published repository index is
not signed by <certificate>`` for an index another key signed, and
``<registry>/<namespace>/bpm-index:stable does not hold one index
document and one signature`` for a manifest without the signature layer.
Any other failure exits with 3, among them ``does not exist`` for a
namespace without an index.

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
     - A refusal of what the registry serves, printed as
       ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown option, an option given twice, a value missing or
       empty, or an argument missing or one too many.
   * - 3
     - ``import`` or ``index list`` failed for another reason than a
       refusal: the registry is out of reach, answers with an error or
       has no index at the namespace, or a file, the key or a system
       call fails.
   * - 127
     - ``shirudo`` cannot execute ``shirudo-build``.

Examples
--------

Import version 1.0.0 of a package another publisher pushed, verified
against that publisher's index and signing certificates, and sign it
with your key:

.. code-block:: console

   operator$ shirudo bpm import oci://quay.io/vendor/kernel-obs:1.0.0 --package-digest sha256:<manifest> --index-cert vendor-index.der --signer-cert vendor.der --keys-dir ~/shirudo-keys -o kernel-obs-1.0.0.bee --report kernel-obs.json

List the packages that publisher's index holds, with the manifest digest
of each, before you import one:

.. code-block:: console

   operator$ shirudo bpm index list oci://quay.io/vendor --index-cert vendor-index.der

Related
-------

- :doc:`bpm`
- :doc:`bpm-build`
- :doc:`/reference/formats/bpm-formats`
