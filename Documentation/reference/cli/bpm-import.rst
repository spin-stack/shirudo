..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm import
==================

Check a package another publisher pushed and sign it again with your
key.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
the publisher's index and signing certificates, and your signing key and
certificate. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm import oci://<registry>/<repository>:<version> --package-digest sha256:<manifest>
                      --index-cert <cert.der> --signer-cert <cert.der> --output <file.bee>
                      [--keys-dir <dir>] [--key-fd <n>] [--report <path>]

``-o`` is ``--output``.

Description
-----------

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
   two loads of the package may carry one name.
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
writes neither the package nor the report. The keys you import with
are yours to choose: a key of their own keeps imported upatches apart
from the ones you build. Options take the value as the next argument or
after ``=``.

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
       an unknown option, an option given twice, a value missing or
       empty, or an argument missing or one too many.
   * - 127
     - ``shirudo`` cannot execute ``shirudo-build``.

Example
-------

Import version 1.0.0 of a package another publisher pushed, verified
against that publisher's index and signing certificates, and sign it
with your key:

.. code-block:: console

   operator$ shirudo bpm import oci://quay.io/vendor/kernel-obs:1.0.0 --package-digest sha256:<manifest> --index-cert vendor-index.der --signer-cert vendor.der --keys-dir ~/shirudo-keys -o kernel-obs-1.0.0.bee --report kernel-obs.json

Related
-------

- :doc:`bpm`
- :doc:`bpm-build`
- :doc:`/reference/formats/bpm-formats`
