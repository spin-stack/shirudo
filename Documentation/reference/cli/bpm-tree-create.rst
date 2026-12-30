..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm tree create
=======================

Publish the first generation of a signed upatch tree, which holds no
operations.

Runs on: operator host, through the ``shirudo-build`` helper.
Requires: the signing key and certificate. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm tree create oci://<registry>/<repository> --tree-id <id> [<create-options>]

Description
-----------

``tree create`` publishes the first generation of a signed tree at
``<repository>:<reference>`` without operations and prints
``oci://<registry>/<repository>:<reference> <digest>``. A target that
follows the tree records it and loads no upatch. ``tree append`` extends
it, and the first operation takes sequence number 1.

With ``--merge-from`` the first generation names its sources in
``merge``, each with a cursor at 0. Every source is read at
``--reference`` and has to hold the tree named, in a publication the
signing certificate verifies: a merged tree copies only what its own key
signed. A source that is missing, holds another tree or does not verify
is refused with ``bpm tree create: cannot read tree <id> at
<repository>:<reference> with the certificate of tree <id>`` or ``bpm
tree create: <repository>:<reference> holds tree <id>, not <id>``. A
source may be a merged tree itself, up to 8 deep. One that merges the
new tree, directly or through its own sources, is refused with ``bpm
tree create: tree <id> merges tree <id>, which would merge it in turn``,
as is the tree itself with ``tree <id> cannot merge itself`` and a tree
named twice. ``tree append`` refuses a merged tree with ``bpm tree
append: <id> is a merged tree, which takes its operations from the trees
it merges; append to one of them``, and :doc:`tree merge
<bpm-tree-merge>` copies them.

A reference that holds a publication is refused with ``bpm tree create:
<repository>:<reference> already holds tree <id>``. One whose
publication the signing certificate does not verify, or whose manifest
the registry serves without one of its layers, is refused with ``bpm
tree create: cannot read the publication at <repository>:<reference>``.
Neither writes to the registry. A tree is created once: ``tree append``
makes every later generation, and nothing publishes a second first
generation at a reference.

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
   * - ``--tree-id``
     - none
     - Required. The tree's ID, a package name.
   * - ``--reference``
     - ``stable``
     - Tag of the tree publication.
   * - ``--accept-from``
     - none
     - The ID of a tree whose nodes may leave it for this one, as for
       ``tree append``. Repeatable, up to 16 trees.
   * - ``--node``
     - none
     - ``<ak-name>``, the one node the tree is for, as for ``tree
       append``.
   * - ``--merge-from``
     - none
     - ``<repository>#<tree-id>``: a tree whose operations this one
       takes, which makes it a merged tree
       (:doc:`/reference/formats/upatch-tree`). Repeatable, up to 16
       trees.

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
- :doc:`bpm-tree-append`
- :doc:`bpm-tree-merge`
- :doc:`bpm-tree-show`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/upatches/publish/publishing`
