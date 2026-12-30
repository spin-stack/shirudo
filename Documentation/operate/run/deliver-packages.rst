..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Deliver packages
================

Targets pull signed packages from OCI registries. You publish a package
on the operator host, and every target that follows the repository
installs or upgrades it on its own. This page shows how to point targets
at a repository, how to install, upgrade and remove packages by hand,
and how the timers and the upatch tree deliver them without you.

How a package reaches a target
------------------------------

Delivery is a pull in four steps, which Figure 1 shows together with
the upatch tree:

#. On the operator host, ``shirudo bpm push`` publishes the package and
   a signed entry in the repository index
   ``<namespace>/bpm-index:stable``.
#. On the target, ``shirudo bpm repo update`` fetches that index from
   each repository, verifies its signature against the repository's
   certificate and caches it under
   ``/var/lib/shirudo/bpm/repos/<name>/index.json``.
#. ``shirudo bpm upgrade`` installs, for every package installed from a
   repository, the highest version in the cached index that is newer
   than the installed one.
#. The install checks the package archive against the digest in the
   index, refuses a package whose ``cert.der`` does not carry the public
   key of ``/var/lib/shirudo/keys/cert.der``, and loads each upatch the
   way ``shirudo upatch load`` does. The kernel verifies each loader's
   signature against the ``.bpf`` keyring, and shirudo measures each load
   into the TPM register.

``shirudo-bpm-repo-update.service`` runs ``bpm repo update`` and then
``bpm upgrade``. Its timer starts it at boot and again 60 seconds after
each run ends, each time with a random delay of up to 15 seconds. A version you push to a repository index therefore
reaches every target that follows the repository about a minute later,
with nobody logged in. Treat every push to an index as a fleet-wide
rollout.

.. figure:: /images/operate-package-delivery.svg
   :alt: The operator host builds and pushes a package, a signed index
         entry and, optionally, a signed tree operation to an OCI
         registry. On the target, timers update the indexes, upgrade
         the packages and sync the tree; each load is checked by the
         kernel and measured by the TPM.

   Figure 1. How a package and a tree operation reach a target.

What is configured where
------------------------

A target reads its package inputs from the signed config image, not from
the host's ``/etc/shirudo``. Copies of these files on the host root file
system have no effect while a config image is active.

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - Input
     - Location on the target
     - How you change it
   * - Repository definitions
     - ``etc/shirudo/bpm/registries.d/<name>.conf`` in the config image
     - New signed config, ``shirudo image update``
   * - Repository certificates
     - ``etc/shirudo/bpm/keys/`` in the config image
     - New signed config, ``shirudo image update``
   * - Subscription to the upatch tree
     - ``etc/shirudo/bpm/upatch-tree.conf`` in the config image
     - New signed config, ``shirudo image update``
   * - Node labels for tree selectors
     - ``etc/shirudo/node.labels`` in the config image
     - New signed config, ``shirudo image update``
   * - Hosts allowed classical TLS key exchange
     - ``tls.classical_hosts`` in the runtime image's
       ``etc/shirudo/shirudo.conf``
     - New runtime image and a reboot
   * - Registry credentials and transport
     - ``/etc/shirudo/bpm/environment`` on the host
     - Root on the target, no signature
   * - Installed packages
     - ``/var/lib/shirudo/bpm/state.json``
     - ``bpm install``, ``bpm upgrade``, ``bpm uninstall``
   * - A package's data, such as the watch list of ``kernel-obs``
     - ``const`` variables of the package's signed upatches
     - A new version from ``bpm config update`` on the operator host,
       see :doc:`/upatches/publish/publishing`

While a config image is active, the target refuses local changes to
these inputs. ``bpm config register add`` exits 1 with ``bpm config
register add: in image mode the sources come from the signed config
image; change them there, then run `shirudo image update```, and
``remove`` and ``rm`` with the same message under their own name.
``bpm key add`` exits 1 with ``bpm key add: in image mode, add vouched
BPF signers to the signed config selected for boot, then reboot to
enroll them``.

systemd reads ``/etc/shirudo/bpm/environment`` for the two package
services. The file can set registry credentials (``BPM_OCI_USERNAME``
with ``BPM_OCI_PASSWORD``, ``BPM_OCI_BEARER_TOKEN``,
``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG``), cleartext transport
(``BPM_OCI_SCHEME=http``) and an extra CA certificate
(``BPM_OCI_CA_FILE``). It is host state outside the signed config, and
root on the target can change it. The signatures on the index, the
package and the upatches do not depend on it, but the transport does.
:doc:`/reference/environment` lists every variable, and
:doc:`/security/threat-model` describes what root on the target can do
with it.

If you keep the auth file or the CA certificate under ``/etc/shirudo``,
make the file and each directory its path leads through root's and not
writable by group or others, and each symbolic link on the path root's.
A link of root's to the distribution's CA certificates passes;
:ref:`trusted-files` gives the rules.

.. _registry-requirements:

Registry requirements
---------------------

``bpm`` reaches the registry through the OCI distribution API over
HTTPS. The operator host does so for ``bpm push`` and ``bpm tree
create``, ``append``, ``merge`` and ``show``, and the target for ``bpm
repo update``, ``install``, ``upgrade`` and ``tree sync``. A registry
for production use has to meet what this section lists.

The registry speaks TLS 1.3 and offers one of the hybrid key exchange
groups ``SecP384r1MLKEM1024``, ``X25519MLKEM768`` and
``SecP256r1MLKEM768``. shirudo offers no other TLS version and no other
group, so the handshake with a registry that has none of them fails.
Only a host that ``tls.classical_hosts`` names may use ``secp384r1``,
``secp521r1`` or ``X25519`` instead (:doc:`/security/cryptography`). The
registry's certificate chains to one of the host's certificate
authorities, which the static target binary reads from
``/etc/ssl/certs/ca-certificates.crt`` and ``/etc/ssl/certs``, or to the
first certificate of ``BPM_OCI_CA_FILE``. These rules hold for the
registry, for its token service, which is HTTPS for an HTTPS registry,
and for each host a download is redirected to. ``BPM_OCI_SCHEME=http``
turns TLS off for all of them, credentials included.

The endpoint is ``oci://<host>[:<port>]``, without a path, so the
registry serves the API under ``/v2/`` at the root of that host and
port. ``bpm`` never deletes, lists tags or reads the referrers API. It
makes these requests and no others:

.. list-table::
   :header-rows: 1
   :widths: 40 34 26

   * - Request
     - Use
     - Answer expected
   * - ``GET /v2/<repository>/manifests/<reference>``
     - Read a manifest by tag or by digest, with ``Accept:
       application/vnd.oci.image.manifest.v1+json``
     - 2xx, or 404 when there is none
   * - ``GET /v2/<repository>/blobs/<digest>``
     - Read a document, a signature, a package or a upatch
     - 2xx, or 404 when there is none
   * - ``HEAD /v2/<repository>/blobs/<digest>``
     - Find out, before a push, whether a blob is there
     - 2xx when it is, 404 when it is not
   * - ``POST /v2/<repository>/blobs/uploads/``
     - Start the upload of a blob
     - 202 with a ``Location`` header
   * - ``PUT <location>`` with ``digest=<digest>`` added to its query
     - Upload the whole blob in one request, as
       ``application/octet-stream``
     - 201
   * - ``PUT /v2/<repository>/manifests/<reference>``
     - Write a manifest by tag or by digest, as
       ``application/vnd.oci.image.manifest.v1+json``
     - 2xx

Any other status fails the request. The registry answers 404 for a
manifest or a blob that does not exist, after authentication. A push
asks for each blob before it uploads it, and ``bpm push --new-index``,
the first ``bpm tree append`` of a tree and the seal of a segment learn
from a 404 that the index, the tree or the segment's tag does not exist
yet.

The manifests are OCI image manifests, schema version 2. All but the
manifest of a package carry an ``artifactType``, and the manifest that
carries a package's certificate has a ``subject`` that names the
package's manifest.
:doc:`/reference/formats/bpm-formats` and
:doc:`/reference/formats/upatch-tree` give their media types. The
registry accepts these and serves each manifest and blob byte for byte
as it was pushed, because shirudo compares its SHA-256 with the digest
that names it.

A blob download follows at most 5 redirects, to HTTPS alone from an
HTTPS registry, and sends the ``Authorization`` header to the registry's
host only. Manifest requests and uploads follow none. The ``Location``
of an upload is a path, or a URL with the scheme, host and port of the
endpoint, and ``bpm`` refuses any other URL. A request fails when
its connection is not up within 30 seconds, when it receives less than
1 byte a second for 60 seconds, or after 60 seconds and 1 more second
for every 128 KiB the request may carry. A package is at most 256 MiB,
and every other blob and every manifest at most 16 MiB.

A registry that answers without a 401 needs no credentials. To a 401
with a ``Bearer`` challenge, ``bpm`` asks the token service its
``realm`` names, with the challenge's ``service`` and ``scope`` and with
the user name and password as Basic credentials when it has them, and
takes ``token``, or else ``access_token``, from the JSON answer.
``BPM_OCI_BEARER_TOKEN`` takes the place of that answer. To a 401 with
a ``Basic`` challenge it sends the user name and password. It then sends
the request once more with the credentials, and refuses any other
challenge. Every request starts without credentials, and each
``Bearer`` challenge fetches a new token, so a token service answers
once for each request ``bpm`` makes.

The user name and password come from ``BPM_OCI_USERNAME`` and
``BPM_OCI_PASSWORD``, or else from an auth file in ``config.json``
form, of which ``bpm`` reads only the ``auth`` member of the entry for
the endpoint's ``<host>[:<port>]``. It runs no credential helper.
:doc:`/reference/environment` lists the variables and where the auth
file is looked for. ``registries.d`` holds no credentials. On a target,
they come from ``/etc/shirudo/bpm/environment``, as `What is configured
where`_ says. Targets only read, so credentials with pull access are
enough for them. The operator host pushes to the package repositories,
to ``<namespace>/bpm-index`` and to the tree repositories.

The registry keeps :ref:`the tags that a retention policy must keep
<publishing-retention>`, segments and snapshots included.

Before you begin
----------------

- An initialized target (:doc:`/operate/deploy/initialize`) whose services run
  the runtime binary (:ref:`unit-drop-ins`).
- On the target, ``shirudo`` stands for the runtime image's binary,
  ``/run/shirudo/runtime/usr/bin/shirudo`` (:ref:`runtime-invocation`).
- A package published to a repository
  (:doc:`/start/guides/publish-package`) in a registry that meets
  `Registry requirements`_.
- On the operator host, the source directory of the target's config
  image and the key that signs config images.

Add a repository
----------------

#. In the config source directory, create
   ``etc/shirudo/bpm/registries.d/<name>.conf``:

   .. code-block:: text

      endpoint = oci://<registry-host>
      key_file = /etc/shirudo/bpm/keys/<name>.der

   ``index_repository`` is optional. If omitted, shirudo uses
   ``<name>/bpm-index``; use the package namespace as ``<name>`` to match
   ``bpm push``. Set the field explicitly when the source name differs.

   ``<name>`` is the repository name that ``bpm install`` uses. When the
   default index location is used, it must also be the package namespace.
   ``<registry-host>`` is the registry's host name with an optional port
   and no path. ``index_repository`` names the index repository. Its
   namespace must match the namespace of the package repository passed to
   ``bpm push``. ``key_file`` names a certificate inside the config image.
   The target refuses any other absolute path.

#. Copy the certificate whose key signs the repository index, the one
   you pass to ``bpm push``, to ``etc/shirudo/bpm/keys/<name>.der`` in
   the same directory.

#. Build, sign and activate the config, as described in
   :ref:`deliver-packages-config-update`.

#. List the repositories the target reads:

   .. code-block:: console

      target# shirudo bpm config register list

   The command prints ``Registered sources (<n>):`` and a table of each
   source's name, registry and index repository, or ``none``.

#. Fetch the repository's index now instead of waiting for the timer:

   .. code-block:: console

      target# shirudo bpm repo update <name>

   The command prints no output when it succeeds. When it fails, it
   prints ``bpm repo update: <reason>`` and exits 1. Without ``<name>``
   it updates every repository, continues past one that fails and exits
   1 at the end.

.. _deliver-packages-config-update:

.. _deliver-packages-change-config:

Change the signed config
------------------------

Every change to repositories, the tree subscription, node labels and
export settings is a new signed config image that the target activates
while it runs.

#. Build and sign the image from the config source directory:

   .. code-block:: console

      operator$ /usr/libexec/shirudo/gen-image/shirudo-gen-image \
          --source <config-root> --output <prefix> \
          --keys-dir <config-keys-dir> --kind config

   ``<config-root>`` is the source directory. It must contain
   ``etc/shirudo/shirudo.conf``, which accepts only ``eventlog.max_bytes``,
   ``map_export.*``, ``enroll.*`` and ``tenant.*`` keys, and it must not
   contain symbolic links or special files. ``<prefix>`` is the output path without a suffix: the
   command writes ``<prefix>.img``, ``<prefix>.verity``,
   ``<prefix>.roothash`` and ``<prefix>.p7s`` and refuses to replace an
   existing file. ``<config-keys-dir>`` holds the key whose certificate
   the runtime image lists in a ``config.verification_key`` entry. The path is
   the operator package's. From a checkout, run
   :src:`tools/gen-image/shirudo-gen-image` and add ``--builder`` with the
   path of ``shirudo-build``.

#. Verify the bundle offline:

   .. code-block:: console

      operator$ shirudo image verify <prefix> --cert <config-cert>

   ``<config-cert>`` is the config verification certificate in DER. The
   command prints the root hash.

#. Copy the four files to the target, or serve them over HTTPS under one
   URL prefix.

#. Activate the config on the target:

   .. code-block:: console

      target# shirudo image update <prefix>

   ``<prefix>`` is the local path prefix of the four files, or their
   ``https://`` URL prefix. The command fetches and verifies the bundle,
   extends the config PCR and switches to the new config.

#. Check the activation:

   .. code-block:: console

      target# shirudo image status
      Root hash:             6d5ed552f4487728d1ccec8604ddb44b66b18e3430614c20bb4d284995f99f63
      Next boot root hash:   none
      PCR:                   14
      Sequence:              1
      Reset count:           1
      Restart count:         0
      Activation pending:    no
      Consistent:            yes

   This output is from a target that runs its boot config. After an
   update, ``Root hash`` is the root that ``image verify`` printed
   and ``Sequence`` is higher. ``Activation pending`` must be ``no`` and
   ``Consistent`` must be ``yes``. The command exits 1 when it is ``no``,
   and ``--json`` prints the same fields as one JSON document. If an
   activation stays pending, follow :doc:`/operate/maintain/backup-recovery`.

Install a package
-----------------

#. Install the package from a repository:

   .. code-block:: console

      target# shirudo bpm install <name>/<package>

   ``<name>`` is the repository name and ``<package>`` the package name.
   Without a version, the command installs the highest version in the
   cached index. Append ``@<version>`` to choose one. The command loads
   each upatch of the package and prints what ``shirudo upatch load``
   prints.

#. Check that the package is installed:

   .. code-block:: console

      target# shirudo bpm list

   The command prints ``Installed packages (<n>):``, a header and one line per
   installed package: its name, its version and the repository it came
   from, or ``direct`` for an ``oci://`` install. With no package
   installed it prints ``none``.

#. Check that its upatches are loaded:

   .. code-block:: console

      target# shirudo upatch list
      upatches (1):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        shirudo-test-basic        yes     yes       load    bpf   8aee7072a1a15e4d..

   This target holds one upatch, loaded by hand. A package's upatches
   appear the same way, one line each.

When a package of that name is already installed, whatever its
version, ``bpm install`` leaves it as it is and exits 0. The repository
timer moves an installed package to the highest version in its index at
its next run, so ``@<version>`` does not hold a package at that
version.

A package can also be installed straight from a registry reference:

.. code-block:: console

   target# shirudo bpm install oci://<registry-host>/<repository>:<tag>

No signed index covers such an install: the registry decides which
package the tag names. Its upatches still load only when a key in the
``.bpf`` keyring signed them. ``bpm upgrade`` leaves direct installs
alone.

Upgrade packages
----------------

#. Refresh the cached indexes:

   .. code-block:: console

      target# shirudo bpm repo update

#. Upgrade every package that has a newer version in its index:

   .. code-block:: console

      target# shirudo bpm upgrade

   ``bpm upgrade`` reads only the cached indexes. For each package it
   runs the old version's unload directives in reverse name order, those
   of config upatches first, and then loads the new version's upatches.
   When a load fails, it unloads what it loaded, tries to load the old
   version again and exits 1. Packages it upgraded before the failure
   stay upgraded.

#. Check the versions with ``shirudo bpm list``.

The repository timer runs both steps every minute, so you need them only
to upgrade before the timer does.

``bpm upgrade`` cannot upgrade a base upatch while a config upatch from
another package fills its slot. The unload of the old base fails with
``base_in_use``, ``bpm upgrade`` loads back what it unloaded and exits 1,
and the packages it would take after the base are not upgraded either.
The timer fails the same way every minute until you upgrade the base by
hand, as :ref:`upgrade-a-base` describes: uninstall the config's
package, run ``bpm upgrade`` and install the config's package again.

Uninstall a package
-------------------

#. Uninstall the package:

   .. code-block:: console

      target# shirudo bpm uninstall <package>

   The command runs the package's unload directives in reverse name
   order, removes the package's files and removes it from the installed
   state. Each unload is measured. When an unload fails, the command
   prints ``bpm uninstall: unload <path> failed`` and stops.

#. Check that ``shirudo bpm list`` no longer lists it and that
   ``shirudo upatch list`` no longer shows its upatches.

Removing a package from its index does not uninstall it from targets:
``bpm upgrade`` skips an installed package that its index no longer
lists.

Follow the upatch tree
----------------------

The upatch tree is a signed, ordered list of ``add`` and ``delete``
operations that you append on the operator host with
``shirudo bpm tree append``. ``shirudo bpm tree create`` publishes a
tree before its first operation, which a target follows without loading
a upatch from it. Each operation can carry selectors on the kernel
release, kernel build ID, architecture, kernel configuration and node
labels, so one publication serves a mixed fleet.
:doc:`/concepts/upatch-trees` explains trees, tree services and tenants.

#. In the config source directory, create
   ``etc/shirudo/bpm/upatch-tree.conf``:

   .. code-block:: text

      endpoint = oci://<registry-host>/<repository>
      reference = <reference>

   ``<repository>`` is the tree's repository and ``<reference>`` the
   tag ``bpm tree append`` published to, ``stable`` unless you chose
   another.

   Add ``tree_id = <tree-id>`` to make the target take publications of
   that tree alone. Without it, a target that has followed no tree yet
   takes the tree of the first publication the registry serves at the
   reference. The key is also what lets you move the target to another
   tree later, see `Move a target to another tree`_.

#. If operations select on labels, write the target's labels to
   ``etc/shirudo/node.labels``, one ``<key>=<value>`` per line.

#. Build, sign and activate the config
   (:ref:`deliver-packages-config-update`).

#. Preview what a sync would apply:

   .. code-block:: console

      target# shirudo bpm tree sync --dry-run

   The command prints a JSON report with the counts ``selected``,
   ``skipped``, ``applied`` and ``module_skipped`` and the sequence
   number ``last_seq`` the target has reached. A dry run applies no
   operation.

``shirudo-bpm-tree-sync.timer`` runs ``bpm tree sync`` 60 seconds after
boot and every 60 seconds after that, each time with a random delay of up
to 15 seconds. Without a tree configuration the
command exits 0 without fetching a publication. Each applied operation
is measured.

Keep these rules of the tree in mind. Figure 2 shows them on one
publication:

- A sync moves the target's cursor past an operation whose selectors do
  not match. The target never applies that operation later, even when
  its labels or kernel change. A selector the target cannot evaluate,
  because its kernel config or its node labels cannot be read, stops
  the sync with ``selector_evaluate`` and leaves the cursor on the
  operation, so the next sync tries again.
- An ``add`` whose attach target is in a kernel module that is not
  loaded is recorded as ``skipped: module not loaded``, and the cursor
  moves past it. The ``add`` of a config upatch whose base was skipped
  so is recorded as ``skipped: base not loaded``.
- The target verifies tree publications against the BPF signers of the
  active config: the runtime image's primary certificate and the
  certificates the config vouches for, less the ones it revokes.
  :doc:`/operate/maintain/keys` describes the signer set.

.. figure:: /images/operate-tree-selectors.svg
   :alt: A target with kernel 7.4.0 on x86_64 and the label env=prod
         applies the operations with no selector or a matching
         kernel release, skips those for aarch64 and for env=canary,
         and ends with last_seq at the last operation.

   Figure 2. One target going through a tree publication. Skipped
   operations stay skipped.

Let a tree service name the tree
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

With many groups of targets, one config image per tree is a lot of
images. A tree service says which tree each target follows instead: an
HTTPS service that answers the target's query with an assignment
(:doc:`/reference/formats/tree-service`). shirudo ships no tree
service; :doc:`/operate/run/services` says what yours must check and
answer.

#. In the config source directory, name the service and its
   certificate authority in ``etc/shirudo/bpm/upatch-tree.conf``:

   .. code-block:: text

      endpoint = shirudo://<service-host>:<port>
      ca_file = /etc/shirudo/tree-ca.pem

   and place the authority's PEM file at ``etc/shirudo/tree-ca.pem``.
   The file takes no ``reference`` and no ``tree_id``: the service
   names both.
#. Put the tenant token the service knows the target's tenant by at
   ``etc/shirudo/tenant-token``, with mode ``0600``, and name it in
   ``etc/shirudo/shirudo.conf``:

   .. code-block:: none

      tenant.token_file = /etc/shirudo/tenant-token

   The target sends the token with every query. Without it, every
   sync fails under ``assignment_identity`` and sends the service no
   query. Anyone who can read the image can read the token
   (:doc:`/reference/configuration`).
#. Build, sign and activate the config
   (:ref:`deliver-packages-config-update`).

The target then asks the service at every sync and fetches the tree it
is told from the registry, with the checks of a tree the config names.

.. _deliver-packages-bind-tree:

Bind a tree to one target
~~~~~~~~~~~~~~~~~~~~~~~~~

Where each target has a tree of its own, name the target in it. A copy
of the target, such as a clone of its virtual machine, then cannot take
the target's publications, nor the target the copy's, though both hold
the same state and follow the same tree ID (:ref:`R1 <tm-r1>` in
:doc:`/security/threat-model`).

#. Take the name of the target's attestation key from its enrollment or
   its evidence:

   .. code-block:: console

      operator$ jq -r .ak.name ev.json

#. Name it in the tree, with ``--node`` on ``bpm tree create`` or, for a
   tree that exists, on an append, which needs no package:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://<registry-host>/<repository> --tree-id <tree-id> --node <ak-name> --keys-dir ~/shirudo-keys

   Later appends keep the name.
#. In the config source directory, add ``node_bound = yes`` to
   ``etc/shirudo/bpm/upatch-tree.conf``, then build, sign and activate
   the config. The target then refuses a publication that names no
   target. Name every tree first: the target applies nothing of one
   that names none.

For a clone, copy the source's tree to a repository of the clone's own,
append to the copy with ``--node <the-clone's-ak-name>``, and point the
clone at it. The copy has to hold every operation the source had
processed when it was cloned. Until the clone is served it, the clone
keeps what it loaded and refuses the source's tree. For a target with a
new attestation key, append with the new name to the tree it has.

.. _deliver-packages-move-tree:

Move a target to another tree
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A target follows one tree at a time. To move it, activate a config whose
``upatch-tree.conf`` names the other tree:

#. In the config source directory, set ``endpoint`` and ``reference`` to
   the other tree's repository and tag, and ``tree_id`` to its ID. The
   ID is required: without it the target refuses the other tree and
   keeps following its own.
#. Build, sign and activate the config as in `Change the signed config`_.
#. Wait for the next ``shirudo-bpm-tree-sync.timer`` run, or run
   ``shirudo bpm tree sync`` on the target. The sync unloads what the
   old tree loaded, measures the leave and applies the new tree as a
   target that joins it does.
#. Check ``shirudo status --json``: ``upatch_tree.tree_id`` names the
   new tree and ``upatch_tree.leaving`` is ``null``.

With a tree service, have the service assign the target the other tree
instead, after you published to the other tree with
``--accept-from <the-tree-it-leaves>``: a service's answer moves a
target only to a tree that accepts the one it follows.

A upatch both trees carry is unloaded and then loaded again, so the
target runs without it for the length of one sync. The target does not
start the move when it cannot join the other tree, and stays as it was.
It can come back to a tree it left, at a publication that is not older
than the one it left the tree at. In the backend, load the other tree
with ``tree-ingest`` before the move, or the target reads
``publication unknown``.

Timers and locks
----------------

.. list-table::
   :header-rows: 1
   :widths: 34 34 32

   * - Timer
     - Runs
     - When
   * - ``shirudo-bpm-repo-update.timer``
     - ``bpm repo update``, then ``bpm upgrade``
     - At boot, then 60 s after each run ends
   * - ``shirudo-bpm-tree-sync.timer``
     - ``bpm tree sync``
     - 60 s after boot, then every 60 s

Both services invoke ``/run/shirudo/runtime/usr/bin/shirudo`` directly
(:ref:`unit-drop-ins`).

``bpm install``, ``upgrade``, ``uninstall``, ``repo update`` and
``tree sync`` lock the verified state root on an enforcing target and wait for it
without a time limit. Every ``shirudo`` command on a target also holds
the config operation lock for its whole run, and a command that waits
longer than 30 seconds for it fails. A long download therefore delays
the status keepalive and the map export, and a keepalive can fail while
it runs. :doc:`/operate/troubleshoot/troubleshooting` has the message.

Every command except ``status`` and ``image status`` is refused while a
config activation is pending, ``bpm uninstall`` included. :doc:`/operate/maintain/backup-recovery`
describes that state.

Next steps
----------

- :doc:`/start/guides/publish-package` to publish a package
- :doc:`/upatches/publish/publishing` for packages, indexes and the tree on the
  operator side
- :doc:`/operate/run/telemetry` to export what the installed upatches collect
- :doc:`/operate/run/services` to build the tree service that names a
  target's tree
- :doc:`/reference/cli/bpm` for every ``bpm`` subcommand, with a page
  for each
- :doc:`/reference/formats/bpm-formats` for the index and package
  formats
- :doc:`/reference/formats/upatch-tree` for the tree format
- :doc:`/concepts/upatch-trees` for upatch trees and tenants
