..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Upgrade shirudo and the kernel
==============================

The trusted ``shirudo`` binary lives in the runtime image, and the UKI
pins that image's root hash. A new shirudo build therefore takes a new
runtime image, a new initrd, a new UKI and a reboot. A new kernel takes a
new initrd, a new UKI and a reboot, and the archived upatches must load
on it. This page covers both.

Config images and upatch packages change while the target runs and need
no reboot:

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - Change
     - What you rebuild
     - Takes effect
   * - shirudo binary
     - Runtime image, UKI bootstrap file, initrd, UKI
     - After a reboot
   * - Kernel
     - Initrd, UKI
     - After a reboot
   * - Config image
     - Config image, activated with ``shirudo image update``
     - At once
   * - Packages of upatches
     - Packages, published to a registry
     - Within a minute, through the timers

:doc:`/operate/run/deliver-packages` covers packages, and
:doc:`/reference/cli/image` covers ``image update``.

The table follows from where the settings live, which Figure 1 shows. The
UKI pins the runtime image by its root hash, so a new runtime image takes a
new UKI. A config image needs only a signature from a key the runtime image
lists.

.. figure:: /images/reference-config-chain.svg
   :alt: The UKI, signed for Secure Boot, carries the initrd's bootstrap
         with runtime.image, runtime.root_hash and tpm settings. Its root
         hash pins the runtime image, whose runtime bootstrap holds
         config.image, config.verification_key, config.pcr and the tpm and
         tls settings, beside the config certificates. config.image selects
         the config image and the certificates verify its signed root; the
         config image holds eventlog and map_export settings, repositories,
         the upatch tree, node labels and keys. The host file and the unit
         environment files are not authenticated.

   Figure 1. Where a target's settings come from, and what authenticates
   each file.

Before you begin
----------------

- A target set up as described in :doc:`/operate/deploy/boot-integration`, and
  the files you built for it: ``runtime.conf``, the BPF signing
  certificate and the config signing key.
- A root shell on the target. On the target, ``shirudo`` means the
  runtime image's binary, ``/run/shirudo/runtime/usr/bin/shirudo``. See
  :ref:`runtime-invocation`.
- A canary target with the same packages as the fleet, to try a new
  kernel on first.

Version ID
----------

Every build of shirudo carries a version ID. ``shirudo version`` prints
it after the release:

.. code-block:: console

   target# shirudo version
   Version:               58d3fa7-dirty-rc0
   Release name:          Social BPF Coding
   Version ID:            58b05ab35a2bcefaa649faf15f8c6be0211e24cea710450c1a29298c3b5c7de0

The build computes the ID as a SHA-256 over the source revision, a
``-dirty`` mark when the tree has uncommitted changes, and a digest of
``config.mk`` and :src:`Makefile.shirudo`. The revision comes from git, or
from the :src:`VERSION` file outside a git checkout. ``config.mk`` records
the library flags of the build host, so two builds of one commit on
different hosts get different IDs, and an operator package built on
another host than the target package carries another ID. The ID does not
cover the compiler or the contents of the libraries.

``shirudo upatch load`` and ``upatch unload`` compare the ID with
``--expect-version-id`` and refuse with ``version_mismatch`` when it
differs. In this example the path of the artifact is shortened:

.. code-block:: console

   target# shirudo upatch load --expect-version-id=0000000000000000000000000000000000000000000000000000000000000000 --report=- shirudo-test-lifecycle.upatch
   upatch load: version mismatch, the operator expects 0000000000000000000000000000000000000000000000000000000000000000 and the target is 58b05ab35a2bcefaa649faf15f8c6be0211e24cea710450c1a29298c3b5c7de0; deploy a matching shirudo
   {"schema":1,"result":"failed","op":"upatch_load","phase":"pre_flight","errno":1,"errno_name":"EPERM","category":"version_mismatch","message":"SHIRUDO_VERSION_ID mismatch (operator vs target)",...}

Take the expected ID from the binary in the runtime image, never from the
operator's own binary. After an upgrade, update the ID that your
automation passes.

Upgrade shirudo
---------------

.. _upgrade-fmod-ret:

Unload upatches the new build refuses
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

shirudo refuses two kinds of upatch that an older build of it loaded:

- One with an ``fmod_ret`` program whose attach metadata names no
  function. ``shirudo build`` leaves the name out in upstream's shirudo, and
  did so here before commit ``38de079b5e7e``. The new ``shirudo bpm import``
  refuses a package that has one.
- One with an ``fentry``, ``fexit`` or ``fmod_ret`` program at a module's
  function whose section does not name the module
  (:ref:`function-of-a-module`). Only the load can tell.

``init`` fails at every boot that finds such a upatch in the archive
(:ref:`boot-restore-lockout`). Unload it from each target before the
upgrade, and build and sign it again, with the module in the section for
the second kind. Before you load one of the second kind again, see that
the target's initrd loads the module, and first where another module has a
function of the name (:ref:`function-of-a-module`). Without that ``init``
fails at every boot too.

Build on the operator host
~~~~~~~~~~~~~~~~~~~~~~~~~~

1. Build the new static target binary with ``make target``, or take
   ``/usr/bin/shirudo`` from the new target package.

2. Record its version ID:

   .. code-block:: console

      operator$ ./shirudo-target version --version-id

   Like every shirudo command, it locks its memory first, so it needs
   ``CAP_IPC_LOCK`` or a large enough ``RLIMIT_MEMLOCK``.

3. Build the new runtime image under a separate prefix:

   .. code-block:: console

      operator$ shirudo-gen-runtime --binary ./shirudo-runtime \
          --bootstrap-binary ./shirudo-target \
          --bootstrap-conf runtime.conf --cert <bpf-cert> \
          --config-cert <config-keys-dir>/cert.der --output runtime-2 \
          --keys-dir <config-keys-dir> --unit-output runtime-service-2.conf

   Use the same ``runtime.conf`` and certificates as before.
   ``<bpf-cert>`` is the primary BPF signing certificate and
   ``<config-keys-dir>`` holds the config signing key.

4. Write a UKI bootstrap file for the new image, ``uki-bootstrap-2.conf``:

   .. code-block:: ini

      runtime.image = /sysroot/var/lib/shirudo-runtime/runtime-2
      runtime.root_hash = <runtime-2-root-hash>

   ``<runtime-2-root-hash>`` is the content of ``runtime-2.roothash``.
   The next step explains the path.

Stage and boot on the target
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

shirudo has no command that installs a runtime image on a running
target, and the seal refuses root's new entries and writes under
``/var/lib/shirudo``. Stage the image elsewhere, on the file system that
holds ``/var/lib/shirudo``, which the initrd mounts before init runs.
The initrd reads the root file system below ``/sysroot``, so the UKI
bootstrap file names the image by that path. The test suite does not
cover this layout. Remove a staged image only when no UKI you keep names
it.

1. Copy the new runtime image to the target:

   .. code-block:: console

      target# install -d -m 0700 /var/lib/shirudo-runtime
      target# install -m 0644 runtime-2.img runtime-2.verity runtime-2.roothash \
          /var/lib/shirudo-runtime/

2. Install the new target package. The initrd embeds its
   ``/usr/bin/shirudo``, which must be the same build as the binary in
   ``runtime-2``.

3. Leave the units and the ``shirudo.service`` drop-in as they are: they
   start ``/run/shirudo/runtime/usr/bin/shirudo``, which ``runtime-2``
   provides at the same path.

4. Generate the initrd with the new bootstrap file:

   .. code-block:: console

      target# shirudo-gen-initrd --bootstrap-conf uki-bootstrap-2.conf \
          --cert <bpf-cert> --kver <kernel-release> \
          --output /boot/initrd-shirudo-<kernel-release>-2.img
      target# shirudo-gen-initrd --check /boot/initrd-shirudo-<kernel-release>-2.img

5. Build and sign a UKI from the kernel, this initrd and the same command
   line, as :ref:`Boot integration <build-uki>` describes, under a file
   name the previous UKI does not use. Install it as the default boot
   entry. Keep the previous UKI as a second entry, and keep the previous
   runtime image where its UKI expects it.

6. Reboot:

   .. code-block:: console

      target# systemctl reboot

Verify the upgrade
~~~~~~~~~~~~~~~~~~

1. Check that the runtime binary is the new build:

   .. code-block:: console

      target# shirudo version --version-id

   The ID must be the one you recorded on the operator host.

2. Check init as described in :doc:`/operate/deploy/initialize`:
   ``shirudo status`` reports ``ok``, ``shirudo status --show-full``
   shows ``Bound in: initrd``, and ``shirudo image status`` reports
   ``Activation pending: no`` and ``Consistent: yes``.

3. Update your verifiers. The new initrd and UKI change the PCR values
   that init records when it binds the register, which a verifier pins
   with ``--expect-bind-pcr``. :doc:`/operate/run/attest` describes how to
   record them.

When the new build fails to initialize, boot the previous UKI and read the
journal of the failed boot.

Upgrade the kernel
------------------

The runtime image does not depend on the kernel, so a kernel upgrade
keeps the image and the UKI bootstrap file. The archived upatches are
the risk: init restores every one of them at boot, and a upatch that
does not load on the new kernel stops the restore. Check them on a
canary target before you upgrade the fleet.

1. Confirm that the new kernel meets :doc:`/operate/plan/system-requirements`.

2. Boot the new kernel on a canary target with steps 4 to 8, and check
   it as described in :doc:`/operate/deploy/initialize`.

3. On each target you upgrade, remove the upatches that do not load on
   the new kernel before you reboot into it. Uninstall such a package:

   .. code-block:: console

      target# shirudo bpm uninstall <package>

   Unload a upatch that you loaded by hand with its unload directive.
   The ``delete`` of a upatch that a upatch tree loaded reaches every
   target of the tree that its selector matches, those that stay on the
   old kernel included, so follow `Upgrade the kernel of targets that
   follow a tree`_ for such a upatch.

4. Install the new kernel package, built or taken from CI as
   :doc:`/operate/deploy/production-kernel` describes.

5. Generate the initrd for the new kernel with the bootstrap file of the
   running image:

   .. code-block:: console

      target# shirudo-gen-initrd --bootstrap-conf <uki-bootstrap-file> \
          --cert <bpf-cert> --kver <new-kernel-release> \
          --output /boot/initrd-shirudo-<new-kernel-release>.img
      target# shirudo-gen-initrd --check /boot/initrd-shirudo-<new-kernel-release>.img

   Where the initrd before loads modules for a upatch, give the same
   ``-- --force-drivers`` again (:ref:`function-of-a-module`). Do not use
   an initrd that your distribution's kernel hooks generate:
   they run dracut with the host configuration and without the UKI
   bootstrap file.

6. Build and sign a UKI from the new kernel, this initrd and the same
   command line, as :ref:`Boot integration <build-uki>` describes.
   Install it as the default entry and keep the previous kernel's UKI as
   a second entry.

7. Reboot:

   .. code-block:: console

      target# systemctl reboot

8. Check init as described in :doc:`/operate/deploy/initialize`, and update the
   PCR values your verifiers pin.

When an archived upatch does not load on the new kernel, init stops the
restore and the target stays ``reboot-pending`` at every boot of that
kernel. :ref:`boot-restore-lockout` describes the way out, which needs
the previous kernel's UKI.

.. _upgrade-kernel-tree:

Upgrade the kernel of targets that follow a tree
------------------------------------------------

Three rules of the upatch tree (:doc:`/concepts/upatch-trees`) decide
what a kernel upgrade does to a target that follows one:

- ``init`` restores the upatches the tree loaded from their archives,
  like every archived upatch, and reads neither the tree nor its
  selectors. A upatch the tree loaded on the old kernel is loaded again
  on the new kernel, whatever kernel its selector names, and one that
  does not load there stops ``init``.
- A sync evaluates the selector of an operation once, against the kernel
  the target runs at that sync. An operation for the new kernel that the
  target reaches while it still runs the old kernel is passed over for
  good, and the target does not apply it after it boots the new kernel.
- A ``delete`` carries the selector of its entry in the package's
  Beefile, the same as the ``add``, and reaches every target of the tree
  that matches it, whatever kernel the target boots next.

When every upatch the tree loaded also loads on the new kernel and you
keep those builds, upgrade the kernel as in `Upgrade the kernel`_ and
leave the tree's upatches out of step 3. The targets go on following the
tree, and the operations appended later reach them on the new kernel. A
``delete`` of a build whose selector names the old kernel then no longer
reaches a target that runs the new kernel, and that target keeps the
build.

To give the targets builds made for the new kernel, publish them to a
separate tree and move each target to it once it runs that kernel. The
move unloads what the old tree loaded, and the target joins the new tree
and evaluates each of its selectors against the new kernel.

Publish the builds for the new kernel
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

1. In the Beefile of each package for the new kernel, select the new
   kernel's release in every tree entry:

   .. code-block:: toml

      [upatches.tree.selector]
      kernel_release_prefix = ["7.5"]

   ``7.5`` stands for the new kernel's release, and
   :doc:`/reference/formats/beefile` lists the other selector keys,
   ``kernel_build_id`` among them. A target that joins the tree while it
   runs another kernel passes over the entry and does not try to load
   the build.

2. Create the tree for the new kernel:

   .. code-block:: console

      operator$ shirudo bpm tree create oci://<registry>/<namespace>/<new-tree> \
          --tree-id <new-tree-id> --keys-dir <keys-dir> \
          --accept-from <old-tree-id>

   ``--accept-from`` lets a tree service move the targets of the old
   tree to this one. A config image that names the new tree with
   ``tree_id`` moves a target without it.

3. If a upatch of the old tree does not load on the new kernel, create a
   tree without operations as well, for the targets to follow during
   their reboot:

   .. code-block:: console

      operator$ shirudo bpm tree create oci://<registry>/<namespace>/<empty-tree> \
          --tree-id <empty-tree-id> --keys-dir <keys-dir> \
          --accept-from <old-tree-id>

   With a tree service, also pass ``--accept-from <empty-tree-id>`` to
   the first ``bpm tree append`` of step 4, so that the service can move
   the targets on from the tree without operations.

4. Build each package and append it to the new tree:

   .. code-block:: console

      operator$ shirudo bpm tree append <name>-<version>.bee \
          oci://<registry>/<namespace>/<new-tree> --tree-id <new-tree-id> \
          --keys-dir <keys-dir>

   A target follows one tree, so append the upatches that do not depend
   on the kernel to the new tree as well. A merged tree can take them
   from a tree that holds them alone instead, as "Merge trees" in
   :doc:`/upatches/publish/publishing` describes.

Move each target
~~~~~~~~~~~~~~~~

Move a canary target first.

1. Boot the new kernel on a canary target that carries the same
   upatches, as step 2 of `Upgrade the kernel`_ does, to find out
   whether every upatch the old tree loaded on the target loads on the
   new kernel.

2. If they all load, upgrade the kernel with steps 4 to 8 of `Upgrade
   the kernel`_. ``init`` restores the old tree's upatches on the new
   kernel, and the target follows the old tree until the next step.

   If one does not load, first move the target to the tree without
   operations, the way step 3 moves it to the new tree, and check that
   ``upatch_tree.tree_id`` of ``shirudo status --json`` names that tree.
   The move unloads every upatch of the old tree and removes its
   archive, so ``init`` restores none of them. Then upgrade the kernel
   with steps 4 to 8 of `Upgrade the kernel`_. The target runs without
   the tree's upatches until it joins the new tree.

3. Once the target runs the new kernel, move it to the new tree.
   Activate a config whose ``upatch-tree.conf`` names it with
   ``tree_id``, as :ref:`deliver-packages-move-tree` describes, or have
   the tree service assign the new tree to the target. The next sync
   unloads what the target's tree loaded, measures the leave, joins the
   new tree and applies its operations whose selectors match the new
   kernel.

4. Check the target:

   .. code-block:: console

      target# shirudo status --json

   ``upatch_tree.tree_id`` names the new tree and
   ``upatch_tree.leaving`` is ``null``. ``shirudo upatch list`` lists the
   builds for the new kernel.

What status shows meanwhile
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Until the move, ``upatch_tree.tree_id`` of ``shirudo status --json``
names the old tree and ``upatch_tree.last_seq`` the cursor the target
reached, and ``shirudo upatch list`` shows the old builds that ``init``
restored. While a sync leaves the tree, ``upatch_tree.leaving`` names
the tree it leaves, the cursor it left it at and, under ``to``, the tree
it moves to, and the next sync finishes a leave that stopped.
:doc:`/reference/formats/status-json` describes the fields.

A target that joins the new tree while it runs another kernel shows no
warning. Its sync report counts the entries it passed over under
``skipped``, and it never applies them, also after it boots the new
kernel. Move such a target to a different tree and back to have it join
the new tree again. An entry whose build fails to load stops the sync
there, and ``status`` warns under ``TreeApplied`` with ``operation <seq>
for <upatch> did not complete`` until a sync loads it.

Retire the old tree
~~~~~~~~~~~~~~~~~~~

Nothing is ever removed from a tree, and the old tree stays as it was
published. Once every target follows the new tree, the old tree serves
only a target that is moved back to it. Keep its tags in the registry
while a target follows it or may be moved back to it, because a target
fetches its segments, snapshots and artifacts by digest
(:ref:`publishing-retention`).

After the move, the archive of a target holds the builds of the new
tree. The previous kernel's UKI then boots only while those builds load
on the previous kernel too, see :ref:`boot-restore-lockout`.

Next steps
----------

- :doc:`/operate/deploy/initialize` for the checks after every boot
- :doc:`/operate/run/attest` to update what verifiers expect
- :doc:`/operate/maintain/backup-recovery` for the state to keep across upgrades
- :doc:`/concepts/upatch-trees` for trees, selectors and the move to
  another tree
