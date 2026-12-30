..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Back up, recover and decommission a target
==========================================

shirudo refuses to go on from a state it cannot verify, so a reboot is
the only way out of several failures, and one failure has no way out in
place. This page lists what to back up, how to get a target out of each
state that blocks it, and how to take a target out of service.

Every procedure here works with shirudo as it is. Where no recovery
exists, the page says so.

Before you begin
----------------

- Root on the target. On the target, ``shirudo`` stands for the runtime
  image's binary, ``/run/shirudo/runtime/usr/bin/shirudo``
  (:ref:`runtime-invocation`).
- For a decommission, the operator host that builds and signs the
  target's UKI.

What to back up
---------------

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Item
     - Why it matters
   * - ``/var/lib/shirudo/eventlog``
     - The target's measurement history across boots. The target keeps no
       other copy of it, so it is evidence you cannot recreate.
   * - ``/var/lib/shirudo/config-update/``
     - The config activation journal: each activation with the TPM's
       endorsement key name and its reset and restart counts. Evidence,
       tied to this target's TPM.
   * - ``/var/lib/shirudo/images/``
     - The runtime image and every config bundle the target has
       activated, named by root hash. The operator holds the originals.
   * - ``/var/lib/shirudo/upatches/`` and ``/var/lib/shirudo/bpm/``
     - The upatch archive that ``init`` restores at boot, the installed
       packages and the tree state. The registry holds the packages.
   * - ``/etc/shirudo/``
     - Host files: ``bpm/environment`` and, when the dracut module
       takes the initrd's bootstrap file from there, ``shirudo.conf``.
   * - ``/etc/systemd/system/shirudo*.d/``
     - The runtime drop-ins of the shirudo units.
   * - On the operator host
     - The signing keys (:doc:`/operate/maintain/keys`), the image source
       directories and bootstrap files, the UKI build inputs, and each target's
       attestation key name, endorsement key pin and expected values
       (:doc:`/operate/run/attest`).

Back up a target
~~~~~~~~~~~~~~~~

The seal stops writes to ``/var/lib/shirudo`` but not reads, so root can
copy the state while enforcement is up.

#. Archive the state and the host configuration:

   .. code-block:: console

      target# tar --create --gzip --file=<archive> /var/lib/shirudo \
          /etc/shirudo /etc/systemd/system

   ``<archive>`` is a path outside ``/var/lib/shirudo``, for example
   ``/root/shirudo-state.tar.gz``.

#. Save the journal of shirudo's messages:

   .. code-block:: console

      target# journalctl -t shirudo -o export > <journal-file>

#. Copy both files off the target.

Restore
~~~~~~~

shirudo has no restore command, and while enforcement is up the seal
refuses root's writes into ``/var/lib/shirudo``. You cannot restore files
into a running target. Rebuild a lost target instead:

#. Provision it again (:doc:`/operate/deploy/boot-integration`,
   :doc:`/operate/deploy/initialize`).
#. Install its packages from the registry
   (:doc:`/operate/run/deliver-packages`).
#. Keep the old eventlog, journal and activation journal with your
   records as the history of the old installation.

Do not copy an eventlog, an activation journal or the tree state
``/var/lib/shirudo/bpm/upatch-tree/`` onto another target. The tree
state records how far its own target got in the tree, and another
target would skip every operation up to that point. The same holds for
``/var/lib/shirudo/bpm/tree-left.json``, the trees a target left: on
another target it would refuse publications that target never saw.

A copy of the whole disk is the same target, moved: it boots on its new
TPM with what the disk holds. The journal and the eventlog name the TPM
they were written on by its endorsement key, so ``init`` takes the first
boot on another TPM as a new TPM boot whatever its reset count. It
verifies the selected config again, measures it on the new TPM and
restores the upatches the eventlog records.

Plan for eventlog growth
------------------------

The eventlog grows by one record for each boot, upatch load and unload,
key revocation and tree operation. shirudo never rotates or truncates
it, has no command to, and the seal stops root from doing it. In the
test VM, the init record of a target with two certificates takes about
2 KiB and a load adds a few hundred bytes:

.. code-block:: console

   target# shirudo status --show-full
   ...
     Eventlog:              /var/lib/shirudo/eventlog  (2 entries, 2324 bytes)
   ...

Every command that reads the eventlog reads all of it, plus the pending
record of the initrd, and refuses when the two exceed 8 MiB (8,388,608
bytes). ``eventlog.max_bytes`` in the signed config sets a lower cap: at
the cap, ``upatch load`` and ``upatch unload``, and the package and tree
commands built on them, refuse with ``eventlog_full``.
``init`` checks the same cap and the same read limit before it binds the
register, so a target whose eventlog reaches either one fails ``init`` at
every boot (:ref:`backup-recovery-init-failed`). At about 2 KiB per boot,
that takes a few thousand boots with no other events, and fewer with
loads and tree operations.

Watch ``assets.eventlog_bytes`` in ``shirudo status --json`` or the
keepalive (:doc:`/operate/run/telemetry`), and decommission and reprovision a
target well before it reaches the limit.

Nothing removes old bundles from ``/var/lib/shirudo/images`` either.
Each config you activate stays there under its root hash, so size config
images with the ``--size`` option of ``shirudo-gen-image``.

Recover a target
----------------

Figure 1 shows the states a target can be in after a failure, the step
that brings each back to ``ok``, and the two states that end only in
provisioning the target again. This page covers the pending activation,
the failed restore and the lost state. :ref:`status-degraded` covers
``degraded`` and
:doc:`/operate/troubleshoot/incident-tampered` covers ``tampered``.
Replace a bad config with ``image update``, or with ``image stage`` and
a reboot when the config revoked a key you need again
(:doc:`/reference/cli/image`). A target without a TPM fails ``init`` at
boot and reports ``lsm-off`` (:ref:`status-lsm-off`); with a new TPM it
boots, and its new attestation key needs a new enrollment
(:doc:`/reference/cli/attest-enroll`). A tree published for the old key
is refused until it names the new one, see
:ref:`deliver-packages-bind-tree`.

.. figure:: /images/operate-recovery-states.svg
   :alt: Eight states around ok. reboot-pending returns to ok with a
         reboot, or at the next boot becomes boot-restore fails, which
         returns when you boot the previous kernel and remove the
         upatch, and ends in provisioning again when no kernel loads it.
         tampered returns after you keep the evidence, verify and
         reboot; degraded after a reconcile, a sync, a reload or a
         reboot; a bad config image after an image update, or a stage
         and a reboot; a lost or replaced TPM after a reboot and a new
         enrollment. A lost /var/lib/shirudo ends in provisioning again.

   Figure 1. Recovery states across boots.

Find the state from what the target shows, then follow its section.

.. list-table::
   :header-rows: 1
   :widths: 44 30 26

   * - What you see
     - State
     - Way out
   * - ``reboot-pending``, ``Activation pending: yes`` from ``image
       status``, and ``<command>: image state: Operation now in
       progress`` from other commands
     - `A config activation is pending`_
     - Reboot.
   * - The same, with ``init: boot-restore failed`` or ``init:
       incomplete`` in the journal of this boot
     - :ref:`backup-recovery-init-failed`
     - Fix the cause and reboot.
   * - ``boot-restore: failed to apply <file>`` at every boot
     - :ref:`boot-restore-lockout`
     - Boot the previous kernel, remove the upatch, boot the new one.
       For a uprobe on an upgraded binary, install the previous build
       and reboot. If nothing loads it, decommission.
   * - ``tampered`` with ``the config activation record does not belong
       to this TPM boot``, and ``<command>: image state: Stale file
       handle``
     - `TPM reset or restarted without a reboot`_
     - Reboot if you know the TPM was reset; otherwise handle an
       incident first.

A config activation is pending
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Symptoms:

- ``shirudo status`` reports ``reboot-pending`` with the reason ``a
  config activation is pending until the next reboot``.
- ``shirudo image status`` prints ``Activation pending: yes``.
- Every other command prints ``<command>: image state: Operation now in
  progress`` and exits 1.

Cause: ``shirudo image update`` stopped after it saved the pending
selection, or ``init`` failed after it recorded this boot's activation
(:ref:`backup-recovery-init-failed`).

#. Read why in the journal:

   .. code-block:: console

      target# journalctl -b -t shirudo

#. Reboot when it suits you. shirudo never reboots a node itself, and
   the node keeps running in this state with enforcement up.

#. Check after the reboot that ``shirudo status`` reports ``ok`` and
   ``shirudo image status`` prints ``Activation pending: no`` and
   ``Consistent: yes``.

At the next boot, ``init`` verifies the pending selection, records a
fresh boot activation and completes. There is no command that clears a
pending activation in the same boot, and the seal stops you from
removing the journal.

.. _backup-recovery-init-failed:

init failed after it recorded the boot's activation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``init`` records the boot's config activation before it restores the
archived upatches and binds the TPM register. A failure in either step
leaves the activation pending. The journal shows one of these lines:

.. code-block:: text

   init: boot-restore failed; further changes and attestation remain blocked
   init: incomplete: LSM active and upatches loaded, but the TPM register did not advance

In this state the LSM is attached and enforcement is up. The upatches
restored before the failure stay loaded, the register is not bound, and
``shirudo status`` reports ``reboot-pending`` with the ``ChainIntact``
detail ``no register bound this boot (init incomplete)``. Every command
that reads target state is refused, except ``status`` and ``image``.

A second ``init`` in the same boot does not help. It stops with:

.. code-block:: text

   image: activation is pending; further changes are blocked
   init: loading authenticated boot settings failed: Operation now in progress

#. Find the step that failed in the journal of both runs:

   .. code-block:: console

      target# journalctl -b -u shirudo-initrd.service -u shirudo.service

#. Fix the cause. A cause in the boot inputs needs new boot inputs
   (:doc:`/operate/deploy/boot-integration`). An archived upatch that fails to
   load needs the next procedure.

#. Reboot.

.. _boot-restore-lockout:

An archived upatch no longer loads at boot
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Symptoms:

- The journal shows ``boot-restore: failed to apply <file>`` before the
  ``init`` lines above.
- ``shirudo status`` reports ``reboot-pending``, and commands other than
  ``status`` and ``image status`` fail with ``<command>: image state:
  Operation now in progress``.

Cause: ``init`` restores the archive in name order, config upatches
after the others, and stops at the first upatch that fails, without
unloading what it already loaded. The usual cause is a new kernel on
which the upatch fails with ``verifier_rejected``,
``attach_target_missing`` or ``kernel_abi_unsupported``. A new shirudo can
refuse one with ``parser_rejected`` or ``attach_scope_mismatch``
(:ref:`upgrade-fmod-ret`). A upatch at a module's function fails with
``verifier_rejected``, ``attach_target_missing`` or
``attach_scope_mismatch`` when the initrd does not load the module, or
loads another one with a function of that name first
(:ref:`function-of-a-module`). For an XDP upatch, a line
``xdp: the driver of <device> refused the program`` before it names that
device: a NIC added since the load, or a setting that survived the
reboot, in the NIC's firmware or the hypervisor, such as LRO,
header-data split or a device without multi-buffer XDP.

``init`` restores the same archive at every boot, so a reboot fails the
same way. These do not work:

- A second ``init``: it refuses the pending activation.
- ``shirudo bpm uninstall`` and ``shirudo upatch unload``: every command
  that reads target state is refused, except ``status`` and ``image``.
- Deleting the file from ``/var/lib/shirudo/upatches``: the seal refuses
  it.

For an XDP device, undo the setting or remove the device, and reboot. A
device that cannot take XDP needs a upatch signed with a class mask
that leaves it out. For a upatch at a module's function, generate an
initrd that loads the modules in the order the upatch needs, build a UKI
with it and boot that. Otherwise remove the upatch from a boot on which it
loads:

#. Before you reboot, read the name of the failed upatch:

   .. code-block:: console

      target# journalctl -b -u shirudo-initrd.service

   The line is ``boot-restore: failed to apply <file>``.

#. Boot a kernel on which the upatch loads, usually the previous one,
   from its UKI in the boot menu. Its runtime image must still be where
   its UKI bootstrap file names it, in ``/var/lib/shirudo/images``.

#. Check that ``shirudo status`` reports ``ok``.

#. Remove the upatch. Uninstall its package with
   ``shirudo bpm uninstall <package>``, unload it with its unload
   directive (:doc:`/reference/cli/upatch-unload`), or, for a upatch
   from the tree, publish a ``delete`` operation and let the tree sync
   apply it. The ``delete`` reaches every target of the tree that its
   selector matches. To leave the other targets as they are, move this
   target to a tree without the upatch instead, which unloads every
   upatch of its old tree on it, as :ref:`upgrade-kernel-tree`
   describes.

#. Boot the new kernel's UKI and check init as described in
   :doc:`/operate/deploy/initialize`.

If no kernel loads the upatch, shirudo offers no recovery in place.
Decommission the target and provision it again. To avoid the state,
make sure every archived upatch loads on a new kernel before you reboot
into it (:doc:`/operate/maintain/upgrade`).

A uprobe target does not bring this state about. When the binary or
library a upatch probes is gone, lies on a file system the initrd does
not mount below ``/sysroot``, or was replaced with another build by a
package upgrade, no boot loads the upatch until the old file is back.
The restore leaves it out, removes its archive and goes on, and the
journal has ``boot-restore: <name> is not restored and its archive is
removed, its uprobe target <path> is missing`` or ``is another build``.
The target comes up without that upatch, and ``status`` says so until
the next boot, see :ref:`status-degraded`. Load a upatch built for the
binary that is there. The archive of a upatch a tree loaded is held
instead of removed, and the tree's next sync loads it once the old
build is back; put that build back, or publish the tree's delete.

TPM reset or restarted without a reboot
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The activation journal records the TPM's reset count, which only a TPM
reset or ``TPM2_Clear`` changes. When it changes while the system runs,
the following happens:

- Every command that reads target state, except ``status`` and
  ``image``, prints ``<command>: image state: Stale file handle`` and
  exits 1. ``init``, ``genkey``, ``build``, ``help`` and ``version``
  skip that check.
- ``shirudo status`` reports ``tampered`` with the reason ``the selected
  config cannot be verified against its records``, and ``ConfigActive``
  reads ``the config activation record does not belong to this TPM boot``.
- The register can be gone, which ``ChainIntact`` reports as a warning.

A TPM restart, as a resume from hibernation does, keeps the reset count
but clears the config PCR and the register: commands print ``<command>:
image state: Structure needs cleaning``, and ``ConfigActive`` reads
``the config PCR, activation records and mounted config disagree``. A
resume from suspend to RAM keeps both, and the target runs on; a config
activation it finds pending stays pending until the next reboot.

If you know the TPM was reset or restarted, reboot. Do not run ``init``
again: after a TPM reset it binds the register from the root file
system, which a verifier that pins PCR 11 rejects, and after a restart
it records no event and refuses to bind. If you do not know why the
counts changed, handle the target as in
:doc:`/operate/troubleshoot/incident-tampered` before you reboot.
:doc:`/operate/plan/hardening` covers turning hibernation off.

Decommission a target
---------------------

Enforcement cannot be switched off while the target runs: the LSM links
are held by pins in the private bpffs that only shirudo could remove,
and shirudo has no command that removes them. Taking a target out of
service is a reboot into a boot path without shirudo.

#. Optional: uninstall every package, so the eventlog records each
   unload:

   .. code-block:: console

      target# shirudo bpm uninstall <package>

#. Save the eventlog and the journal as the target's last record, as in
   the backup procedure above.

#. Stop and disable the timers:

   .. code-block:: console

      target# systemctl disable --now shirudo-keepalive.timer \
          shirudo-map-export.timer shirudo-bpm-repo-update.timer \
          shirudo-bpm-tree-sync.timer

#. Disable the root service:

   .. code-block:: console

      target# systemctl disable shirudo.service

#. Remove the runtime drop-ins you installed (:ref:`unit-drop-ins`) and
   reload systemd:

   .. code-block:: console

      target# systemctl daemon-reload

#. Remove the target package, which removes the binary, the units and
   the dracut module:

   .. code-block:: console

      target# apt remove shirudo-target

   On RPM-based systems, run ``dnf remove shirudo-target``.

#. On the operator host, build and sign a UKI whose initrd does not
   contain the shirudo dracut module and whose kernel command line
   carries neither ``bpf.keyring_unsealed=1`` nor
   ``dm_verity.keyring_unsealed=1``, and make it the target's default
   boot entry. Without the module, ``shirudo-initrd.service`` does not
   run. Without the parameters, the kernel seals the ``.bpf`` and
   ``.dm-verity`` keyrings empty at boot. Regenerating the initrd on the
   target alone does not change the initrd a UKI carries. If the shirudo
   installer added the parameters, it wrote them through ``grubby``, to
   ``/etc/default/grub.d/shirudo.cfg`` or to ``/etc/kernel/cmdline``;
   remove them there too.

#. Reboot the target.

#. Check that the kernel left the ``.bpf`` keyring sealed:

   .. code-block:: console

      target# cat /sys/module/bpf/parameters/keyring_unsealed

   The file reads ``N``. ``/run/shirudo`` does not exist.

#. Remove the state. The seal stopped root from doing this before the
   reboot:

   .. code-block:: console

      target# rm -rf /var/lib/shirudo /etc/shirudo

#. On the operator host, retire the target: remove its attestation key
   name, endorsement key pin and expected values from your verifier's
   records, so that no evidence from it passes verification again.

The register's NV index ``0x01818E00`` stays defined in the TPM. If the
TPM goes to another use, remove the index with the owner hierarchy's
authorization, for example with ``tpm2_nvundefine 0x01818E00`` from
tpm2-tools.

Next steps
----------

- :doc:`/operate/troubleshoot/troubleshooting` for messages by symptom
- :doc:`/operate/troubleshoot/incident-tampered` when ``status`` reports
  ``tampered``
- :doc:`/operate/maintain/upgrade` to change the kernel without stranding a
  upatch
- :doc:`/reference/files` for every file shirudo keeps
