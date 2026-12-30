..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo init
============

Bring up enforcement on a target: enroll and seal the keyrings, attach the
LSM programs, restore the archived upatches and bind the measurement
register.

Runs on: target, as root. In production ``shirudo-initrd.service`` runs it
from the initrd and ``shirudo-handover.service`` runs it again with the
runtime binary after the switch to the root file system, or
``shirudo.service`` before ``sysinit.target`` when the initrd's run did
not complete. The image gate does not
apply. Requires: the pre-flight checks below, the bootstrap settings in
``/etc/shirudo/shirudo.conf``, and for the first run in a boot the kernel
parameters ``bpf.keyring_unsealed=1`` and ``dm_verity.keyring_unsealed=1``.
Changes measured state: yes.

Usage
-----

.. code-block:: none

   shirudo init [--check-only [--json]]

Description
-----------

#. ``init`` loads the authenticated bootstrap settings: from
   ``/etc/shirudo/shirudo.conf``, which must name the runtime image and its
   root hash, or from the frozen identity when enforcement is already up.
#. It runs the pre-flight checks and prints them. With ``--check-only`` it
   stops here. Settings that cannot be loaded fail the first check under
   ``--check-only`` and stop ``init`` otherwise.
#. In the initrd (``/etc/initrd-release`` exists), it requires a tmpfs or
   ramfs root and binds ``/sysroot/var/lib/shirudo`` writable over
   ``/var/lib/shirudo``. The bind is detached when ``init`` exits.
#. It mounts the private bpffs at ``/run/shirudo/bpffs``.
#. On the first run in a boot it mounts the runtime image, enrolls the
   config certificate into the ``.dm-verity`` keyring and seals it,
   selects the signed config for this boot, then enrolls the trusted
   certificate set into the ``.bpf`` keyring and seals it. On a later run
   it checks that the frozen identity names the same ``.bpf`` keyring and
   runtime image.
#. It labels the persistent state, adopts the eventlog that the initrd
   run left in ``/run/shirudo/eventlog.pending``, and loads and pins the
   enforcement programs.
#. It mounts the authenticated runtime image at ``/run/shirudo/runtime``.
#. It begins the config ``BOOT`` event: it records the selection as
   pending, extends the config PCR named in the bootstrap settings and
   mounts the config image at ``/run/shirudo/config``.
#. It restores every upatch archived in ``/var/lib/shirudo/upatches``
   whose load the eventlog records without a later unload, all or
   nothing. An archive without such a record, one root brought back
   after its unload or one a load stopped before its extend left, is
   ignored with a warning. A upatch already loaded with the archived
   payload and every link its signed metadata implies is kept; one
   missing a link is refused as tampered. An archived upatch that is not
   loaded after this boot's register was bound is refused as tampered.
   A upatch whose uprobe target is missing, or another build than the
   one it was made for, is the exception to all or nothing: the restore
   leaves it out, removes its archive, writes ``boot-restore: <name> is
   not restored and its archive is removed, its uprobe target <path> is
   missing`` or ``is another build`` to the journal and goes on.
   ``status`` lists the upatch under ``BinariesCovered`` until the next
   boot, see :doc:`/operate/run/read-status`. The archive of a upatch a
   tree loaded is renamed to ``<name>.upatch.held`` instead of removed,
   with ``its archive is held for its tree``. ``init`` never loads a
   held archive; the tree's next ``bpm tree sync`` does.

   A upatch signed to only observe (:ref:`only-observes`) is not
   restored either when a tree loaded it and the target is still
   configured to follow a tree, so that the boot does not wait for it.
   ``init`` renames its archive to ``<name>.upatch.held`` and writes
   ``boot-restore: <name> only observes and is left for the tree <tree-id>
   to load`` to the journal. It does so when the kernel accepts the
   signature, the archive records the tree and the tree's ``state.json``
   holds the payload as added. It restores any other archive.
#. It binds the measurement register under PCRs 9 and 11 and records one
   init event that covers the certificate set, the restored upatches,
   those it left for the tree and the upatch tree root. Without tree
   state the root is 64 zeros; tree state that cannot be read or parsed
   stops ``init`` before the register is bound, rather than being measured
   as no tree.
#. It completes the config ``BOOT`` event.

Measurement: the config PCR receives one ``BOOT`` event per boot. The
measurement register receives one init event per boot. A second run in the
same boot after a successful first one adds no event.

A failure after the ``BOOT`` event began, in the restore or in binding the
register, leaves the config activation pending. The help text of
``init`` calls it idempotent, but in that state a second run fails and the
image gate refuses every command except ``status`` until the next reboot.
The next boot restores the same archive. See
:doc:`/operate/troubleshoot/troubleshooting`.

Figure 1 splits these steps as :doc:`/operate/deploy/initialize` numbers
them, adds the root run, and shows what a failure of the initrd run leaves
in each band.

.. figure:: /images/operate-init-timeline.svg
   :alt: The initrd run in 14 steps: pre-flight and binding the state, the
         bpffs, the runtime image and .dm-verity, the config, .bpf, labels
         and eventlog, the LSM programs; then the runtime mount and a
         second check of the config; then the config BOOT event,
         revocations and the config mount, the upatch restore, the register
         and completing the activation. A failure before the LSM programs
         attach leaves lsm-off, one before the BOOT event image state
         errors, one after it reboot-pending. After switch-root, the root
         run only checks and adds no register event.

   Figure 1. The steps of init in the initrd and on the root file system,
   and what a failure of the initrd run leaves in each band.

Pre-flight checks
~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Check
     - Passes when
   * - ``image_settings``
     - The authenticated bootstrap settings load.
   * - ``root``
     - ``init`` runs as root.
   * - ``bpf_lsm_active``
     - The BPF LSM is active.
   * - ``bpffs_supported``
     - The kernel supports bpffs.
   * - ``signed_loader_kernel_abi``
     - The kernel has the signed-loader interface.
   * - ``kernel_lsm_hooks``
     - The kernel has every LSM hook the embedded programs attach to.
   * - ``module_signatures``
     - The kernel checks module signatures, or loads no modules.
   * - ``kernel_lockdown``
     - Kernel lockdown is not in confidentiality mode.
   * - ``cert_on_disk``
     - The primary certificate exists: ``/etc/shirudo/keys/cert.der`` in
       the initrd, ``/run/shirudo/runtime/keys/cert.der`` with an active
       config image, ``/var/lib/shirudo/keys/cert.der`` otherwise.
   * - ``cert_algorithm``
     - The primary certificate and every certificate under ``trusted/``
       beside it hold an ML-DSA-87 key.
   * - ``cert_kernel_support``
     - The kernel can parse every trusted certificate. The check adds
       each to the thread keyring and clears it again.
   * - ``kernel_keyring``
     - The kernel has keyrings and a ``.bpf`` keyring.
   * - ``embedded_loader``
     - The enforcement BPF objects embedded in the binary are present.
   * - ``tpm2_reachable``
     - A TPM answers on the configured TCTI.

The checklist prints a check as ``OK``, ``FAIL`` with its reason, or
``NOTE`` when it could not run because an earlier one failed, such as
the certificate checks without a readable certificate, and ends with
``Verdict: OK`` or ``Verdict: FAIL``. It names each check by what
passing means, "the BPF LSM is active"; ``--json`` by the name in the
table.

``--check-only`` changes no persistent or enforcement state. It reads the
TPM and probes the keyring as described. It needs root: the kernel lets
only root read its BTF by ID, and without it the BTF checks fail.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 22 12 12 54

   * - Option
     - Argument
     - Default
     - Description
   * - ``--check-only``
     - none
     - off
     - Run and print the pre-flight checks, then exit.
   * - ``--json``
     - none
     - off
     - With ``--check-only``, print the checks as one JSON object:
       ``schema`` (1), ``verdict`` (``ok`` or ``fail``), ``passed``,
       ``failed`` and ``checks``, a list of ``name``, ``result``
       (``ok``, ``fail`` or ``note``), ``text`` and ``detail``. A
       ``note`` counts as passed.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Enforcement is up, or with ``--check-only`` every check passed.
   * - 1
     - The bootstrap settings cannot be loaded
       (``init: authenticated image settings: <error>``, or the
       ``image_settings`` check with ``--check-only``), a pre-flight
       check failed (``init: pre-flight failed, <n> of <m> checks``), or
       a phase failed (``init: <phase> failed: <error>``).
   * - 2
     - A usage error: an unknown option, an option given twice or an
       argument, or ``--json`` without ``--check-only``.

Files and environment
---------------------

- Reads ``/etc/shirudo/shirudo.conf``, ``/etc/shirudo/keys/`` in the
  initrd, the runtime and config images the bootstrap settings name,
  ``/var/lib/shirudo/images``, ``/var/lib/shirudo/upatches``, ``/var/lib/shirudo/eventlog`` and
  ``/var/lib/shirudo/config-update``.
- Writes ``/run/shirudo/bpffs``, ``/run/shirudo/eventlog.pending`` in the
  initrd, ``/var/lib/shirudo/eventlog`` and the config activation records
  in ``/var/lib/shirudo/config-update``.

Examples
--------

Run the pre-flight checks on a target:

.. code-block:: console

   target# shirudo init --check-only
   Pre-flight checks (14):
     OK    the authenticated image settings load
     OK    init runs as root
     OK    the BPF LSM is active
     OK    the kernel supports bpffs
     OK    the kernel has the signed-loader interface
     OK    the kernel has every LSM hook shirudo attaches to
     OK    the kernel checks module signatures or loads none
     OK    kernel lockdown is not at confidentiality
     OK    the primary certificate exists
     OK    every trusted certificate holds an ML-DSA-87 key
     OK    the kernel can parse every trusted certificate
     OK    the kernel has keyrings and a .bpf keyring
     OK    the embedded enforcement objects are present
     OK    a TPM 2.0 answers: TCTI from the config: device:/dev/tpmrm0
   Verdict:               OK

Related
-------

- :doc:`/operate/deploy/initialize`
- :doc:`/internals/boot-flow`
- :doc:`/operate/deploy/boot-integration`
- :doc:`status`
