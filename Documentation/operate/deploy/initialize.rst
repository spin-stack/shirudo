..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Initialize a target
===================

``shirudo init`` brings enforcement up on every boot. It runs twice: once
from the initrd, where it does the work, and once from the root file
system, where it checks that work and records it. You do not run it by
hand. This page tells you what each run does, how to check that it
worked, and what to do when it did not.

Before you begin
----------------

- A target set up as described in :doc:`/operate/deploy/boot-integration`.
- A root shell on the target. On the target, ``shirudo`` means the
  runtime image's binary, ``/run/shirudo/runtime/usr/bin/shirudo``. See
  :ref:`runtime-invocation`.

What init does
--------------

.. list-table::
   :header-rows: 1
   :widths: 16 22 62

   * - Run
     - Unit and binary
     - What it does
   * - Initrd
     - ``shirudo-initrd.service``, with the binary in the initrd that the
       UKI authenticates
     - Steps 1 to 14 of Figure 1. It binds ``/sysroot/var/lib/shirudo``
       writable at ``/var/lib/shirudo``, checks the runtime image against
       ``runtime.root_hash``, mounts it at ``/run/shirudo/runtime`` and the
       config image at ``/run/shirudo/config``, and writes its init record
       to ``/run/shirudo/eventlog.pending``.
   * - Root file system
     - ``shirudo.service``, running the runtime image's binary directly
     - Checks that the keyring and the runtime image are the ones the
       initrd recorded, appends the pending init record to
       ``/var/lib/shirudo/eventlog``, and checks the LSM link, the config
       activation and the register. Adds no register event.

Figure 1 shows the steps of both runs in order, and the three bands that
`When init fails`_ sorts a failed initrd run into. The mounts under
``/run/shirudo`` survive the switch to the root file system.
:doc:`/internals/boot-flow` explains each step.

.. figure:: /images/operate-init-timeline.svg
   :alt: The initrd run in 14 steps: pre-flight and binding the state,
         the bpffs, the runtime image and .dm-verity, the config, .bpf,
         labels and eventlog, the LSM programs; then the runtime mount
         and a second check of the config; then the config BOOT event,
         revocations and the config mount, the upatch restore, the
         register and completing the activation. A failure before the
         LSM programs attach leaves lsm-off, one before the BOOT event
         image state errors, one after it reboot-pending. After
         switch-root, the root run only checks and adds no register event.

   Figure 1. The steps of init in the initrd and on the root file system,
   and what a failure of the initrd run leaves in each band.

Check that init worked
----------------------

1. Read the status report:

   .. code-block:: console

      target# shirudo status
      Host:                  docs
      Roles:                 target
      Status:                ok
      Version ID:            f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3
      Initialized:           2026-12-11T16:41:31Z, in the initrd

      Conditions:
        TYPE               STATUS  DETAIL
        LsmAttached        OK      lsm/bpf link present and pinned
        KeyringSealed      OK      bpf serial 225748000, dm-verity serial 1067510859, pins match
        ChainIntact        OK      live register equals the eventlog replay
        UpatchesMeasured   OK      every pinned or archived upatch is in this boot's records
        TpmMeasured        OK      NV index 0x01818E00 readable
        ConfigActive       OK      config 0bf6491fdc7b.. is active
        XdpCovered         OK      every device an XDP or tcx upatch selects runs it
        BinariesCovered    OK      every labeled or probed file has its label or its probes
        TreeApplied        OK      no upatch tree configured

      Tamper attempts (this boot):
        COUNTER               COUNT  MEANING
        LoadNotLoader            15  program load that is not a signed loader
        MapCreate                 1  map creation by another executable
        BpfCommand                8  detach, update, delete or unclassified bpf() command

      Integrity attempts (this boot):
        none

      Loaded upatches (1):
        NAME                      LOCATION                       MAPS  MISSED  AGE
        shirudo-test-basic        fentry/do_nanosleep               0       0  2s

      Events (this boot, 2):
        TIME                  TYPE           NAME                DIGEST
        2026-12-11T16:41:31Z  init           -                   781f2bbe0f725a1d..
        2026-12-11T16:41:48Z  upatch_load    shirudo-test-basic  e318631b0aa5c94e..

      Folded: keyrings, TPM measurement, config, assets (--show-full)

   ``Status: ok`` and every condition ``OK`` mean that enforcement is
   attached, the ``.bpf`` keyring is the one init sealed, the register
   matches the eventlog, every pinned upatch is measured, the config is
   active and every device an XDP or tcx upatch selects runs it.

2. Read where the register was bound:

   .. code-block:: console

      target# shirudo status --show-full
      ...
      TPM measurement:
        TPM:                   reachable (device:/dev/tpmrm0)
        NV index:              0x01818E00 (anchored in PCR 9)
        Chain:                 6f6a0b5cdcfe12ad13bb711286984c347952dee69a0c83a1979f60012dcd67b0
        NV name:               000b724675a5fab9d764014241d56a29cbc2741c8904232bad1b6ee6917a8f11c5d6
        Anchored:              yes, name on record
        PCR before init:       0000000000000000000000000000000000000000000000000000000000000000
        Phase at init:         0000000000000000000000000000000000000000000000000000000000000000 (PCR 11)
        Bound in:              initrd
        Chain vs eventlog:     matches
        Eventlog:              /var/lib/shirudo/eventlog  (2 entries, 2324 bytes)
      ...

   The report folds the TPM measurement section while ``ChainIntact``
   and ``TpmMeasured`` are ``OK``, and ``--show-full`` prints it.
   ``Bound in: initrd`` says that the initrd run bound the register.

   ``PCR before init`` and ``Phase at init`` are PCR 9 and PCR 11 as init
   found them. The output comes from the test VM, which boots the kernel
   and initrd without a UKI, so both are zero. A target that boots a
   measured UKI shows its own values, and a verifier pins them as
   :doc:`/operate/run/attest` describes.

3. Check the fields a script reads:

   .. code-block:: console

      target# shirudo status --json

   .. list-table::
      :header-rows: 1
      :widths: 40 60

      * - Field
        - Value after a good boot
      * - ``status``
        - ``"ok"``
      * - ``bpf_keyring.serial_matches``
        - ``true``
      * - ``tpm.bound_in``
        - ``"initrd"``
      * - ``tpm.chain_matches_eventlog``
        - ``true``
      * - ``tpm.register_rebound``
        - ``false``
      * - ``config.activation_pending``
        - ``false``

   :doc:`/reference/formats/status-json` describes every field.

4. Check that the root run adopted the initrd's record:

   .. code-block:: console

      target# ls /run/shirudo/eventlog.pending

   The file must not exist. When it remains, ``shirudo.service`` did not
   run or failed, and its journal says why.

5. Read both runs in the journal:

   .. code-block:: console

      target# journalctl -b -u shirudo-initrd.service -u shirudo.service
      Dec 17 16:18:23 localhost systemd[1]: Starting shirudo-initrd.service - shirudo: bring up the BPF LSM and bind the register from the initrd...
      Dec 17 16:18:23 localhost shirudo[213]: initrd: /sysroot/var/lib/shirudo bound writable at /var/lib/shirudo for config recovery
      Dec 17 16:18:23 localhost shirudo[213]: init: mounted the private bpffs at /run/shirudo/bpffs, mode 0700, nosuid, nodev, noexec
      Dec 17 16:18:23 localhost shirudo[213]: init: bpf keyring 841464015: keys/trusted/e566affc2191c45e3f4de73752cfb8e042471f7deaa06ec203c3e818e658077c.der enrolled as key 673032818
      Dec 17 16:18:23 localhost shirudo[213]: init: bpf keyring 841464015: /run/shirudo/runtime/keys/cert.der enrolled as key 195634057
      Dec 17 16:18:23 localhost shirudo[213]: init: bpf keyring 841464015: 2 certificates enrolled and sealed
      Dec 17 16:18:23 localhost shirudo[213]: init: bpf2 and seal attached: the lsm/bpf gate is live and writable state is sealed
      Dec 17 16:18:25 localhost shirudo[213]: tpm: register bound in the initrd and extended (index 0x01818E00, PCR 9 anchored, 0 upatches in set)
      Dec 17 16:18:25 localhost shirudo[213]: tpm: PCR 11 holds no phase measurement; systemd measures enter-initrd only for a measured UKI boot, so a verifier cannot pin this binding to the initrd by it
      Dec 17 16:18:25 localhost shirudo[213]: init: complete (LSM active, writable state sealed)
      Dec 17 16:18:25 localhost shirudo[213]: Pre-flight checks (13):
      ...
      Dec 17 16:18:25 localhost shirudo[213]: Verdict:               OK
      Dec 17 16:18:25 localhost systemd[1]: Finished shirudo-initrd.service - shirudo: bring up the BPF LSM and bind the register from the initrd.
      Dec 17 16:18:25 localhost systemd[1]: shirudo-initrd.service: Deactivated successfully.
      Dec 17 16:18:25 localhost systemd[1]: Stopped shirudo-initrd.service - shirudo: bring up the BPF LSM and bind the register from the initrd.
      Dec 17 16:18:27 docs-outputs systemd[1]: Starting shirudo.service - shirudo: bring up the BPF LSM and re-apply signed upatches...
      Dec 17 16:18:27 docs-outputs shirudo[410]: init: the LSM is already attached, /run/shirudo/bpffs/lsm_link exists
      Dec 17 16:18:28 docs-outputs shirudo[410]: tpm: register already bound this boot; chain unchanged (index 0x01818E00)
      Dec 17 16:18:28 docs-outputs shirudo[410]: init: complete (LSM active, writable state sealed)
      Dec 17 16:18:28 docs-outputs shirudo[410]: Pre-flight checks (13):
      ...
      Dec 17 16:18:28 docs-outputs shirudo[410]: Verdict:               OK
      Dec 17 16:18:28 docs-outputs systemd[1]: Finished shirudo.service - shirudo: bring up the BPF LSM and re-apply signed upatches.

   The journal comes from one boot of the test VM, without the 13 lines
   of each pre-flight report. A good boot logs these lines:

   - The initrd run enrolls the certificates and seals the keyring,
     ``init: bpf keyring <serial>: <n> certificates enrolled and
     sealed``, and attaches enforcement, ``init: bpf2 and seal attached:
     the lsm/bpf gate is live and writable state is sealed``.
   - The initrd run binds the register, ``tpm: register bound in the
     initrd and extended (index 0x01818E00, PCR 9 anchored, <n> upatches
     in set)``. ``<n>`` counts the upatches it restored from the archive.
   - The root run keeps that binding, ``tpm: register already bound this
     boot; chain unchanged (index 0x01818E00)``.
   - Both runs log ``init: complete (LSM active, writable state sealed)``
     and a pre-flight verdict of ``OK``, and systemd finishes both units.

   Each run prints its pre-flight report first, on standard output,
   which reaches the journal when the run exits, after ``init:
   complete``. The test VM boots its kernel and initrd without a UKI, so
   its initrd run warns ``tpm: PCR 11 holds no phase measurement``. A
   target booted from a measured UKI does not log that line. A run that
   logs ``tpm: register bound in the root file system`` and ``tpm: init
   ran after the initrd`` bound the register after the initrd, which a
   verifier that pins PCR 11 rejects. `When init fails`_ says what to do.

To see which prerequisites init checks first, run the pre-flight alone.
It changes no persistent or enforcement state:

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

:doc:`/reference/cli/init` describes each check.

When init fails
---------------

A failed initrd run does not stop the boot. ``shirudo-initrd.service`` is
wanted only by ``initrd.target``, and nothing acts on its failure. The
host boots, and what it runs depends on the band of Figure 1 where init
stopped.
When the initrd lacks the shirudo module or its certificate, init does
not run at all and nothing reports an error.
``shirudo-gen-initrd --check`` detects such an initrd before you boot it.

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * - Where init stopped
     - What you see
     - What to do
   * - Before the LSM programs attach, steps 1 to 7: the pre-flight,
       the image settings, the bpffs, verifying the images and enrolling
       the keys, sealing state or loading enforcement.
     - The host runs without enforcement. ``shirudo.service`` is
       skipped, because the runtime image is not mounted. The keepalive
       service cannot start without the runtime binary, so the keepalive
       stops. ``status`` from any copy of the binary reports ``lsm-off``.
     - Read the initrd journal, fix the cause and reboot.
   * - After the LSM programs attach and before the config BOOT event,
       steps 8 and 9: mounting the runtime image, or checking the
       activation record and verifying the config again.
     - Enforcement is on. Depending on the step, the runtime binary is
       missing, commands fail with ``<command>: image state: <error>``, or
       ``status`` reports a config condition that does not belong to
       this boot.
     - Keep the journal, fix the cause and reboot. When the journal does
       not explain the state, follow
       :doc:`/operate/troubleshoot/incident-tampered`.
   * - From the config BOOT event on, steps 10 to 14: extending the
       config PCR, applying the revocations, restoring upatches, binding
       the register or completing the activation.
     - Enforcement is on and the config activation stays pending.
       ``status`` reports ``reboot-pending``, and until step 13 binds the
       register ``ChainIntact`` and ``TpmMeasured`` warn that none is
       bound. Commands other than ``status`` and ``image status`` fail
       with ``<command>: image state: Operation now in progress``,
       attestation included.
     - Fix the cause and reboot. A reboot without a fix fails at the
       same step.

Do not run ``shirudo init`` again in the same boot. After a failure past
the config BOOT event, init refuses with
``image: activation is pending; further changes are blocked`` and
``init: loading authenticated boot settings failed: Operation now in
progress``. Only a reboot clears the pending activation. A re-run after a
successful init loads no upatch and extends neither the register nor the
config PCR.

Do not run init from the root file system to make up for a failed initrd
run either. Workloads have already run without enforcement by then, and
the register would record a binding from the root file system, which a
verifier that pins PCR 11 rejects. Reboot instead.

Failures to restore upatches
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Init restores the archived upatches in name order, config upatches after
the others, and stops at the first one that fails, with ``boot-restore:
failed to apply <file>`` and ``init: boot-restore failed; further
changes and attestation remain blocked``. The upatches it loaded before
that one stay loaded, and no register measures them. The archive is
sealed, so the next boot tries the same upatch again. The usual cause is
a kernel on which the upatch no longer loads, or a device that an XDP or
tcx upatch selects whose driver refuses it. :ref:`boot-restore-lockout`
describes the way out.

A upatch whose uprobe names a binary that is gone, or that a package
upgrade replaced with another build, does not stop init. The restore
leaves it out and removes its archive, with ``boot-restore: <name> is
not restored and its archive is removed, its uprobe target <path> is
another build``, or ``is missing``. ``shirudo status`` then reports
``degraded`` and lists the upatch under ``BinariesCovered`` until the
next boot, see :ref:`status-degraded`. A config upatch of a base left
out so is left out with it, with ``boot-restore: <name> is not restored
and its archive is removed, its base <base> is not loaded``. The archive
of a upatch that ``bpm tree sync`` loaded is held instead, with ``its
archive is held for its tree``, and the tree's next sync loads it again
once the binary is the build it was made for, a config upatch after its
base.

A upatch that is signed to only observe (:ref:`only-observes`) and that
``bpm tree sync`` loaded does not hold the boot up. Init leaves it for
the tree's next sync, with ``boot-restore: <name> only observes and is
left for the tree <tree-id> to load``, and records it as deferred. Until
that sync, which ``shirudo-bpm-tree-sync.timer`` starts 60 to 75 seconds
after boot, the upatch is not loaded. Where that is too long, run
``systemctl start shirudo-bpm-tree-sync.service`` once the root file
system runs.

Init stops the same way, with ``boot-restore: cannot read the pins of
<name>`` and the error, when it cannot read the pin directory of an
archived upatch to tell whether it is loaded already. It does not
restore that upatch.

Register binding failures
~~~~~~~~~~~~~~~~~~~~~~~~~

When init cannot bind the register, it logs
``init: incomplete: LSM active and upatches loaded, but the TPM register
did not advance`` after one of these lines:

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Message
     - Cause and action
   * - ``tpm: not usable; shirudo requires a TPM 2.0 (tpm_error)``
     - No usable TPM answered on ``/dev/tpmrm0``. Check the TPM driver in the
       initrd and the firmware's TPM setting.
   * - ``tpm: register 0x01818E00 cannot be bound (tpm_error); ...``
     - The TPM refused the authorization, usually because the owner
       hierarchy has a password that shirudo does not have. Set
       ``tpm.owner_auth`` in both bootstrap files as
       :doc:`/operate/deploy/boot-integration` describes.
   * - ``tpm: register extend failed while the LSM is active, so the
       chain did not advance (tpm_error)``
     - The register could not be defined or extended. Read the journal
       for the TPM error before it.
   * - ``tpm: the register this boot recorded is gone or replaced;
       refusing to bind another before the next TPM reset (tampered)``
     - Something removed or replaced the register after init bound it
       this boot. Handle it as an incident:
       :doc:`/operate/troubleshoot/incident-tampered`.

The threat model lists the boot paths that leave a target unprotected and
what detects them: :doc:`/security/threat-model`.

Next steps
----------

- :doc:`/operate/run/read-status` for every section and verdict of the
  status report
- :doc:`/operate/troubleshoot/troubleshooting` for refusals after init
- :doc:`/operate/run/attest` to prove the boot to a remote verifier
