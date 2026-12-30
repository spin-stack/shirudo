..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Boot integration
================

A production target starts shirudo from an authenticated initrd, before
any workload runs. The initrd verifies a dm-verity runtime image that
holds the trusted ``shirudo`` binary, and a signed config image that
holds the settings you may change later. This page takes one target
from operator keys to a verified first boot. For Amazon EC2,
:doc:`ec2-target-image` builds an image with these files from the
project's CI artifacts, without a Secure Boot signature.

Figure 1 shows what you build on which host and where each file goes.
:doc:`/internals/boot-flow` explains what happens at boot, and
:doc:`/internals/config-images` explains the images.

.. figure:: /images/operate-boot-artifacts.svg
   :alt: Three hosts. On the operator host, shirudo-gen-image builds the
         config image from config-root, shirudo-gen-runtime builds the
         runtime image and runtime-service.conf, and you write
         uki-bootstrap.conf from runtime.roothash. Arrows copy the images
         to /var/lib/shirudo/images on the target, runtime-service.conf
         to the drop-in of shirudo.service, and uki-bootstrap.conf to
         shirudo-gen-initrd, which builds the initrd. The initrd and the
         kernel image go to the Secure Boot signing host, which builds
         the UKI with the keyring parameters, and the signed UKI returns
         to the target.

   Figure 1. What boot integration builds on each host. An arrow between
   hosts is a copy you make.

Before you begin
----------------

- A target that meets :doc:`/operate/plan/system-requirements`, with the
  kernel options and command line from :doc:`/operate/plan/hardening`
  planned, and its kernel installed, for example the production kernel
  of :doc:`/operate/deploy/production-kernel`.
- The target package installed on the target. It installs the static
  ``shirudo`` binary, the systemd units, ``shirudo-gen-initrd`` and the
  dracut module ``90shirudo``. dracut must be installed.
- The operator package, ``mkfs.ext4``, ``debugfs`` and ``veritysetup`` on
  the operator host. The operator package installs the image generators in
  ``/usr/libexec/shirudo/gen-image/`` and the helper in
  ``/usr/libexec/shirudo/shirudo-build``. In a checkout they are
  :src:`tools/gen-image/` and ``tools/shirudo-build/shirudo-build``.
- The static target binary of the build you deploy: ``shirudo-target``
  from ``make target`` in a checkout, or ``/usr/bin/shirudo`` from the
  target package. Use the same build on the target and in the runtime
  image.
- The BPF signing certificate and the config signing key, created as
  described in :doc:`/operate/maintain/keys`. They may be the same key.
- A Secure Boot signing key, an RSA key in PEM form, and its
  certificate, on a host you trust to sign what the target boots. On
  Debian and Ubuntu the packages ``systemd-ukify``, ``systemd-boot-efi``
  and ``sbsigntool`` install the tools that `Build and sign the UKI`_
  runs there. The steps use ``ukify`` as systemd 256 documents it.

On the operator host, put the generators and the helper where the
commands below find them:

.. code-block:: console

   operator$ export PATH=/usr/libexec/shirudo/gen-image:$PATH
   operator$ export SHIRUDO_BUILD=/usr/libexec/shirudo/shirudo-build

Bootstrap files
---------------

A target reads two different bootstrap files. Both are called
``shirudo.conf`` on the target, and they take different keys.

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - File
     - Where it ends up
     - Keys
   * - Runtime bootstrap file
     - ``etc/shirudo/shirudo.conf`` in the runtime image, read as
       ``/run/shirudo/runtime/etc/shirudo/shirudo.conf``
     - Required: ``config.image``, ``config.verification_key``,
       ``config.pcr``. Optional: ``tpm.tcti``, ``tpm.owner_auth``,
       ``tls.classical_hosts``. A ``runtime.*`` key is refused.
   * - UKI bootstrap file
     - ``/etc/shirudo/shirudo.conf`` in the initrd, inside the signed UKI
     - Required: ``runtime.image``, ``runtime.root_hash``. Optional:
       ``tpm.owner_auth``.

At boot each file authenticates the next, as Figure 2 shows. Write the
runtime bootstrap file first: the UKI bootstrap file names the root hash
of the runtime image that carries it. :doc:`/reference/configuration`
describes every key.

.. figure:: /images/reference-config-chain.svg
   :alt: The UKI, signed for Secure Boot, carries the initrd's bootstrap
         with runtime.image, runtime.root_hash and tpm settings. Its root
         hash pins the runtime image, whose runtime bootstrap holds
         config.image, config.verification_key, config.pcr and the tpm
         and tls settings, beside the config certificates.
         config.image selects the config image and the certificates
         verify its signed root; the config image holds eventlog and
         map_export settings, repositories, the upatch tree, node labels
         and keys. The host file and the unit environment files are not
         authenticated.

   Figure 2. Where a target's settings come from, and what authenticates
   each file.

When the TPM owner hierarchy has a password, set ``tpm.owner_auth`` in
both files. Init reads it from the UKI file when it creates the TPM
writer key in the initrd, and from the runtime file when it defines the
register and in every later command. Give the UKI file mode ``0600``
before you generate the initrd: init refuses an owner password from a
file that another user could read.

Build the config image
----------------------

The config image holds the settings you can replace later with
``shirudo image update``. Its ``etc/shirudo/shirudo.conf`` is mandatory
and accepts only ``eventlog.max_bytes``, ``map_export.*``, ``enroll.*``
and ``tenant.*`` keys.

1. Create the source tree of the config image on the operator host:

   .. code-block:: console

      operator$ mkdir -p config-root/etc/shirudo

2. Write ``config-root/etc/shirudo/shirudo.conf``:

   .. code-block:: ini

      eventlog.max_bytes = 0

   shirudo refuses a config image whose file holds any other key, a line
   longer than 1023 bytes, or a line that is not a comment and has no
   ``=``. Repository definitions, the upatch tree subscription, node
   labels and further trusted keys go in the same tree.
   :doc:`/operate/run/deliver-packages` and :doc:`/operate/maintain/keys`
   describe them. The tree holds only regular files and directories, at
   most 65,536 entries and 32 levels deep.

3. Build and sign the image:

   .. code-block:: console

      operator$ shirudo-gen-image --source config-root --output initial \
          --keys-dir <config-keys-dir> --kind config

   ``<config-keys-dir>`` holds ``signing_key.pem`` and ``cert.der`` of the
   config signing key. The generator writes the four ``initial.*`` files
   of Figure 1 and prints the root hash. It refuses to overwrite existing
   files and a source tree that holds a private key, a symbolic link or a
   special file.

4. Check the signature offline:

   .. code-block:: console

      operator$ shirudo image verify initial --cert <config-keys-dir>/cert.der

   The command prints the root hash again. ``image verify`` takes exactly
   this argument order.

Build the runtime image
-----------------------

1. Write the runtime bootstrap file, ``runtime.conf``:

   .. code-block:: ini

      config.image = /var/lib/shirudo/images/initial
      config.verification_key = /run/shirudo/runtime/etc/shirudo/config-cert.der
      config.pcr = 14
      tpm.tcti = device:/dev/tpmrm0

   ``config.image`` names the config image's prefix on the target. It must
   be below ``/var/lib/shirudo/images/``. Init uses it only on the first
   boot: from then on the activation record selects the config.
   ``config.verification_key`` must be a path inside the runtime image,
   and ``shirudo-gen-runtime`` puts the config certificate at the path
   shown. For config-key overlap, repeat ``--config-cert`` when generating
   the runtime; it installs numbered certificates and writes all their
   paths into this bootstrap. See :doc:`/operate/maintain/keys`.
   ``config.pcr`` is the TPM PCR that records config activations:
   0 to 15, except 9 and 11. Choose a PCR that nothing extends after the
   initrd has run, because a later extension makes every command but
   ``status`` refuse until the next reboot. :doc:`/operate/plan/hardening`
   discusses the choice. The test VM uses 14. A target needs a ``device:`` TCTI.

2. Build the runtime image and the drop-in for ``shirudo.service``:

   .. code-block:: console

      operator$ shirudo-gen-runtime --binary <runtime-binary> \
          --bootstrap-binary <target-binary> \
          --bootstrap-conf runtime.conf --cert <bpf-cert> \
          --config-cert <config-keys-dir>/cert.der --output runtime \
          --keys-dir <config-keys-dir> --unit-output runtime-service.conf

   ``<target-binary>`` is the static target binary. ``<bpf-cert>`` is the
   primary BPF signing certificate, which the image carries as
   ``keys/cert.der``. The generator writes the four ``runtime.*`` files
   and the drop-in of Figure 1, prints the root hash on standard output
   and the runtime invocation on standard error.

   Every executable on the runtime image runs with shirudo's authority.
   Add one with ``--extra-binary`` only when it should have that
   authority, and never add a shell or an interpreter.

3. Read the runtime root hash:

   .. code-block:: console

      operator$ cat runtime.roothash

Write the UKI bootstrap file
----------------------------

1. On the operator host, write ``uki-bootstrap.conf`` with the runtime
   root hash:

   .. code-block:: ini

      runtime.image = /var/lib/shirudo/images/runtime
      runtime.root_hash = <runtime-root-hash>

   ``<runtime-root-hash>`` is the 64-character content of
   ``runtime.roothash``. ``runtime.image`` is the runtime image's prefix as
   the initrd sees it. The initrd checks the image against this hash and
   refuses any other.

Copy the files to the target
----------------------------

The rest of the procedure runs on the target, in a directory only root
can read, until you build the UKI.

1. Copy what you built on the operator host into that directory, with
   ``scp`` or any channel you trust:

   - ``runtime.img``, ``runtime.verity`` and ``runtime.roothash``;
   - ``initial.img``, ``initial.verity``, ``initial.roothash`` and
     ``initial.p7s``;
   - ``runtime-service.conf``;
   - ``uki-bootstrap.conf``;
   - the primary BPF signing certificate, ``<bpf-cert>``.

2. Give the UKI bootstrap file mode ``0600``:

   .. code-block:: console

      target# chmod 0600 uki-bootstrap.conf

Place the images on the target
------------------------------

Place the images before the first boot with enforcement. Once init has
run, the seal refuses root's writes and new entries under
``/var/lib/shirudo``.

1. Create the image directory on the target's root file system:

   .. code-block:: console

      target# install -d -m 0700 -o root -g root /var/lib/shirudo/images

2. Copy the runtime image into it:

   .. code-block:: console

      target# install -m 0644 runtime.img runtime.verity runtime.roothash \
          /var/lib/shirudo/images/

   The runtime image needs these three files. Its root hash comes from the
   UKI, so the target does not use ``runtime.p7s``.

3. Copy the config image into it:

   .. code-block:: console

      target# install -m 0644 initial.img initial.verity initial.roothash \
          initial.p7s /var/lib/shirudo/images/

   A config image needs all four files.

``/var/lib/shirudo`` must be a directory on the root file system, or on a
file system the initrd mounts below ``/sysroot`` (``x-initrd.mount``).
``shirudo-initrd.service`` remounts ``/sysroot`` read-write, because init
writes the activation record there before it extends the config PCR.

.. _unit-drop-ins:

Unit drop-ins
-------------

The shipped target units start ``/run/shirudo/runtime/usr/bin/shirudo``
directly and gate on ``ConditionPathIsMountPoint=/run/shirudo/runtime``,
so no service needs a drop-in. ``shirudo-initrd.service`` runs in the
initrd, from the binary the UKI authenticates.

``make runtime`` builds ``<runtime-binary>``, the entry the services start
directly (``shirudo-runtime``, installed by the target package as
``/usr/libexec/shirudo/shirudo-runtime``). It never runs through a loader:
only exec of that entry gets shirudo's full role.

``shirudo.service`` runs ``init`` before ``sysinit.target`` when the
initrd's ``init`` did not complete, ``shirudo-handover.service`` after
the boot when it did. The drop-in that ``shirudo-gen-runtime`` wrote for
both starts the same command and also clears an ``EnvironmentFile=``
that an earlier drop-in names. To install it:

.. code-block:: console

   target# install -D -m 0644 runtime-service.conf \
       /etc/systemd/system/shirudo.service.d/runtime.conf
   target# install -D -m 0644 runtime-service.conf \
       /etc/systemd/system/shirudo-handover.service.d/runtime.conf
   target# systemctl daemon-reload

A drop-in or override you add keeps every ``ExecStart=`` on the
runtime image's binary. A shirudo binary outside the image has no
runtime authority on an enforcing target, and shirudo refuses it before
it runs the command.

:doc:`/reference/systemd-units` lists the units and their schedules.

The deb and rpm packages enable ``shirudo.service``,
``shirudo-handover.service`` and the five timers for the next boot.
Their message "To enforce now: systemctl start shirudo.service" does not
apply: the units run only when the initrd has mounted the runtime image
at ``/run/shirudo/runtime``.

Build the initrd
----------------

1. Generate the initrd on the target:

   .. code-block:: console

      target# shirudo-gen-initrd --bootstrap-conf uki-bootstrap.conf \
          --cert <bpf-cert> --kver <kernel-release> \
          --output /boot/initrd-shirudo-<kernel-release>.img

   ``<kernel-release>`` is the release of the kernel the UKI boots.
   ``<bpf-cert>`` is the primary BPF signing certificate. The initrd
   carries it for the pre-flight check and for the unit's start
   condition. The initrd embeds the installed ``/usr/bin/shirudo``,
   ``uki-bootstrap.conf`` as ``/etc/shirudo/shirudo.conf``,
   ``shirudo-initrd.service`` enabled, the TPM drivers and the dm-verity,
   loop and ext4 modules.

   With ``--bootstrap-conf`` or ``--cert``, the generator runs dracut
   with its own configuration and ignores ``/etc/dracut.conf`` and
   ``/etc/dracut.conf.d/``. Pass further dracut options after ``--``.

2. Check the result:

   .. code-block:: console

      target# shirudo-gen-initrd --check /boot/initrd-shirudo-<kernel-release>.img

   The check fails unless the archive holds the binary, the certificate,
   the bootstrap file, the unit and its enablement,
   ``systemd-pcrphase-initrd.service``, ``/etc/initrd-release`` and the
   tpm2-tss and libcrypto libraries that ``systemd-pcrextend`` loads.

The generator also says that the kernel command line lacks
``bpf.keyring_unsealed=1`` and ``dm_verity.keyring_unsealed=1`` when the
running kernel was booted without them. The next step adds them.

.. _build-uki:

Build and sign the UKI
----------------------

The UKI bundles systemd's stub, the kernel, the initrd and the command
line into one EFI executable, and the Secure Boot signature covers all
four (:doc:`/concepts/background/boot`). Build it on the host that holds
your Secure Boot signing key, the operator host in most deployments.

1. Print the kernel parameters the initrd needs:

   .. code-block:: console

      target# shirudo-gen-initrd --print-cmdline
      bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1

2. Write the command line of the UKI, starting from the one the target
   runs, without the ``BOOT_IMAGE=`` entry a boot loader adds:

   .. code-block:: console

      target# sed 's/^BOOT_IMAGE=[^ ]* //' /proc/cmdline > cmdline.txt

   Edit ``cmdline.txt``. Add both parameters of step 1 where they are
   missing, ``bpf`` to the ``lsm=`` list unless the kernel's
   ``CONFIG_LSM`` has it, and the settings of
   :doc:`/operate/plan/hardening`, which also removes ``resume=``. The
   production kernel sets ``CONFIG_LSM="bpf"``
   (:doc:`/operate/deploy/production-kernel`). Without the two parameters
   the kernel seals both keyrings empty at boot, and init fails.

3. Copy these files from the target to the signing host:

   - ``/boot/vmlinuz-<kernel-release>``;
   - ``/boot/initrd-shirudo-<kernel-release>.img``;
   - ``cmdline.txt``;
   - ``/etc/os-release``, which names the target's distribution in the
     UKI.

4. On the signing host, build the UKI:

   .. code-block:: console

      $ ukify build --linux=vmlinuz-<kernel-release> \
          --initrd=initrd-shirudo-<kernel-release>.img \
          --cmdline=@cmdline.txt --os-release=@os-release \
          --uname=<kernel-release> \
          --output=shirudo-<kernel-release>.unsigned.efi

   ``--cmdline=@`` and ``--os-release=@`` read a file; without
   ``--os-release`` the UKI names the signing host's distribution.
   ``ukify`` takes the stub for the architecture of the host it runs on,
   from ``/usr/lib/systemd/boot/efi/``. For a target of another
   architecture, pass ``--efi-arch`` and ``--stub`` with the stub of the
   target's architecture.

5. Sign the UKI:

   .. code-block:: console

      $ sbsign --key <sb-key> --cert <sb-cert> \
          --output shirudo-<kernel-release>.efi \
          shirudo-<kernel-release>.unsigned.efi

   ``<sb-key>`` is the Secure Boot private key and ``<sb-cert>`` its
   certificate, both PEM files. ``ukify build`` can run ``sbsign`` itself
   when you add ``--secureboot-private-key=<sb-key>`` and
   ``--secureboot-certificate=<sb-cert>`` to step 4.

6. Check the signature and the sections:

   .. code-block:: console

      $ sbverify --cert <sb-cert> shirudo-<kernel-release>.efi
      Signature verification OK
      $ ukify inspect shirudo-<kernel-release>.efi

   ``ukify inspect`` prints the name, size and SHA-256 of each section,
   and the text of ``.cmdline``, ``.osrel`` and ``.uname``. Check that
   ``.cmdline`` holds the command line of step 2.

7. Copy the signed UKI to the target, and install it on the EFI system
   partition:

   .. code-block:: console

      target# install -D -m 0644 shirudo-<kernel-release>.efi \
          <esp>/EFI/Linux/shirudo-<kernel-release>.efi

   ``<esp>`` is the mount point of the EFI system partition, for
   example ``/boot/efi``.

8. Make the UKI the default boot entry. systemd-boot lists every UKI in
   ``/EFI/Linux/`` itself: ``bootctl list`` shows each entry with its
   ID, and ``bootctl set-default <id>`` makes one the default. GRUB
   needs an entry that starts the UKI. The AWS image script
   :src:`infra/aws/packer/scripts/configure-shirudo-initrd.sh` writes
   it to ``/etc/grub.d/41_shirudo_uki``, mode ``0755``:

   .. code-block:: sh

      #!/bin/sh
      cat <<'GRUB_EOF'
      menuentry 'shirudo UKI (<kernel-release>)' {
          insmod part_gpt
          insmod fat
          search --no-floppy --fs-uuid --set=root <esp-uuid>
          chainloader /EFI/Linux/shirudo-<kernel-release>.efi
      }
      GRUB_EOF

   ``<esp-uuid>`` is what ``grub-probe --target=fs_uuid <esp>`` prints.
   Set ``GRUB_DEFAULT=saved`` in ``/etc/default/grub``, and make the
   entry the default:

   .. code-block:: console

      target# update-grub
      target# grub-set-default 'shirudo UKI (<kernel-release>)'

The UKI must boot through systemd's stub, so that
``systemd-pcrphase-initrd.service`` measures the ``enter-initrd`` phase
into PCR 11 before init binds the measurement register. Without a
measured UKI, init logs that PCR 11 holds no phase measurement, and a
verifier cannot tell an initrd binding from a later one.

A machine that starts the kernel and initrd directly, as a microVM or
a firmware without UEFI does, gets the same measurement from systemd
262 or later with ``systemd.tpm2_measured_os=1`` on the kernel command
line. systemd 262's phase units are ``ConditionSecurity=measured-os``,
which that option satisfies without ``systemd-stub``. What measured
the kernel, the command line and the initrd into PCRs 4 and 9 is then
the firmware's account, not the stub's.

No other unit may seal ``.bpf`` or ``.dm-verity`` before
``shirudo-initrd.service`` runs, for example systemd's
``systemd-keyring-setup`` where your systemd ships it. Init refuses a
keyring that another task restricted, and fails.

Enroll the Secure Boot certificate
----------------------------------

The firmware, or shim, starts the UKI only when it trusts the
certificate that signed it. Enroll it once per target, in one of two
ways that :doc:`/concepts/background/boot` describes.

- In the firmware's signature database ``db``, through the firmware's
  setup, or for a cloud instance with the image where the provider
  takes Secure Boot keys (:ref:`tpm-cloud-providers`).
- As a Machine Owner Key, when the target boots through shim. Convert
  the certificate to DER and import it on the target:

  .. code-block:: console

     $ openssl x509 -in <sb-cert> -outform DER -out sb-cert.der
     target# mokutil --import sb-cert.der

  ``mokutil`` asks for a password for this request. At the next boot,
  shim's ``MokManager`` asks on the console to confirm the enrollment,
  with that password. Afterwards ``mokutil --test-key sb-cert.der``
  reports the key as enrolled, and ``mokutil --sb-state`` whether Secure
  Boot is on.

  When shim exports ``MokListTrustedRT``, the kernel also accepts
  modules signed with a Machine Owner Key, as :ref:`Build the
  production kernel <module-signing-key>` describes. Whoever holds the
  Secure Boot key can then load kernel code on the target as well.

.. _runtime-invocation:

Run shirudo on the target
-------------------------

On a production target, the only ``shirudo`` with runtime authority is
the binary on the runtime image, ``/run/shirudo/runtime/usr/bin/shirudo``.
shirudo's LSM programs grant that authority to a process when it executes
a file from the authenticated runtime image. Any other copy of the
binary, the package's ``/usr/bin/shirudo`` included, is refused before
the command starts:

.. code-block:: console

   target# /usr/bin/shirudo status
   status: image state: Permission denied

The exit status is 1. No wrapper ships for interactive use. Define an
alias in your root shell:

.. code-block:: console

   target# alias shirudo=/run/shirudo/runtime/usr/bin/shirudo

The operate pages write ``target# shirudo`` for this binary. Of the target
commands, only ``version`` and ``help`` work from another copy.

Boot and verify
---------------

1. Reboot the target into the UKI:

   .. code-block:: console

      target# systemctl reboot

2. Read the status report:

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

   Check for ``Status: ok`` and every condition ``OK``. The
   ``LsmAttached`` condition confirms the LSM link is pinned.
   ``ConfigActive`` names the first 12 hex digits of the active config
   root. ``shirudo status --show-full`` prints the folded
   TPM measurement section, whose ``Bound in:`` line must read
   ``initrd``. :doc:`/operate/run/read-status` explains every section.

3. Check the config activation:

   .. code-block:: console

      target# shirudo image status
      Root hash:             0bf6491fdc7bf8035c6a2ab68f205e966fd6e930003968d76b68c7cd357ad1cc
      Next boot root hash:   none
      PCR:                   14
      Sequence:              1
      Reset count:           1
      Restart count:         1
      Activation pending:    no
      Consistent:            yes

   ``Root hash`` is the root of ``initial``, ``PCR`` is
   ``config.pcr``, ``Activation pending`` is ``no`` and ``Consistent`` is ``yes``.
   The command exits 1 when the activation is pending or inconsistent,
   and ``--json`` prints the same fields as one JSON document.

4. Read both init runs in the journal:

   .. code-block:: console

      target# journalctl -b -u shirudo-initrd.service \
          -u shirudo.service -u shirudo-handover.service

   The initrd run ends with
   ``tpm: register bound in the initrd and extended (index 0x01818E00,
   PCR 9 anchored, <n> upatches in set)`` and
   ``init: complete (LSM active, writable state sealed)``. The root run,
   ``shirudo-handover.service`` once the boot's services have started,
   logs ``tpm: register already bound this boot; chain unchanged`` and
   completes; ``shirudo.service`` is skipped by its condition.
   :doc:`/operate/deploy/initialize` describes both runs and what to do
   when one fails.

Next steps
----------

- :doc:`/operate/deploy/initialize` to check init after every boot and handle
  its failures
- :doc:`/operate/run/attest` to enroll the target's attestation key
- :doc:`/operate/run/deliver-packages` to deliver upatches from a registry
- :doc:`/operate/maintain/upgrade` to replace the runtime image or the kernel
