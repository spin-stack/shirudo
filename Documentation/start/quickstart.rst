..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: First-time users

Quickstart
==========

In this tutorial you build shirudo from a checkout, boot a protected test
target in a virtual machine and take one upatch through its whole life:
you sign it on the operator side, load it on the target, check with the
target's Trusted Platform Module (TPM) what the target runs, and unload
it again.

Your host plays the operator. The test VM plays the target: it boots the
way a production target does and enforces the same policy.

To try shirudo in a browser, open the `online getting-started lab
<https://labs.isovalent.com/#/lab/shirudo-getting-started>`__.

.. toctree::
   :hidden:

   quickstart-macos

Before you begin
----------------

- A Linux host on x86-64 or arm64 with KVM. ``/dev/kvm`` must be readable
  and writable. On a Mac, :doc:`use a Lima VM as your Linux host
  </start/quickstart-macos>`.
- A locked-memory limit of ``unlimited`` (``ulimit -l``): the shirudo
  binaries lock their memory and refuse to run without it. Root is not
  needed; the test VM builds its initrd with dracut as you, without
  changing the host's dracut.
- Network access. The first boot downloads an Ubuntu cloud image. Get
  the test kernel artifact before building the target binary.
- To build shirudo: a C toolchain with ``make`` and ``pkg-config``, a
  clang and LLVM 23 with the BPF target, ``clang`` installed as
  ``/usr/bin/clang``, and the development files of OpenSSL 3.5 or later,
  libelf, zlib, libcurl 7.75 or later, tpm2-tss (``tss2-esys`` 4.0 or later
  and ``tss2-tctildr``) and LuaJIT.
- OpenSSL 3.5 or newer (``openssl version``). If it reports an older
  version, follow :ref:`the developer guide's steps <dev-openssl>` first.
- ``curl``, Python 3 and ``dpkg-deb`` to fetch and extract the test
  kernel, and Docker or Podman to build the test VM bundle.
- For the test VM, with their Debian and Ubuntu names: QEMU
  (``qemu-system-x86`` or ``qemu-system-arm``), ``qemu-utils``, ``swtpm``,
  ``swtpm-tools``, ``tpm2-tools``, ``libtss2-tcti-swtpm0t64``,
  ``cloud-image-utils``, ``libguestfs-tools``, ``dracut-core``,
  ``cryptsetup-bin``, ``e2fsprogs``, ``openssh-client``, ``iproute2``,
  ``isc-dhcp-client``, ``curl``, ``kmod`` and ``file``, and the static
  archives the target binary links: libelf, zlib, zstd, LuaJIT and a static
  glibc. The VM scripts stop at the first missing command and print the
  command that installs it.
- On Arch Linux, these packages for the test kernel and the test VM:

  .. guide-check: skip

  .. code-block:: console

     operator$ sudo pacman -S --needed dpkg qemu-system-x86 qemu-img swtpm tpm2-tools guestfs-tools dhcpcd dracut libisoburn openssh iproute2 socat
- On Ubuntu 24.04, one link, made as root. Its dracut 060 puts
  ``systemd-pcrphase-initrd.service`` into an initrd only where it
  finds a ``systemd-pcrphase`` binary, which systemd 255 installs as
  ``systemd-pcrextend``. Without the link the build of the VM's initrd
  stops with ``missing from <initrd>:
  systemd-pcrphase-initrd.service``:

  .. code-block:: console

     operator$ sudo ln -s systemd-pcrextend /usr/lib/systemd/systemd-pcrphase
- ``jq`` and the ``openssl`` command, for the attestation step.

:doc:`/operate/plan/system-requirements` lists the requirements in full.

.. _quickstart-kernel-artifact:

Use the test kernel artifact
----------------------------

From the checkout root, download and stage the CI kernel for your host:

.. guide-check: skip

.. code-block:: console

   operator$ testing/vm/kernel-artifact.sh fetch

``fetch`` selects the kernel bundle for your architecture from the run
pinned in :src:`testing/vm/kernel-artifact.sh` and checks its SHA-256
before extracting it. It downloads the pre-release ZIP from
``shirudo-dev/shirudo`` with ``curl``. Set ``KERNEL_RUN_ID=<run>`` to
fetch a CI artifact from a shirudo Actions run using authenticated ``gh``.
If you downloaded the bundle separately, extract it and run
``testing/vm/kernel-artifact.sh stage <artifact-dir>``.

The artifact includes the kernel, its BTF, configuration and modules.
shirudo compiles its embedded BPF objects against that BTF.

Build shirudo
-------------

1. In the root of your checkout, build the ``shirudo`` binary:

   .. code-block:: console

      operator$ make

2. Build the operator helper:

   .. code-block:: console

      operator$ make shirudo-build

   ``shirudo`` is the command you run on both sides. Operator commands
   such as ``shirudo build`` hand their work to the helper
   ``tools/shirudo-build/shirudo-build``, which compiles and signs. The
   signing code lives only in the helper, so it never reaches a target.

3. Put both on your ``PATH`` for this shell:

   .. code-block:: console

      operator$ export PATH="$PWD:$PWD/tools/shirudo-build:$PATH"

   When no helper is installed, ``shirudo`` finds it on ``PATH``.

Boot a test target
------------------

1. Boot a test VM named ``quickstart``:

   .. guide-check: boot

   .. code-block:: console

      operator$ make -C testing vm VM_NAME=quickstart
      ...
      [test-vm] building an initrd with shirudo for 7.4-shirudo-ci-20261123
      [test-vm] booting bzImage with 4 CPUs and 4G memory
      [test-vm] VM ready: name=quickstart state=.../build/test-vm/vms/quickstart qemu_pid=... swtpm_pid=...
      ...
      [test-vm] console: make -C testing vm-console VM_NAME=quickstart
      [test-vm] ssh: make -C testing vm-ssh

   The first run takes a while. It builds an Ubuntu disk image and a
   bundle: the static target binary, a dm-verity runtime image, signed
   config images and a throwaway signing key. Later runs reuse them.

   The VM boots the way a production target does. The kernel starts with
   the BPF LSM and with the ``.bpf`` and ``.dm-verity`` keyrings open for
   enrollment. ``shirudo init`` runs from the initrd: it mounts the runtime
   image and the signed config image, enrolls the bundle's certificates in
   the ``.bpf`` keyring and seals it, attaches its LSM programs and binds
   the measurement register in the TPM, here a software TPM (``swtpm``).
   The root file system then runs ``init`` a second time and takes over.
   One thing differs from production: QEMU starts the kernel and initrd
   directly, not from a signed unified kernel image, so nothing measures
   the boot phases into platform configuration register (PCR) 11.

2. Open a root shell on the target:

   .. guide-check: connect

   .. code-block:: console

      operator$ make -C testing vm-ssh VM_NAME=quickstart

   Commands with the ``target#`` prompt run in this shell.

3. See that only the trusted binary reads shirudo's state:

   .. guide-check: fail Permission denied

   .. code-block:: console

      target# /usr/local/bin/shirudo status
      status: image state: Permission denied

   On a target, the trusted ``shirudo`` is the binary on the runtime image,
   ``/run/shirudo/runtime/usr/bin/shirudo``, and the test VM wraps it as
   ``shirudo-runtime``. The LSM gives access to shirudo's state only to
   tasks that executed that binary from the runtime image. The test VM
   keeps an identical copy under ``/usr/local/bin``, which prints its
   version and stops at every command that reads shirudo's state. In the
   shell ``make vm-ssh`` opens, ``shirudo`` is an alias of
   ``shirudo-runtime``; a shell you reach another way, such as the
   console, needs ``alias shirudo=shirudo-runtime`` first.

4. Change to your checkout inside the guest:

   .. code-block:: console

      target# cd /workspace/shirudo

   The test VM shares your checkout with the guest, which sees it at
   ``/workspace/shirudo``. A file you build under the checkout on the host
   shows up there. Files you change in the guest stay in the guest.

Check enforcement
-----------------

Change to your checkout inside the guest:

.. code-block:: console

   target# cd /workspace/shirudo

1. Read the status report:

   .. guide-check: match ^Status:\s+ok$

   .. code-block:: console

      target# shirudo status
      Host:                  quickstart
      Roles:                 target
      Status:                ok
      Version ID:            f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3
      Initialized:           2026-12-11T16:41:31Z, in the initrd

      Conditions:
        TYPE               STATUS  DETAIL
        LsmAttached        OK      lsm/bpf link present and pinned
        KeyringSealed      OK      bpf serial 447765470, dm-verity serial 227038234, pins match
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
        ObjGet                    1  pin, map or link opened by another executable

      Integrity attempts (this boot):
        none

      Loaded upatches (0):
        none

      Events (this boot, 1):
        TIME                  TYPE           NAME  DIGEST
        2026-12-11T16:41:31Z  init           -     781f2bbe0f725a1d..

      Folded: keyrings, TPM measurement, config, assets (--show-full)

   Your serials, digests and counts differ: the bundle generates its own
   keys, and the TPM and the guest are your own. Look at these parts:

   - ``Status: ok`` with every condition ``OK``. Scripts read the verdict
     from ``shirudo status --json``: the command exits with 0 whatever
     the verdict is, unless ``--check`` makes it exit with 1 on
     ``tampered``.
   - The ``LsmAttached`` condition is ``OK``: the LSM link is pinned.
   - The tamper attempts: calls the policy refused since boot. Other
     software on the guest has already made some.
   - The last line names the sections the report folds while their
     condition is ``OK``.

2. Print the folded sections too:

   .. code-block:: console

      target# shirudo status --show-full
      ...
      Keyring (.bpf):
        Serial:                447765470
        Frozen serial:         447765470  (matches)
        Certificates:          2 trusted, 0 revoked, 0 unvouched, 2 in the bpf keyring
          b05c204841940197307fef256b1171ef2bd88f1a86edabf70e6e5979e2aa6be8
            CN=shirudo, ML-DSA-87, issued 2026-12-11
            scope none (any upatch, vouch, tree)
            key 339833178  shirudo: ac503d1d4549af97f120b364345f9b44beece361  (frozen)
          af822c422b1f76f693acb053239b5e857065273f56ba2b0fc5bfa15bbee4e158  (primary)
            CN=shirudo, ML-DSA-87, issued 2026-12-11
            key 1032436648  shirudo: 7c9c3997362817b28db8da4de13994332a76e04d  (frozen)
      ...
      TPM measurement:
        TPM:                   reachable (device:/dev/tpmrm0)
        NV index:              0x01818E00 (anchored in PCR 9)
        Chain:                 847d30d222b3d4395daad0b0b7fd80d071a35a57f3b2d704a6e8c296b3991f88
        NV name:               000b41f74a85e6bae353502b187470ed87cb8590166c058eed268806de6d50a7a9b6
        Anchored:              yes, name on record
        PCR before init:       0000000000000000000000000000000000000000000000000000000000000000
        Phase at init:         0000000000000000000000000000000000000000000000000000000000000000 (PCR 11)
        Bound in:              initrd
        Chain vs eventlog:     matches
        Eventlog:              /var/lib/shirudo/eventlog  (1 entry, 1975 bytes)
      ...

   The frozen serial matches the live one, and the ``.bpf`` keyring
   holds two certificates. The primary one belongs to the bundle's
   signing key. The other is a second certificate, vouched for by the
   first, which the test VM enrolls to exercise a set of keys.
   ``Bound in: initrd`` says that ``init`` bound the register from the
   initrd, and ``Chain vs eventlog: matches`` that the eventlog replays
   to it. ``Chain`` is the register's value, and the eventlog holds one
   entry, the boot event.

3. Try to read one of shirudo's pins as root:

   .. guide-check: fail Permission denied

   .. code-block:: console

      target# cat /run/shirudo/bpffs/tamper
      cat: /run/shirudo/bpffs/tamper: Permission denied

   Root without runtime authority cannot open shirudo's maps and links.
   The next status report counts the attempt under ``ObjGet``.

Build and sign a upatch
------------------------

The test VM's bundle generated an ML-DSA-87 key pair for this VM, and the
VM enrolled its certificate. You sign with that key on the host.

1. Name the key directory:

   .. code-block:: console

      operator$ KEYS=/tmp/shirudo-test-vm-private-$(id -u)/operator-keys/keys

   The bundle keeps the private key outside the checkout, which the VM
   can read, in a directory only you can open.
   ``TEST_VM_HOST_PRIVATE_DIR`` names another one.

2. Look at the upatch you are going to sign,
   :src:`testing/fixtures/basic.bpf.c`:

   .. code-block:: c

      // SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
      #include "vmlinux.h"
      #include <bpf/bpf_helpers.h>
      #include <bpf/bpf_tracing.h>

      char _license[] SEC("license") = "Dual BSD/GPL";

      SEC("fentry/do_nanosleep")
      int BPF_PROG(shirudo_test_basic)
      {
              return 0;
      }

   It attaches to the kernel function ``do_nanosleep()`` and only
   returns 0, which makes it a safe first load.

3. Build and sign it:

   .. code-block:: console

      operator$ shirudo build testing/fixtures/basic.bpf.c --keys-dir "$KEYS" --vmlinux vendor/linux/vmlinux.h -o basic.upatch
      build: wrote basic.upatch, upatch basic, 1 program, 0 maps, 0 decoders, 124 loader instructions

   The helper compiles the program with clang against the kernel types in
   ``vendor/linux/vmlinux.h``, turns the object into a loader program that
   performs the load on the target, and signs the loader and its data with
   your key. The upatch takes its name, ``basic``, from the file name.
   The sizes and the digests on this page depend on your toolchain and on
   the path of the source, so yours differ.

4. Inspect the artifact:

   .. code-block:: console

      operator$ shirudo upatch info basic.upatch
      Path:                  basic.upatch
      Name:                  basic
      Type:                  load
      Payload type:          bpf
      Format version:        1
      Payload sha256:        15a249de073f439e0eb07211fd3f45217a8d19e9c35ed9af3d6d9a1259c236bf
      File size:             8597 bytes

      Loader:
        Instructions offset:   360
        Instructions length:   992 bytes
        Log buffer size:       1048576 bytes
        Data offset:           6205
        Data length:           2392 bytes

      Signature:
        Offset:                1352
        Length:                4853 bytes

      Signed sections:
        Name:                  basic
        Attach metadata:       176 bytes
        Java agent jar:        none
        Unload payload:        none

      Decoders (0):
        none

      Decoders:
        (none)

   ``Payload sha256`` identifies what the upatch loads. The target records
   it with the load, and the register measures it.

5. Keep the payload digest:

   .. code-block:: console

      operator$ PAYLOAD=$(shirudo upatch info --json basic.upatch | jq -r .payload_sha256)

6. Build the unload directive for this payload:

   .. code-block:: console

      operator$ shirudo build --unload basic --payload-sha256 "$PAYLOAD" --keys-dir "$KEYS" -o basic.unload.upatch
      build: wrote basic.unload.upatch, unload directive of basic, 1 program, 1 map, 0 decoders, 165 loader instructions

   An unload is a signed artifact too, and the target runs it through the
   same signature check as a load. The directive names the upatch and the
   payload it removes: if another payload is loaded under the name
   ``basic``, the target refuses it with ``payload_mismatch``.

Load it
-------

Change to your checkout inside the guest:

.. code-block:: console

   target# cd /workspace/shirudo

1. Load the upatch on the target:

   .. code-block:: console

      target# shirudo upatch load basic.upatch
      upatch load: signed loader accepted, keyring 447765470, 124 instructions
      upatch load: loader ran, 0 maps and 1 program
      upatch load: program 0 (fentry) pinned at /run/shirudo/bpffs/upatches/basic/link
      upatch load: basic loaded, 1 program, keyring 447765470
      upatch load: basic measured, register e236c5bbe00885676bba0e378162b5fd8302af081918ce241e0457b6c83ba51f

   The kernel checked the loader's signature against the ``.bpf`` keyring
   (the serial from the status report) before it accepted the load. The
   loader then ran in the kernel and created the program, and shirudo
   attached it and pinned the link in its private bpffs. Last, shirudo
   extended the measurement register with the load and appended the event
   to the eventlog.

2. List the upatches:

   .. guide-check: match ^\s+basic\s+yes\s

   .. code-block:: console

      target# shirudo upatch list
      upatches (1):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        basic                     yes     yes       load    bpf   15a249de073f439e..

   The target keeps a copy of the artifact and loads it again at the next
   boot.

3. Read the status report again:

   .. code-block:: console

      target# shirudo status --show-full
      ...
      Loaded upatches (1):
        NAME                      LOCATION                       MAPS  MISSED  AGE
        basic                     fentry/do_nanosleep               0       0  3s
      ...
      TPM measurement:
        ...
        Chain:                 e236c5bbe00885676bba0e378162b5fd8302af081918ce241e0457b6c83ba51f
        ...
        Eventlog:              /var/lib/shirudo/eventlog  (2 entries, 2311 bytes)
      ...

   The register moved from its boot value to the value the load printed,
   and the eventlog holds the boot event and the load.

Verify with the TPM
-------------------

The status report is what the target says about itself. Evidence signed
by its TPM lets you check the same facts on the operator side, with
nothing but the evidence, your certificates and your artifacts.

1. Make a fresh nonce on the operator host:

   .. guide-check: capture nonce

   .. code-block:: console

      operator$ NONCE=$(openssl rand -hex 32)
      operator$ echo "$NONCE"
      49896130573a6fe87c0b9d292a018b4f6004eb7d30b57500a60d4b6f26c377dd

2. Ask the target for evidence that answers this nonce:

   .. code-block:: console

      target# shirudo attest --nonce=<nonce> --output=/mnt/shirudo-out/ev.json

   ``<nonce>`` is the value you printed. The TPM signs a quote over the
   PCRs and a certification of the register with its attestation key, and
   the document adds this boot's eventlog. ``/mnt/shirudo-out`` is a
   directory the test VM shares with the host, as
   ``build/test-vm/vms/quickstart/result``.

3. Name the evidence and the second enrolled certificate on the host:

   .. code-block:: console

      operator$ EV=build/test-vm/vms/quickstart/result/ev.json
      operator$ OWN=build/test-vm/host-bundle-bpf-next-verity/fixtures/own.der

4. Predict the register from what you know:

   .. guide-check: capture register-after-events

   .. code-block:: console

      operator$ shirudo attest predict --cert="$KEYS/cert.der" --cert="$OWN" --event=load:basic="$PAYLOAD"
      Set digest:            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
      Init event:            781f2bbe0f72ef349b4a908c0d31357509d4633dbcfd9d68b01cf829882d76e6
      Register at boot:      847d30d222b3d4395daad0b0b7fd80d071a35a57f3b2d704a6e8c296b3991f88
      Register after events: e236c5bbe00885676bba0e378162b5fd8302af081918ce241e0457b6c83ba51f
      NV name:               none
      Anchor:                none
      PCR after anchor:      none

   ``Register at boot`` is the ``Chain`` that ``status --show-full``
   printed before the load, and ``Register after events`` the ``Chain``
   after it. The boot event covers the set of certificates ``init``
   enrolled, so the prediction takes every enrolled certificate: the test
   VM enrolls two, the bundle's ``cert.der`` and ``own.der``. It also
   covers the upatches restored at boot, none here, which is why
   ``Set digest`` is the SHA-256 of empty input.

5. Verify the evidence against the prediction:

   .. guide-check: match ^Verdict:\s+OK$

   .. code-block:: console

      operator$ shirudo attest verify --evidence="$EV" --nonce="$NONCE" --ak-name="$(jq -r .ak.name "$EV")" --expect-chain=<register-after-events>
        OK    nonce matches the request
        OK    attestation key: restricted, fixed to this TPM
        OK    attestation key: name matches its public area
        OK    attestation key: the pinned key
        OK    endorsement key: name matches its public area
        OK    endorsement key: TCG high-range P-384 template under the endorsement policy
        OK    endorsement key: on P-384
        OK    quote: ECDSA signature by the attestation key
        OK    quote: signed by the key as an endorsement primary
        OK    quote: carries the nonce
        OK    quote: covers the PCRs the document lists
        OK    quote: PCR digest matches the listed values
        OK    register: ECDSA signature by the attestation key
        OK    register: signed by the key as an endorsement primary
        OK    register: carries the nonce
        OK    register: certification names the listed index
        OK    register: certified contents match the listed value
        OK    quote and certification are of one TPM boot
        OK    register after quote: ECDSA signature by the attestation key
        OK    register after quote: signed by the key as an endorsement primary
        OK    register after quote: carries the nonce
        OK    register after quote: same index and value on both sides of the PCR quote
        OK    config: config root history matches the quoted PCR
        NOTE  config root has no operator approval; use --expect-config-root with --expect-config-pcr
        NOTE  config records a selection; operation completion depends on trusted runtime guards
        OK    eventlog: this boot has an init record
        OK    register: the document names index 0x01818E00 and PCRs 9 and 11
        OK    register: public area is bound to PCRs 9 and 11 as recorded
        NOTE  binding: made in the initrd
        OK    eventlog: one init record for this TPM reset (1 this boot)
        OK    register: init record is of the TPM's current reset count
        OK    eventlog: 2 records replay to the certified value
        OK    anchor: record digest matches the index name
        OK    anchor: PCR 9 equals the recorded value extended by the anchor
        OK    state: register equals the expected value
        NOTE  event after boot: upatch_load basic
      Verdict:               OK

   ``<register-after-events>`` is the last line of the prediction. The
   checks prove that the target's TPM signed the evidence for your nonce,
   that the eventlog replays to the register value the TPM certified, and
   that this value is the one you predicted. The command exits with 0 on
   ``Verdict: OK`` and with 1 on ``Verdict: FAIL``. The notes name checks
   this page leaves out, such as the approved config image.
   :doc:`/operate/run/attest` covers them.

   Here you took the attestation key's name from the evidence itself,
   which does not show which TPM signed it. :doc:`guides/attest-target`
   shows how to pin the key once, with a challenge only the target's TPM
   can answer.

Unload it
---------

Change to your checkout inside the guest:

.. code-block:: console

   target# cd /workspace/shirudo

1. Unload the upatch:

   .. guide-check: match basic detached and unpinned

   .. code-block:: console

      target# shirudo upatch unload basic.unload.upatch
      upatch unload: signed loader accepted, keyring 447765470, 165 instructions
      upatch unload: basic carries the directive's payload
      upatch unload: basic measured, register ac94c0deca16ab944e2ff898792728ba5470ba47050917e0f5c485ef89756d7c
      upatch unload: basic detached and unpinned

   The target ran the signed directive, checked that the loaded payload is
   the one it names, measured the unload, then detached the program.

2. List the upatches:

   .. guide-check: match ^\s+none$

   .. code-block:: console

      target# shirudo upatch list
      upatches (0):
        none

   The register did not return to its boot value. It moved forward to a
   third value, and the eventlog records the boot, the load and the
   unload. The register starts over only when the TPM resets, at the next
   boot. To predict it now, give ``attest predict`` both events:
   ``--event=load:basic="$PAYLOAD" --event=unload:basic="$PAYLOAD"``.

Stop the VM
-----------

The quick guides continue with this VM. Keep it running if you go on with
them.

1. Leave the target shell:

   .. guide-check: guides

   .. code-block:: console

      target# exit

2. Stop the VM:

   .. guide-check: stop

   .. code-block:: console

      operator$ make -C testing vm-stop VM_NAME=quickstart

   The VM's disk, TPM state and logs stay under
   ``build/test-vm/vms/quickstart``. A stopped VM does not boot again under
   the same name.

3. Remove its state when you no longer need it:

   .. code-block:: console

      operator$ make -C testing vm-clean VM_NAME=quickstart

Next steps
----------

- :doc:`guides/first-upatch` writes a small upatch.
- :doc:`guides/publish-package` ships a upatch through an Open Container
  Initiative (OCI) registry.
- :doc:`guides/attest-target` enrolls the target's TPM and verifies its
  evidence.
- :doc:`guides/backend` starts a registry, a collector and the example
  backend for the use-case guides: :doc:`guides/live-patching`,
  :doc:`guides/system-hardening` and
  :doc:`guides/runtime-observability`.
- :doc:`how-it-works` explains each step of this page.
- :doc:`install` installs shirudo on real hosts, and
  :doc:`/operate/deploy/boot-integration` brings a target up.
