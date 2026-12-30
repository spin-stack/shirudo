..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Deployment checklist
====================

Everything a production target needs, in the order you set it up, and
what a change takes on each target of a fleet, with the commands that
check a change before it reaches targets. Each item names the page that
does it.

Plan
----

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 1
     - Hardware with a TPM 2.0, a kernel with the signed BPF loader
       interface, the BPF LSM and the dm-verity keyring, and systemd and
       dracut in the initrd.
     - :doc:`/operate/plan/system-requirements`
   * - 2
     - Kernel configuration and command line chosen from the hardening
       checklist, including the PCR for config measurements.
     - :doc:`/operate/plan/hardening`
   * - 3
     - Operator host with the operator package, ``veritysetup``,
       ``mkfs.ext4`` and ``debugfs``. It never runs as a target.
     - :doc:`/operate/plan/system-requirements`
   * - 4
     - BPF signing key and config signing key created, with their
       custody decided.
     - :doc:`/operate/maintain/keys`

Build on the operator host
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 5
     - Initial config image built and signed. Its
       ``etc/shirudo/shirudo.conf`` holds only ``eventlog.max_bytes``,
       ``map_export.*``, ``enroll.*`` and ``tenant.*`` keys.
     - :doc:`/operate/deploy/boot-integration`
   * - 6
     - Repository definitions, the upatch tree subscription and node
       labels placed in the config image.
     - :doc:`/operate/run/deliver-packages`
   * - 7
     - Collector endpoint in the config image's ``map_export.*`` keys.
     - :doc:`/operate/run/telemetry`
   * - 8
     - Runtime bootstrap file written with ``config.image``,
       ``config.verification_key``, ``config.pcr`` and ``tpm.tcti``.
     - :doc:`/operate/deploy/boot-integration`
   * - 9
     - Runtime image built with the static target binary, the BPF
       certificate and the config certificate. Its root hash and the
       ``shirudo.service`` drop-in kept.
     - :doc:`/operate/deploy/boot-integration`
   * - 10
     - Version ID of the target binary recorded.
     - :doc:`/operate/maintain/upgrade`
   * - 11
     - UKI bootstrap file written with ``runtime.image`` and
       ``runtime.root_hash``.
     - :doc:`/operate/deploy/boot-integration`

Prepare the target
------------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 12
     - Kernel, target package and dracut installed.
     - :doc:`/operate/deploy/production-kernel`,
       :doc:`/operate/deploy/boot-integration`
   * - 13
     - Runtime and config images placed in ``/var/lib/shirudo/images``
       before the first boot with enforcement.
     - :doc:`/operate/deploy/boot-integration`
   * - 14
     - No drop-in or override starts a shirudo binary outside the
       runtime image.
     - :ref:`unit-drop-ins`
   * - 15
     - The config image's ``map-export.env`` and the host's
       ``/etc/shirudo/bpm/environment`` reviewed.
     - :doc:`/operate/plan/hardening`
   * - 16
     - Initrd generated with ``shirudo-gen-initrd --bootstrap-conf`` and
       passed ``shirudo-gen-initrd --check``.
     - :doc:`/operate/deploy/boot-integration`
   * - 17
     - UKI built with ``bpf.keyring_unsealed=1`` and
       ``dm_verity.keyring_unsealed=1`` on its command line, signed for
       Secure Boot with a certificate in the firmware's ``db`` or shim's
       MOK list, and installed as the default entry.
     - :doc:`/operate/deploy/boot-integration`

Boot and enroll
---------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 18
     - First boot completed: ``status`` reports ``ok``, ``status
       --show-full`` shows ``Bound in: initrd``, and ``image status``
       reports ``Activation pending: no``.
     - :doc:`/operate/deploy/initialize`
   * - 19
     - Attestation key name recorded and the target's endorsement key
       checked with a credential challenge.
     - :doc:`/operate/run/attest`
   * - 20
     - Expected PCR 9 and PCR 11 values at binding, the expected register
       and the approved config root recorded for the verifier.
     - :doc:`/operate/run/attest`
   * - 21
     - First packages installed and their delivery through the timers
       observed.
     - :doc:`/operate/run/deliver-packages`

Run
---

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 22
     - Alerts on the ``status`` field of ``status --json``, on tamper
       counters and on a missing keepalive, not on the exit status.
     - :doc:`/operate/run/read-status`, :doc:`/operate/run/telemetry`
   * - 23
     - Attestation scheduled with a fresh nonce and the verifier's
       required flags.
     - :doc:`/operate/run/attest`
   * - 24
     - Backup of ``/var/lib/shirudo`` and of the operator's build inputs.
     - :doc:`/operate/maintain/backup-recovery`
   * - 25
     - Incident procedure for a ``tampered`` target agreed with the
       security team.
     - :doc:`/operate/troubleshoot/incident-tampered`
   * - 26
     - Upgrade procedure for shirudo and the kernel tried on a canary
       target, with the previous UKI kept as a boot entry.
     - :doc:`/operate/maintain/upgrade`

Check a change before it reaches targets
----------------------------------------

These commands check a change on the operator host or on one target
before you roll it out to every target as :ref:`fleet-rollout`
describes. None of them loads or unloads a upatch, activates a config or
publishes to a registry. On a target where enforcement is up, run them
as root with the runtime image's binary (:ref:`runtime-invocation`).

.. list-table::
   :header-rows: 1
   :widths: 18 22 42 18

   * - Change
     - Command
     - What it checks
     - Page
   * - A package built from its Beefile
     - ``shirudo bpm build`` on the operator host
     - It parses the Beefile, checks the version and the signing key, and
       compiles each upatch. It refuses a section of an attach kind
       shirudo does not accept, a uprobe function that the binary the
       builder reads lacks, and a package whose members exceed the size a
       target installs. It writes ``<name>-<version>.bee`` into the
       current directory, over a file of that name. A refusal prints
       ``bpm build: <reason>``, such as ``bpm build: <file> is not a
       valid Beefile``, and exits 1.
     - :doc:`/reference/cli/bpm-build`
   * - New ``.rodata`` inputs of a package
     - ``shirudo bpm config update`` on the operator host
     - It checks that your key signed the base package, runs the
       Beefile's ``update`` command for each input and signs the upatches
       again. It writes ``<name>-<version>.bee`` into the current
       directory. When an ``update`` command fails, as for a value that
       does not fit its variable, it prints ``bpm config update:
       converter failed for .rodata symbol <symbol>`` and exits 1.
     - :doc:`/reference/cli/bpm-config`
   * - A built package
     - ``shirudo bpm info`` on any host
     - ``bpm info`` prints the package's ``README.md``, ``bpm info
       upatches`` its upatch members, and ``bpm info data`` the initial
       ``.rodata`` of one member, decoded through its BTF types. None of
       them checks the package signature. They read an ``oci://``
       reference from the registry into memory.
     - :doc:`/reference/cli/bpm-pull`
   * - A ``.upatch`` file
     - ``shirudo upatch info`` on any host
     - It parses the file and prints its name, type, payload digest,
       signed sections and decoders. It checks no signature and reads no
       kernel state. It exits 1 for a file that is not a valid
       ``.upatch`` or that ``shirudo build --bpf`` wrote.
     - :doc:`/reference/cli/upatch-info`
   * - Operations appended to a upatch tree, or merged into it
     - ``shirudo bpm tree show`` on the operator host
     - It fetches the publication at the reference and verifies each
       layer, the signature, the tree ID, the sequence numbers and each
       operation's digest as ``bpm tree sync`` does, against the
       certificate ``--cert`` names. With ``--walk`` it checks and prints
       every sealed segment too. It writes no file and leaves the
       registry as it was. A refusal prints ``bpm tree show: <error>``,
       ``Key was rejected by service`` for a signature that does not
       verify, and exits 1.
     - :doc:`/reference/cli/bpm-tree-show`
   * - What a target's next tree sync would apply
     - ``shirudo bpm tree sync --dry-run`` on that target
     - It asks the tree service when the subscription names one, fetches
       and checks the publication and each segment it walks back
       through, and matches the selector of each new operation against
       the target. Its report counts the operations whose selector
       matches in ``selected`` and those whose selector does not in
       ``skipped``, and names a leave it would make or finish under
       ``leaving``. It applies no operation and makes no leave. After a
       failed check, the report holds ``"result":"failed"`` and the
       ``phase`` that failed, and the command exits 1.
     - :doc:`/reference/cli/bpm-tree-sync`
   * - A kernel, or a host before its first boot with enforcement
     - ``shirudo init --check-only`` on that host
     - It runs the pre-flight checks of ``init`` against the running
       kernel, the certificates and the TPM. It changes no persistent or
       enforcement state, but reads the TPM and adds each trusted
       certificate to the thread keyring and clears it again. A failed
       check prints ``FAIL`` and its reason, ``Verdict: FAIL`` and
       ``init: pre-flight failed, <n> of <m> checks``, and exits 1.
     - :doc:`/reference/cli/init`
   * - An initrd for a shirudo build or a kernel
     - ``shirudo-gen-initrd --check <file>`` on the target
     - It lists the archive with ``lsinitrd`` and requires the shirudo
       binary, ``etc/shirudo/keys/cert.der``,
       ``etc/shirudo/shirudo.conf``, ``shirudo-initrd.service`` and its
       enablement, ``systemd-pcrphase-initrd.service`` and
       ``etc/initrd-release``. It checks the names of the members, not
       that the bootstrap file names the runtime image's root hash. A
       missing member prints ``shirudo-gen-initrd: missing from <file>:
       <member>`` and ``shirudo-gen-initrd: <file> is not a shirudo
       initrd; regenerate it``, and the script exits 1.
     - :doc:`/reference/cli/gen-tools`
   * - A config image
     - ``shirudo image verify`` on the operator host
     - It checks that the certificate ``--cert`` names signed the root
       hash, and runs ``veritysetup verify`` on the file system and its
       hash tree. It prints the root hash. It does not mount the image or
       read the settings and certificates in it. A refusal prints
       ``image verify: <prefix>.p7s does not sign <prefix>.roothash under
       <cert>`` or ``image verify: the hash tree <prefix>.verity does not
       match <prefix>.img``, and exits 1.
     - :doc:`/reference/cli/image`
   * - The config a target runs, before you change it
     - ``shirudo image status`` on that target
     - It prints the active root hash, the root staged for the next boot,
       and whether the activation is pending and consistent with its
       records. ``image update`` and ``image stage`` refuse while an
       activation is pending, with ``image: activation is pending;
       further changes are blocked``. An inconsistent activation prints
       ``Consistent: no`` and exits 1.
     - :doc:`/reference/cli/image`
   * - The settings of a host without a config image
     - ``shirudo config`` on that host
     - It prints the settings of ``/etc/shirudo/shirudo.conf``, or the
       defaults without the file, and exits 1 when a ``map_export``,
       ``enroll``, ``tls.classical_hosts`` or ``tenant`` setting is
       invalid. On a target with a config image it prints the settings
       of the active image, so it shows those of a new image only after
       the activation.
     - :doc:`/reference/cli/config`
   * - The register value a change leads to
     - ``shirudo attest predict`` on the operator host
     - It computes the register at boot from the certificates the target
       enrolls, the upatches archived at boot and the tree's projection
       root, and the register after each ``--event`` you give. It uses no
       TPM and no target state, and does not compare the value with a
       target. Pass it to ``attest verify --expect-chain``, or to
       ``upatch load --expect-chain``, which refuses a load on a target
       whose register differs. An unreadable file or an invalid event
       exits 2.
     - :doc:`/reference/cli/attest-predict`

A dry run of ``bpm tree sync`` has these effects and limits:

- It holds the BPM lock and the config operation lock for its whole
  run, as a sync does.
- With a tree service in the subscription, it sends the service the
  name of the target's attestation key and the tenant token.
- It drops the lines a stopped sync left in ``upatch-tree/outcomes``
  past the recorded ``last_seq``, and completes the records of an
  operation that a stopped sync measured but left in progress.
- It prints its report on standard output, or writes it with mode
  ``0600`` to the file ``--report`` names.
- It fetches no artifact, so ``selected`` counts the operations whose
  selector matches the target, not the upatches that would load.
- For a move to another tree, it stops at the leave, and its report
  counts no operation of the tree the target would join.
- It runs while a package change is pending, where a sync refuses.
- On a target that follows no tree and has no leave to finish, it exits
  0 and prints no report.

shirudo has no dry run or check mode for these commands and files,
which change targets at once or at the next run of the targets' timers:

- ``shirudo bpm push``. A version pushed to an index reaches every
  target that has the package installed at the next run of
  ``shirudo-bpm-repo-update.timer``.
- ``shirudo bpm tree create``, ``bpm tree append`` and ``bpm tree
  merge``. They check the publication at the reference and the
  operations they add before their first upload, and a refusal leaves
  the registry as it was. A run that passes publishes at once, and the
  targets that follow the tree apply it within a minute, so ``bpm tree
  show`` reads the result when targets may have applied it. ``bpm tree
  merge`` publishes several generations when the operations do not fit
  one segment, and a check that fails in a later generation leaves the
  earlier generations published.
- ``shirudo bpm install``, ``bpm upgrade`` and ``bpm uninstall``. They
  load and unload upatches at once, each load and unload measured. No
  option of ``bpm upgrade`` lists the versions it would install.
- ``shirudo image update`` and ``image stage``. Each fetches and
  verifies the image and checks its ``shirudo.conf``, its file tree and
  its certificates as part of the change. ``update`` activates the image
  at once, and ``stage`` selects it for the next boot. Neither reads the
  repository definitions, the tree subscription or the node labels of
  the image. ``bpm repo update`` and ``bpm tree sync`` read them after
  the activation.
- ``shirudo upatch load`` and ``upatch unload``. ``--expect-chain`` and
  ``--expect-version-id`` refuse a load or an unload, before it starts,
  on a target whose register or binary differs from the value you give.
  Neither option tells whether the load or the unload would succeed.
- A new ``/etc/shirudo/bpm/environment``, which
  ``shirudo-bpm-repo-update.service`` and
  ``shirudo-bpm-tree-sync.service`` read when they next start.

The kernel verifier runs only when a upatch loads on a target.
``shirudo build`` and ``bpm build`` compile the program and generate its
loader without loading it. A program the verifier refuses, a kprobe
symbol or uprobe binary that the target lacks, and a uprobe binary of
another build show only at the load, as ``verifier_rejected``,
``attach_target_missing`` and ``binary_mismatch``
(:doc:`/reference/failure-categories`). No command checks, before a
reboot, that the upatches archived on a target load on a new kernel.
``init`` restores them at boot. When one of them does not load, ``init``
stops the restore, and the target stays ``reboot-pending`` at every boot
of that kernel (:ref:`boot-restore-lockout`).

Where shirudo has no preview, try the change on a few targets first:

- Before a upatch ships, load it on the test VM, which boots as a
  production target does (:doc:`/upatches/test/testing`).
- Push a package to a registry that only canary targets follow before
  the registry the fleet follows (:doc:`/operate/plan/scalability`).
- Append a new build to a canary tree at another ``--reference``
  (:doc:`/upatches/publish/publishing`), or give it a selector on a
  canary label (:doc:`/start/faq`), before the tree or the label most
  targets follow. Run ``bpm tree sync --dry-run`` on a target of each
  group.
- Boot a new kernel on a canary target that carries the same packages as
  the fleet (:doc:`/operate/maintain/upgrade`).

.. _fleet-rollout:

Roll out to a fleet
-------------------

shirudo keeps no list of targets and has no channel that reaches a
target. A new version of an installed package and a tree operation reach
targets through the targets' timers. Every other change takes a step on
each target, which your automation runs as root with the runtime image's
binary, ``/run/shirudo/runtime/usr/bin/shirudo``
(:ref:`runtime-invocation`). :doc:`/concepts/operator-and-target` shows
the hosts and services a deployment has.

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - Change
     - Step on each target
     - Page
   * - A new version of a package, pushed to its index
     - None. ``shirudo-bpm-repo-update.timer`` installs it about a
       minute later on each target that has the package installed.
     - :doc:`/operate/run/deliver-packages`
   * - A package new to a target, or one to remove
     - ``shirudo bpm install`` or ``shirudo bpm uninstall``. Removing a
       package from its index does not uninstall it.
     - :doc:`/operate/run/deliver-packages`
   * - Operations appended to a upatch tree
     - None. ``shirudo-bpm-tree-sync.timer`` applies them within a
       minute on each target that follows the tree.
     - :doc:`/operate/run/deliver-packages`
   * - A move to another tree, which a tree service names
     - None. The tree sync timer asks the service every minute, and
       moves the target when the tree the service names accepts the
       tree the target follows.
     - :doc:`/operate/run/services`
   * - A config image: repositories, the tree subscription, node labels,
       export and enrollment settings, the tenant token, revocations
     - ``shirudo image update <prefix>``, with the four files copied to
       the target or served under an ``https://`` prefix.
     - :ref:`deliver-packages-config-update`
   * - A config image that adds a vouched BPF signer
     - ``shirudo image stage <prefix>``, then a reboot.
     - :doc:`/operate/maintain/keys`
   * - Registry credentials or the registry's CA certificate
     - A new ``/etc/shirudo/bpm/environment``, or a new auth file or
       CA file that it names. It is a host file outside the config
       image.
     - :doc:`/reference/environment`
   * - A shirudo build
     - The runtime image copied, the target package installed, the
       initrd generated and the UKI installed, then a reboot.
     - :doc:`/operate/maintain/upgrade`
   * - A kernel
     - The upatches that do not load on it removed, the kernel package
       installed, the initrd generated and the UKI installed, then a
       reboot.
     - :doc:`/operate/maintain/upgrade`
   * - A config signing key
     - A runtime image with both config certificates and a reboot, the
       config signed by the new key activated, then a runtime image with
       the new certificate alone and a reboot.
     - :doc:`/operate/maintain/keys`

Order the steps so that no target meets an artifact it cannot verify
yet, and none loses a upatch before its replacement exists:

- Enroll a BPF signer, which takes a reboot, before you sign a upatch or
  a tree publication with it. A live ``image update`` refuses a config
  whose signer the ``.bpf`` keyring does not hold yet.
- Replace the upatches a key signed before you activate a config that
  revokes the key. The activation unloads them.
- Publish the tree a tree service is to name with ``--accept-from``
  the tree the targets follow, and load it into the backend with
  ``tree-ingest``, before the service names it.
- Add a new tenant token to the services before the config that
  carries it reaches a target, and remove the old token once every
  target runs that config.
- Build the runtime image and the initrd from the same shirudo build.
- Try a new kernel on a canary target, and remove the upatches that do
  not load on it before the other targets reboot into it.
- Activate a config signed by a new config key only on targets whose
  runtime image lists both certificates, and boot a runtime image with
  the new certificate alone only after every target runs such a config.
- Give your verifiers the new expected values before you verify: the
  config root after an activation, the register after loads, unloads,
  revocations and tree operations, and the PCR 9 and PCR 11 values after
  a new UKI.

Your automation has to handle what a target does during a rollout:

- ``image update`` exits 0 when it succeeds and 1 when it refuses or
  fails, and prints no line that confirms a success. Check the exit
  status of each step.
- Every target command holds the config operation lock for its whole
  run and waits at most 30 seconds for it. A step that runs during a
  long tree sync or package download fails with a message that names the
  lock. Run it again once the timer's command has ended
  (:doc:`/operate/troubleshoot/troubleshooting`).
- An ``image update`` that stops after it saved the pending selection
  leaves the target refusing every command but ``status`` and ``image
  status`` until a reboot, and shirudo never reboots a target
  (:doc:`/operate/maintain/backup-recovery`).
- A config image holds the tenant token, so copy or serve it to the
  targets of its tenant alone.
- The operator host keeps no record of what each target runs. Keep the
  config root, the version ID and the UKI of each target where your
  verifiers read them.
- A target that is off or unreachable during the rollout keeps its
  config, runtime image and kernel until the step runs on it.

Check each target afterwards:

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - After
     - Check
     - Page
   * - Every change
     - ``shirudo status`` reports ``ok``.
     - :doc:`/operate/run/read-status`
   * - A package
     - ``shirudo bpm list`` shows the version.
     - :doc:`/operate/run/deliver-packages`
   * - A tree change
     - In ``shirudo status --json``, ``upatch_tree.tree_id`` names the
       tree and ``upatch_tree.leaving`` is ``null``.
     - :doc:`/operate/run/deliver-packages`
   * - A config image
     - ``shirudo image status`` prints the root hash that ``image
       verify`` printed for the bundle, ``Activation pending: no`` and
       ``Consistent: yes``.
     - :ref:`deliver-packages-config-update`
   * - A key change
     - ``shirudo keys`` shows the trusted set and the ``.bpf`` keyring
       you expect.
     - :doc:`/operate/maintain/keys`
   * - A reboot into a new UKI
     - ``shirudo version --version-id`` prints the ID you recorded, and
       ``shirudo status --show-full`` shows ``Bound in: initrd``.
     - :doc:`/operate/maintain/upgrade`
   * - Every change
     - Evidence for a fresh nonce passes ``shirudo attest verify`` with
       the config root, the register and the PCR values you expect.
     - :doc:`/operate/run/attest`

The keepalive carries ``config_root``, ``version_id``, ``tree_id`` and
``last_seq``, so a backend shows which targets a rollout has reached.
They are what the target reports about itself, which the evidence
confirms or refutes (:doc:`/reference/formats/keepalive`).
