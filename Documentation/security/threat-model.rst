..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Kernel developers, security reviewers

Threat model
============

This page states what shirudo protects, against whom, by which
mechanism, and where each mechanism stops. It describes the code in the
tree. Where the code and this page disagree, the code is right and the
page is a bug.

Purpose and how to read it
--------------------------

The page serves reviewers who judge whether the design holds, and
contributors who change a security-relevant path. Read it before you
change signature verification, an LSM hook, the TPM paths, the seal or
the artifact format. A change that keeps the shape of the code but
breaks a property below ships a false sense of safety to targets that
are hard to patch. :doc:`security-model` gives the short version for
operators.

Every entry has a stable ID that commits, issues and other pages cite:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - IDs
     - Meaning
   * - G1 to G8
     - Security goals: what shirudo sets out to provide.
   * - A1 to A16
     - Assumptions the goals depend on, and whether shirudo checks them.
   * - ADV-A to ADV-G
     - Adversaries.
   * - T1 to T15
     - Threats shirudo addresses, each with a fact box.
   * - R1 to R30
     - Residual risks: known and bounded limits of the mechanisms.
   * - U1 to U20
     - Threats to resolve: gaps in the code that are not closed yet.
   * - D1 to D12
     - Deferred mitigations that are in scope.

An entry that a change closes leaves the page, and its ID is not given
to a new entry, so a citation never points at a different entry. R15,
U2 and D6 are such IDs.

Figure 1 in `Trust boundaries`_ places each threat on the boundary it
crosses. Each threat is explained in prose and then summarized in a
fact box.
The box has these fields:

- Adversary: who mounts the threat
- Enforced at: the BPF LSM programs that refuse it, by their section
  name in :src:`bpf/`, and after them the programs that refuse no
  operation and keep the state the refusals read
- Refusal: what the caller sees
- Counters: the tamper counters the refusal moves, described in
  :doc:`tamper-counters`
- Tests: the target tests under :src:`testing/functional/` that exercise
  the refusal
- Proofs: the CBMC and Lean 4 proofs that support a userspace check of
  the threat, with the properties, bounds and assumptions of each in
  :doc:`/contribute/testing/proof-coverage`; CBMC checks the C code
  within each proof's bounds and Lean 4 a model under its assumptions,
  and neither covers the kernel or its hooks
- Residual: the residual risks and threats to resolve that bound it

A claim on this page is one of three kinds, and the text says which. A
hook in the kernel enforces it, shirudo checks it in userspace, or an
operator detects it by verifying TPM evidence. The three are not
interchangeable. A userspace check runs in a process that root can
start, and detection needs a verifier who asks the right questions.

Security goals
--------------

.. list-table::
   :header-rows: 1
   :widths: 8 64 28

   * - ID
     - Goal
     - Threats
   * - .. _tm-g1:

       G1
     - After ``init`` has attached the gates, every BPF program that a
       userspace process loads through ``bpf()`` is a signed loader the
       kernel verified against the sealed ``.bpf`` keyring, or a
       program such a loader loads.
     - :ref:`T1 <tm-t1>`, :ref:`T4 <tm-t4>`
   * - .. _tm-g2:

       G2
     - The enforcement programs and the loaded upatches stay attached
       until shirudo removes them or the target reboots.
     - :ref:`T2 <tm-t2>`, :ref:`T6 <tm-t6>`
   * - .. _tm-g3:

       G3
     - Only shirudo changes its writable state, its keyrings and its
       authorized processes.
     - :ref:`T3 <tm-t3>`, :ref:`T11 <tm-t11>`
   * - .. _tm-g4:

       G4
     - Every change to the set of loaded upatches is measured in the
       TPM before or as it takes effect.
     - :ref:`T5 <tm-t5>`, :ref:`T12 <tm-t12>`, :ref:`T14 <tm-t14>`
   * - .. _tm-g5:

       G5
     - A verifier tells a target in the expected state from one that is
       not by TPM-signed evidence, not by the target's own report.
     - :ref:`T9 <tm-t9>`
   * - .. _tm-g6:

       G6
     - A refused attempt leaves a trace on the target.
     - :ref:`T10 <tm-t10>`
   * - .. _tm-g7:

       G7
     - The artifacts, packages, trees and configs a target accepts are
       the ones the operator's keys signed.
     - :ref:`T7 <tm-t7>`, :ref:`T8 <tm-t8>`, :ref:`T11 <tm-t11>`
   * - .. _tm-g8:

       G8
     - No process without runtime authority reads or drains the maps
       and pins of shirudo and its upatches.
     - :ref:`T13 <tm-t13>`

The goals hold only together with the assumptions below. None of them
says that a upatch is correct: shirudo establishes provenance, not
correctness.

.. _tm-assumptions:

Assumptions
-----------

Each assumption is a property of the deployment that the threats rely
on. The last column says whether shirudo checks it. Where it does not,
a deployment that breaks the assumption runs without an error and
without the protection.

.. list-table::
   :header-rows: 1
   :widths: 6 40 34 20

   * - ID
     - Assumption
     - Why it matters
     - Checked by shirudo
   * - .. _tm-a1:

       A1
     - The kernel is trusted: the BPF verifier and JIT, the keyring and
       PKCS#7 code, dm-verity and the TPM driver behave as specified.
     - Every hook and every signature check runs in it.
     - No.
   * - .. _tm-a2:

       A2
     - The BPF LSM is active. Another LSM ordered before ``bpf`` can
       refuse an operation first, and the BPF program then does not
       run.
     - All enforcement is BPF LSM programs.
     - Yes, the pre-flight check ``bpf_lsm_active`` reads
       ``/sys/kernel/security/lsm``. The order of the LSMs is not
       checked.
   * - .. _tm-a3:

       A3
     - The kernel has the signed-loader ABI of the bpf-next tree shirudo
       targets, the ``tpm_command`` LSM hook, xattr kfuncs that return
       a ``security.bpf.`` label to an LSM program without the calling
       task's read permission, sleepable LSM programs on
       ``inode_mkdir``, ``inode_link``, ``inode_set_acl``,
       ``inode_remove_acl``, ``inode_file_setattr`` and
       ``inode_copy_up``, a ``dentry->d_parent`` the verifier trusts,
       and the ``mm_read_access`` LSM hook. Upstream has none of these,
       and :src:`kernel/` carries them in the
       target kernel build.
     - :ref:`T1 <tm-t1>` needs the ABI, :ref:`T5 <tm-t5>` the hook,
       :ref:`T3 <tm-t3>` the label read, the sleepable hooks, the
       trusted parent and the read-only mm access hook.
     - Partly. The pre-flight checks ``signed_loader_kernel_abi`` and
       ``kernel_lsm_hooks`` test the ABI and every LSM hook the
       programs attach to, ``tpm_command`` and ``mm_read_access``
       included, before ``init`` loads a BPF object. Without the sleepable
       hooks and the trusted parent the ``seal`` object does not load;
       ``init`` fails either way. Without the
       label read, the seal falls back to its marks where a read fails
       for the caller (:ref:`T3 <tm-t3>`).
   * - .. _tm-a4:

       A4
     - The kernel checks module signatures (``CONFIG_MODULE_SIG``), or
       loads no modules (``CONFIG_MODULES=n``).
     - An unsigned module is kernel code of root's choosing. A kernel
       that does not enforce signatures itself asks lockdown about one,
       and ``bpf2`` refuses it from ``init`` on through
       ``lsm/locked_down``, with the other ways root has to change or
       replace the running kernel that lockdown in integrity mode
       refuses, ``/dev/mem``, MSR writes, port I/O, PCI BAR access,
       debugfs writes and ACPI table overrides, and ``/proc/kcore``,
       which that mode leaves readable (``ModuleSignature`` and the
       other integrity counters, ``t6154``). The
       kernel's lockdown LSM is not needed for them, and where it runs
       it decides first. A kernel without ``CONFIG_MODULE_SIG`` checks
       no module signature and loads any module.
     - Yes. The pre-flight check ``module_signatures`` refuses a
       kernel whose BTF shows modules (``__module_address``) without
       ``mod_verify_sig``, which only ``CONFIG_MODULE_SIG`` builds.
       Which keys the kernel trusts for modules is not checked.
       Lockdown in confidentiality mode withholds
       ``bpf_probe_read_kernel()`` from shirudo's own programs and
       stops ``init`` at the first one it loads; the pre-flight check
       ``kernel_lockdown`` refuses that mode.
   * - .. _tm-a5:

       A5
     - 32-bit compatibility is off: ``CONFIG_COMPAT=n``, and on x86-64
       also ``CONFIG_IA32_EMULATION=n`` and ``CONFIG_X86_X32_ABI=n``.
     - The device-mapper and perf checks hook the native and the compat
       ioctl paths; no other 32-bit entry point is considered.
     - No.
   * - .. _tm-a6:

       A6
     - The target boots with Secure Boot from a signed, measured UKI
       whose initrd carries shirudo, its bootstrap settings and the
       runtime root hash, and systemd measures the ``enter-initrd`` and
       ``leave-initrd`` phases into PCR 11.
     - ``init`` takes the runtime root hash from the initrd's
       ``/etc/shirudo/shirudo.conf``. The binding of the register to
       the initrd rests on the PCR 11 phase values.
     - No. shirudo checks neither Secure Boot nor where the initrd came
       from. ``init`` warns when PCR 11 holds no phase measurement.
   * - .. _tm-a7:

       A7
     - Config signing keys are selected by the authenticated runtime
       bootstrap's repeated ``config.verification_key`` entries.
     - A config chooses repository certificates, vouched signers,
       revocations and export endpoints.
     - Yes. Before mapping a config, the target verifies its root
       signature against that exact certificate set. The kernel's
       dm-verity signature check is required as well. A built-in,
       secondary or platform key alone cannot authorize a config.
   * - .. _tm-a8:

       A8
     - The TPM is reachable only through the kernel driver: no
       ``i2c-dev`` or ``spidev`` driver that root could bind to the
       TPM's bus, and no MMIO access to it (:ref:`A4 <tm-a4>`).
     - ``lsm/tpm_command`` sees only commands written to ``/dev/tpm0``
       and ``/dev/tpmrm0``.
     - No.
   * - .. _tm-a9:

       A9
     - The boot resumes from no hibernation image: the command line has
       no ``resume=``, ``CONFIG_PM_STD_PARTITION`` is empty and the
       initrd names no resume device, or hibernation is off from boot
       (``CONFIG_HIBERNATION=n``, ``nohibernate`` or
       ``lockdown=integrity``).
     - A hibernation image is kernel memory on disk, and a resume runs
       in the initrd before ``init``, from an image root can write to
       swap. ``bpf2`` refuses hibernation once ``init`` runs, and the
       write of a ``HibernateLocation`` EFI variable, through which
       systemd's initrd resumes from a device the running system names
       (``HibernateLocation``). What the authenticated UKI names is
       left.
       The behavior of the register across hibernation is not analyzed
       here.
     - No.
   * - .. _tm-a10:

       A10
     - No process writes to the block device under a mounted file
       system: ``CONFIG_BLK_DEV_WRITE_MOUNTED=n``.
     - The seal guards file operations. A write to the device under
       ``/var/lib/shirudo`` bypasses it.
     - No. See :ref:`R19 <tm-r19>`.
   * - .. _tm-a11:

       A11
     - The kernel command line is authenticated as part of the UKI. It
       carries ``lsm=`` with ``bpf``, ``bpf.keyring_unsealed=1`` and
       ``dm_verity.keyring_unsealed=1``, no ``resume=``
       (:ref:`A9 <tm-a9>`), and no parameter that masks or skips
       ``shirudo-initrd.service``.
     - The command line decides whether the LSM runs, whether the
       keyrings accept shirudo's keys and whether ``init`` runs at all.
     - Partly. ``init`` refuses a ``.bpf`` keyring the kernel sealed
       empty at boot, which is what a boot without
       ``bpf.keyring_unsealed=1`` leaves.
   * - .. _tm-a12:

       A12
     - The operator host is trusted: the signing key, clang/LLVM,
       libbpf, ``veritysetup``, ``mkfs.ext4`` and ``debugfs``.
     - They produce every signature and every image.
     - No.
   * - .. _tm-a13:

       A13
     - The initrd is a dracut initrd with systemd 256 or newer and the
       phase measurement, and no other component restricts ``.bpf`` or
       ``.dm-verity`` before ``init``.
     - ``shirudo-initrd.service`` orders itself after ``tpm2.target``.
       A keyring sealed by someone else leaves no room for shirudo's
       keys.
     - Partly. ``init`` refuses a ``.bpf`` keyring that another task
       restricted or filled (``t6129``).
   * - .. _tm-a14:

       A14
     - The runtime image holds no executable that exposes a generic
       primitive: a shell or interpreter, ``bpftool``, TPM tools,
       ``keyctl``, mount or device-mapper tools, a file editor.
     - Authority follows the exec, not the program. Exec of an executable
       the bootstrap bound from the image's ``usr/bin``, the entry
       ``usr/bin/shirudo`` and the image's own tools, hands root shirudo's
       authority. The image's loader and libraries grant none.
     - No.
   * - .. _tm-a15:

       A15
     - The TPM is a correct TPM 2.0 with ECC P-384, SHA-384
       and AES-256 support and an endorsement hierarchy without an
       authorization value.
     - The register, the NV writer, the session key and the attestation
       key live in it.
     - Partly. ``init`` requires P-384 session key creation, salted
       session setup and P-384 NV writer creation.
   * - .. _tm-a16:

       A16
     - The cryptographic algorithms are not broken. ML-DSA-87 signatures
       cannot be forged without the key, and SHA-256 and SHA-512 resist
       preimage and collision attacks, with or without a quantum
       computer. For TPM evidence the same is assumed of ECDSA P-384,
       RSA, HMAC and AES.
     - Every artifact is authorized by one ML-DSA-87 signature. SHA-256
       ties a loader to its payload, the register to its events and an
       image to its dm-verity root. Neither algorithm has a fallback
       (:ref:`R25 <tm-r25>`).
     - No.

Assets
------

.. list-table::
   :header-rows: 1
   :widths: 24 30 46

   * - Asset
     - Where it lives
     - What protects it
   * - Signing private key
     - The operator host, ``signing_key.pem`` beside ``cert.der``
     - Operator custody (:ref:`A12 <tm-a12>`). The signing code refuses
       a key file whose mode is not ``0600``. It never reaches a target.
   * - Enrolled BPF certificates
     - ``.bpf`` keyring
     - Sealed by ``init`` with a reject-all restriction;
       ``lsm/key_permission`` (:ref:`T3 <tm-t3>`).
   * - Config certificate
     - ``.dm-verity`` keyring, from the runtime image
     - Sealed by ``init``; ``lsm/key_permission`` (:ref:`T3 <tm-t3>`).
       The kernel also trusts the keyrings :ref:`A7 <tm-a7>` names.
   * - Runtime image and its root hash
     - A dm-verity mapping mounted at ``/run/shirudo/runtime``; the root
       hash in the initrd's bootstrap settings and in the identity map
     - dm-verity, ``lsm.s/bdev_setintegrity`` and the mount hooks
       (:ref:`T11 <tm-t11>`); the boot chain (:ref:`A6 <tm-a6>`).
   * - Config images
     - Cache under ``/var/lib/shirudo/images``; the active one mounted
       at ``/run/shirudo/config``
     - The kernel's root-hash signature check, dm-verity, the seal on
       the cache (:ref:`T11 <tm-t11>`).
   * - Enforcement links and upatch links
     - Pins in the private bpffs at ``/run/shirudo/bpffs``
     - The bpffs inode and mount guards, the descriptor checks
       (:ref:`T2 <tm-t2>`).
   * - Identity map
     - ``shirudo_bpffs_sb``, pinned as ``identity``
     - Frozen by ``init`` and created with ``BPF_F_RDONLY_PROG``, so
       neither userspace nor a BPF program can write it; opened only by
       tasks with runtime authority (:ref:`T13 <tm-t13>`). It holds the
       keyring serials, the runtime root, the EK name, the NV writer
       seed and public key, and the NV index.
   * - Task marks
     - ``shirudo_tasks`` task storage, pinned as ``task_authority``
     - Frozen against ``bpf()`` writes; only the seal's programs set a
       mark (:ref:`T3 <tm-t3>`).
   * - Task policy bits
     - Task storage per policy slot in ``shirudo_task_slots``, pinned as
       ``task_policy_<slot>``
     - Frozen against userspace writes; exec hooks OR protected inode
       values and commit only after a successful exec. A load binds its
       signer's slot alone, so no signer's program writes another's
       task bits.
   * - Socket policy bits
     - Socket storage per policy slot in ``shirudo_sock_slots``, pinned
       as ``socket_policy_<slot>``
     - Frozen against userspace writes; socket creation snapshots task
       bits and accepted sockets inherit the listener's value.
   * - Policy slot numbers
     - A one-element array per policy slot, pinned as
       ``policy_slot_<slot>``
     - Written by ``init``, frozen and created with
       ``BPF_F_RDONLY_PROG``, so neither userspace nor a BPF program can
       change the slot a policy-label upatch reads its file labels in.
   * - Device records and expected roots
     - ``shirudo_devices`` (frozen) and ``shirudo_roots`` (not frozen,
       written by authorized tasks for their own config mapping)
     - The descriptor checks (:ref:`T13 <tm-t13>`);
       ``lsm.s/bdev_setintegrity`` (:ref:`T11 <tm-t11>`).
   * - Tamper counters
     - ``shirudo_tamper``, pinned as ``tamper``
     - Frozen; only the hooks add to it (:ref:`T10 <tm-t10>`).
   * - Integrity counters
     - ``shirudo_integrity``, pinned as ``integrity``
     - Frozen; only the hooks add to it (:ref:`T6 <tm-t6>`,
       :ref:`T10 <tm-t10>`).
   * - Payload binding of a pin and the files it probes
     - The ``security.bpf.shirudo.payload``,
       ``security.bpf.shirudo.probed`` and
       ``security.bpf.shirudo.uprobe`` xattrs on each upatch pin
       directory
     - ``lsm/inode_setxattr`` and ``lsm/inode_removexattr`` in the
       private bpffs (:ref:`T4 <tm-t4>`).
   * - Records of a confidential upatch
     - Its maps on the target; envelopes in files, the journal and the
       collector
     - The descriptor checks and the mark
       ``security.bpf.shirudo.confidential`` on the pin directory; HPKE to
       the key in the signed config image (:ref:`T13 <tm-t13>`).
   * - Tree binding of a upatch
     - The ``security.bpf.shirudo.tree`` xattr on the archive of each
       upatch a tree sync loaded
     - The seal (:ref:`T3 <tm-t3>`, :ref:`T4 <tm-t4>`).
   * - Measurement register
     - TPM NV index ``0x01818E00``, cleared at TPM reset
     - Its write policy and ``lsm/tpm_command`` (:ref:`T5 <tm-t5>`).
   * - Records index
     - TPM NV index ``0x01818E05``, cleared at TPM reset; the number of
       its last interval in ``/var/lib/shirudo/records/state``
     - ``lsm/tpm_command`` alone: the index has no write policy
       (:ref:`T13 <tm-t13>`); the seal for the file, not across reboots
       (:ref:`R19 <tm-r19>`).
   * - NV writer
     - An ECDSA P-384 owner-hierarchy primary, recreated from the seed in
       the identity map
     - The private key never leaves the TPM; the seed is not secret
       (:ref:`T5 <tm-t5>`).
   * - Attestation key
     - An ECDSA P-384 endorsement-hierarchy primary; its name pinned
       by the operator after enrollment
     - The TPM; the verifier's pin of its name (:ref:`T9 <tm-t9>`).
   * - Eventlog
     - ``/var/lib/shirudo/eventlog``; the initrd's record at
       ``/run/shirudo/eventlog.pending`` until adoption
     - The seal (:ref:`T3 <tm-t3>`) and replay against the register
       (:ref:`T5 <tm-t5>`).
   * - Writable state
     - ``/var/lib/shirudo``: archived upatches, keys, package and tree
       state, the config selection journal
     - The seal (:ref:`T3 <tm-t3>`). Across reboots only signatures and
       the register (:ref:`R19 <tm-r19>`).
   * - TPM owner password
     - ``tpm.owner_auth`` in the runtime image's ``shirudo.conf``
     - Nothing on the target: root reads it (:ref:`R20 <tm-r20>`).
   * - Registry and collector credentials
     - The environment of the bpm and export units, Docker and registry
       auth files, the config image's ``map-export.env``
     - File permissions only; root reads them (:ref:`U3 <tm-u3>`).
   * - Host environment of the units
     - ``/etc/shirudo/bpm/environment`` and drop-ins of the shirudo
       units
     - Nothing: root writes them, and the processes that read them hold
       runtime authority (:ref:`U3 <tm-u3>`).
   * - Repository certificates
     - The signed config image
     - The config signature (:ref:`T11 <tm-t11>`).
   * - Status, reports and telemetry
     - The target's output and the collector
     - Nothing for reports and map snapshots. A keepalive's body is quoted
       by the TPM's attestation key, which shows it unchanged on the way
       but not that the key is a TPM's. All of them are the target's own
       account (:ref:`R17 <tm-r17>`).

.. _tm-trust-boundaries:

Trust boundaries
----------------

Figure 1 shows the parties, where trust ends, and the boundary each
threat crosses. Root's attacks cross into the sealed state or into the
target's TCB, the delivery path crosses from the network into the
target, and a target that misreports its state crosses the evidence
boundary.

.. figure:: /images/security-trust-boundaries.svg
   :alt: The operator host and the verifier on the left, the untrusted
         network with the registry and the collector in the middle, and
         the target on the right with its TCB of runtime tasks, kernel
         and TPM below the untrusted root processes and the sealed
         state. The evidence box splits the TPM-signed quote and NV
         certification from the target's own account. Threat IDs sit on
         the boundaries: T3, T12 and T15 on the sealed state; T1, T2,
         T3, T4, T5, T6, T10, T11, T13 and T14 on the TCB; T7 and T8 at
         the pull from the registry; T9 on the evidence boundary.

   Figure 1. Trust boundaries, the evidence boundary and the threats
   that cross each.

The target's trusted computing base (TCB) is the kernel with its
configuration and command line (:ref:`A1 <tm-a1>`, :ref:`A4 <tm-a4>`,
:ref:`A11 <tm-a11>`) and the kernel project patches (:ref:`A3 <tm-a3>`);
the firmware, boot loader and UKI (:ref:`A6 <tm-a6>`); the TPM
(:ref:`A15 <tm-a15>`); the initrd and every unit it runs before
``shirudo-initrd.service`` completes; and the runtime image. The runtime
image holds the shirudo binary with its two embedded BPF objects,
``bpf2`` and ``seal``, the libraries it links (OpenSSL, libcurl,
tpm2-tss, libbpf, libelf, zlib, zstd, LuaJIT, the C library), every
other executable on the image (:ref:`A14 <tm-a14>`), the certificates
and the bootstrap settings. The memory of every task with runtime
authority is in the TCB too, the Lua decoders it runs included.

Every other process on the target, root with every capability among
them, is outside the TCB and constrained by it. Root is not trusted
because it is root. A task gains authority only by a successful exec of
an executable the bootstrap bound from the runtime image's ``usr/bin``.
A task with authority keeps it across exec of another file on the same
image (:ref:`T3 <tm-t3>`). Direct exec of the image's ELF loader grants
none.

The operator TCB is the operator host, the signing key, clang/LLVM,
libbpf, ``veritysetup``, ``mkfs.ext4`` and ``debugfs``
(:ref:`A12 <tm-a12>`). The verifier is a separate party: it trusts the
TPM's signatures and the values it pinned, and no value the target
reports about itself.

Outside both are the OCI registries, the network, the collectors, their
TLS certificates, and whatever remote access an administrator uses. A
registry can withhold and replay signed content. It cannot forge a
upatch, because the kernel verifies every loader (:ref:`T1 <tm-t1>`).
What a registry can do to indexes, tree publications and the transport
is described in :ref:`T7 <tm-t7>` and :ref:`U3 <tm-u3>`.

The evidence boundary runs through the attestation document. The TPM
authenticates the PCR quote and the certifications of the measurement
register and optional config NvPCR. The verifier's nonce starts the
exchange and each subsequent step commits to the preceding TPM
signatures.
Everything else in the document is the target's own account: the
eventlog records, the config history, the fields of the init record
(``bound_in``, ``ts``, ``boot_id``, the certificate list and the set),
and the logs. A record proves something only through what folds into
the certified register value, into the certified index name or into a
quoted PCR. A check that depends on which records are present, such as
one init record per TPM reset, holds only for a document the target did
not trim. A check on a field no digest covers, such as
``--require-initrd`` on ``bound_in``, holds only for an honest target.

.. _tm-adversaries:

Adversaries
-----------

.. _tm-adv-a:

ADV-A, unprivileged local code
   Constrained by the kernel. shirudo adds nothing it needs, but every
   caller reaches ``lsm/bpf`` before the kernel checks capabilities, so
   unprivileged code can move the ``bpf()`` tamper counters
   (:ref:`T10 <tm-t10>`). Where an installation left a file or a
   directory of shirudo's to another user, the commands refuse the file
   (:ref:`T3 <tm-t3>`).

.. _tm-adv-b:

ADV-B, root on the target without the signing key
   The main adversary: a compromised administrator account, a container
   escape, a persistence implant. It issues any system call, writes any
   file the kernel lets root write, ptraces whatever the kernel allows, loads
   signed modules and runs any binary, the runtime image's included.
   shirudo must keep it from loading BPF, from detaching or replacing
   shirudo's BPF, from changing shirudo's state unnoticed, and from
   making a tampered target look healthy to a verifier.

.. _tm-adv-c:

ADV-C, root with mount-namespace and device control
   A refinement of :ref:`ADV-B <tm-adv-b>` that uses private mount
   namespaces, bind mounts over shirudo's paths, overlays, substitute
   device nodes and ``/proc`` substitution to show a shirudo command a
   different world. :ref:`T3 <tm-t3>`, :ref:`T11 <tm-t11>` and
   :ref:`T14 <tm-t14>` address parts of it. :ref:`R22 <tm-r22>` and
   :ref:`U9 <tm-u9>` are the parts that remain.

.. _tm-adv-d:

ADV-D, network and registry
   Toward the target: observes, drops, delays and replays traffic, and
   serves any content a registry holds, old signed content included
   (:ref:`T7 <tm-t7>`, :ref:`R8 <tm-r8>`). Toward the operator: it
   serves what ``bpm tree append`` and ``bpm config update`` build on,
   which the operator pins by ``--tree-id`` and ``--base-digest``.

.. _tm-adv-e:

ADV-E, malicious collector
   Receives keepalives and map snapshots. It can refuse or delay them
   and put a short error message into the target's log. It cannot
   change enforcement or state. A map snapshot it receives is
   unauthenticated; a keepalive it changes no longer matches its quote,
   but it can replay an old one to a backend that does not order them
   by the quote's clock (:ref:`R17 <tm-r17>`).

.. _tm-adv-f:

ADV-F, holder of a compromised or revoked signing key
   Its blast radius: every target whose ``.bpf`` keyring holds the key
   loads any loader it signed, until a config that revokes the key is
   activated there (:ref:`R13 <tm-r13>`). It unloads any upatch whose
   payload digest it knows (:ref:`R1 <tm-r1>`). Its loaders run
   ``bpf()`` calls from kernel context, which both gates admit but for
   opening a map by id (T13), so it can attach programs that write
   shirudo's maps: the maps are frozen against ``bpf()`` writes, not
   against programs. A upatch does what its author wrote, disabling
   enforcement included, but for the label kfuncs, which
   ``lsm/bpf_prog_load`` refuses in every program it loads (T3). Keys it
   vouched for stay admitted where a config lists them (:ref:`U13
   <tm-u13>`). The tree publication a sync starts from, at the tag,
   requires a non-revoked member of the active config's BPF signer set;
   the segments it names by digest are taken on that signature,
   whichever key signed them. A ``.scope`` file beside a vouched key in
   the config image narrows what shirudo's own commands take from it: the
   upatch names of its loads and unload directives, upatches with policy
   labels only with the policy slot it names, and vouches and the tree
   publication at the tag only when the scope grants them. The kernel
   does not know scopes, so a root that holds a scoped key's private
   half loads any loader the key signed with ``BPF_PROG_LOAD`` itself. A
   key that signs configs (:ref:`A7 <tm-a7>`) chooses repositories,
   vouched signers, their scopes and revocations.

.. _tm-adv-g:

ADV-G, physical access and TPM hardware
   Out of scope: bus interposers, TPM fault injection, cold boot, and
   offline changes to the disk beyond what :ref:`R19 <tm-r19>` states.

Threats addressed
-----------------

.. _tm-t1:

T1 Loading unsigned BPF
~~~~~~~~~~~~~~~~~~~~~~~

Root's most direct move is to load a BPF program it wrote: a kprobe,
an LSM program that allows what shirudo refuses, a program that writes
kernel data. The kernel would allow it, since root holds ``CAP_BPF`` and
``CAP_SYS_ADMIN``. Capabilities cannot tell root from shirudo, so the
gate rests on what root does not hold: the operator's signing key.

``lsm/bpf`` runs at the entry of every ``bpf()`` call, before the kernel
acts on the attributes or checks capabilities. For ``BPF_PROG_LOAD`` from
userspace it admits only a ``BPF_PROG_TYPE_SYSCALL`` program that
carries a signature (``LoadNotLoader`` and ``LoadUnsigned`` otherwise).
The kernel then verifies that signature in
``bpf_prog_verify_signature()``, over the loader's instructions and its
frozen metadata map, against the keyring that ``attr.keyring_id``
names. Booted with ``bpf.keyring_unsealed=1``, the kernel refuses a
caller-supplied user keyring with ``EPERM``.

``lsm/bpf_prog_load`` runs after that verification. It admits a
userspace load only when the kernel recorded a verified signature
against a keyring of the BPF kind, which is the ``.bpf`` keyring
``init`` enrolled and sealed (``LoadUnverified`` and ``LoadKeyringKind``
otherwise). A signature that verifies against the built-in, secondary
or platform keyring fails here. The hook also compares the keyring
serial with the one ``init`` froze (``LoadKeyring``), but the kernel
records serial 0 for the ``.bpf`` keyring and the hook skips the
comparison for 0, so on the target kernel the kind check is what pins
the keyring.

Root cannot assemble a validly signed loader outside shirudo either. A
loader needs its metadata map, and ``BPF_MAP_CREATE`` needs runtime
authority (``MapCreate``), as do filling and freezing the map
(``MapWrite``) and the routes to an existing one (:ref:`T13 <tm-t13>`).
The programs a verified loader loads run in kernel context, and both
hooks admit calls whose ``kernel`` argument is set, but for
``BPF_MAP_GET_FD_BY_ID`` (T13).

A modified loader, one signed by a foreign key, or one whose certificate
the keyring does not hold fails in the kernel's signature check, before
``lsm/bpf_prog_load``, with the kernel's own error such as ``ENOKEY`` or
``EKEYREJECTED``. Those refusals move no counter.

One unsigned program passes both hooks: a cgroup device filter, which
container runtimes and systemd build at run time and no operator signs.
``lsm/bpf_prog_load`` reads its instructions, the kernel's copy, before
the verifier runs, and admits it only in the forms those filters use:
loads of the context through ``r1``, ALU, forward jumps and the exit,
with no call, no 64-bit immediate, no stack and no read of ``r1`` where it
may still be the context pointer, and no BTF, CO-RE records,
``fd_array``, program flags or token (``LoadNotLoader`` otherwise). The
program type alone would bring the base helpers, ``bpf_probe_read_kernel()``
among them, and the common kfuncs, ``bpf_rdonly_cast()`` among them,
which read kernel memory; without a call or an immediate it reaches no
helper, kfunc, map or symbol, and its verdict depends on the device and
the access alone. ``lsm/bpf`` lets ``BPF_PROG_ATTACH`` and
``BPF_PROG_DETACH`` through for ``BPF_CGROUP_DEVICE`` only, for which the
kernel takes a program of that type alone, and shirudo signs none, so
no signed program moves. Such a filter only narrows what a cgroup may
open (:ref:`R31 <tm-r31>`).

The gates cover ``bpf()`` from userspace. In-kernel BPF users, classic
BPF and programs loaded before ``init`` are outside them
(:ref:`R18 <tm-r18>`, :ref:`R7 <tm-r7>`), and any loader the key ever
signed passes (:ref:`R16 <tm-r16>`).

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/bpf``, ``lsm/bpf_prog_load``
:Refusal: ``EACCES`` from ``bpf()``; the kernel's signature errors, such
   as ``ENOKEY``, ``EKEYREJECTED``, or ``EPERM`` for a caller-supplied
   keyring
:Counters: ``LoadNotLoader``, ``LoadUnsigned``, ``LoadUnverified``,
   ``LoadKeyringKind``, ``LoadKeyring``, ``MapCreate``, ``MapWrite``
:Tests: ``t3131``, ``t6102``, ``t6103``, ``t6104``, ``t6107``, ``t6108``,
   ``t6138``, ``t6162``
:Residual: :ref:`R7 <tm-r7>`, :ref:`R16 <tm-r16>`, :ref:`R18 <tm-r18>`,
   :ref:`R31 <tm-r31>`

.. _tm-t2:

T2 Detaching or replacing enforcement
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A BPF program stays attached while something references its link: a
pin in a bpffs or an open descriptor. shirudo's commands exit after each
operation, so the pins in the private bpffs at ``/run/shirudo/bpffs`` are
the only lasting references to the enforcement links and the upatch
links. After a refused load, root's next move is to drop those
references, or to take another reference that outlives them.

``lsm/bpf`` refuses to every userspace caller, shirudo included, the
commands that detach or replace a link or a program:
``BPF_LINK_DETACH``, ``BPF_LINK_UPDATE``, ``BPF_PROG_ATTACH`` and
``BPF_PROG_DETACH`` of any attach type but ``BPF_CGROUP_DEVICE`` (T1),
``BPF_BTF_LOAD``, the map deletions, and every
command it does not classify, including commands a newer kernel adds
(``BpfCommand``). It leaves ``BPF_LINK_CREATE``,
``BPF_RAW_TRACEPOINT_OPEN`` and ``BPF_OBJ_PIN`` to tasks with runtime
authority (``ProgAttach``, ``ObjPin``). Root therefore cannot attach a
vetted program at a site of its choosing, or pin an object into the
private bpffs.

A link descriptor keeps the link attached after shirudo removes the pin
for an unload, a revocation or the undo of a refused load, and no LSM
hook sees a link descriptor being handed out. ``lsm/bpf`` therefore
refuses ``BPF_OBJ_GET``, ``BPF_MAP_GET_FD_BY_ID`` and
``BPF_LINK_GET_FD_BY_ID`` to tasks without runtime authority, and
``lsm/file_open`` in the ``bpf2`` object refuses them the opening of any
non-directory inode in the private bpffs (``ObjGet``). Directories stay
listable. ``BPF_PROG_GET_FD_BY_ID`` and ``BPF_BTF_GET_FD_BY_ID`` stay
open for other program types. ``lsm/bpf_prog`` refuses an XDP,
``sched_cls`` or ``sched_act`` descriptor to a task without runtime
authority (``ObjGet``), including acquisition by ID, because netlink
accepts it outside the ``bpf()`` attach guard: rtnetlink an XDP program,
``cls_bpf`` and ``act_bpf`` a tc one, which would run a signed tc
program on a device or hook its signer never selected. Other
shipped types attach nowhere without the commands above or the ioctl
below (:ref:`R18 <tm-r18>`).

The one attach that does not pass through ``bpf()`` is
``PERF_EVENT_IOC_SET_BPF``, which binds a program reached by id to a
perf event of the caller's. ``lsm/file_ioctl`` and
``lsm/file_ioctl_compat`` keep that ioctl number to tasks with runtime
authority (``PerfAttach``).

In the private bpffs, unlink, rename, mkdir, symlink, hard link, rmdir
and xattr changes need runtime authority (``PinUnlink``, ``PinRename``,
``PinEntry``, ``PinXattr``). The
VFS removes a rename's victim without asking ``inode_unlink``, so the
rename hook checks both directories. A symbolic link in place of a pin
directory would send the next load's pins into a bpffs of root's, and a
hard link to a pin would keep a link alive past its unlink.

After bootstrap, even a trusted task needs a deletion grant for one
upatch's directory. The native and compat ioctl hooks take the directory
from an open file description on the recorded private bpffs. The grant
is task-local. The caller holds the directory open, keeping its inode
number unique on that superblock, until it explicitly releases the grant.
Fork starts without a grant and successful exec clears it. Removing
the directory consumes it. No grant names a core pin or the upatches
root. Renaming a pin after bootstrap is refused. This protects against
unintended cleanup by trusted code. Signed unload verification, the
payload comparison and measurement still take place in userspace.

The pins live as long as the bpffs superblock, which goes with its last
mount. ``lsm/sb_umount``, ``lsm/move_mount``, ``lsm/sb_mount`` and
``lsm/sb_remount`` refuse every caller, shirudo included, an unmount, a
move, a mount over or a remount of the private bpffs (``BpffsUmount``,
``BpffsMount``). They go by the superblock, as the guards on the pins
do, and not by the path. A legacy ``mount(2)`` with ``MS_BIND`` names
its source in a string that ``lsm/sb_mount`` cannot resolve, so root can
bind the bpffs at a second path. That is a second name for the same pins
and no other way to them: through it a pin is no more unlinked, renamed
or opened, and the second mount is no more unmounted, remounted or
mounted over than the first (``t6159``, :ref:`R3 <tm-r3>`). Figure 2
shows the two ways an operation on a mount far from the bpffs takes it
along.

Bootstrap in the initrd records the unique mount IDs of its root and the
target root. In the protected namespace, only host PID 1 can pivot from
the first to the second. It may change propagation on the bpffs ancestry
while it is on the initrd root. Any caller may make a mount shared at any
time. The kernel refuses to move a mount whose parent is shared, so shared
is the state these guards keep: systemd asks for it after the switch and
``ip netns add`` asks for it on ``/run/netns``. That refusal does not
hold on its own, since ``mount_setattr(2)`` changes propagation without
a hook on the pinned kernel (:ref:`R3 <tm-r3>`), and a legacy
``MS_MOVE`` reaches ``lsm/sb_mount`` with its target alone. The hook
therefore refuses every legacy move onto a mount of the protected
namespace (``BpffsMount``), whatever it moves, to every caller but host
PID 1 on the initrd root. A move there goes through ``move_mount(2)``,
where ``lsm/move_mount`` sees both paths and refuses, with the same
exception, a move of the bpffs or of a mount above it, which would take
the bpffs along. A program that knows only the legacy call no longer
moves a mount in that namespace. Before allowing the old root to detach,
the unmount guard checks that the new root has a copy of the same bpffs
subtree outside the reach of the unmount and transfers its protection to
that copy.

.. figure:: /images/security-bpffs-mounts.svg
   :alt: Three mount namespaces. In init's, the root, /run, the
         /run/shirudo tmpfs and the recorded bpffs nest in that order;
         unmounting the bpffs is refused with BpffsUmount, and
         unmounting /run, whose subtree holds it, with BpffsUmountAbove.
         In a peer namespace whose root is a peer of init's, unmounting
         its copy of /run propagates to init's /run and is refused by
         lsm/sb_umount with BpffsUmountAbove. In a namespace without
         /run mounted, /run is the bare directory, the same dentry init's
         /run is mounted on, and an rmdir of it would detach the mounts
         on it everywhere; lsm/inode_rmdir refuses it with
         BpffsUmountAbove.

   Figure 2. How an unmount or a removal away from the private bpffs
   reaches it.

The kernel asks ``sb_umount`` only about the mount it was given, but an
unmount takes that mount's subtree with it, and propagation repeats it
on the copies at the same mountpoint on the peers and slaves of its
parent. The hook therefore walks what the unmount would take: the
subtree, and for each mount in it those copies, from the bpffs mount
``init`` recorded, and refuses an unmount that reaches it
(``BpffsUmountAbove``). The walk runs without the namespace lock,
within fixed bounds of 1024 mounts, 32 levels and 4 masters, and
refuses a tree it cannot finish.

Removing a dentry detaches what is mounted on it in every namespace, and
renaming it moves those mounts, both without ``sb_umount``: from a
namespace where ``/run`` is not mounted, an ``rmdir`` of the directory
init's ``/run`` covers would take the bpffs along. ``lsm/inode_rmdir``,
``lsm/inode_unlink`` and ``lsm/inode_rename`` refuse a task without
authority the removal or rename of the mount point of the recorded
bpffs mount or of any mount above it (``BpffsUmountAbove``, ``t6155``).

The tmpfs at ``/run/shirudo`` gets the same treatment without counters:
no caller unmounts, moves or remounts it, and only authorized tasks
mount onto it.

Root also controls part of the site a load attaches at, since root
runs ``shirudo upatch load``. A ``cgroup_skb`` program attaches at the
root of the caller's cgroup namespace, a ``netfilter`` program in the
caller's network namespace, a kprobe through the PMU that sysfs names,
and a kprobe multi program at the function of a module root loaded, where
ftrace cannot trace the kernel's of the same name. The load compares the
link the kernel reports with the signed attach metadata before it pins
the link, and refuses ``attach_scope_mismatch``. For kprobe multi it tells
the kernel's functions from a module's by the kernel's symbol table and the
link's ``fdinfo``, which it reads from a procfs mount that only it has. For
fentry, fexit and fmod_ret the metadata names the module of a function that
is not the kernel's, and the link's BTF object says whose it is.
XDP and tcx discovery requires the initial network namespace, classifies
devices from kernel interfaces and expands the signed device-class mask
there. It selects one endpoint per veth pair and checks device class,
peer scope and the returned link's ifindex, and for tcx its direction,
around attachment.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/bpf``, ``lsm/bpf_prog``, ``lsm/file_open``, ``lsm/file_ioctl``,
   ``lsm/file_ioctl_compat``, ``lsm/inode_unlink``,
   ``lsm/inode_rename``, ``lsm/inode_mkdir``, ``lsm/inode_symlink``,
   ``lsm/inode_link``, ``lsm/inode_rmdir``, ``lsm/inode_setxattr``,
   ``lsm/inode_removexattr``, ``lsm/sb_umount``, ``lsm/move_mount``,
   ``lsm/sb_mount``, ``lsm/sb_remount``, ``lsm/sb_pivotroot``
:Refusal: ``EACCES`` from ``bpf()``, from opening a pin and from the
   perf ioctl; ``EPERM`` from the inode and mount guards;
   ``attach_scope_mismatch`` from ``shirudo upatch load``
:Counters: ``BpfCommand``, ``ProgAttach``, ``ObjPin``, ``ObjGet``,
   ``PerfAttach``, ``PinUnlink``, ``PinRename``, ``PinEntry``,
   ``PinXattr``, ``BpffsUmount``, ``BpffsUmountAbove``, ``BpffsMount``
:Tests: ``t6105``, ``t6106``, ``t6107``, ``t6108``, ``t6109``,
   ``t6116``, ``t6119``, ``t6120``, ``t6121``, ``t6138``, ``t6155``,
   ``t6158``, ``t3111``, ``t3126``, ``t3132``
:Residual: :ref:`R1 <tm-r1>`, :ref:`R2 <tm-r2>`, :ref:`R3 <tm-r3>`,
   :ref:`U17 <tm-u17>`

.. _tm-t3:

T3 Tampering with shirudo's files and process
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

shirudo keeps its archive of loaded upatches, the eventlog, the keys,
the package and tree state, the config selection journal and the image
cache under ``/var/lib/shirudo``. Root owns that file system, and
neither permissions nor ownership stop root. A changed archive would be
restored at the next boot, a truncated eventlog would make the register
unexplainable, and a planted file would be taken for shirudo's own.

The seal (:src:`bpf/seal.c`) marks shirudo's inodes with the extended
attribute ``security.bpf.shirudo`` and checks every operation on a
marked inode against the caller's authority. ``init``
labels the existing tree on the run that brings enforcement up, before
the seal attaches. On every later run a state root without the label is
refused, since it is a tree bound over the path rather than the one
``init`` sealed (``t6123``). For a labeled inode, a write open, an
unlink or the removal of an empty directory, either end of a rename, a
setattr (truncate, chmod, chown, utimes), a change of its inode flags
with ``chattr``, an xattr change and a change of its POSIX ACL need
runtime authority (``SealWrite``, ``SealUnlink``, ``SealRename``,
``SealSetattr``, ``SealXattr``); every one of those hooks reads the
label. Only an authorized task sets or removes the exact seal label or
changes the policy label on any inode (``SealLabel``). XFS also changes
attributes by file handle, ``XFS_IOC_ATTRMULTI_BY_HANDLE``, through no
xattr hook, so ``lsm/file_ioctl`` refuses that ioctl on XFS to tasks
without authority (``XattrHandle``, ``t6153``).

A rename of a directory above the state root, ``/var/lib`` say, would
move the sealed tree aside for the next boot's bootstrap run of
``init`` to label whatever root then puts at the path. That run marks
the directories above the state root on its file system with
``security.bpf.shirudo.ancestor``, and the seal refuses a task without
authority a rename of a marked directory or over it (``SealRename``)
and the setting or removal of the mark (``SealLabel``) (``t6150``).
What the next boot mounts at the path stays root's choice
(:ref:`R19 <tm-r19>`).

The label is a public constant, the same on every build. It marks a
target and never grants authority: a file system root mounts can carry
it, and a binary that carries it gets no authority from it. What a label
read decides is the table of :ref:`seal-label-verdict`: no label, or no
security extended attributes, lets an operation through, a permission
error does so only where neither the inode nor the directory the
operation changes carries a mark, and every other result requires
authority (``t6111``). With the carried xattr patch (:ref:`A3 <tm-a3>`)
the permission errors do not occur; upstream, root brings them about
with an idmapped bind mount or an ACL and a file system uid that cannot
read. The seal marks every inode it labels at creation, every file
shirudo opens, every file anyone opens for writing, every directory
anyone opens and the directory of every new entry, from the label the
entry hook reads; the marks are a cache that only
``lsm/inode_init_security``, which has no dentry to read from, decides
by. The labels themselves are refused to such a caller whatever the read
said: root takes a file system uid that cannot read the inode with
``setfsuid()`` and keeps the ``CAP_SYS_ADMIN`` that a ``security.*``
xattr change needs, so the read fails where the removal would pass
(``t6111``).

Executables may carry ``security.bpf.shirudo.policy``, an array of
target-native ``__u64`` bitsets, one per policy slot. During exec, the
seal ORs each slot's value from the original file and each interpreter
into that slot's task storage. A upatch binds its signer's slot alone,
and the seal's record of which slots a task holds is bound to no
upatch: a signer's program can clear or set its own task and socket
bits, never another signer's. It can read them, through
``bpf_probe_read_kernel``. Only
``ENODATA`` or ``EOPNOTSUPP`` means no policy; malformed or unreadable
values refuse exec.
The candidate starts with the task's committed bits, so successful exec
accumulates policy bits and an unlabeled exec preserves the existing
value. Failed exec preserves the previous value, and children inherit
the committed value. The xattr remains on the inode, and through the
xattr calls only a task with runtime authority may set, update or
remove it (``SealLabel``). ``bpf_set_dentry_xattr()``,
``bpf_remove_dentry_xattr()`` and ``bpf_inode_init_xattr()`` write
``security.bpf.*`` xattrs past those hooks, so a upatch that called them
could set or clear another signer's slot of a file's label or the
seal's own label. Only the seal calls them, and it loads before the
admission gates attach. ``lsm/bpf_prog_load`` then reads the
instructions of every program before the verifier does, a signed
loader's own loads included, and refuses one that calls any of them
(``LoadLabelKfunc``, ``t3128``). A loader cannot route around it: the
hook sees what the kernel is about to load, not what the signed data
says the loader will load.

A signed upatch with an ``SHPL`` path-to-policy section opts into the
task and socket policy maps of its signer's policy slot, which the
config image's scope of that key names (:ref:`signer-scope`). A scoped
key without a slot cannot load one. The builder requires compatible map
declarations, and the target supplies the pinned task and socket
storage of that slot and the read-only map of its number to the
generated loader. A program reads its slot of a file's label from that
number with ``policy.h``'s reader, so it never takes another signer's
bits for its own. After the load, shirudo ORs each entry's bit
into that slot of the policy xattr of its path. A path whose last component is a pattern
labels the regular files of its directory that match, and no symbolic
link among them: root, who owns the directory, could otherwise point a
matching name at a file the signed pattern does not name. It reads the
artifact once and takes the
entries from the copy it handed to the kernel, not from the file again,
so a task that writes the artifact during the load cannot have shirudo
set a label the signature does not cover. The upatch's signed BPF
programs can inspect task and socket policy values at any supported LSM
hook. Authors are expected to read these values; the verifier does not
prevent signed programs from changing them, in their own slot. Two keys
the config image gives one slot share it and can clear each other's
bits. upatches without ``SHPL`` receive no binding to these maps.

A labeled directory takes new entries, by create, mkdir, symlink,
mknod, hard link or rename, only from authorized tasks (``SealEntry``):
each entry hook reads the directory's label from the new entry's parent
dentry, which the carried patches 0022 and 0023 (:ref:`A3 <tm-a3>`) make
possible by letting a sleepable program attach to ``inode_mkdir`` and
``inode_link`` and by trusting ``dentry->d_parent``, and refreshes the
directory's mark on the way, from which ``lsm/inode_init_security``
gives the new inode its label inside the transaction that creates it.
A task without authority that evicts the inode cache therefore still
cannot add an entry to a labeled directory (``t6118``, ``t6144``).
A labeled inode is hard-linked nowhere by a task without authority, so
its label cannot be kept alive beside the state it left. An overlay
copy-up of a labeled inode is refused to every caller, shirudo included
(``SealCopyUp``), so a write through an overlay root mounts over sealed
state fails instead of landing in root's upper directory.

shirudo opens sealed state without following symbolic links and takes
no entry without the label for its own: ``init`` ignores such an entry
rather than labeling, following or restoring it. A path that root
names for shirudo to write, a report, an export, evidence or a
download, must be a regular file without the label that is not reached
through a symbolic link and not created under a labeled directory. When
root makes the write fail, shirudo removes the file through the
directory it opened it in, and only while the name still holds the
inode it wrote, never by resolving the path again, where a directory
root swapped for a link would lead it to sealed state (``t6007``).
``genkey`` refuses to run where shirudo enforces, so that no target holds
a private key and root cannot have shirudo write a key pair into sealed
state (``t6114``). The
contents of a config image are read from the descriptor of its verified
root with ``openat2(2)`` and ``RESOLVE_BENEATH``, or one component at a
time without following links, never through a ``/proc/<pid>/fd`` path
that root could mount over. shirudo opens that descriptor once and
checks it where it opened it, for the image's device and the root inode
of its file system. Root could swap a path between its check and its
open, and a directory of the image bound in place of its mount has the
image's device but leads every relative path elsewhere (``t6149``).

The ``.bpf`` and ``.dm-verity`` keyrings are sealed with
``KEYCTL_RESTRICT_KEYRING`` and no restriction type, so the kernel
rejects every further link. ``init`` refuses a keyring that holds
anything besides the trusted certificates, a nested keyring or a key it
cannot describe included, and one that another task restricted.
``lsm/key_permission`` refuses write, setattr, unlink and search
through an unpossessed reference, on both keyrings, the config key and
the enrolled keys, to tasks without authority (``KeyringWrite``). That
covers clear, unlink, revoke, invalidate, a permission change and a
timeout. Viewing, reading and linking a key elsewhere stay open, and
the kernel's own signature search uses a possessed reference.

Authority is a mark in task storage. A task becomes authorized only by
a successful exec of a file that sits directly on the runtime image
``init`` recorded, not through an overlay, while the task is neither
traced nor under a seccomp filter and shares its root and working
directory with no other process; the initrd's ``init`` process receives
a bootstrap mark through a pidfd before the gates attach. Figure 1 in
:ref:`seal-task-marks` shows how a task gets, keeps and loses the mark.

A task that dumps core loses its authority (``SealCoreDump``). The
kernel's dump code runs as the task and unlinks and creates the file
``kernel.core_pattern`` names, root's choice. An exec can fail after
its mark was committed, when root gives it a stack too small for its
arguments, and the task then dumps core before shirudo has run. If the
task kept its authority, the dump could remove a pin or a sealed file
at that path (``t6145``).

A task whose memory a uprobe reaches loses its authority as well
(``SealUprobe``, ``t6146``). Root sets uprobes on the runtime binary
through perf, where no hook sees them (``lsm/locked_down`` refuses the
tracefs route outright, :ref:`T13 <tm-t13>`), and a probe's reference
counter has the kernel add to a value in the task's writable data at
every exec: a variable shirudo reads before ``main()`` runs, a
descriptor it takes for closed among them, changed under it. What a
probe reads, a command's arguments and memory, is what root learns by
running the command (:ref:`R2 <tm-r2>`).

An authorized process is protected against being taken over:

- ``lsm/ptrace_access_check`` refuses every ptrace mode against a marked
  task. It counts an attach-mode access, which covers attach,
  ``/proc/<pid>/mem``, ``pidfd_getfd(2)`` and ``process_vm_readv(2)``
  (``SealPtrace``), and refuses a read-mode one, which covers
  ``/proc/<pid>/exe``, ``environ``, ``maps`` and the ``fd`` links,
  without a counter. ``lsm/mm_read_access`` refuses the read-only
  access ``mm_access()`` would otherwise grant ``CAP_PERFMON`` past that
  refusal (carried patch 0024, :ref:`A3 <tm-a3>`).
- ``lsm/perf_event_alloc`` refuses a perf event bound to a marked task
  (``SealPerf``), and one that samples user registers or the user stack
  whatever its target (:ref:`T13 <tm-t13>`). Other events on all tasks
  of a CPU, and those opened on a task before the exec that marks it,
  are not refused (:ref:`D9 <tm-d9>`).
- ``lsm/task_kill`` counts a signal to a marked task from a task
  without authority (``SealSignal``) and lets it through: root can stop
  a command (:ref:`R2 <tm-r2>`, :ref:`U17 <tm-u17>`), and the count
  shows that it did. A command resets its file size and CPU time limits
  and disarms its interval timers when it starts, because exec keeps them
  and the kernel would signal it by them, and ``lsm/task_setrlimit``
  refuses another task a change of its limits (``SealRlimit``,
  ``t6156``).
- The exec of a runtime file by a traced task is refused
  (``ExecTraced``), and so is one by a task that shares its root and
  working directory with another process (``ExecShared``), which could
  ``chroot`` or ``chdir`` the command while it runs, and one under a
  seccomp filter, without a counter.
- ``lsm/bprm_check_security`` in the ``bpf2`` object runs every
  runtime executable in secure-exec mode, so the C library ignores the
  loader variables, and shirudo itself is static.
- ``lsm/task_prctl`` refuses ``PR_SET_MM_EXE_FILE`` and
  ``PR_SET_MM_MAP`` to tasks without authority (``ExeIdentity``). The
  mark does not depend on the executable link in any case.
- ``lsm/mmap_file`` and ``lsm/file_mprotect`` refuse an authorized task,
  other than the bootstrap task, an executable mapping that is writable
  or not backed by the runtime image.
- At start, shirudo makes itself non-dumpable, sets no-new-privileges,
  disables core dumps, loads no OpenSSL configuration file, resolves
  host names without NSS modules and locks its memory, and refuses to
  run when the lock fails.

The kernel's permissions keep every other user out of these files, and
out of the settings, package sources and certificates under
``/etc/shirudo``. An installation can still get them wrong: a directory
handed to a group, a certificate copied in under another owner, a link
left by a user. A command therefore takes a file under ``/etc/shirudo``
or ``/var/lib/shirudo`` that steers what it trusts only when it is a
regular file of root's or of the user running the command that nobody
else can write, reached through directories and symbolic links that are
theirs too; a file that holds the TPM owner's authorization must not be
readable by anyone else either. The command follows the path one name
at a time through descriptors, so that what it checks is what led to
the file it opened and not what the name leads to a moment later, and
it opens and checks again a file renamed over in between. Anything else
is refused with ``EPERM``, or ``ESTALE`` for a name that keeps
changing. The check holds another user, not root, who passes it and is
held by the seal and the config image instead. It applies to a path as
the command was given it. The caller has to vouch for a path that the
environment or an option points elsewhere (:ref:`U3 <tm-u3>`).

.. note::

   Every ptrace mode against a shirudo task is refused, but only an
   attach-mode access is counted. A read-mode probe, such as journald
   reading ``/proc/<pid>/exe`` for a log line or ``ps`` reading
   ``/proc/<pid>/stat``, or a read of ``environ``, ``maps`` or the
   ``fd`` links, is refused silently: the caller gets ``EACCES`` and may
   log it, but ``SealPtrace`` and the keepalive do not move. Honest
   system services make read-mode checks against every process that
   logs, so counting them would make a healthy node read as tampered.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>` and :ref:`ADV-C <tm-adv-c>`;
   :ref:`ADV-A <tm-adv-a>` where a file's permissions went wrong
:Enforced at: ``lsm.s/file_open``, ``lsm.s/inode_unlink``,
   ``lsm.s/inode_rmdir``, ``lsm.s/inode_rename``, ``lsm/file_ioctl``,
   ``lsm/file_ioctl_compat``,
   ``lsm.s/inode_setattr``, ``lsm.s/inode_setxattr``,
   ``lsm.s/inode_removexattr``, ``lsm.s/inode_set_acl``,
   ``lsm.s/inode_remove_acl``, ``lsm.s/inode_file_setattr``,
   ``lsm.s/inode_create``, ``lsm.s/inode_mkdir``,
   ``lsm.s/inode_symlink``, ``lsm.s/inode_mknod``, ``lsm.s/inode_link``,
   ``lsm/inode_init_security``, ``lsm.s/inode_copy_up``,
   ``lsm/key_permission``,
   ``lsm.s/bprm_check_security``, ``lsm.s/bprm_committed_creds``,
   ``lsm/task_alloc``, ``lsm/bprm_check_security``,
   ``lsm/ptrace_access_check``, ``lsm/mm_read_access``,
   ``lsm/perf_event_alloc``, ``lsm/task_setrlimit``,
   ``lsm/task_prctl``, ``lsm/mmap_file``, ``lsm/file_mprotect``; in
   support, ``lsm.s/bprm_creds_for_exec`` and ``lsm/socket_post_create``
   carry the policy bits, ``lsm.s/inode_post_setxattr`` and
   ``lsm.s/inode_post_removexattr`` refresh an inode's mark, and
   ``lsm/task_kill`` counts a signal it lets through
:Refusal: ``EACCES`` from the seal and the task hooks; ``EPERM`` from a
   copy-up, a traced exec in the ``bpf2`` hook, ``PR_SET_MM`` and
   ``prlimit``;
   ``tampered`` or a foreign-entry warning from shirudo; ``EPERM`` or
   ``ESTALE`` for a file another user could change
:Counters: ``SealWrite``, ``SealUnlink``, ``SealRename``,
   ``SealSetattr``, ``SealXattr``, ``SealLabel``, ``SealEntry``,
   ``SealCopyUp``, ``KeyringWrite``, ``SealPtrace``, ``SealPerf``,
   ``SealSignal``, ``SealCoreDump``, ``SealUprobe``, ``SealRlimit``,
   ``ExecTraced``, ``ExecShared``, ``XattrHandle``,
   ``ExeIdentity``, ``LoadLabelKfunc``
:Tests: ``t3128``, ``t6001``, ``t6006``, ``t6007``, ``t6110``,
   ``t6111``, ``t6112``, ``t6113``, ``t6114``, ``t6115``, ``t6118``,
   ``t6123``, ``t6124``, ``t6127``, ``t6129``, ``t6131``, ``t6133``, ``t6134``,
   ``t6135``, ``t6136``, ``t6137``, ``t6144``, ``t6145``, ``t6146``,
   ``t6149``, ``t6150``, ``t6152``, ``t6153``, ``t6156``, ``t7114``
:Residual: :ref:`R2 <tm-r2>`, :ref:`R19 <tm-r19>`, :ref:`R22 <tm-r22>`

.. _tm-t4:

T4 Substituting artifacts
~~~~~~~~~~~~~~~~~~~~~~~~~

If the name a upatch loads under, the sites it attaches at, or the
upatch an unload directive removes sat outside the signature, root
could aim a signed program elsewhere or turn one directive against
another upatch.

The signature covers the loader's instructions and the data in its
frozen metadata map, and the kernel refuses a modified loader. The
metadata map is exclusive to its loader through ``excl_prog_hash``, the
SHA-256 of the loader's instructions. The name, the attach metadata, and
for an unload directive the target name and the expected payload digest
ride in signed sections of that data. A load takes its attach sites
from nowhere else, and refuses an artifact whose attach metadata the
signature does not cover or whose header program and map counts, which
place each program's descriptor in the loader context, differ from the
signed ones (``parser_rejected``).

The signature covers the instructions and the data as one run of bytes,
and the container header that says where the instructions end is not
signed. Root could move that end: the kernel checks the same signature
over the same bytes, and the pin, the register and the evidence would
record the same payload digest for another loader over other data. The
signed bytes decide the end themselves: their last 16 are the trailer of
the signed sections, the section directory must end where that trailer
begins, and its offset and count then give the length of the data. A
header that divides the signed bytes elsewhere leaves an artifact
without signed sections, which a load refuses for its missing signed
name (``parser_rejected``) before the kernel sees a loader. Past
shirudo, root without runtime authority can neither create nor fill a
metadata map, and the signed bytes as instructions alone end in data no
instruction reaches, which the verifier refuses.

An unload directive is itself a signed loader and goes through the
same ``BPF_PROG_LOAD``. Before it removes anything, shirudo compares the
payload digest recorded on the upatch's pin directory, in the xattr
``security.bpf.shirudo.payload`` that only authorized tasks can change
(``PinXattr``), with the directive's signed expected payload. It refuses
``payload_mismatch`` when they differ or when the xattr cannot be read.
With no pins, it removes the name's archive only when the archive's
bytes are the expected payload. A directive therefore removes the
upatch its signer made it for and no other.

A directive names no tree, and the delete one tree publishes is the
same file as the delete of another tree that loaded the same payload.
A tree sync that loads a upatch, or finds the payload it adds already
loaded, records the tree's ID on the upatch's archive in the xattr
``security.bpf.shirudo.tree``, which the seal keeps from root
(``SealXattr``). An unload of a upatch whose archive records a tree goes
on only when the node's tree sync applies a delete and the tree ID it
holds is the recorded one; ``shirudo upatch unload`` by hand, a ``bpm``
package removal and the delete of another tree are refused
``tree_bound``. A tree add of a payload another tree loaded is refused
``already_loaded``, and a load by hand or a ``bpm`` install over the
archive of a upatch a tree loaded is refused ``tree_bound``: it would
write the archive anew without the record. A leave of a tree takes
its list from the archives and unloads only a upatch whose archive
records that tree, and keeps one loaded by hand or by another tree with
the same name and payload; the tree's artifact cache, which a mount
can empty, names nothing there (``t7132``).

The pins live in ``/run`` and the archive with its record on the state
disk, from which boot restore loads the upatch again. A restore that
does not find a uprobe target of a tree's upatch as built (R21) leaves
the upatch out of that boot but does not remove its archive: it renames
it to ``<name>.upatch.held``, a rename that keeps the inode and the
record. Every ``bpm tree sync`` of that tree loads it again as the
tree's add, a measured load that checks the uprobe targets as any load
does, so the upatch never attaches to another build. The seal keeps
root from removing or renaming the held archive, a load by hand from
replacing it, and only the tree's delete removes it. No path names a
file for this: a load, an unload, boot restore and the sync reach the
archive, the held archive, the record on either and the tree's
``state.json`` through directories they open below the state root init
recorded, each on its parent's mount (R22). A mount over the archive
directory or a file in it fails such a lookup with ``EXDEV`` instead of
leading to another labeled inode, and a file counts as gone only when
the sealed directory holds no entry of its name. A delete counts as
applied only once the archive and the held archive are gone: one it
cannot reach or remove, under a mount or otherwise, refuses the delete
and the next sync applies it again, which is root withholding a delete
(R8). The tree's ``state.json`` records each upatch its applied adds
hold, with the payload, in the same write that moves the cursor, and a
sync loads a held archive again only for an add the state holds with
that payload. The write that applies a delete drops its add, so once a
delete is applied nothing loads its upatch again. Boot restore marks a
held archive as not restored at every boot, and status reports it
under ``BinariesCovered`` until the tree's sync loads it.

A restore holds the archive of a tree's upatch for one more reason: the
upatch is signed to only observe, and the boot does not wait for it
(:ref:`R32 <tm-r32>`). Nothing root can write decides that. The mark is
in the signed data, and before ``init`` leaves the upatch out it has the
kernel verify the signature with the enrolled keys, as a load does, so
an edited archive or one of a revoked key is not deferred. The tree
record and the add in ``state.json`` have to agree as well, both sealed,
and without a configuration that names a tree ``init`` restores every
upatch. An archive that has only the name of a held one is not taken for a
deferred one: the ``init`` event does not list it, and status marks it as
it does any other that was not restored (``t7137``).

Across reboots the record and the tree's state are only as good as the
state disk, which root can swap or write offline (R19).

The Lua decoders that map export runs with runtime authority ride in a
signed section too. Export reads them from the archived artifact only
when its bytes hash to the payload digest on the pin directory, so a
decoder runs only beside the maps of the payload it was signed with. No
test makes the two differ, which takes runtime authority.

A config upatch's binding to its base, the base's name, its outer map
and the key of the slot, is in the signed ``UCFG`` section too.
shirudo puts the config's map into that slot only, and only when the
config's signature and the archive of the loaded base each have one
signer and the two name the same key identifier (``base_mismatch``).
The kernel finds the key it verifies a signature with by that
identifier, so a config whose identifier root changed fails
``BPF_PROG_LOAD``, and a config another enrolled key signed cannot fill
a base's slot. A signature with several signers is refused: the kernel
accepts one that a single signer verifies and skips a signer whose
digest it lacks, so the other signers name no key it used. Root cannot
fill or empty a slot itself: ``BPF_MAP_UPDATE_ELEM`` needs runtime
authority (``MapWrite``, T13), and ``BPF_MAP_DELETE_ELEM`` is refused to
every userspace caller (``BpfCommand``), so shirudo empties a slot with
an update too, of an empty map it creates. The
binding recorded on the config's pin directory,
``security.bpf.shirudo.config``, which an unload reads to empty the slot
and to refuse the base's unload (``base_in_use``), is guarded as the
payload is (``PinXattr``).

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/bpf_prog_load``, ``lsm/inode_setxattr``,
   ``lsm/inode_removexattr``; the seal's inode hooks for the tree
   binding
:Refusal: the kernel's signature error for a modified loader;
   ``payload_mismatch``, ``tree_bound``, ``parser_rejected`` and
   ``base_mismatch`` from ``shirudo upatch``
:Counters: ``PinXattr`` for a forged payload or config binding,
   ``SealXattr`` for a forged tree binding; none for a modified loader,
   which the kernel refuses first
:Tests: ``t2002``, ``t3104``, ``t3125``, ``t6117``, ``t6138``, ``t7131``,
   ``t7132``, ``t7134``
:Proofs: ``upatch-header``, ``upatch-signed-sections``,
   ``upatch-signed-name``, ``upatch-name``, ``upatch-prog-specs``,
   ``upatch-prog-uprobes``, ``upatch-uprobe-targets``,
   ``upatch-usdt-specs``, ``upatch-prog-kprobes``, ``upatch-decoders``,
   ``upatch-policy-labels``
:Residual: :ref:`R1 <tm-r1>`, :ref:`R16 <tm-r16>`, :ref:`R19 <tm-r19>`,
   :ref:`R21 <tm-r21>`, :ref:`R32 <tm-r32>`

.. _tm-t5:

T5 Silent state change
~~~~~~~~~~~~~~~~~~~~~~

A target that loads or unloads upatches without a record cannot be told
apart from a healthy one. Every ``init``, load, unload, revocation and
tree operation therefore extends the measurement register with a
domain-separated SHA-256 event and appends the event to
``/var/lib/shirudo/eventlog``. A TPM 2.0 is mandatory and there is no
unmeasured mode. :doc:`/internals/measurement-register` describes the
register in detail.

The register is a TPM NV extend index, ``0x01818E00``, that the TPM
clears at every reset. Its write policy is a ``PolicyOR`` of two
branches. The written branch needs the index to be written. The init
branch needs it unwritten and PCRs 9 and 11 at the values the policy
was computed from. Both continue with a ``PolicySigned`` by the NV
writer over the session nonce and the hash of the exact
``TPM2_NV_Extend`` command, and with ``PolicyCommandCode`` for
``TPM2_NV_Extend``. ``init`` performs the first write from the initrd,
before ``leave-initrd`` moves PCR 11, and extends PCR 9 with the index
name right after it. An index recreated at run time under the same
policy cannot be written, because PCR 11 has moved. One recreated under
a policy over the runtime PCR values has another name, which a verifier
that pins the binding values rejects (:ref:`U9 <tm-u9>`).

The NV writer is an ECDSA P-384 primary key in the owner hierarchy. Its
private key never leaves the TPM, but the seed it is recreated from is
not secret, so root can recreate the writer and have the TPM sign. The
writer carries ``noDA``, so a dictionary-attack lockout, which any
process with the TPM device can bring about with keys of its own, does
not refuse its signature. Nor does it refuse ``attest``: the attestation
key carries ``noDA`` too, and credential activation authorizes the
endorsement key with its policy. A signature alone does not change the
register: the TPM must receive the ``TPM2_NV_Extend``.
``lsm/tpm_command``, the hook of :ref:`A3 <tm-a3>`, sees every command
written to ``/dev/tpm0`` or ``/dev/tpmrm0`` before the driver queues it,
and refuses an ``NV_Extend`` of shirudo's frozen index from a task
without authority, through inherited and nonblocking descriptors too
(``TpmExtend``). The same hook classifies every other command
(:doc:`/internals/measurement-register`, TPM command authority). Only
shirudo may mutate its register, extend or reset the config PCR, change
the hierarchies or send an unknown command. systemd's NvPCRs accept
extensions only, so no root process can delete and recreate one that its
PCR 9 anchor names. Every refusal counts as ``TpmWrite``. Other NV
indices, other PCRs and TPM signing stay open to everyone.

The records index of :ref:`T13 <tm-t13>` is refused to root by the same
hook, with every command that would extend, define, undefine, write or
lock it.

The order of the steps decides what a crash or a stopped process
leaves, and Figure 3 in :ref:`register-lock` draws it for a load, an
unload and a purge. A load whose archive copy or extension fails is
undone, pins and archive. An unload or a purge is measured before it
detaches, so an interruption leaves a register that claims more than
happened, never a detach it does not know. The unloads of a target that
leaves its upatch tree are purges of that kind, and the ``tree_leave``
event follows the last of them; a leave that stops is finished by the
next sync from the record it wrote first. A load that root stops
between its pins and its extend, with ``SIGKILL`` say (counted as
``SealSignal``), leaves pins the register does not cover and the upatch
attached: ``shirudo status`` reports them (``UpatchesMeasured``, verdict
``tampered``), and the next upatch command, ``bpm``'s included, undoes
them before it acts and refuses when it cannot read the records or undo
them. The same pass removes the pins an unload stopped after its append
leaves, and an archive without a record of its load; ``init`` restores
only an archive whose load the eventlog records without a later unload
(``t6144``).

The undo takes only the records the register vouches for: it starts at
the init record that names the live index, the TPM's endorsement key and
its reset count,
derives every record's digest from its fields and folds them to the
value the TPM reports, and refuses ``tampered`` when they do not fold. A
boot ID that root binds over ``/proc``, or a pending record in a
``/run`` of root's making, which no reader takes since it carries no
seal label, therefore leaves the measured upatch's link and archive in
place (``t6147``). One lock, the root of the private bpffs, orders every
extend and append and covers the undo, in every mount namespace, so the
register and the log advance in one order and the undo never takes a
load in flight for a stopped one (``t6128``). A failure or a stop
between an extend and its append leaves the register ahead of the log;
shirudo reports the desync, ``shirudo status`` reports a register its
replay cannot explain, and every later load and unload refuses until the
next reboot.

``init`` binds one register per TPM reset. On a re-run with this boot's
record it reuses the register and adds no event; when the register it
recorded is gone or replaced it refuses ``tampered``. Which record
counts as this boot's depends on what the caller sees
(:ref:`U9 <tm-u9>`). A load or an unload refuses ``eventlog_full``
before it touches the TPM when the log would exceed
``eventlog.max_bytes``, and ``init`` checks the limit before it binds;
each refuses as well when the settings that hold the limit cannot be
read. The ``tree_op``, ``tree_leave`` and ``key_revoke`` events do not
check it (:ref:`U6 <tm-u6>`). ``upatch load`` and ``upatch unload``
given ``--expect-chain`` compare it with the register before acting. The
comparison is not atomic with the extend and does not serialize
concurrent commands, and package and tree operations run without it.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/tpm_command``
:Refusal: ``EACCES`` from ``write(2)`` on the TPM device; ``tampered``,
   ``tpm_error`` and ``eventlog_full`` from shirudo
:Counters: ``TpmExtend``, ``TpmWrite``
:Tests: ``t0057``, ``t4002``, ``t4003``, ``t4102``, ``t4103``, ``t6115``,
   ``t6122``, ``t6128``, ``t6143``, ``t6144``, ``t6147``
:Proofs: ``Shirudo.Chain``, ``Shirudo.Events``, ``Shirudo.Measured``,
   ``Shirudo.UpatchLoad``, ``chain-events``, ``measured-fold-model``,
   ``eventlog-records``, ``tpm-digest``
:Residual: :ref:`R4 <tm-r4>`, :ref:`R12 <tm-r12>`, :ref:`R20 <tm-r20>`,
   :ref:`U6 <tm-u6>`, :ref:`U9 <tm-u9>`

.. _tm-t6:

T6 Boot window
~~~~~~~~~~~~~~

Enforcement is BPF and does not survive a reboot. Until ``init`` has
attached the gates, nothing refuses anything.
``shirudo-initrd.service`` runs ``init`` in the initrd, after the root
file system is mounted at ``/sysroot`` and the ``enter-initrd`` phase is
measured, and before the switch to the root file system. There ``init``
binds ``/sysroot/var/lib/shirudo`` writable, enrolls the config
certificate in ``.dm-verity`` and seals it, enrolls the runtime
certificate and the vouched config signers in ``.bpf`` and seals it,
labels the state, attaches the guards, mounts the runtime image, restores the
archived upatches and binds the register with exactly one init event.
The pins and the identity map live under ``/run``, which systemd
carries across the switch. :doc:`/internals/boot-flow` follows the
sequence step by step.

Once its run has completed, ``init`` marks ``/run/shirudo/initrd-complete``,
and ``shirudo-handover.service`` runs ``init`` again from the runtime
image with the boot's services, after ``sysinit.target``: it checks what
the initrd left and adopts the initrd's eventlog record. That run
attaches, enrolls, seals, labels and extends nothing, and a check it
fails stops no unit, so the boot's services, the first login among
them, run before its result as they run after a failed one. Its checks
are userspace checks of state the hooks above already guard; ``shirudo
status`` makes them again whenever it is asked, every measuring command
checks the register before it extends it, and a verifier checks the
register and the PCRs by the TPM's signature (T9), none of which reads
the handover's result. Until the record is adopted, readers take it from
``/run/shirudo/eventlog.pending`` beside the eventlog, and the first
append adopts it.

Without the mark, ``shirudo.service`` runs ``init`` before
``sysinit.target``. A run the initrd stopped before its config selection
was pending is finished there, its upatches restored and the register
bound, before the boot's services start; past that point the selection
stays pending until a reboot (T12). The mark is sealed state under
``/run/shirudo``, which only a task with runtime authority creates or
removes, and ``init`` does not read it: it decides only when the root
file system runs ``init``. Root that keeps either unit from running, by
masking it or by mounting over ``/run``, keeps the root file system's
``init`` from running at all, as it could before the mark (R6, U11).

A kexec would open that window again without closing this boot. It
hands the machine to a kernel and an initrd of root's choosing with the
TPM as it is: PCRs 9 and 11 at this boot's values and the register with
this boot's history, so this boot's evidence would vouch for whatever
runs next. ``lsm/kernel_load_data`` and ``lsm/kernel_read_file`` refuse
every kexec image and initramfs to every task, shirudo included, by
either system call (``Kexec``).

The kernel that runs this boot has other ways in: ``/dev/mem``, MSRs,
port I/O, PCI resources, debugfs writes and ACPI table overrides change
it, an unsigned module joins it, and ``/proc/kcore`` and the kernel
debugger read it. ``lsm/locked_down`` refuses what lockdown in integrity
mode refuses, an unsigned module the kernel asks about included
(:ref:`A4 <tm-a4>`), and both reads with it, to every task, whatever the
command line says, and counts each refusal on the integrity counter of
its reason. A kernel that does not ask about an unsigned module, one
without ``CONFIG_MODULE_SIG``, fails the pre-flight check
``module_signatures``.
Hibernation is refused too, but a resume runs in the initrd before
``init``: ``lsm/file_open`` refuses the write of a ``HibernateLocation``
EFI variable, which would have the next boot's initrd resume from a
device root chose (``HibernateLocation``), and :ref:`A9 <tm-a9>` keeps
the UKI from naming one. :doc:`integrity-counters` lists the counters.
The same hook refuses three reasons integrity mode leaves open,
``LOCKDOWN_KPROBES``, ``LOCKDOWN_PERF`` and ``LOCKDOWN_TRACEFS``, to
close the read of kernel memory and registers that tracing gives root
over a confidential upatch's maps, and lets a task with runtime
authority through so shirudo's own probes still attach
(:ref:`T13 <tm-t13>`); each counts on ``Other``.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/kernel_load_data``, ``lsm/kernel_read_file``,
   ``lsm/locked_down``, ``lsm/file_open``
:Refusal: ``EPERM`` from ``kexec_load(2)`` and ``kexec_file_load(2)``,
   from each lockdown check and from the open of a
   ``HibernateLocation`` EFI variable for writing
:Counters: ``Kexec``; the integrity counters ``ModuleSignature``,
   ``DevMem``, ``EfiTest``, ``KexecSignature``, ``PciAccess``,
   ``IoPort``, ``Msr``, ``AcpiTables``, ``DeviceTree``, ``PcmciaCis``,
   ``Tiocsserial``, ``ModuleParameters``, ``Mmiotrace``, ``Debugfs``,
   ``XmonWrite``, ``BpfWriteUser``, ``DbgWriteKernel``,
   ``RtasErrorInjection``, ``XenUserActions``, ``Kcore``,
   ``HibernateLocation`` and ``Other``
:Tests: ``t4003``, ``t4101``, ``t6126``, ``t6154``, ``t6157``, ``t6163``
:Residual: :ref:`R6 <tm-r6>`, :ref:`R7 <tm-r7>`, :ref:`R12 <tm-r12>`,
   :ref:`U11 <tm-u11>`, :ref:`U16 <tm-u16>`

.. _tm-t7:

T7 Delivery path
~~~~~~~~~~~~~~~~

Targets pull packages and trees from OCI registries that shirudo does
not trust. ``shirudo bpm repo update`` fetches a repository's index and
its detached CMS signature and verifies them against the repository
certificate in the signed config image. A package installed from a
repository must match the digests in that index, and the loader in it
is a signed upatch the kernel verifies at load (:ref:`T1 <tm-t1>`).

Which tree a target follows comes from its signed config image, or from
a tree service the image names. The service's answer is a tree ID, a
repository and a reference, and is not signed. The target fetches and
verifies that tree as it does one the config names, holds the
publication to the tree ID, and leaves a tree it already follows only
for one whose signed publication accepts it, so the service chooses
among what the operator signed and no more (:ref:`R28 <tm-r28>`,
:ref:`R29 <tm-r29>`).

A publication can name the one node it is for, by the TPM name of that
node's attestation key. The signature at the tag covers the name, and a
sync compares it with the name its own TPM gives before it records or
applies anything, so neither a registry nor a tree service can hand a
node the tree of another. With ``node_bound = yes`` in
``upatch-tree.conf`` a publication that names no node is refused too
(:ref:`R1 <tm-r1>`).

``shirudo bpm tree sync`` fetches a signed tree publication at a tag and
verifies it against the active config's non-revoked BPF signer set, the
only signature of the tree it checks. Every member must also be present
in the sealed ``.bpf`` keyring. A publication carries a digest for each
operation, is the one the target recorded or has a higher generation,
and names its parent, which the target
compares when the generation is exactly one higher. That check never
applies between two heads, the publications the tag names, which hold
no operations and are two generations apart, because each append writes
the open segment between them. The target records
a publication when it accepts it, before it applies the first new
operation, so one it stopped in the middle of is not followed by an
older one. It refuses a publication whose operations up to its last
applied one are not the ones it processed, by the history root its
``outcomes`` record holds, and a segment that does not start from that
root at its base; these two checks hold the open segment a head names
to the node's history. A node that joined through a snapshot past a
segment's base has no root there, and the check of the operations alone
holds that segment: its base root and its operations fold to the root
the node joined with only when they are the tree's. It takes a
publication only under the manifest that ``bpm tree append`` writes for
its two layers, byte for byte, or the one it wrote before the RFC 8785
form, or, for a segment fetched by digest, for its document layer alone,
so that the manifest digest it records and a successor names is one of
two that follow from the layers: a registry that serves them under a
different manifest, which would leave a node with one digest refusing
the other for good, is refused before the node records anything. A node
behind the head the tag names walks back through the open segment and
the sealed segments by digest, each held to the digest the publication
after it names and naming the one before it, up to a limit of 65,536
operations, or 1,048,576 for a node that has processed none. It checks
no signature of a segment: the digests carry the signature at the tag
down the chain, so the registry can serve no segment that the signed
publication at the tag does not name. Each segment it passes must start
before the one after it, which a segment without operations cannot, so
the walk
fetches at most one segment per operation of that distance. A registry
can neither splice another history in nor keep a node walking without
end. Nothing at the tag, or a 404 for a layer the manifest there names,
is a tree that has not published yet: a node that has processed none
applies nothing and succeeds, which leaves it where a registry that
withholds either would leave it anyway, and a node that has processed an
operation fails the sync. A node that has processed no operation walks
back to the newest segment that names a snapshot, joins through it and
fetches no segment before it. The publications from the signed one to
that segment name the snapshot's manifest by digest and its number of
operations, and the node takes it only under the one canonical manifest,
for the tree and ``seq`` of that segment's base, with the base's
``history_root`` and with every operation carrying the digest of its
canonical form, so a registry can serve no other snapshot than the one
the operator signed for. Nothing the node holds says that those
operations are the ones in effect in the segments before it (:ref:`R30
<tm-r30>`). A delete applies
the signed unload directive whose name equals the operation's id, to a
upatch no tree loaded or one the archive of which records the node's
tree ID (T4). An
operation's ``fixes``, which the backend reads and the operation digest
does not cover, the target's parser skips: a malformed one cannot make
it refuse a publication.

An operator takes a package another publisher pushed with ``shirudo bpm
import``, on the operator host. It checks the publisher's index against
the publisher's index certificate, the manifest and the package against
the digests the index pins, and the package's ``cert.der`` and every
upatch and unload directive in it against the publisher's signing
certificate, and signs nothing until all of that holds. The upatches keep
their payloads, so the target measures what the publisher built. What
that code does is not checked: signed again, it runs under the
operator's key like the operator's own, and the attach points of the
import report, with the helpers and kfuncs its programs call, are for
the operator to judge before the package is published. The import reads
those calls from the programs as the signed data holds them, so a
publisher's loader that rewrites a program before it loads it can call
a helper the report does not list. Policy state is kept per signing
key, not per publisher: the imports signed with one key share its
policy slot, so each publisher needs a scoped key of its own, with a
``policy`` line of its own, for its policy state to be its own.

A merged tree is a signed tree like any other to the target: its
operations are copies ``bpm tree merge`` makes of the operations of its
source trees, and the target verifies the copy, never the source. The
publisher of a merged tree therefore signs what its sources published.
It reads every source with the certificate of the merged tree, so it
copies only what its own key signed, and it reads the sources and their
cursors from the merged tree's signed publication, never from the
registry's listing. A registry that serves another history of a source
is refused by the history root the merged tree recorded at its cursor,
and one that serves an older publication of a source can withhold
operations from the merged tree, as it can from a node
(:ref:`R8 <tm-r8>`), and no more. The ``merge`` and ``from`` keys are
the publisher's and the backend's: the target's parser skips them as it
skips ``fixes``.

The transport is TLS 1.3 only, with certificate verification and the
hybrid groups ``SecP384r1MLKEM1024``, ``X25519MLKEM768`` and
``SecP256r1MLKEM768``. ``tls.classical_hosts`` in the runtime
image's bootstrap settings opts exact host names into the classical
groups ``secp384r1``, ``secp521r1`` and ``X25519`` as well, and shirudo
logs a warning when one is negotiated.

A registry can still withhold or replay signed content
(:ref:`R8 <tm-r8>`), and the environment of the bpm units selects parts
of the transport (:ref:`U3 <tm-u3>`).

.. rst-class:: facts

:Adversary: :ref:`ADV-D <tm-adv-d>`, network and registry
:Enforced at: no hook; ``shirudo bpm`` verifies in userspace, and the
   kernel verifies each loader (:ref:`T1 <tm-t1>`)
:Refusal: the ``bpm`` command fails and installs no package
:Counters: none
:Tests: ``t7005``, ``t7008``, ``t7017``, ``t7018``, ``t7101``,
   ``t7102``, ``t7103``, ``t7104``, ``t7105``, ``t7106``, ``t7107``,
   ``t7108``, ``t7016``, ``t7111``, ``t7117``, ``t7118``, ``t7119``,
   ``t7131``, ``t7135``, ``t8005``
:Proofs: ``bpm-tar-header``, ``bpm-tar-octal``, ``bpm-archive-path``,
   ``bpm-oci-challenge``, ``bpm-oci-token``, ``bpm-oci-header``,
   ``bpm-oci-descriptor``, ``bpm-semver-model``, ``Shirudo.SemVer``,
   ``Shirudo.ArchivePath``, ``bpm-archive-path-model``,
   ``Shirudo.JsonString``, ``Shirudo.TreeSync``, ``bpm-tree-follows``,
   ``bpm-tree-sync-model``, ``bpm-tree-sync-application``,
   ``bpm-tree-sync-pending``, ``bpm-tree-sync-unpublished``,
   ``bpm-tree-recovery-model``,
   ``bpm-tree-chain-signature``, ``bpm-tree-leave-model``,
   ``bpm-tree-leave-point``, ``bpm-tree-state-pending``,
   ``bpm-tree-state-replay``,
   ``bpm-tree-reader``, ``hex-digest``, ``tree-service-replies``,
   ``json-string``, ``json-limits``
:Residual: :ref:`R8 <tm-r8>`, :ref:`R9 <tm-r9>`, :ref:`R28 <tm-r28>`,
   :ref:`R29 <tm-r29>`, :ref:`R30 <tm-r30>`, :ref:`U3 <tm-u3>`,
   :ref:`U15 <tm-u15>`

.. _tm-t8:

T8 Quantum and cryptanalytic attacks on the trust anchor
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Embedded fleets keep trusting a certificate for years. A signature that
a future adversary could forge would let it install BPF on every device
that still trusts the old certificate. RSA and elliptic-curve
signatures can be forged with a large enough quantum computer, and a
classical advance in factoring or in computing discrete logarithms
would have the same effect.

shirudo signs with ML-DSA-87 (FIPS 204) only, which depends on neither
problem. ``shirudo genkey`` makes no other kind of key, every operator
signature refuses a key that is not ML-DSA-87, and ``shirudo keys
vouch``, ``shirudo keys add``, ``shirudo bpm config register add``,
``shirudo bpm key add`` and the image generators refuse another kind of
certificate. Digests are SHA-256 and SHA-512. :doc:`cryptography` lists
every algorithm and where it is used.

On the target, every signature shirudo checks itself verifies only
under an ML-DSA-87 certificate, whatever key the certificate it is given
holds: a repository index, a tree publication, a vouch, a config root
and a Java upatch. The kernel verifies a loader with whatever algorithm
a key in ``.bpf`` has, so there the rule is kept by what the keyring
holds. A trusted set takes only ML-DSA-87 certificates, the runtime
image's certificate and every vouched signer, the smaller ML-DSA
parameter sets refused like RSA: ``init`` refuses a set with any other
certificate before it enrolls one, and ``shirudo image update`` a config
that vouches for one. The pre-flight check ``cert_algorithm`` fails for
one in the initrd's ``/etc/shirudo/keys``, a copy of the operator's
certificates that ``init`` does not enroll.

.. rst-class:: facts

:Adversary: a future adversary that can forge RSA or elliptic-curve
   signatures, with a cryptographically relevant quantum computer or
   through a cryptanalytic advance, and that has recorded signatures
   and traffic
:Enforced at: no hook; the operator's signing code, shirudo's check of
   a signature and the trusted set ``init`` enrolls
:Refusal: the signing command fails; a signature does not verify;
   ``init`` and ``shirudo image update`` fail and name the certificate
:Counters: none
:Tests: ``t2001``, ``t2002``, ``t2003``, ``t2004``, ``t5001``,
   ``t5003``, ``t5010``, ``t5101``, ``t7001``, ``t7003``, ``t7008``
:Residual: :ref:`R9 <tm-r9>`, :ref:`R25 <tm-r25>`

.. _tm-t9:

T9 A target lying about its state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``shirudo status``, the keepalive and the tamper counters are the
target's own account, and a compromised target says what root wants.
``shirudo attest`` makes the TPM speak instead. It produces a quote
over the selected PCRs, by default 0 to 7, 9 and 11 to 15, and a
pair of register certifications signed on either side of that quote.
The opening certification carries the verifier's nonce. The quote commits
to the opening signatures and the closing certifications commit to the
quote signature. The attestation key is an ECDSA P-384 primary
with a fixed template under the endorsement hierarchy. A credential the
verifier makes under the target's endorsement key (``shirudo attest
challenge``), and the target activates while attesting, proves that the
attestation key sits in the TPM whose endorsement key the evidence
carries.

``shirudo attest verify`` checks the nonce, the attributes of the
attestation key, its name against its public area and, with
``--ak-name``, against the pinned name. It checks the quote's PCR
digest, that the certification names the listed index and value, and
that both come from one TPM boot, with the same reset and restart
counts, as a restart clears the register too. Both readings of each
extend-only index must agree. This ties the config and patch measurements
to the instant of the quote. It recomputes the index's
public area from the recorded PCR 9 and 11 binding values and the NV
writer's public key, so a recreated index fails. It replays the eventlog
to the certified value, checks that every event's digest derives from
its fields, and checks the PCR 9 anchor. With ``--cert`` and
``--upatch`` it computes the expected init event, with
``--expect-chain`` it compares the register, and with
``--expect-bind-pcr``, ``--expect-pcr`` and ``--expect-config-root`` it
compares the values the operator pins. The records index of
:ref:`T13 <tm-t13>` is certified once, after the quote and over its
signature.
Which firmware, kernel and initrd values are acceptable is the platform
owner's policy.

The evidence boundary of :ref:`tm-trust-boundaries` applies: what is
not signed by the TPM is the target's account. Without ``--ak-name`` a
document can carry a software key's signatures (:ref:`U1 <tm-u1>`).
:doc:`/operate/run/attest` is the procedure.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>` and :ref:`ADV-C <tm-adv-c>`
:Enforced at: no hook; the TPM signs and the verifier checks
:Refusal: ``Verdict: FAIL`` from ``shirudo attest verify``, with the
   failed check named
:Counters: none
:Tests: ``t4003``, ``t4004``, ``t4011``, ``t4102``
:Proofs: ``tpm-reader``, ``tpm-attest``, ``tpm-signature``,
   ``tpm-public``, ``attest-pcr``, ``attest-fields``,
   ``attest-name-digest``, ``config-evidence-parse``,
   ``config-evidence-verify``, ``Shirudo.Chain``, ``Shirudo.Events``
:Residual: :ref:`R10 <tm-r10>`, :ref:`R11 <tm-r11>`, :ref:`U1 <tm-u1>`,
   :ref:`U9 <tm-u9>`

.. _tm-t10:

T10 An attempt that leaves no trace
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A refusal the operator never sees invites the next attempt. Each named
point at which a guard refuses counts the refusal in ``shirudo_tamper``,
an array map ``init`` creates, freezes and pins at every boot. One
point counts what it lets through: a signal to an authorized task from
a task without authority (``SealSignal``, :ref:`T3 <tm-t3>`). Only the
hooks add to it, and no task resets it from userspace. ``shirudo
status`` lists the counters that are not zero with their meaning,
``status --json`` carries them all, and so does the keepalive body,
which the TPM quotes, in its ``tamper`` list. The refusals of changes to
the running kernel (:ref:`T6 <tm-t6>`) count apart from those of
shirudo's own state, in ``shirudo_integrity``, which ``init`` creates,
freezes and pins the same way; ``status`` reports them in their own
section and key, and the keepalive in its ``integrity`` list.

A counter is evidence of an attempt, not of a compromise. Some
refusals move no counter: the kernel's signature errors, the guards of
the ``/run/shirudo`` tmpfs and the image mounts, the device-mapper and
mapping checks, the seccomp and memory checks, and refusals by another
LSM ordered before ``bpf``. Zero does not mean that nobody tried.
:doc:`tamper-counters` lists every counter, its hooks and the refusals
without one, and :doc:`integrity-counters` the integrity counters.

.. rst-class:: facts

:Adversary: :ref:`ADV-A <tm-adv-a>` and :ref:`ADV-B <tm-adv-b>`
:Enforced at: every hook that counts; :doc:`tamper-counters` and
   :doc:`integrity-counters` list them
:Refusal: the refused operation fails and its counter moves
:Counters: all, see :doc:`tamper-counters` and :doc:`integrity-counters`
:Tests: ``t6003``, ``t6108``
:Residual: :ref:`R17 <tm-r17>`

.. _tm-t11:

T11 Config and executable substitution
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Authority comes from the runtime image and settings come from the
config image, so each must be the one the operator built. Both are
dm-verity images. The runtime root hash comes from the bootstrap
settings in the initrd and is frozen in the identity map. A config root
carries a detached signature over its 64 lowercase hex characters, and
the kernel verifies it when shirudo creates the mapping.
:doc:`/internals/config-images` describes the formats.

``lsm.s/bdev_setintegrity`` classifies each dm-verity mapping when the
kernel sets its root. A root equal to the frozen runtime root makes the
device a runtime device. A config device needs an authorized task that
staged that exact root for itself first, and the stage is used once.
Other mappings gain no status. Only a file directly on a runtime device,
on a read-only superblock, grants authority at exec (:ref:`T3 <tm-t3>`).

``lsm/file_ioctl`` and ``lsm/file_ioctl_compat`` refuse every
device-mapper control ioctl other than the read-only ones to tasks
without authority, through old and inherited descriptors too, and for
unrelated device-mapper devices as well. The mount hooks refuse every
caller an unmount, a move, a mount over or a remount of the runtime
image. For a config image they refuse a remount to every caller and the
rest to tasks without authority.

shirudo validates the verity superblock, the format and the sizes,
creates or validates a strict read-only mapping, and reads every data
block of a config mapping before it parses or measures it. It reads
the config's files through the held root and refuses symbolic links and
special files. A config never authorizes an executable, supplies no
bootstrap key or TPM setting, and cannot enroll a key while the target
runs: a live activation that would trust a key the ``.bpf`` keyring does
not hold refuses and leaves the active config, the ``.bpf`` keyring and
the config PCR as they were.

The configured certificate set determines which keys can sign a config
(:ref:`A7 <tm-a7>`).

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>` and :ref:`ADV-C <tm-adv-c>`
:Enforced at: ``lsm.s/bdev_setintegrity``, ``lsm/bdev_free_security``,
   ``lsm/file_ioctl``, ``lsm/file_ioctl_compat``, ``lsm/sb_mount``,
   ``lsm/move_mount``, ``lsm/sb_umount``, ``lsm/sb_remount``,
   ``lsm/key_permission``, ``lsm.s/bprm_check_security``,
   ``lsm/mmap_file``, ``lsm/file_mprotect``
:Refusal: ``EPERM`` or ``EACCES`` from the mapping, ioctl and mount
   calls; ``shirudo image update`` and ``init`` fail
:Counters: ``KeyringWrite``; the mapping, ioctl and image mount
   refusals move none
:Tests: ``t5101``, ``t5102``, ``t5103``, ``t5104``, ``t6101``,
   ``t6113``, ``t6127``, ``t6130``, ``t6131``, ``t6132``
:Proofs: ``config-image``, ``image-bootstrap``, ``image-path``,
   ``dm-names``
:Residual: :ref:`R5 <tm-r5>`, :ref:`R14 <tm-r14>`

.. _tm-t12:

T12 Interrupted image activation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A config activation changes keys, repositories and revocations and
extends the config PCR. An interruption half way must not leave a
target that runs one config while its records claim another.
``shirudo image update`` makes the candidate and the pending selection
durable before it extends the PCR. A validation failure before that
point leaves the active config in use. After it, including on an
ambiguous TPM response, the target needs a manual reboot. A resume from
suspend or a TPM restart is none: the TPM boot is the TPM, named by its
endorsement key, and its reset count, which neither changes, so a
hand-run ``init`` after one records no boot event. A copy of the disk
that boots on another TPM is in another TPM boot whatever its count.
The target keeps running, shirudo never reboots it, refuses further
state changes and config attestation, and ``shirudo status`` reports
``reboot-pending``.

At the next boot, ``init`` verifies the selected image again, reads its
whole mapping, extends the config PCR with a fresh boot event and
applies revocations before it restores upatches. It records completion
only after startup succeeds. A selected image that is missing or
invalid fails ``init`` rather than falling back to an older config.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, and faults such as a crash or power
   loss
:Enforced at: no hook
:Refusal: state-changing commands refuse while the activation is
   pending; ``shirudo status`` reports ``reboot-pending``
:Counters: none
:Tests: ``t4004``, ``t5105``
:Proofs: ``Shirudo.ConfigActivation``, ``config-update-follows``
:Residual: :ref:`R4 <tm-r4>`, :ref:`R14 <tm-r14>`

.. _tm-t13:

T13 Reading or draining upatch state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The maps of upatches hold observations, and shirudo's own maps hold the device
records and the identity. A read-only map descriptor reads that state,
and a serializer program run with ``BPF_PROG_TEST_RUN`` drains an
interval before the export takes it. Either lets root read or erase what
the operator relies on.

``lsm/bpf_map`` refuses every map descriptor to tasks without runtime
authority: a writable one as ``MapFdWrite`` and a read-only one as
``ObjGet``. ``lsm/bpf`` refuses the routes to a descriptor,
``BPF_OBJ_GET`` and ``BPF_MAP_GET_FD_BY_ID`` (``ObjGet``), and
``BPF_PROG_TEST_RUN`` (``ProgRun``), and with ``BPF_MAP_UPDATE_ELEM``
and ``BPF_MAP_FREEZE`` the writing and freezing of a map
(``MapWrite``). ``lsm/file_open`` refuses opening a
pin as a file, through which bpffs would print a map's contents
(``ObjGet``). A writable memory mapping of an arena needs a writable
descriptor. A process whose executable is not on the runtime image
therefore neither reads nor drains the maps, and reads the identity
only through a runtime command such as ``shirudo status``.

A map descriptor is not the only way to that state. A map's values and
an arena's pages are kernel memory, which the kernel's tracing reads
without one: a kprobe or fprobe event with a dereferencing fetch
argument reads the address its author names, and the trace buffer, a
uprobe, an event probe, a hist trigger or a synthetic event carry out
what a probe recorded. Lockdown in integrity mode leaves all of this
open. ``lsm/locked_down`` refuses the reasons that gate it,
``LOCKDOWN_KPROBES`` for a kprobe or fprobe event and
``LOCKDOWN_TRACEFS`` for every tracefs open, to a task without runtime
authority, and counts each on ``Other``. shirudo attaches its own single
kprobe through the perf PMU, which reaches ``LOCKDOWN_KPROBES``, so a
task with authority is let through.

A perf event with ``PERF_SAMPLE_REGS_INTR`` needs no address: each
sample carries the registers at the interrupt, which hold what a
upatch's program or serializer works on. ``lsm/locked_down`` refuses its
reason, ``LOCKDOWN_PERF``, the same way. On an Intel processor an event
with ``aux_output`` writes those registers into a Processor Trace buffer
without a lockdown check, so ``lsm/perf_event_alloc`` refuses it, also
counted on ``Other``.

The shirudo process that seals those records holds them, and the keys of
the envelope, in its own registers and on its stack, and a perf event on
all tasks of a CPU samples it like any other task.
``lsm/perf_event_alloc`` refuses ``PERF_SAMPLE_REGS_USER`` and
``PERF_SAMPLE_STACK_USER`` to a task without runtime authority, counted
on ``Other``. It does so whatever the event's target, because an event
that a task opens on itself survives its exec of shirudo.

The perf events that stay open carry addresses, counts and times, and
the fields the kernel's tracepoints name. The user part of a call chain
can carry more: on x86-64 the kernel follows the frame pointer register,
and shirudo is built without frame pointers, so an entry can be eight
bytes of the process's memory instead of a return address
(:ref:`D9 <tm-d9>`).

Root can still watch those events for itself with its own tools where
the kernel leaves that open; what shirudo keeps from it is what a
confidential upatch recorded, not that the events happened on its own
machine.

A signed loader, or the test-run program of a load, runs its ``bpf()``
calls in kernel context, in the shirudo task that ``lsm/bpf_map``
admits. Of the routes to a descriptor, ``bpf_sys_bpf()`` offers it only
``BPF_MAP_GET_FD_BY_ID``, and ``lsm/bpf`` refuses that command from
kernel context (``ObjGet``). A upatch, an imported one included, opens
no map by id, shirudo's policy maps among them. It reaches every map
whose descriptor the process holds, so while a loader runs, at a load
and at boot restore, shirudo holds no map but the loader's own and the
task, socket and slot maps of its signer's slot.

For a upatch without the confidential mark the boundary is the command
interface: root can run the runtime binary, ``shirudo upatch map``
prints its maps, and an export by it drains a serializer unless
``--peek`` is given (:ref:`R2 <tm-r2>`).

A upatch signed with the mark (``shirudo build --confidential``) keeps
its records from root there too. The load records the mark on the pin
directory before it pins the first map, and the bpffs guards refuse
root a change to it (``PinXattr``). The one function that reads the maps
of a upatch looks for the mark after it opens the map, and gives a
marked one only to a caller that seals what it shows. ``upatch map``,
``upatch get``, ``upatch load --get`` and the export then show an HPKE
envelope to the public key in the signed config image, over OTLP too,
and refuse without one (:doc:`/reference/formats/sealed-records`). The
records are in the clear in the kernel and in the memory of the shirudo
process that seals them, which root cannot read (:ref:`T3 <tm-t3>`),
except for the words a user call chain can carry (:ref:`D9 <tm-d9>`).

Root still carries the envelopes, so each export of a marked map is
recorded in the TPM. shirudo extends the records index, NV index
``0x01818E05``, with the number of the export before it drains the map,
and with the digest of the envelope once the collector, or the file the
signed config names, took it. Only such an export drains a marked map. A
read that prints the envelope, or writes it to a file named on the
command line, leaves the records in the map and the index as it is, so
that looking at a map does not leave a gap for the receiver.
``lsm/tpm_command`` refuses root every command that extends, defines,
undefines, writes or locks that index (``TpmWrite``). Whoever receives
the envelopes folds them to the value of the index: a missing, altered,
repeated or forged one does not fold, and an export stopped after the
drain shows as an interval whose records are lost. ``shirudo attest``
carries that value signed by the attestation key. Root can take it out
of the evidence, and the receiver of an envelope of that boot then knows
it is missing. The index is cleared at a TPM reset, and its numbers go
on from a file under the seal. :ref:`records-receiver` gives the checks,
and :ref:`records-restore` says what a receiver can tell of a checkpoint
that is restored and of a clone.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``lsm/bpf``, ``lsm/bpf_map``, ``lsm/file_open``
:Refusal: ``EACCES`` from ``bpf()`` and from opening a pin
:Counters: ``ObjGet``, ``MapFdWrite``, ``MapWrite``, ``ProgRun``
:Tests: ``t5111``, ``t6107``, ``t6108``, ``t6109``, ``t6110``, ``t6161``
:Residual: :ref:`R2 <tm-r2>`

For the records of a confidential upatch and the chain of their
envelopes:

.. rst-class:: facts

:Enforced at: ``lsm/bpf``, ``lsm/bpf_map``, ``lsm/file_open``,
   ``lsm/locked_down`` and ``lsm/perf_event_alloc`` for the maps,
   ``lsm/inode_setxattr`` and ``lsm/inode_removexattr`` for the mark,
   ``lsm/tpm_command`` for the records index
:Refusal: ``EACCES`` from ``write(2)`` on the TPM device; ``EPERM`` from
   the tracefs open, the kprobe event or the perf event that would read
   the maps, the registers or the user stack; exit 1 from a command
   without a records key
:Counters: ``PinXattr``, ``TpmWrite``, ``Other``
:Tests: ``t0057``, ``t4011``, ``t4103``, ``t6163``, ``t8107``
:Residual: :ref:`R2 <tm-r2>`, :ref:`R14 <tm-r14>`,
   :ref:`R16 <tm-r16>`, :ref:`R19 <tm-r19>`

.. _tm-t14:

T14 Substituting the TPM
~~~~~~~~~~~~~~~~~~~~~~~~

shirudo reaches the TPM through a device node it opens by path. In image
mode it accepts only a device TCTI, by default ``device:/dev/tpmrm0``,
set in the authenticated bootstrap settings. Root can put another
device at that path in a mount namespace it creates, an emulator for
instance, and the emulator would answer every check that compares
public values, since the index name, the policy and the reset count are
in the readable init record.

Every connection recreates the session key, a P-384 endorsement primary,
and, while enforcement is active, compares its name with the one
``init`` froze. A process holds one connection, and an open that joins
it makes the same comparison. That primary salts HMAC and policy
sessions; each policy session creates it again and compares its name
with the connection's.
Successful TPM replies, including the extension acknowledgments and NV,
PCR and clock readbacks, are authenticated. A device that forwards the
key creation but suppresses an extension cannot produce a valid success
response or fabricate the readback. Session failures are not retried as
measurements. A connection keeps the name of an NV index that its
session read returned. A command on an index whose name has since
changed fails its session HMAC, and a register extension also fails the
cpHash the NV writer signed, which names the register by the name its
caller checked, not by a fresh read: at init the name computed from the
policy, and afterwards the name init recorded; a
public area read that fails this way looks the index up once more. An
index redefined with an identical public area and written state has the
same name, so the session does not tell the two apart.

Initial enrollment trusts the authenticated initrd and the kernel TPM
device it opens (:ref:`A1 <tm-a1>`, :ref:`A6 <tm-a6>`,
:ref:`A8 <tm-a8>`). An unreadable frozen identity, a missing pin or a
different session key fails rather than enrolling a replacement.
``lsm/tpm_command`` refuses unauthorized extensions that reach the real
driver; sessions do not prevent denial of service by dropping requests.

``bpm tree sync`` compares the node a publication is for with the name of
the attestation key (:ref:`R1 <tm-r1>`). The TPM's reply that names the
key is an authenticated one, so a substituted device cannot give the name
of another node's.

.. rst-class:: facts

:Adversary: :ref:`ADV-C <tm-adv-c>`, root with mount-namespace and
   device control
:Enforced at: ``lsm/tpm_command`` for commands that reach the driver;
   pinned-key and session-response checks in userspace
:Refusal: the TPM operation fails; measuring commands refuse
:Counters: ``TpmExtend`` for a refused extension, ``TpmWrite`` for any
   refused command; none for a substituted device
:Tests: ``t4005``, ``t4103``, ``t6125``
:Proofs: ``tpm-public``, ``tpm-kdf``
:Residual: trusted bootstrap (:ref:`A1 <tm-a1>`, :ref:`A6 <tm-a6>`,
   :ref:`A8 <tm-a8>`); denial of service

.. _tm-t15:

T15 Installing an unsigned Java agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A Java upatch installs a jar that every JVM started with shirudo's
options loads as an agent, with the JVM's privileges. Root who could
install another jar there, change the installed one, or have a BPF
artifact taken for a Java one, or the reverse, would run code the
operator never signed under a name the register records as signed.

No kernel check covers a Java upatch: it has no loader. ``upatch load``
and boot restore check its signature over the signed data in userspace
with OpenSSL, against the unrevoked certificates of the authenticated
runtime's set, then require the signer to be a key the ``.bpf`` keyring
holds, found by the description the kernel gives the key, not by its
material. Config activation already refuses a set the keyring does not
hold, so the lookup keeps the Java check from resting on that alone. A
key a revocation unlinked signs no Java upatch, as it signs no BPF one;
a key a later config drops without revoking it stays in the ring and
still signs a BPF upatch, but no Java one. They also check its signed
name, signed type and payload digest. The header's type is not signed,
so the reader refuses a file whose type differs from the signed ``PTYP``
section; a BPF artifact carries none and cannot be relabelled Java. A
Java artifact relabelled BPF is refused by that check too. The two
signatures cover one byte stream under one key with no type in it,
though: signed Java data split into a loader and data has a section
directory that no longer ends at its trailer, reads as BPF without
signed sections, and is then refused because it has no signed name,
and its bytes are no loader the verifier accepts (:ref:`D10 <tm-d10>`).
The jar is written sealed under ``/run/shirudo-java``, which ``init``
makes and labels before anyone else can, outside the state root, which
stays ``0700``. The seal refuses a write, rename, unlink or label change
of the jar, and the removal of its directory, to every task without
runtime authority. Boot restore writes the jar from the archive at each
boot, and a later run of ``init`` in the same boot refuses a jar that is
missing or another rather than writing it again, which would hide that
JVMs started without it. An unload or a purge leaves a jar in its place
whose agent has an empty ``premain()``, which is part of the shirudo
binary and stays until the next boot, so that a JVM whose options still
name the jar starts. Its load and unload are measured as ``java_load``
and ``java_unload`` events, which no BPF event can be read as, and
``status`` reports a measured agent whose jar is missing or another.

A load also asks the JVMs already running to load the agent, through the
attach listener of each (:ref:`java-agents-running`). The jar it names
is the sealed one, by its path, and a JVM is asked only where that path
names the same file. What a JVM is and answers belongs to its user, who
may be the adversary: ``load`` reads the JVM's ``/proc`` entries through
a descriptor of the process, creates its one file in the JVM's ``/tmp``
exclusively, without following a link and inside the JVM's root, takes
the listener only for a socket of the JVM's user whose listening process
is the JVM, and bounds the answer in size and time. It connects with the
JVM's effective user and group while its real and saved IDs stay root's,
so that user can neither signal nor trace it meanwhile. It signals only a
process that handles ``SIGQUIT``, by a pidfd. It asks a JVM for the
system property the agent sets and leaves out one that has it: the
property is the JVM user's to set, who keeps the agent out of that
user's own JVM with it, as with the JVM's options. Nothing a JVM answers
is measured or trusted, and none of it fails the load.

.. rst-class:: facts

:Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
   signing key
:Enforced at: ``java_upatch_verify()`` and the reader's type check in
   userspace; ``lsm.s/file_open`` and the seal's inode hooks for the jar
:Refusal: ``signature_rejected`` or ``parser_rejected``; ``EACCES`` on
   the jar
:Counters: ``SealWrite``, ``SealUnlink``, ``SealRename``, ``SealSetattr``,
   ``SealXattr`` for the jar; none for a refused load
:Tests: ``t3014``, ``t3114``, ``t3124``
:Proofs: ``upatch-header``, ``upatch-signed-sections``, ``chain-events``,
   ``Shirudo.Events``, ``java-attach-reply``, ``java-attach-property``,
   ``java-attach-proc``
:Residual: :ref:`R2 <tm-r2>`, :ref:`R24 <tm-r24>`

Residual risks
--------------

Each residual risk is known and bounded, and each says how an operator
detects it. Several stay silent on the target and show only in
evidence a verifier checks.

The table lists every residual risk with the way an operator detects
that it happened. The entries below explain them.

.. list-table::
   :header-rows: 1
   :widths: 7 40 53

   * - ID
     - Residual risk
     - How an operator detects it
   * - R1
     - :ref:`Unload runs in userspace, and directives are reusable <tm-r1>`
     - Every application is an unload event in the register, with the
       reason ``key_revoke`` or ``tree_leave`` where no directive was
       applied.
   * - R2
     - :ref:`The command interface of the runtime binary is the boundary
       <tm-r2>`
     - Loads and unloads are measured, and a signal that stops a command
       counts as ``SealSignal``. A drain of a confidential upatch's map
       whose envelope does not arrive: a gap in the chain of its
       records. Other drains, a stop by the kernel and lock holding:
       none.
   * - R3
     - :ref:`Pins depend on the mount tree <tm-r3>`
     - A mount over the pins: ``status`` reports the LSM as not attached,
       and ``upatch load`` and ``upatch unload`` refuse as ``tampered``
       with ``lsm_detached``. Changed mount attributes or propagation:
       none.
   * - R4
     - :ref:`Config PCR writers are not authenticated <tm-r4>`
     - None reliable.
   * - R5
     - :ref:`The boot chain and process memory stay trusted <tm-r5>`
     - None.
   * - R6
     - :ref:`A failed or skipped init leaves the target unprotected
       <tm-r6>`
     - ``status`` reports the LSM as not attached, and attestation fails
       without an init record.
   * - R7
     - :ref:`The boot window before init <tm-r7>`
     - ``attest verify`` with ``--expect-bind-pcr`` set to the initrd's
       values rejects a binding after the initrd. What a process in the
       initrd attached: none.
   * - R8
     - :ref:`Registry withholding and replay <tm-r8>`
     - Compare the payloads and tree operations that ``attest verify``
       certifies with what you published, and the pushed index with your
       releases.
   * - R9
     - :ref:`Classical pieces <tm-r9>`
     - None.
   * - R10
     - :ref:`Endorsement key trust <tm-r10>`
     - None.
   * - R11
     - :ref:`The anchor shares PCR 9 <tm-r11>`
     - A note from ``attest verify``, a failure with ``--strict-anchor``.
   * - R12
     - :ref:`A process before init can bind first <tm-r12>`
     - ``init`` warns when it rebinds the register, and ``attest verify``
       with ``--expect-bind-pcr=9`` rejects what changed PCR 9.
   * - R13
     - :ref:`Revocation reaches a target only through a config <tm-r13>`
     - A ``key_revoke`` event in the register for a live revocation; after
       a boot, the init event's certificate list.
   * - R14
     - :ref:`Configs roll back <tm-r14>`
     - ``attest verify`` with ``--expect-config-root`` and
       ``--expect-config-pcr``.
   * - R16
     - :ref:`Any artifact ever signed loads at any time <tm-r16>`
     - The load is measured, and ``attest verify`` with an expected state
       sees it.
   * - R17
     - :ref:`Telemetry has no proof of origin <tm-r17>`
     - None on the target: only ``attest verify`` is evidence.
   * - R18
     - :ref:`BPF outside the gates <tm-r18>`
     - None.
   * - R19
     - :ref:`Raw device and offline writes bypass the seal <tm-r19>`
     - Across a reboot, a changed upatch fails its signature at restore,
       and the init event measures what loads. Package, tree and config
       selection state: none.
   * - R20
     - :ref:`The TPM owner password is not a secret on the target <tm-r20>`
     - An undefined register: ``status`` reports ``degraded`` with ``no
       register bound this boot``, and every measuring command refuses
       until the next TPM reset. Other uses of the owner hierarchy: none.
   * - R21
     - :ref:`upatches can be neutralized by changing their targets
       <tm-r21>`
     - A replaced probed file or an uncovered XDP device:
       ``BinariesCovered`` or ``XdpCovered`` warns and the verdict, which
       the keepalive carries, is ``degraded``. After a reboot onto a
       replaced binary, ``attest verify`` fails when you name the upatch.
       An unloaded module: none.
   * - R22
     - :ref:`Labeled inodes are interchangeable <tm-r22>`
     - A bind over the state root in ``init``'s namespace: every command
       refuses the state as foreign. A bind in a namespace root creates:
       none.
   * - R23
     - :ref:`Policy labels follow the inode <tm-r23>`
     - ``BinariesCovered`` lists a signed file without its label's bit,
       with the verdict ``degraded``, which the keepalive carries. None in
       the evidence.
   * - R24
     - :ref:`A Java agent reaches only the JVMs its options reach <tm-r24>`
     - The ``java-watch`` upatch lists the running JVMs with the agent jars
       each opened; without it, ``jcmd <pid> VM.command_line``.
   * - R25
     - :ref:`ML-DSA-87 and SHA-2 as single points of failure <tm-r25>`
     - None.
   * - R26
     - :ref:`An enrollment service is trusted with enrollment <tm-r26>`
     - The service's records and its log.
   * - R27
     - :ref:`Self-enrollment takes input from the network with seal
       authority <tm-r27>`
     - ``shirudo.nodes`` in the backend and the enrollment service's
       records.
   * - R28
     - :ref:`A tree service is trusted with the choice of a tree <tm-r28>`
     - The keepalive names the tree a target follows, and the evidence
       carries a ``tree_leave`` event for every tree it left.
   * - R29
     - :ref:`Tree sync takes an answer from the network with runtime
       authority <tm-r29>`
     - The ``assignment_`` phases of a failed sync in the journal, and the
       warning of a leave that reads its tree again.
   * - R30
     - :ref:`No node checks a snapshot against the segments it stands for
       <tm-r30>`
     - ``bpm tree show --walk`` prints every segment. A joined node's
       evidence holds a ``tree_op`` event for each snapshot operation it
       applied, and its keepalive names ``join_seq``.
   * - R32
     - :ref:`A upatch that only observes loads after the root file system
       starts <tm-r32>`
     - The ``init`` event lists it as deferred, ``attest verify`` says
       whether it was loaded since, and ``status`` lists it until it is.
       What ran before the load: none.

.. _tm-r1:

R1 Unload runs in userspace, and directives are reusable
   The kernel's ``bpf_sys_bpf()`` cannot detach a link or remove a pin,
   so a signed unload directive authorizes and shirudo removes the pins
   in userspace. The directive's target name and expected payload are
   signed, so root cannot aim it at another upatch. A directive is bound
   neither to the signer of the load nor to a tree. For a upatch no tree
   loaded, root can apply any directive ever published, at any time, and
   any key in the ``.bpf`` keyring that signed a directive with the
   right name and payload digest, both visible in ``shirudo status`` and
   the eventlog, unloads it, unless the config image gives that key a
   scope that leaves out the name (``t2104``). A upatch a tree loaded is
   unloaded by a directive only as a delete of a tree with that tree's
   ID, applied by the node's own tree sync (:ref:`T4 <tm-t4>`), so root
   chooses only the moment of those deletes, as of every operation a
   registry withholds (:ref:`R8 <tm-r8>`). It cannot have one count as
   applied while the upatch's archive stays, nor bring the upatch back
   once one is: the delete reaches the archive and the tree's state
   through directories that refuse a mount on the way (:ref:`R22
   <tm-r22>`), and the state drops the add in the write that applies the
   delete. A signed config can unload without a directive in two ways: a
   revocation purges what the revoked key
   signed, and a config whose ``upatch-tree.conf`` names another tree by
   ``tree_id`` makes the target leave its tree, which unloads what that
   tree loaded (``t7118``). Two reboots take it off without either: one
   onto a state disk root changed (:ref:`R19 <tm-r19>`), and one onto a
   uprobe target root replaced, which leaves it out until the build is
   back and the tree's next sync loads it again (:ref:`R21 <tm-r21>`).
   A clone of a node and its source hold the same sealed state and
   follow the same tree ID, which is one setting for the whole
   installation (``upatch-tree.conf``), so the state does not tell the
   two apart. The attestation key does: a publication that names a node
   in ``node`` is refused by every other node, in a sync, a join and
   the check before a leave, before any of it is applied (``t7018``).
   For such publications the exposure is closed in both directions, on
   the source and on the clone, whatever registry or tree service root
   points the node at and whatever the config says: the operator's
   signature covers the name, and the TPM reply the node compares it
   with is authenticated (:ref:`T14 <tm-t14>`). What remains:

   - A publication without ``node`` is taken by a node whose config does
     not say ``node_bound = yes``. For a tree and a copy forked from it
     under the same ID, a sync then accepts the publications of either
     until the node has processed an operation of one past the fork that
     the other does not hold (:ref:`T7 <tm-t7>`). Root on the source can
     serve it the clone's publication, and drop what the clone left out,
     and root on the clone the source's.
   - With ``node_bound = yes`` every publication signed without
     ``node`` is refused, those from before the tree named a node
     included. Root can activate an older signed config that lacks the
     key (:ref:`R14 <tm-r14>`), which exposes the node to those
     publications again and to none that names another node.
   - A clone made with its source's TPM state, a copied virtual TPM, has
     the source's attestation key. Nothing on the node tells the two
     apart, and each takes the other's publications.
   - Root can still withhold: it can keep a node from the publication
     meant for it, which leaves the node on what it has loaded
     (:ref:`R8 <tm-r8>`).

   Detection: every application is an unload event in the register, with
   the reason ``key_revoke`` or ``tree_leave`` when no directive was
   applied, a leave adds a ``tree_leave`` event, and every tree
   operation applied a ``tree_op`` event with its sequence number and
   digest. Mitigation: :ref:`D5 <tm-d5>`.

.. _tm-r2:

R2 The command interface of the runtime binary is the boundary
   Root can run any command of the runtime binary. It can load any
   signed artifact (:ref:`R16 <tm-r16>`), apply any published directive
   (:ref:`R1 <tm-r1>`), read a map or drain a serializer with ``shirudo
   upatch map`` and send the output where it chooses, and hold the lock
   files shirudo serializes on. Of a confidential upatch that output is
   an envelope it cannot open, and the map is drained only when the
   envelope goes to a collector or to the file the signed config names,
   not by a look at the map. Root can still drain the map and drop the
   envelope, or stop the export after the drain, and the records are
   then gone: the TPM holds the interval, and whoever receives the
   envelopes sees which one is missing or lost (:ref:`T13 <tm-t13>`). It
   can also keep every export from running, which only the receiver's
   clock shows, and make the upatch record more than its maps hold. No
   hook refuses signals, so root can also stop a running command, which
   ``lsm/task_kill`` counts (``SealSignal``) and which keeps open
   whatever descriptors it holds (:ref:`U17 <tm-u17>`); a load stopped
   before its extend is reported and undone (:ref:`T5 <tm-t5>`). A stop
   by the kernel, through ``cgroup.kill``, the OOM killer, a pipe root
   closes or the cgroup freezer, passes no hook and is not counted.
   ``CAP_SYS_RESOURCE`` can rewrite a process's executable link, which
   ``lsm/task_prctl`` refuses and the mark does not depend on. The
   initrd's bootstrap binary and the memory of authorized tasks stay in
   the TCB. Detection: loads and unloads are measured, and so are the
   exports of a confidential upatch's maps; other drains, stops and lock
   holding are not.

.. _tm-r3:

R3 Pins depend on the mount tree
   The pins hold the links through the bpffs superblock. The guards of
   :ref:`T2 <tm-t2>` cover unmounts of the bpffs and of mounts above it
   in ``init``'s namespace. Any process can drop a private copy of the
   tree in another namespace, and that releases no pin. On the pinned
   kernel, ``mount_setattr(2)`` has no propagation hook, so root can
   change mount attributes and propagation, making the bpffs read-only
   or the mounts above it private for instance. A private parent no
   longer lets the bpffs move: ``lsm/sb_mount`` refuses every legacy
   move in that namespace and ``lsm/move_mount`` a move of the bpffs or
   of a mount above it. A mount over ``/run`` or an ancestor hides the
   pins without releasing them: enforcement continues, ``shirudo
   status`` reports the LSM as not attached, and ``upatch load`` and
   ``upatch unload`` refuse ``tampered`` with the message
   ``lsm_detached`` in their pre-flight. A second mount of the bpffs,
   which root binds with the legacy ``mount(2)``, holds the same pins
   under the same guards, the one on its unmount included: an unmount of
   it is refused as one of the first is, so it stays for as long as the
   mount it sits on. The walk's bounds refuse every unmount of a tree
   they cannot cover. Mitigations: :ref:`D7 <tm-d7>`,
   :ref:`D11 <tm-d11>`.

.. _tm-r4:

R4 Config PCR writers are not authenticated
   The config PCR, one of 0 to 15 other than 9 and 11 chosen in the
   bootstrap settings, is extended with ``TPM2_PCR_Extend``, which
   ``lsm/tpm_command`` does not restrict. Any root process can extend
   it. Garbage makes the config history fail its replay, a denial of
   service. The digest of a valid activation, which is public, records
   an activation that never happened. The verifier also takes the
   value the history starts from out of the evidence rather than
   requiring zero. A fresh nonce and a genuine quote prove neither who
   extended the PCR nor that an activation completed. Root also decides
   when the TPM's boot changes. ``TPM2_Clear``, which needs only the
   lockout authorization that shirudo leaves empty, puts the reset count
   back to zero, so a later TPM boot can carry an earlier one's. One in
   the middle of an activation lets ``init`` extend the same activation
   a second time in one PCR lifetime, and a repeated reset count lets a
   record name the TPM boot it is in while the PCR does not hold its
   replay, which refuses commands until a reboot. A suspend to RAM, or a
   TPM restart that clears the PCR, keeps the TPM boot, and its only
   effect is that commands refuse until a reboot. The Lean proofs of the
   activation that count extensions or explain a refusal assume neither
   (``Shirudo.ConfigActivation``). Detection: none reliable. Mitigation:
   :ref:`D1 <tm-d1>`. ``config.nvpcr`` narrows it: the config NvPCR is
   extended only by the full role and starts at a known value, which the
   verifier requires; that an activation completed is still not proved.

.. _tm-r5:

R5 The boot chain and process memory stay trusted
   dm-verity verifies runtime blocks as they are read. It does not
   protect process memory, and it trusts the UKI and the kernel that
   chose the root hash (:ref:`A6 <tm-a6>`). ``SHIRUDO_VERSION_ID`` keeps
   an operator and a target of different builds apart; it does not
   authenticate the binary that reports it.

.. _tm-r6:

R6 A failed or skipped init leaves the target unprotected
   There is no fallback mode. When ``init`` fails in the initrd, or
   the unit does not run, the boot continues without enforcement and
   without a bound register (:ref:`U11 <tm-u11>`). Detection:
   attestation fails for want of an init record, and ``shirudo status``
   reports the LSM as not attached.

.. _tm-r7:

R7 The boot window before init
   Before ``init`` attaches ``lsm/bpf`` in the initrd, any process in
   the initrd can load and attach BPF, and what it leaves attached
   stays. The initrd is measured into PCR 9 and, on a measured UKI
   boot or with systemd 262's ``systemd.tpm2_measured_os=1``, its
   phases into PCR 11, and it is in the TCB (:ref:`A6 <tm-a6>`).
   Without the phase measurements PCR 11 holds no phase, and a verifier
   tells an initrd binding from a later one by PCR 9 alone. A first
   ``init`` from the root file system runs after every process before
   it, reads its settings from the root file system's
   ``/etc/shirudo/shirudo.conf`` and binds the register after
   ``leave-initrd``. ``--expect-bind-pcr`` with the initrd's values
   rejects such a binding. A perf event opened in that window stays
   open too, whatever it samples.

.. _tm-r8:

R8 Registry withholding and replay
   A registry or a network adversary can withhold any content and
   serve any older, validly signed index or package. The target keeps
   the last index that verifies, and nothing orders one index before
   another or binds it to the registry it came from. ``shirudo bpm
   list`` shows the target's own state, and a repository update is not
   measured. ``bpm push`` builds the next index from the one the registry
   serves, so an older one makes the operator sign an index without the
   packages added since; a registry that claims to have none is refused
   unless ``--new-index`` is given. ``bpm tree append`` builds the next
   publication on the one the registry serves the same way, so an older
   one makes the operator sign a second branch of the tree. A registry
   that serves a tree's manifest and withholds a layer is refused, and
   not taken for one without the tree, where the operator would sign a
   first generation in the tree's place (``t7005``). With
   ``--parent-digest``, the append extends only the generation whose
   manifest digest the caller names, which a caller that kept the digest
   of its last publication passes (``t7005``). The append extends
   only the tree ``--tree-id`` names, which an existing tree requires,
   so a registry that serves another tree the key signs in its place, a
   canary tree at ``stable``, is refused (``t7005``, ``t7008``). A target
   refuses it as well when its subscription names the tree with
   ``tree_id`` (``t7117``, ``t7118``); without that key, a target that
   has recorded no tree takes the first one it is served. A target that
   left a tree and joins it again has dropped the state that refuses an
   older publication; the mark it kept of the leave refuses one in its
   place, at every sync (``t7118``, ``t7124``). A target keeps the marks
   of the 64 trees it left last, so it takes any signed publication of a
   tree it left before those. A target
   that processed an operation the second branch does not have refuses
   it, as its operations up to the target's cursor do not fold to the
   ``history_root`` the target holds, in a segment and at a segment's
   base alike; a target behind the point where the branches part takes
   either. A registry can still withhold the latest publication or a
   segment, which stops a walk, and keep serving a stale tag,
   which a target takes for current until a later one reaches it. A
   registry that answers slowly holds each transfer of a timer's
   command, and the config operation lock every other command waits for
   up to 30 seconds, until that transfer's deadline: a minute plus the
   time its largest response, 16 MiB, or its package's size, takes at
   128 KiB a second (``t7010``).
   Detection: compare the upatch payloads and tree operations that
   ``attest verify`` certifies with what you published, and the pushed
   index with the versions you released.

.. _tm-r9:

R9 Classical pieces
   The WebPKI certificates of registries and collectors authenticate
   the transport, not the artifacts. Hosts opted into
   ``tls.classical_hosts`` get a classical key exchange over P-384,
   P-521 or X25519, whichever the server selects. An adversary that
   records this traffic and later breaks the curve it used, with a
   quantum computer or through cryptanalysis, can decrypt it. The
   attestation key is ECDSA P-384, because TPM chips in deployed
   machines have no post-quantum signature algorithm, the NV writer's
   authorization is ECDSA P-384 too, and credential activation uses the
   P-384 or the RSA-2048 endorsement key. The target chooses the key
   it presents, so only a verifier that pins the name of the key on
   P-384 or passes ``--require-p384-ek`` refuses the one on RSA-2048.
   The evidence is therefore classical even though the artifacts it
   describes are not. An adversary that computes the private
   attestation key from its public part can sign evidence for a state
   the target is not in (:ref:`G5 <tm-g5>`). One that computes the
   private NV writer key gains nothing: its seed is not secret, so the
   TPM already signs for anyone who recreates it, and the register still
   needs an ``NV_Extend`` that ``lsm/tpm_command`` refuses to a task
   without authority (:ref:`T5 <tm-t5>`). An adversary that forges a
   WebPKI certificate can impersonate a registry or a collector. It
   receives the credentials a target sends and can do what
   :ref:`R8 <tm-r8>` and :ref:`R17 <tm-r17>` describe, but it cannot
   make a target accept an artifact.

.. _tm-r10:

R10 Endorsement key trust
   Credential activation ties the attestation key to the endorsement
   key in the evidence, and the endorsement certificate ties that key
   to a manufacturer. ``shirudo attest challenge`` makes no challenge
   unless the certificate chains to the issuers given with
   ``--ek-ca``, the key is pinned with ``--ek-name`` from an inventory,
   or the operator waives the check with ``--trust-presented-ek``,
   which proves only that the same party answers each time. Virtual
   TPMs usually have no certificate: an operator then needs the name
   from whoever made the TPM. With ``attest enroll`` an enrollment
   service supplies it, from the EC2 API for a NitroTPM, or checks the
   certificate and an inventory (:ref:`R26 <tm-r26>`). Which issuers,
   which inventory and which service to trust is the operator's
   decision. Independent of that choice, a chain is refused if it has a
   key with less than 112 bits of security, such as an RSA key shorter
   than 2048 bits, or a SHA-1 or MD5 signature on a certificate below
   the trusted issuer.

.. _tm-r11:

R11 The anchor shares PCR 9
   PCR 9 also carries the initrd measurements and systemd's NvPCR
   events. ``attest verify`` proves the anchor exactly only when nothing
   is measured into PCR 9 after ``init``; otherwise it reports a note
   and leaves the replay of the systemd measurement log, which the
   evidence carries, to the verifier. ``--strict-anchor`` turns the
   note into a failure. Mitigation: :ref:`D3 <tm-d3>`.

.. _tm-r12:

R12 A process before init can bind first
   A process that runs before ``init`` in the same boot phase can define
   and write the register first. ``init`` then rebinds it with a
   warning, which discards what was written. Anything the earlier
   process extended into PCR 9 changes the binding value, which
   ``--expect-bind-pcr=9`` with the expected value rejects. A record of
   this boot that such a process leaves names an NV writer it cannot
   know, since ``init`` draws the writer's seed at random each boot, and
   ``init`` then refuses to bind, a denial of service. From the initrd
   such a process is part of the TCB (:ref:`A6 <tm-a6>`); from the root
   file system it is :ref:`R7 <tm-r7>`.

.. _tm-r13:

R13 Revocation reaches a target only through a config
   A revocation arrives with a signed config that the target activates,
   live with ``shirudo image update`` or at boot. ``shirudo keys
   revoke`` refuses. A live activation unlinks the key from ``.bpf``,
   measures a ``key_revoke`` event and then purges the key's upatches,
   each with an unload event. If that extension fails, the key stays
   unlinked, the revocation is unmeasured and the purge does not run.
   The archive scan checks each signer under the register lock. The
   scan lists, reads and removes the archives through the archive
   directory opened below the state root, each lookup on its parent's
   mount (R22), so a mount over the directory or an archive fails the
   check with ``EXDEV`` before anything changes (``t5104``). A state
   root that does not resolve fails it too, where the scan would
   otherwise find no archive to purge. The purge detaches what runs
   under a name only when it is the payload of the archive whose signer
   it checked. The check first undoes the pins a stopped load left, as
   every upatch command does, so pins of another payload fail the purge
   only when they appear after it, with nothing changed; a Java jar that
   is missing or another leaves the archive to go alone. The jar is read
   by path (R22). An archive that does not parse, is filed under another
   name than it signs or carries no signer cannot be purged by key, so
   an activation with revocation records checks every archive first,
   before it extends the config PCR and again before it unlinks the
   first key, and refuses without changing anything while one is there.
   An error that the check could not foresee still fails the purge
   part-way, and the activation stays pending. A boot activation does not make that check: it enrolls
   no revoked key, so nothing such a key signed passes the signature
   check of a restore, and an archive the purge cannot attribute is left
   for the restore to ignore as long as nothing runs under its name. A
   node boots with such an archive, less the upatch it held; a refusal
   would fail ``init`` at every boot, with no command that removes the
   file.
   BPF loads require a complete CMS envelope, and the purge reads an
   archived signature by the same rule.
   At boot the revoked key is not enrolled, and the init event's
   certificate list shows it. A target that has not activated the
   config still trusts the key. Historical vouches are :ref:`U13 <tm-u13>`.

.. _tm-r14:

R14 Configs roll back
   shirudo accepts any validly signed config. A live activation cannot
   add a key to ``.bpf`` this boot, but it can roll back every other
   setting: repositories and their certificates, the tree subscription,
   export endpoints, the eventlog limit and revocation records, and the
   selection persists across reboots. An older config that names another
   tree by ``tree_id`` takes the target back to that tree: the target
   leaves the one it follows, unloads what it loaded and joins the older
   one again, at no publication older than the one it left that tree
   at while that tree is among the 64 it left last. An older config
   without ``node_bound`` lets the target take publications that name no
   node again (:ref:`R1 <tm-r1>`). The selection journal under
   ``/var/lib/shirudo/config-update`` is not authenticated, so a change
   to it between boots selects any config in the cache under
   ``/var/lib/shirudo/images``, its trusted set included. The config
   certificate itself changes only with the runtime image and a reboot.
   Detection: ``--expect-config-root`` with ``--expect-config-pcr``.
   Mitigation: :ref:`D2 <tm-d2>`.

   The records key goes back with the config. One with an earlier key has
   the maps of confidential upatches sealed to that key, and one from
   before the first key stops their export.

.. _tm-r16:

R16 Any artifact ever signed loads at any time
   There is no version floor, no expiry and no per-target authorization.
   Neither shirudo nor the kernel checks a certificate's validity
   period. Root can roll a upatch back to an older vulnerable version or
   load a signed debug upatch. The confidential mark belongs to one
   artifact: root can load a build of the same upatch that was signed
   without it, or another signed upatch that records the same, and read
   those maps. Detection: the load is measured, and a verifier with an
   expected state sees it. The only way to retire one artifact is to
   revoke the key that signed it.

.. _tm-r17:

R17 Telemetry has no proof of origin
   Map snapshots are unsigned and not bound to the TPM, but for the maps
   of a confidential upatch: the TPM's records index holds a chain of
   their envelopes (:ref:`T13 <tm-t13>`), so root can withhold them, but
   not change, forge or drop one without a receiver seeing it. A
   keepalive carries a quote of the SHA-256 of its body by the
   attestation key of ``attest``, created for each keepalive, over no
   PCR, and ``shirudo-quote-check`` verifies it without a TPM. A quote
   that checks proves that the body is unchanged since that key signed
   it, and its clock orders the keepalives of one key. A keepalive sent
   again checks as it did the first time: a backend has to take a
   record's age from when its clock first arrived, as the example
   backend's check 2 does, or a silent node reads as alive. It does not
   prove that the key lives in a genuine TPM: only ``attest challenge``
   ties the key to an endorsement key, and a backend treats every node
   as ``untrusted`` until an operator, a builder's records or an
   enrollment service (:ref:`R26 <tm-r26>`) has done that. Nor does it
   vouch for the body: root on the target can have the TPM quote a body
   it wrote. ``host.name`` is the target's host name, and the
   credentials come from files root reads. ``map_export.otel_insecure``
   turns certificate verification off. Root can withhold, drain or forge
   other telemetry. Only ``attest verify`` is evidence.

   The example backend files a keepalive under the tenant its key
   enrolled into, and under none for a key that has not enrolled. Only
   the quote ties a record to its key, and so to its tenant. Check 7
   holds a node only against the nodes of its tenant, so the records
   of one tenant's nodes do not make another tenant's node an outlier. A
   tree is loaded for one tenant, and the checks and ``node_vulns`` hold
   a node only against its own tenant's tree, so another tenant's
   publication under the same ``tree_id`` moves neither. An image's SBOM
   is stored for one tenant, and ``node_vulns`` reads a node's packages
   only from its own tenant's SBOMs, so another tenant's SBOM under the
   same image key does not change what ``node_vulns`` reports for the
   node.

.. _tm-r18:

R18 BPF outside the gates
   ``lsm/bpf`` and ``lsm/bpf_prog_load`` admit every call whose
   ``kernel`` argument is set, but for ``BPF_MAP_GET_FD_BY_ID``
   (T13). That includes in-kernel light skeletons
   loaded through ``kern_sys_bpf()``, such as the ``bpf_preload`` module,
   which a signed module can bring in (:ref:`A4 <tm-a4>`). Classic BPF,
   for seccomp filters and ``SO_ATTACH_FILTER``, does not use ``bpf()``.
   Program descriptors other than XDP and tc stay open to root, and the
   attach paths outside ``bpf()`` that take one, socket options and
   netlink among them, accept only program types those paths support.
   The operator's build refuses sections of those types except XDP and
   tcx, whose descriptors ``lsm/bpf_prog`` guards; the kernel does not
   refuse these types in a signed loader.

.. _tm-r19:

R19 Raw device and offline writes bypass the seal
   The seal guards file operations. A write to the block device under
   ``/var/lib/shirudo`` while it is mounted (:ref:`A10 <tm-a10>`), or
   any change between boots, bypasses it. Removing the label from the
   state root offline makes the next bootstrap run of ``init`` label
   everything under it, and so does another tree at ``/var/lib/shirudo``
   on the next boot, which root chooses on the running system too: the
   root file system's ``fstab`` decides what the initrd mounts at
   ``/var`` and below (``x-initrd.mount``). Only the rename of a
   directory above the state root on its own file system is refused
   (:ref:`T3 <tm-t3>`). Across reboots only signatures and the register
   protect state: upatches are verified at load and measured in the init
   event, and the package, tree and config selection state is not
   authenticated. Nor is the number of the last interval of the records
   chain: after a reboot onto an earlier one the numbers repeat, so
   envelopes dropped since the last time the TPM certified the chain
   leave no gap in them. An envelope that a certification covers is
   missed whatever the file says.

.. _tm-r20:

R20 The TPM owner password is not a secret on the target
   ``tpm.owner_auth`` lives in the runtime image's ``shirudo.conf``,
   where root reads it. shirudo uses it in HMAC authorization, but this
   does not hide it on disk. Root can undefine the register, which makes
   every measuring command refuse until the next TPM reset, or use the
   owner hierarchy.
   An image shared across a fleet shares the password.

.. _tm-r21:

R21 upatches can be neutralized by changing their targets
   A upatch stays loaded and measured while root makes it ineffective:
   by unloading the module a kprobe targets, by replacing the binary a
   ``uprobe``, ``uretprobe``, ``uprobe.multi`` or ``uretprobe.multi``
   target names with a new inode. The next boot restore probes the
   file the path names then. When that file is gone or has another
   build ID, the restore leaves the upatch out instead of failing
   ``init``, which would lock the host out of every command for a file
   root can replace at will, and removes its archive. The archive of a
   upatch a tree loaded is held instead (T4): the tree's sync loads it
   again once the file is the build again, and the upatch is out only
   until then. A reboot onto a
   replaced binary therefore takes the upatch off the target, and
   nothing on the target refuses it: the ``init`` event's set, the
   keepalive's digest and count of the loaded upatches and the evidence
   are without it, so ``attest verify`` fails for an operator who names
   the upatch among the artifacts expected, and ``status`` lists the
   upatch as not restored under ``BinariesCovered`` with the verdict
   ``degraded``.
   That entry lasts for the boot; from the next boot on only the loaded
   set shows that the upatch is missing, so an operator who reads the
   verdict alone does not see it. Before a reboot, the evidence does not
   show a replaced file: the register records the load, not the file its
   probes are in, and ``attest verify`` gives the verdict it gave
   before. ``status`` shows it: its ``BinariesCovered`` check compares
   the file the path names with the device and inode the load recorded
   on the pin directory, lists a file that was replaced or rewritten and
   gives the verdict ``degraded``, which the keepalive carries in its
   TPM-quoted body. A file root moves away from the path is not listed,
   and a process root starts from the copy it kept elsewhere runs
   without the probes: the condition says what the signed path names,
   not what runs. Root can stop the keepalive, which its collector sees
   as silence. Disabling kprobes through debugfs is a debugfs write,
   which ``bpf2``'s lockdown refuses (:ref:`A4 <tm-a4>`). The module and
   debugfs cases are readings of the kernel source and are not tested;
   ``t5108`` replaces a probed binary, ``t3122`` reads the condition,
   ``t5109`` reboots with one probed binary gone and another replaced by
   another build, and ``t7134`` reboots a tree's upatch onto another
   build and has the tree's sync load it again.

   XDP coverage is reconciled, not continuous. A device added after load
   runs without the upatch until ``upatch reconcile`` next runs, and is
   unfiltered until then: normally seconds after its udev event, and up to
   one pass plus 60 seconds when udev gives no signal, as for a veth
   peer moving namespace. A device stays uncovered while its XDP slot is
   occupied, it has no native XDP, its driver refuses the program, or
   root stops the timer and the udev rule. ``status`` lists every such
   device under ``XdpCovered`` with the reason the device reports and
   gives the verdict ``degraded``, which the keepalive carries; root
   can stop the keepalive as well, which its collector sees as silence.
   At boot restore a device whose driver refuses, or that a upatch
   restored before holds, fails ``init``: the register stays unbound, so
   attestation fails, and that upatch and every archive after it in name
   order stay unloaded that boot. Neither a setting that survives a
   reboot, in the NIC's firmware or the hypervisor, nor a second upatch
   that selects the device can therefore take it out of a upatch
   unseen, at the price of a host that boots without those upatches. A
   device whose driver name or devlink port cannot be read is the
   exception: no class can be given to it, and any device's failing
   lookup would otherwise stop ``init``, so it sits out with a warning
   and ``status`` lists it as ``not classified`` under every XDP
   upatch. A veth end moved to another namespace
   keeps its XDP or tcx link, so a pair can hold two attachments, one of
   them running in that namespace. Reconcile adds no register event: TPM evidence covers
   the signed class mask and loaded artifact, not the device inventory or
   which devices are covered. ``t3111`` and ``t3112`` exercise selection,
   reconcile and unload, ``t3126`` the same for tcx, a move to another
   namespace and back included; driver behavior
   across a namespace move is tested only for veth. tcx coverage is
   reconciled the same way, but a tcx program is never kept off a device:
   its chain takes any number of programs, so a device stays uncovered
   only until reconcile runs, while root stops it, or while the kernel
   refuses to list its chain, which ``status`` names under
   ``XdpCovered``.

   Every XDP program is loaded with multi-buffer support and a selected
   device must report it. At boot restore one that does not fails
   ``init``. After boot it stays uncovered, with a warning, and ``status``
   lists it. The check is made at attach only: a device that later
   stops reporting it keeps its link, as a bond that later enslaves such a
   device does, and what happens to a frame too large for one buffer is
   then the driver's choice. It may drop the frame or never run the
   program on it.

   No record says which per-device XDP link pins should exist, because
   they come and go with devices. A pin that disappears while its device
   remains looks like a device not yet attached: ``init`` and ``status``
   do not report it, and the next reconcile attaches again. This assumes
   the private bpffs guards hold: removing or renaming a pin needs runtime
   authority, and an attempt without it is refused and counted as
   ``PinUnlink`` or ``PinRename``. A task that has that authority, or gets
   past the guards, can detach an XDP link unreported until the next pass.
   Every other pin a upatch must hold is checked.

.. _tm-r22:

R22 Labeled inodes are interchangeable
   The label carries no identity. Any labeled inode passes shirudo's
   checks at any sealed path, and ``lsm/sb_mount`` does not guard the
   file system that holds ``/var/lib/shirudo``. In a mount namespace it
   creates, root can bind one labeled inode over another sealed path for
   a shirudo command it runs there. :ref:`U9 <tm-u9>` is one
   consequence; others are a hidden eventlog, which makes measuring
   commands fail, and package or tree state read from the wrong file.
   This is a reading of the code and is not reproduced. Root can bind
   only what shirudo labeled, and no target command writes a temporary
   file, which a sealed directory bound over ``/tmp`` would label with
   content from a registry (``t7002``).

   A bind mount over the state root in ``init``'s namespace, an idmapped
   one among them, was reproduced: every command refuses the state as
   foreign from then on.

   The lock that keeps the register in step does not depend on a label.
   With a lock file beside the eventlog, a command in root's namespace
   could lock a decoy and undo the pins of a load still in flight in
   another namespace, which would then measure a upatch nothing runs.
   The register lock is the root of the private bpffs, which takes no
   mount and no entry from root, so a command in any namespace waits for
   the same inode (``t6128``).

   BPM commands on an enforcing target lock the state root directory
   itself. ``init`` records its device and inode in the frozen identity
   map before enforcement starts. BPM verifies both on the open
   directory, which also has to carry the seal and reside outside bpffs.
   Package install and upgrade stage the archive, extract the version,
   read its certificate, load its members and unload the version they
   replace relative to directories they open once below that root. The
   digest they check is of the bytes the extraction reads, taken from
   the descriptor that wrote them. Package uninstall opens its
   directives and removes the package tree relative to held directory
   descriptors. Those lookups reject mount crossings below the state
   root, including binds on the same file system and one file bound over
   another (``t7115``, ``t7116``). BPM reads and replaces its package
   state file relative to the verified BPM directory as well. ``bpm tree
   sync`` still names the artifact it checks and then loads by its path
   in the cache. What keeps a tree's upatch until that tree's delete
   (T4) is looked up the same way: a load writes the archive and its
   tree record, an unload reads and removes the archive and the held
   archive, boot restore holds an archive and marks a held one, and
   ``bpm tree sync`` reads and writes ``bpm/upatch-tree/state.json``
   and ``pending.json``, appends to ``tree-eventlog`` and ``outcomes``,
   reads ``bpm/tree-leaving.json``, and the ``pending.json`` and
   ``tree-eventlog`` its recovery of a stopped operation reads, lists
   the archives that record the tree a leave takes away, and
   loads a held archive again, each
   relative to directories opened below the verified state root that
   reject a mount crossing. A mount over
   the archive directory, over a file in it or over the held archive
   then fails the lookup with ``EXDEV``, and an entry counts as gone
   only when the sealed directory holds none of its name (``t7132``,
   ``t7133``, ``t7134``).
   Some reads of the archive directory still go by path: boot restore's
   scan of the archives, ``shirudo upatch list``, the archive count in
   ``status`` and a Java agent's jar, and of the
   tree's files ``outcomes``, the status files and the artifact cache.
   The boot eventlog is read below the verified state root as well
   wherever its records are replayed or searched, the recovery's
   fallback included: a labeled file bound over it fails the read with
   ``EXDEV``, and an operation is not taken for one this boot never
   measured (``t7133``). ``status`` still reads it by path for display,
   and its size check and the appends still name it by path.

.. _tm-r23:

R23 Policy labels follow the inode
   A policy label is an xattr of the executable's inode, applied at
   every load and boot restore of the upatch that declares it. A copy
   of the executable, or the new inode a package upgrade or an editor
   leaves in its place, carries no policy until the upatch is loaded
   again, and neither does a file that comes to match a pattern after
   the load. A hard link or a rename that root makes of an inode
   without the seal label moves the policy to another path, and a
   regular file root gives a name a pattern matches is labeled at the
   next load. A file
   system that root makes and mounts, a loop image say, carries the
   xattr on its own executables, written where no seal ran, and an
   execution from it takes whatever bits root put there. A task
   keeps the bits it accumulated, a socket keeps the snapshot of its
   creator, and a socket passed from another task carries that task's
   bits. Root can therefore give its own processes any bits: an
   enforcement upatch decides what an execution without policy bits
   may do, lets a bit restrict rather than exempt, and the operator
   reloads after a change to a labeled path. Detection: ``status``
   lists under ``BinariesCovered`` each file a signed label names, or a
   regular file its pattern matches, that does not carry the label's
   bit, and gives the verdict ``degraded``, which the keepalive
   carries (``t3122``). It reads the signed paths only: a labeled copy
   under another name and the bits a task already holds are not
   listed. None in the evidence: the register records the load, not
   the inodes that carry its labels, and ``attest verify`` gives the
   same verdict with and without them.

.. _tm-r24:

R24 A Java agent reaches only the JVMs its options reach
   The options that name the agents are
   ``/run/environment.d/shirudo.conf``, which is not sealed, and which
   systemd's user managers read. Root can change or remove it, set
   ``JAVA_TOOL_OPTIONS`` for a JVM it starts, or start one without a
   user manager. A JVM running when the agent loads takes it only through
   its attach listener: the jar must name an ``Agent-Class``, the
   operator must not have loaded it with ``--no-java-attach``, and a JVM
   that does not see the jar, as in a container, one started with
   ``-XX:+DisableAttachMechanism``, or with ``-Xrs`` on a JVM that opens
   no listener at its start, and one that refuses the load keep the
   agents they started with. An agent stays in a JVM until the JVM
   restarts, past an unload, a purge and a load of another payload under
   the name: the code of a revoked signer runs on in the JVMs that have
   it. A process that handles
   ``SIGQUIT`` when ``load`` reads its status and executes another
   program before the signal arrives is ended by it. A user manager reads the options when it starts: one
   started before a load starts its JVMs without the agent until it
   restarts, and another ``environment.d`` file can set
   ``JAVA_TOOL_OPTIONS`` over shirudo's. An agent is Java code in the JVM it guards, which
   the application can undo. A Java upatch is therefore a mitigation in
   the applications that start with it, not a boundary against root,
   which only a BPF upatch is. Detection: the ``java-watch`` upatch of
   :src:`upatches/java-watch` lists the running JVMs with the sealed
   agent jars each opened. It finds a JVM by the name of its
   ``libjvm.so``, so a renamed copy runs unlisted, and lists a JVM that
   started before it loaded without its agents, which that JVM opened
   before it could see them. Without it, a JVM's ``-javaagent``
   arguments, ``jcmd <pid> VM.command_line``.

.. _tm-r25:

R25 ML-DSA-87 and SHA-2 as single points of failure
   Every loader, Java upatch, index, tree publication, vouch and config
   root is authorized by one ML-DSA-87 signature. With OpenSSL 3.x the
   signature covers the SHA-512 digest of the content. SHA-256 ties a
   loader to its payload, the register to its events and an image to
   its dm-verity root. If ML-DSA-87 signatures can be forged,
   :ref:`G1 <tm-g1>` and :ref:`G7 <tm-g7>` no longer hold on any target.
   With a second preimage for SHA-512, an existing signature is valid
   for other content. With one for SHA-256, a signed dm-verity root or a
   measured event matches other content (:ref:`G1 <tm-g1>`,
   :ref:`G5 <tm-g5>`, :ref:`G7 <tm-g7>`). Neither algorithm has a
   fallback. The TLS key exchange combines ML-KEM with an elliptic
   curve, so an adversary has to break both (:ref:`T7 <tm-t7>`), but an
   artifact carries only one signature. The kernel shirudo requires does
   not allow a second signature of another kind on a loader. Its X.509
   parser accepts RSA, ECDSA, EC-RDSA and ML-DSA keys, but no hash-based
   scheme. It also accepts a PKCS#7 message as soon as one of the
   signers chains to the keyring, so it cannot be told to require two. A
   move to another algorithm needs a shirudo release that accepts it, a
   kernel that verifies it and a new runtime image on every target. A
   signed config cannot switch the algorithm.

.. _tm-r26:

R26 An enrollment service is trusted with enrollment
   An enrollment service decides which attestation keys a backend
   reads as ``enrolled``. Whoever controls it can enroll any key, as an
   operator running ``enroll-put`` can. What it cannot do is make
   ``attest verify`` pass for a key that is in no TPM it vouches for:
   the answer it verified, with the nonce and the credential of its
   challenge, verifies again offline.

   A node's request is not authenticated. Anyone who reaches the
   service can claim any EC2 instance or endorsement key, and gets a
   credential challenge that only the TPM behind that key answers. On
   the ``tpm`` provider the certificate shows that the key is in a
   genuine TPM, and the service's own records that the machine is the
   operator's, so a wrong record enrolls a wrong machine. On the
   ``aws`` provider the EC2 API vouches for the key, and whoever can
   launch an instance the service accepts can enroll it.

   A node can name its tenant with the tenant's token, which every
   target of the tenant holds in its config image, so whoever reads one
   image holds it. A service that enrolls a key into the tenant a token
   names, without checking that the machine is that tenant's, lets a
   token that leaks bring a machine into the tenant. Detection: the
   service's records and its log.

.. _tm-r27:

R27 Self-enrollment takes input from the network with seal authority
   ``attest enroll`` runs from the runtime image, so it holds the task
   mark while it reads an enrollment service's replies. A flaw in how
   it reads them would run with that authority, as one in ``bpm`` or
   the OTLP export would. What it reads is small: a challenge and a
   result of bounded size, through ``json_parse()`` and the parser
   ``attest`` reads a challenge file with, each with a fuzz target and
   a proof, and on the ``aws`` provider the DMI board asset tag, held
   to the form of an instance ID. It writes one sealed file,
   ``/var/lib/shirudo/enrolled``.

   Nothing the target sends is trusted by the service, and nothing the
   service answers changes what the target enforces. TLS to the
   service, under the authority ``enroll.ca_file`` names, keeps the
   evidence private, which carries the eventlog, the measurement logs
   and the config history, and keeps another party from answering
   ``enrolled``, after which the target would not ask again until
   ``attest enroll --force``. It does not protect the binding, which
   rests on the credential. With a config image active the authority
   is read from the image's verified root, so that root cannot name its
   own in the bootstrap file or mount one over the path. ``/var/lib/shirudo/enrolled`` and the line of
   ``shirudo status`` it feeds are what the service told the target,
   not evidence of enrollment. Root can remove the file, which only
   makes the target enroll again. Detection: ``shirudo.nodes`` in the
   backend and the enrollment service's records.

.. _tm-r28:

R28 A tree service is trusted with the choice of a tree
   A target whose tree subscription names a tree service asks it which
   tree to follow. Whoever controls the service decides what each
   target that asks it is told. What the service
   cannot do is make a target load an unsigned upatch: the tree it names
   is fetched from the registry and verified against the config's signer
   set as any tree is, the tree ID it names is held against the
   publication, and a target that follows a tree leaves it only for a
   tree whose signed publication lists that tree in ``accepts``
   (``t7119``). A target refuses a tree published for another target,
   and with ``node_bound = yes`` one published for none, so the service
   cannot give a clone a tree bound to its source (:ref:`R1 <tm-r1>`). A
   leave records the tree it joins as the target's tree before it
   applies anything of it, so a join that stops or fails leaves no
   target without a tree for the service to place anywhere, and none on
   an older generation than the leave checked. Within
   that, the service decides. A target that follows
   no tree yet takes whichever signed tree it names, an old or an empty
   one included. Between trees that accept each other it can move a
   target back and forth, and each move unloads what the left tree
   loaded and adds records to the eventlog (:ref:`U6 <tm-u6>`). A
   target keeps the marks of the 64 trees it left last, so a service
   that moves it through 64 other trees after it left one can then send
   it back to that tree at any signed publication of it, one older than
   the target left it at included; the leave that drops the mark prints
   a line that names the tree. It can answer ``unassigned`` or not at
   all. The target then stays on its tree with what the tree loaded and
   applies no operation appended to
   it meanwhile, though the registry holds it, as with a registry that
   withholds (:ref:`R8 <tm-r8>`). It does not go on from the assignment
   it last had. ``shirudo-bpm-tree-sync.timer`` asks the service again
   every minute, after a sync that failed as after any other, and the
   target follows the tree the first answer names (``t9121``). The
   service names the registry the target fetches the tree from, so a
   target presents the registry credentials of
   ``/etc/shirudo/bpm/environment`` to a host of the service's choosing;
   credentials given for one host in an auth file go to that host alone.
   A target's query carries its tenant's token and proves no key, so a
   service that answers by the token tells which tree that target
   follows to anyone who can reach it and holds the token from any
   config image of the tenant and the name of one of the tenant's
   attestation keys. Detection: a target's keepalive names the tree it
   follows, and its evidence carries a ``tree_leave`` event for every
   tree it left.

.. _tm-r29:

R29 Tree sync takes an answer from the network with runtime authority
   ``bpm tree sync`` runs from the runtime image, so it holds the task
   mark while it reads a tree service's answer, as it does while it
   reads a registry. What it reads is one document of at most 4 KiB,
   through ``json_parse()`` and a parser with a fuzz target and a proof
   (``tree-service-replies``), which takes a tree ID, an ``oci://``
   repository and a reference of plain bytes and no other value. TLS to
   the service, under the authority ``ca_file`` of ``upatch-tree.conf``
   names, keeps another party from answering in its place (``t7119``).
   With a
   config image active the authority is read from the image's verified
   root (``t7119``), not through a path, which root can mount over. Of
   the answer the sync keeps the repository and the reference, in
   ``state.json``, after it has fetched and verified the tree there.
   The tree ID a target records is the one of the signed publication.
   Detection: the ``assignment_`` phases of a failed sync in the
   journal.

.. _tm-r30:

R30 No node checks a snapshot against the segments it stands for
   A node that joins a tree walks back to the newest segment that names
   a snapshot and loads the snapshot's operations. The publication's
   signature covers the snapshot's digest, and the node checks its
   tree, ``seq``, ``history_root`` and operation digests, but
   ``history_root`` folds every operation up to the base and does not
   show which of them are still in effect. The node fetches no segment
   before that one to compare. A snapshot that leaves out an ``add``,
   or keeps one a ``delete`` withdrew, is
   therefore taken by every node that joins through it, while the
   nodes already on the tree, which never read a snapshot, are
   unaffected. Only a holder of the signing key can publish one, by a
   fault of ``bpm tree append`` or on purpose, and that holder can
   sign any operation as it is (:ref:`ADV-F <tm-adv-f>`); what the
   snapshot adds is that the difference reaches joining nodes alone and
   no operation of the tree shows it. Detection: ``bpm tree show
   --walk`` prints every segment, from which the operations in effect at
   a base follow by the rule of :doc:`/reference/formats/upatch-tree`; a
   joined node's evidence holds a ``tree_op`` event for every snapshot
   operation it applied; its keepalive names ``join_seq``. The example
   backend holds a joined node's record against the snapshot as it was
   published and its root against the nodes of the same ``join_seq``
   (checks 4, 6 and 7 of :doc:`/operate/backend/read/status`), and
   compares no snapshot with the segments before it: a joined node
   passes whether or not the snapshot is right. Mitigation, not built:
   a node already on the tree compares the snapshot with what it has
   loaded when it crosses into the segment that names it.

.. _tm-r31:

R31 Root decides which devices a cgroup opens
   Root, or a privileged container, which holds ``CAP_BPF`` and
   ``CAP_NET_ADMIN`` in the initial user namespace, can load a cgroup
   device filter and attach it to any cgroup, shirudo's units' among
   them, or detach another's. A filter refuses; it cannot grant what
   the kernel's other checks refuse, read memory or leave a trace, so
   the effect is a denial of service, such as refusing ``/dev/tpmrm0`` to
   ``shirudo``, or a container or unit left without its device rules,
   which is root against that container. Detection: ``bpftool cgroup
   tree``; none from shirudo.

.. _tm-r32:

R32 A upatch that only observes loads after the root file system starts
   Boot restore leaves a upatch signed to only observe, which a tree
   loaded, for the tree's next sync (T4). From the start of the root file
   system to that sync it records nothing, as at the first boot of a
   target, whose tree's first sync loads it. Until then root can do what
   the upatch would have recorded, and it can put the sync off: it can
   reboot at will, stop or mask the timer that starts the sync, remove the
   ``upatch-tree.conf`` of a target without a config image, or keep
   the sync from the archive with a mount over it, which status reports
   as a upatch that was not restored. The evidence shows it. The ``init``
   event lists the upatch as deferred and only its load extends the
   register for it, so evidence taken before the load says that the upatch
   is not loaded, and evidence taken after it that the upatch was loaded
   since. How long the boot ran before the load is in the sealed records
   of a confidential upatch (``loaded_boottime_ns``,
   :doc:`/reference/formats/sealed-records`), which root can neither read
   nor change; for any other upatch no evidence has it.
   The signer decides what is marked: the build refuses the mark only for
   an object that plainly does more than observe (:ref:`only-observes`).
   A upatch that enforces and is marked anyway is missing at the start of
   the root file system as well.
   Detection: ``attest verify`` reports each deferred upatch it was told
   to expect with ``which is not loaded`` or ``which was loaded since``,
   and ``status`` lists those not loaded under ``deferred``. What ran
   before the load: none.

Threats to resolve
------------------

These gaps are in the code today and are not closed. Each entry says
what it affects, the consequence, whether it is confirmed in the code
or a reading of a code path that is not reproduced yet, and what a
deployer can do meanwhile.

.. _tm-u1:

U1 Verification passes without a pinned key or an expected state
   :Affects: ``shirudo attest verify``.
   :Consequence: ``--ak-name`` is optional and its absence only warns;
      a passing check then does not show that a TPM signed the document,
      because a software P-384 key can carry the required attribute
      bits. Without ``--cert``, ``--upatch`` or ``--expect-chain`` the
      register's value is reported, not checked. ``--require-initrd``
      reads ``bound_in``, which no digest covers.
   :Status: Confirmed in code.
   :Meanwhile: Always pass ``--ak-name``, an expected state,
      ``--expect-bind-pcr=9=<value>`` and ``--expect-bind-pcr=11=<value>``,
      and ``--expect-config-root`` with ``--expect-config-pcr``. See
      :doc:`/operate/run/attest`.

.. _tm-u3:

U3 The environment reaches authorized processes
   :Affects: The bpm and export units and any runtime command root
      starts.
   :Consequence: ``BPM_OCI_SCHEME=http`` turns TLS off,
      ``BPM_OCI_CA_FILE`` adds a trust anchor, proxy variables redirect
      the traffic, and credentials come from the environment and auth
      files. The bpm units' environment file is writable by root, and a
      drop-in can add variables to any unit. ``TSS2_LOGFILE``
      (tpm2-tss), ``SSLKEYLOGFILE`` (libcurl) and
      ``SYSTEMD_MEASURE_LOG_USERSPACE`` (the anchor record of ``init``),
      which open a file root names with the process's authority, are
      refused on a target like shirudo's own overrides (``t6136``): with
      the first set, ``shirudo status`` wrote the library's log into a
      sealed file. The personality the caller sets is dropped at start
      (``t6151``): under ``UNAME26``, ``uname()`` reported a 2.6 release
      to the tree selector, and an operation it skipped for that release
      stayed skipped.
   :Status: Confirmed in code for shirudo's own variables; the library
      log file was reproduced on a test VM and is refused now.
   :Meanwhile: Keep ``/etc/shirudo/bpm/environment`` absent or empty
      and owned by root, give the shirudo units no drop-in that sets
      variables, and watch who runs runtime commands.

.. _tm-u6:

U6 The eventlog becomes unreadable at 8 MiB
   :Affects: Every reader of the eventlog: replay, ``shirudo status``,
      ``shirudo attest`` and ``init``.
   :Consequence: The readers stop at 8 MiB, ``eventlog.max_bytes`` has
      no default, the log is never rotated, and the ``tree_op``,
      ``tree_leave`` and ``key_revoke`` events do not check the limit. Root
      can grow the log by
      applying published load and unload pairs. Past 8 MiB, status,
      replay and attestation fail across reboots. With a limit set,
      measuring commands and ``init`` refuse ``eventlog_full`` instead.
   :Status: Confirmed in code for the limits; the effect is a code-path
      reading, not reproduced.
   :Meanwhile: Watch the size of ``/var/lib/shirudo/eventlog``.

.. _tm-u9:

U9 init can rebind the register after hiding this boot's record
   :Affects: The one-binding-per-reset rule (:ref:`T5 <tm-t5>`).
   :Consequence: ``init`` decides whether it bound the register this
      boot from the eventlog and the boot ID it reads by path in its
      mount namespace. When it finds no record, it undefines and
      redefines the register under the current PCR values
      (:ref:`R22 <tm-r22>`). Once the earlier init record is dropped
      from the document, the evidence of such a binding passes every
      check except a pin of the binding PCRs.
   :Status: Code-path reading, not reproduced.
   :Meanwhile: Always pass ``--expect-bind-pcr=9`` and
      ``--expect-bind-pcr=11`` with the initrd's values, or
      ``--expect-pcr=9`` with the predicted value.

.. _tm-u10:

U10 Kernel prerequisites are not checked
   :Affects: :ref:`A5 <tm-a5>`, :ref:`A9 <tm-a9>` and :ref:`A10 <tm-a10>`.
   :Consequence: A target with 32-bit compatibility, with a resume
      device in its UKI or with writes under mounted file systems
      allowed initializes without an error and without the protection
      those assumptions give.
   :Status: Confirmed in code: the pre-flight checks none of them.
   :Meanwhile: Build the kernel and its command line as
      :doc:`/operate/plan/hardening` describes.

.. _tm-u11:

U11 The boot continues when init fails
   :Affects: ``shirudo-initrd.service`` and the root file system's
      ``init`` (:ref:`R6 <tm-r6>`, :ref:`R7 <tm-r7>`).
   :Consequence: The initrd unit is wanted by ``initrd.target`` and has
      conditions, so a failure or a skip lets the target boot
      unprotected. A first ``init`` from the root file system is not
      refused and takes its settings from the root file system. An
      ``init`` that crashes once it has pinned the identity map leaves
      the guards it attached so far, and every later ``init`` of that
      boot refuses, so enforcement stays partial until the next reboot.
   :Status: Confirmed in code; what a crash leaves is a code-path
      reading, not reproduced.
   :Meanwhile: Attest every target after every boot with the bind PCRs
      pinned, and treat a missing keepalive as a signal. A deployer who
      prefers a halted boot can add an ``OnFailure=`` drop-in to
      ``shirudo-initrd.service``; this is not tested.

.. _tm-u13:

U13 A revoked signer's historical vouches remain valid
   :Affects: Vouched keys (:ref:`R13 <tm-r13>`).
   :Consequence: Vouches carry no time. A revoked key's vouch for another
      key still admits it when a config lists that key. This supports
      planned rotation but does not distinguish a legitimate earlier
      vouch from one made with a compromised signing key.
   :Status: Confirmed in code. Rotation preserves this existing rule.
   :Meanwhile: When a signer is compromised, also remove or revoke every
      dependent key whose authority should no longer be trusted. A
      planned overlap is not sufficient compromise recovery by itself.

.. _tm-u15:

U15 Certificates are fetched without a pin
   :Affects: ``tools/gen-initrd/install.sh --cert <url>`` and
      ``shirudo bpm key add oci://...``, which image mode refuses on a
      target.
   :Consequence: The target installs any certificate the URL serves.
   :Status: Confirmed in code.
   :Meanwhile: Pass a local file after checking its fingerprint.

.. _tm-u16:

U16 Boot restore is not all or nothing
   :Affects: ``init`` (:ref:`T6 <tm-t6>`).
   :Consequence: ``init`` restores archived upatches in name order,
      config upatches last, and stops at the first failure, other than a
      uprobe target that is missing or another build, for which it
      leaves the upatch out, and a config whose base it left out, which
      it leaves out with its base. The upatches it already restored stay
      attached and pinned while no register is bound, so they run
      unmeasured.
   :Status: Confirmed in code.
   :Meanwhile: Treat a failed ``init`` as an incident; attestation fails
      for want of an init record. See
      :doc:`/operate/troubleshoot/incident-tampered`.

.. _tm-u17:

U17 A stopped runtime command keeps its descriptors
   :Affects: The descriptor checks of :ref:`T2 <tm-t2>`.
   :Consequence: Runtime commands open link pins for short checks. No
      hook refuses signals, ``lsm/task_kill`` only counts them
      (``SealSignal``), and the kernel's own signals and the cgroup
      freezer pass uncounted, so root can stop such a command while it
      holds a link descriptor, and that link then stays attached after
      its pin is removed by an unload or a revocation.
   :Status: Code-path reading, not reproduced.
   :Meanwhile: A stopped shirudo process is visible in the process
      list; compare the loaded links with the measured set when one is
      found.

.. _tm-u20:

U20 The keepalive reports only the last 512 tree operations
   :Affects: The keepalive body (``base_seq``, ``base_root``, ``mask``)
      and what a backend can check of a node's loaded set.
   :Consequence: The body gives the node's outcome for each operation
      of a window of at most 512 operations up to the head of its tree.
      A backend that first hears from a node after the tree has grown
      past that window never learns which earlier operations the node
      applied. It can check that each window continues the last one
      and compare the node with nodes of the same labels, but not which
      upatches added before the window the node should run, so it
      cannot check ``set_sha256`` against them. Every node that joins a
      tree of more than 512 operations from its first operation is in
      that case. A node that joined through a snapshot reports the
      operations of the snapshot before the ones past its join, and is
      in that case once both together are more than 512 when the
      backend first hears from it. The node keeps
      every outcome in ``upatch-tree/outcomes``; only the body leaves
      them out.
   :Status: Confirmed in code.
   :Meanwhile: Compare such a node with its peers, and attest it with
      ``shirudo attest`` when its set matters: the register measures
      every upatch it loaded. See :doc:`/operate/run/attest`.

Deferred mitigations
--------------------

These are in scope and not built yet:

.. _tm-d1:

D1 Authenticated config PCR writers
   Restrict who extends the config PCR and bind its measurements to
   completed activations (:ref:`R4 <tm-r4>`).

.. _tm-d2:

D2 Config rollback prevention
   Refuse a config older than the one a target activated, and
   authenticate the selection journal (:ref:`R14 <tm-r14>`).

.. _tm-d3:

D3 The register as a systemd NvPCR
   Register the index as a systemd NvPCR, so that its name follows the
   UKI signing key instead of each boot's PCR values and systemd-aware
   verifiers find it in PCR 9, and measure the anchor through
   ``systemd-pcrextend`` so that systemd's log explains it
   (:ref:`R11 <tm-r11>`).

.. _tm-d4:

D4 Signed PCR policies
   Signed policies for the kernel and initrd PCRs, so that a verifier
   needs no golden values.

.. _tm-d5:

D5 In-kernel detach
   Detach and unpin from the signed unload directive in kernel context,
   which :src:`bpf/unload.c` holds a placeholder for, once ``bpf_sys_bpf()``
   supports it (:ref:`R1 <tm-r1>`).

.. _tm-d7:

D7 Pins without the mount tree
   Keep the enforcement links alive without depending on the bpffs
   mount (:ref:`R3 <tm-r3>`), tracked in `issue 22
   <https://github.com/shirudo-dev/shirudo/issues/22>`__.

.. _tm-d9:

D9 Perf events across exec
   Refuse task-bound perf events that a task opened before the exec
   that marks it (:ref:`T3 <tm-t3>`), tracked in `issue 11
   <https://github.com/shirudo-dev/shirudo/issues/11>`__. Such an event
   samples a marked task, and so does one on all tasks of a CPU. One
   that opens a kprobe, samples registers or samples the user stack is
   already refused to a task without authority (:ref:`T13 <tm-t13>`).
   What remains carries addresses, counts and times, except for the user
   part of a call chain, whose entries on x86-64 can be words of the
   task's memory. The hook sees an event when it opens, not the task
   each sample is taken from, so keeping marked tasks out of user call
   chains takes a change to the kernel.

.. _tm-d10:

D10 A payload type in the signed message
   Sign the payload type with the loader and the data, so that a
   signature made for a Java upatch verifies for no payload a BPF
   header can describe, and the reverse, without resting on the signed
   sections that follow (:ref:`T15 <tm-t15>`).

.. _tm-d11:

D11 Propagation changes through the new mount API
   The pivot and legacy propagation guards cover the initrd handoff
   (:ref:`T2 <tm-t2>`). The pinned kernel still needs an LSM hook for
   propagation changes through ``mount_setattr(2)``, including recursive
   changes. Compare both interfaces when testing a kernel with that
   hook. See the `propagation review on PR 213
   <https://github.com/shirudo-dev/shirudo/pull/213#issuecomment-7111496290>`__.

.. _tm-d12:

D12 Leave a tree without a gap
   A target that leaves a tree unloads what that tree loaded and loads
   the new tree's set, so a upatch both trees carry is gone for the
   length of one sync (:ref:`R1 <tm-r1>`). Walk the new tree before the
   leave and spare what it would load again.

Out of scope
------------

- Compromise of the operator host or of the signing key itself.
- A malicious or faulty kernel, verifier, TPM or hardware, and physical
  attacks (:ref:`ADV-G <tm-adv-g>`).
- Denial of service: removing the binary, cutting the network, filling
  the disk, holding a lock file, stopping a process. shirudo refuses
  rather than fail over, and several such refusals are listed above.
- The correctness or safety of a upatch an authorized signer built.
- Fleet inventory, rollout order, retries, scheduling and consistency
  across targets. shirudo reports one machine.
- Remote access and audit retention, which belong to the infrastructure
  the operator already runs.

.. _tm-duties:

Duties
------

The mechanisms above hold only when the deployer and the verifier do
their part. :doc:`/operate/plan/hardening` and :doc:`/operate/run/attest` are
the procedures.

The deployer:

- Builds the kernel with the signed-loader ABI and the kernel project
  patch set (:ref:`A3 <tm-a3>`), ``CONFIG_MODULE_SIG``
  (:ref:`A4 <tm-a4>`), ``CONFIG_COMPAT=n`` (:ref:`A5 <tm-a5>`), the TPM
  driver without ``i2c-dev`` or ``spidev`` on its bus
  (:ref:`A8 <tm-a8>`), and ``CONFIG_BLK_DEV_WRITE_MOUNTED=n``
  (:ref:`A10 <tm-a10>`); the pre-flight of ``init`` refuses a kernel
  without :ref:`A4 <tm-a4>`
- Boots a signed, measured UKI under Secure Boot whose command line
  carries ``lsm=`` with ``bpf``, ``bpf.keyring_unsealed=1`` and
  ``dm_verity.keyring_unsealed=1``, and whose command line, kernel and
  initrd name no resume device (:ref:`A6 <tm-a6>`, :ref:`A9 <tm-a9>`,
  :ref:`A11 <tm-a11>`)
- Keeps generic tools off the runtime image (:ref:`A14 <tm-a14>`)
- Keeps the environment files of the units absent or empty
  (:ref:`U3 <tm-u3>`)
- Treats the TPM owner password as known to root (:ref:`R20 <tm-r20>`)
- Checks the fingerprint of every certificate it installs
  (:ref:`U15 <tm-u15>`)
- Watches the size of the eventlog (:ref:`U6 <tm-u6>`) and the
  keepalives, and treats a ``tampered`` status as an incident to
  understand, not a condition to retry
  (:doc:`/operate/troubleshoot/incident-tampered`)

The verifier:

- Uses a fresh, unique ``--nonce`` for each verification
- Records the attestation key name at enrollment after a challenge whose
  endorsement key chains through ``--ek-ca`` or matches ``--ek-name``,
  and passes ``--ak-name`` on every verification (:ref:`U1 <tm-u1>`,
  :ref:`R10 <tm-r10>`)
- Pins the binding with ``--expect-bind-pcr=9=<value>`` and
  ``--expect-bind-pcr=11=<value>`` (:ref:`U9 <tm-u9>`,
  :ref:`R7 <tm-r7>`, :ref:`R12 <tm-r12>`)
- Gives an expected state: ``--cert`` with ``--upatch`` or ``--expect``
  and ``--tree-root``, or ``--expect-chain`` (:ref:`U1 <tm-u1>`)
- Gives ``--expect-config-root`` with ``--expect-config-pcr``
  (:ref:`R14 <tm-r14>`)
- Gives ``--strict-anchor`` where no other component measures into PCR 9
  after ``init`` (:ref:`R11 <tm-r11>`), and ``--expect-pcr`` for the
  firmware, kernel and initrd values its policy accepts
- Treats ``bound_in``, the eventlog's content beyond the replay,
  ``shirudo status``, the keepalives and the tamper counters as the
  target's own account (:ref:`R17 <tm-r17>`)
- Keeps the private records key off every target, holds the envelopes
  of each target to the value its TPM certifies at an interval of its
  choice, and compares each interval opened twice with the restores it
  ordered (:ref:`T13 <tm-t13>`, :ref:`records-restore`)

Related
-------

- :doc:`security-model` for the short version
- :doc:`tamper-counters` for every counter and its hooks
- :ref:`coverage-by-threat` for the tests that exercise each threat
- :doc:`/reference/formats/sealed-records` for the envelopes and the
  chain of a confidential upatch's records
- :doc:`cryptography` for every algorithm and where it is used
- :doc:`/internals/enforcement`, :doc:`/internals/seal`,
  :doc:`/internals/signed-loader` and
  :doc:`/internals/measurement-register` for the mechanisms
- :doc:`/concepts/background/bpf-lsm`,
  :doc:`/concepts/background/keyrings`, :doc:`/concepts/background/tpm`
  and :doc:`/concepts/background/dm-verity` for the platform background
