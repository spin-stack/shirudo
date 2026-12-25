..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Files, paths and xattrs
=======================

The files, directories, pins and extended attributes shirudo reads and
writes. In the Protection columns, "seal" means the inode carries the
``security.bpf.shirudo`` label (see :doc:`/internals/seal`), "dm-verity"
means a read-only mount of a verified image and "bpffs" means the
guards of the private bpffs.

Operator host
-------------

.. list-table::
   :header-rows: 1
   :widths: 38 20 10 32

   * - Path
     - Written by
     - Mode
     - Purpose
   * - ``/var/lib/shirudo/keys/``
     - ``genkey``
     - ``0700``
     - Default keys directory. ``--keys-dir`` and ``SHIRUDO_KEYS_DIR``
       select another.
   * - ``<keys-dir>/signing_key.pem``
     - ``genkey``
     - ``0600``
     - ML-DSA-87 private key, PEM. ``shirudo-build`` refuses a key whose
       mode is not exactly ``0600``.
   * - ``<keys-dir>/cert.der``
     - ``genkey``
     - ``0600``
     - Self-signed X.509 certificate of the signing key, DER.
   * - ``<keys-dir>/signing_key.pem.new``, ``cert.der.new``,
       ``signing_key.pem.old``
     - ``genkey``
     - ``0600``
     - Staging files during generation or replacement. The backup is
       present only during replacement.
   * - ``./.shirudo-pull-*``
     - ``bpm pull``
     - As for the downloaded package
     - Package download before publication. Safe to remove after the
       command has stopped.
   * - ``/var/lib/shirudo/upatches/<name>.upatch``
     - none
     - none
     - Read by ``shirudo build --unload <name>`` without
       ``--payload-sha256`` to take the expected payload from a local
       archive.
   * - ``./vmlinux.h``, ``./vendor/linux/vmlinux.h``,
       ``<sharedir>/shirudo/vmlinux.h``
     - none
     - none
     - Searched in this order when ``--vmlinux`` is not given.
   * - ``/usr/bin/clang``, ``/usr/lib/llvm-23/bin/clang`` in the Debian
       package
     - none
     - none
     - The compiler ``shirudo-build`` executes for ``.bpf.c`` input,
       clang 23.
   * - ``$(bindir)/shirudo-quote-check``
     - operator package, ``make install-operator``
     - ``0755``
     - Checks keepalive quotes for a telemetry backend. A static PIE.
       It reads standard input alone and writes no file. See
       :doc:`/reference/cli/quote-check`.
   * - ``/tmp/shirudo-build-XXXXXX.bpf.o``
     - ``build``
     - none
     - Temporary object, removed after packaging.
   * - ``$TMPDIR/shirudo-bpm-build.XXXXXX/``
     - ``bpm build``
     - ``0700``
     - Staging directory of a package build (``/tmp`` when ``TMPDIR``
       is unset), removed when the build ends.
   * - ``/etc/shirudo/shirudo.conf``
     - administrator
     - none
     - Operator settings, such as ``tls.classical_hosts``. See
       :doc:`/reference/configuration`.

Output files the caller names: ``.upatch`` artifacts and ``.vouch``
files with mode ``0644``, ``.bee`` packages with mode ``0600``.

Target persistent state
-----------------------

Everything under ``/var/lib/shirudo`` on the state file system is
sealed. The first ``init`` labels every regular file and directory there.
From then on shirudo labels what it creates, and ignores an entry without
the label as foreign. In the initrd, ``init`` binds
``/sysroot/var/lib/shirudo`` writable over ``/var/lib/shirudo``.

.. list-table::
   :header-rows: 1
   :widths: 36 20 9 35

   * - Path
     - Written by
     - Mode
     - Purpose
   * - ``/var/lib/shirudo/``
     - ``init``
     - ``0700``
     - State root.
   * - ``keys/cert.der``
     - installer, ``bpm key add``
     - none
     - Checked by the ``cert_on_disk`` pre-flight outside the initrd, and
       the default certificate the dracut module copies into the initrd.
       On a running target the certificates come from the runtime and
       config images.
   * - ``keys/<fingerprint>.der``
     - ``bpm key add``
     - ``0644``
     - A certificate installed without a config image. ``bpm key add``
       is refused on a target with a config image.
   * - ``keys/trusted/``, ``keys/revoked/``
     - ``keys add`` (``trusted/``)
     - none
     - Trusted and revoked sets read when no config image is mounted.
       ``keys add`` is refused on a target with a config image.
   * - ``upatches/<name>.upatch``
     - ``upatch load``
     - ``0644``
     - Archive of every loaded upatch, restored by ``init`` at boot.
       ``upatch unload`` and a revocation purge remove it.
   * - ``upatches/<name>.upatch.held``
     - ``init``
     - ``0644``
     - The archive of a upatch a tree loaded, renamed by boot restore
       when it did not find a uprobe target as built, or because the
       upatch only observes and the boot need not wait for it. The next
       ``bpm tree sync`` of the tree recorded on it loads it again, and
       otherwise only that tree's delete removes it.
   * - ``eventlog``
     - measuring commands
     - ``0600``
     - Append-only eventlog, one JSON record per line. See
       :doc:`/reference/eventlog`.
   * - ``locks/bpm.lock``
     - ``bpm``
     - ``0600``
     - Before enforcement, lock of ``repo update``, ``tree sync``, ``install``,
       ``uninstall`` and ``upgrade``.
   * - ``bpm/state.json``
     - ``bpm install``, ``uninstall``, ``upgrade``
     - ``0600``
     - Installed packages.
   * - ``bpm/pending-prepare.json``, ``pending-unload.json``,
       ``pending-load.json``, ``pending-remove.json``,
       ``pending-undo.json``, ``pending-restore.json``
     - ``bpm install``, ``uninstall``, ``upgrade``
     - ``0600``
     - One pending package at a time. The file name records the phase a
       retry must finish.
   * - ``bpm/repos/<source>/index.json``
     - ``bpm repo update``
     - ``0600``
     - Cached, verified package index of a repository.
   * - ``bpm/staging/<name>-<version>.bee``
     - ``bpm install``, ``upgrade``
     - ``0600``
     - Package download before it is verified and extracted.
   * - ``bpm/packages/<name>/<version>/``
     - ``bpm install``, ``upgrade``
     - none
     - Extracted package: ``cert.der``, ``upatches/*.upatch`` and the
       unload directives.
   * - ``bpm/packages/<name>/<name>-<version>.bee``
     - ``bpm install``, ``upgrade``
     - ``0600``
     - The installed package archive.
   * - ``bpm/upatch-tree/state.json``
     - ``bpm tree sync``
     - ``0600``
     - Tree cursor: tree id, last sequence number and projection root,
       the generation, manifest digest and head of the publication
       the target last accepted, the repository and reference it last
       synced the tree from, and the upatches its applied adds hold.
   * - ``bpm/upatch-tree/tree-eventlog``
     - ``bpm tree sync``
     - ``0600``
     - Append-only record of applied tree operations.
   * - ``bpm/upatch-tree/outcomes``
     - ``bpm tree sync``
     - ``0600``
     - One line for every tree operation the target processed, applied
       or not, with its outcome and the roots after it. Never pruned.
   * - ``bpm/upatch-tree/pending.json``
     - ``bpm tree sync``
     - ``0600``
     - The operation in progress, removed when it completes or when
       the next sync finds it at or below the cursor.
   * - ``bpm/upatch-tree/artifacts/<layer-digest>.upatch``
     - ``bpm tree sync``
     - ``0600``
     - Fetched artifacts, named by their OCI layer digest.
   * - ``bpm/upatch-tree/status/<id>``
     - ``bpm tree sync``
     - ``0600``
     - ``skipped: module not loaded`` for an ``add`` operation whose
       target is absent, ``skipped: base not loaded`` for the ``add`` of
       a config upatch whose base the tree skipped.
   * - ``bpm/tree-leaving.json``
     - ``bpm tree sync``
     - ``0600``
     - A leave of the upatch tree in progress: the tree being left, the
       generation, cursor and projection root it is left at, the
       tree it is left for, and the generation, manifest digest and
       head of the segment the join of that tree starts at, its first
       or the one whose snapshot the node joins through, with that
       snapshot's ``seq``, history root and manifest digest. The state
       of the tree joined starts from them. Removed when the leave is
       over.
   * - ``bpm/tree-left.json``
     - ``bpm tree sync``
     - ``0600``
     - The trees the target left, at most 64, each with the generation
       and cursor it was left at. It refuses an older publication when
       the target joins one of them again. A 65th tree takes the place
       of the one left longest ago.
   * - ``config-update/lock``, ``state``, ``events``
     - ``init``, ``image update``
     - ``0600``
     - Config activation record and its event history, each with the
       TPM boot it was written in: the endorsement key name and the reset
       count.
   * - ``config-update/next-boot``
     - ``image stage``, ``init``
     - ``0600``
     - Candidate config for the next TPM boot and its parent activation
       sequence and TPM boot. Removed on cancellation, successful
       boot initialization or a live update to a different root.
   * - ``images/<root-hash>/image.img``, ``.verity``, ``.roothash``, ``.p7s``
     - ``image update``, ``image stage``
     - ``0600``
     - Fetched config images, with a directory named by their dm-verity
       root hash. Existing flat cache prefixes remain readable.
   * - ``images/incoming-XXXXXX/``
     - ``image update``, ``image stage``
     - none
     - Staging directory of a fetch. The next fetch removes one that a
       killed fetch left behind.
   * - ``enrolled``
     - ``attest enroll``
     - ``0644``
     - What an enrollment service enrolled this target as: the
       attestation key's name, the node ID, the ``enroll.url`` of the
       service and a digest of the tenant token, one per line, the
       digest under a dedicated tag, never the token's plain SHA-256,
       which a backend may keep to check the token. ``attest enroll``
       sends no request while it names the TPM's attestation key, the
       configured service and the configured token, and ``status``
       reports it. Removing it makes the target enroll again.
   * - ``records/state``
     - ``upatch map``
     - ``0600``
     - The interval opened last for the export of a confidential upatch's
       map, what the records index held before it, and the TPM and its
       reset and restart counts at that time. 90 bytes, written before
       the interval is opened. The directory is the lock of the chain
       (:ref:`records-chain`).

The paths in the table are relative to ``/var/lib/shirudo/``.

Target per-boot state
---------------------

``init`` creates ``/run/shirudo`` with mode ``0700``. When it lies on the
same file system as ``/run``, ``init`` mounts a private ``tmpfs`` there
(``nosuid``, ``nodev``, ``noexec``, 16 MiB) and labels it. systemd
carries ``/run`` from the initrd into the root file system.

.. list-table::
   :header-rows: 1
   :widths: 36 18 16 30

   * - Path
     - Written by
     - Protection
     - Purpose
   * - ``/run/shirudo/eventlog.pending``
     - ``init`` in the initrd
     - seal, ``0600``
     - The initrd's eventlog record. The next append on the root file
       system adopts it into ``/var/lib/shirudo/eventlog`` and removes
       it.
   * - ``/run/shirudo/initrd-complete``
     - ``init`` in the initrd, once it has completed
     - seal, ``0600``
     - Empty. With it ``shirudo-handover.service`` runs ``init`` in the
       root file system after the boot; without it ``shirudo.service``
       runs it before ``sysinit.target``.
   * - ``/run/shirudo/bpffs/``
     - ``init``
     - bpffs
     - Private bpffs (``mode=0700``, ``nosuid``, ``nodev``,
       ``noexec``) holding every pin. Its root is also the register
       lock: measuring commands ``flock`` it from each register extend to
       its eventlog append, and a load or an unload from before it
       touches the pins.
   * - ``/run/shirudo/runtime/``
     - ``init``
     - dm-verity
     - The runtime image, mounted read-only, ``nodev``, ``nosuid``. The
       dm-verity mapping is ``shirudo-runtime``.
   * - ``/run/shirudo/config/``
     - ``init``, ``image update``
     - dm-verity
     - The active config image, mounted read-only, ``nodev``,
       ``nosuid``, ``noexec``.
   * - ``/run/shirudo/config-candidate/``
     - ``image update``
     - dm-verity
     - A config image being activated. Its mapping is
       ``shirudo-config-<root-hash>``.
   * - ``/run/shirudo-java/<name>.jar``
     - ``upatch load``, ``init``
     - seal, ``0644`` in a ``0755`` directory
     - The agent jar of a loaded Java upatch, readable by every JVM.
       ``init`` makes and labels the directory, and writes each jar from
       its archive at boot. An unload, a purge and every upatch command
       replace a jar whose archive is not a Java load with a placeholder
       jar whose agent changes no class, which stays until the next
       boot.
   * - ``/run/environment.d/shirudo.conf``
     - ``upatch load``, ``upatch unload``, ``init``
     - none, ``0644``
     - A ``-javaagent`` for each jar in ``/run/shirudo-java`` whose
       archive is a Java load, with a version and the agent's property,
       ``1:shirudo.agent.<name>=<payload>``, as its options, in name
       order, appended to ``JAVA_TOOL_OPTIONS``. Rewritten only when that changes it, and
       removed when there is none. It lasts as long as the jars it names. Root can change it.
       systemd's user managers read it; see
       :doc:`/upatches/write/java-agents`.
   * - ``/tmp/.attach_pid<pid>`` in a JVM's root
     - ``upatch load``
     - none, ``0600``, the JVM's user
     - What has a running JVM open its attach listener on ``SIGQUIT``,
       created for each JVM the load of a Java upatch asks and removed
       when that JVM answered or the wait for it ended. ``<pid>`` is the
       JVM's process ID in its own PID namespace. One that is there
       already is left alone. See :ref:`java-agents-running`.

Runtime image
~~~~~~~~~~~~~

``shirudo-gen-runtime`` lays out the runtime image. Paths are relative
to ``/run/shirudo/runtime/``.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Path
     - Content
   * - ``usr/bin/shirudo``
     - The runtime binary, which the shipped services start.
   * - ``usr/bin/<name>``
     - Binaries added with ``--extra-binary``.
   * - ``etc/shirudo/shirudo.conf``
     - Runtime settings.
   * - ``etc/shirudo/config-cert.der``
     - First config verification certificate. Additional
       ``--config-cert`` inputs become ``config-cert-2.der`` and on.
       The bootstrap's repeated ``config.verification_key`` entries name
       all allowed certificates.
   * - ``keys/cert.der``
     - The initial BPF signing certificate.
   * - Library paths
     - The interpreter and shared libraries of a dynamically linked
       binary.

Config image
~~~~~~~~~~~~

Paths are relative to ``/run/shirudo/config/``. On a target with a
config image, shirudo reads these instead of the host files of the same
name under ``/etc/shirudo``.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Path
     - Content
   * - ``etc/shirudo/shirudo.conf``
     - Settings the config image may carry.
   * - ``etc/shirudo/bpm/registries.d/<source>.conf``
     - Package repositories.
   * - ``etc/shirudo/bpm/keys/``
     - Repository certificates.
   * - ``etc/shirudo/bpm/upatch-tree.conf``
     - upatch tree source.
   * - ``etc/shirudo/node.labels``
     - Labels that tree selectors match.
   * - ``etc/shirudo/map-export.env``
     - Environment file that systemd reads for ``shirudo-keepalive.service``
       and ``shirudo-map-export.service``.
   * - ``keys/trusted/``
     - Vouched BPF signing certificates, with the scope of each that
       has one.
   * - ``keys/revoked/``
     - Revoked certificates.

See :doc:`/reference/configuration` for the keys of each file.

Private bpffs pins
------------------

Every pin lives under ``/run/shirudo/bpffs/``. The ``lsm/inode_unlink``
guard refuses removing a pin (counter ``PinUnlink``) and the mount guards
refuse unmounting or covering the bpffs (``BpffsUmount``). A task without
runtime authority cannot open a pin that is not a directory, by path or
by ``BPF_OBJ_GET`` (``ObjGet``). Directories stay listable.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Pin
     - Content
   * - ``lsm_link``
     - Link of ``lsm/bpf``, the ``bpf()`` admission hook. Its presence
       makes the ``LsmAttached`` condition report ``OK``.
   * - ``bpf2_bpf_map_link``, ``bpf2_bpf_prog_link``, ``bpf2_bpf_prog_load_link``,
       ``bpf2_inode_unlink_link``, ``bpf2_inode_setxattr_link``,
       ``bpf2_inode_removexattr_link``, ``bpf2_key_permission_link``,
       ``bpf2_tpm_command_link``
     - Links of the other admission and gate hooks.
   * - ``bpf2_sb_umount_link``, ``bpf2_move_mount_link``,
       ``bpf2_sb_mount_link``, ``bpf2_sb_remount_link``,
       ``bpf2_file_open_link``
     - Links of the mount and bpffs guards.
   * - ``bpf2_task_prctl_link``, ``bpf2_bprm_check_security_link``,
       ``inode_rmdir_link``, ``bpf2_inode_rename_link``,
       ``inode_mkdir_link``, ``inode_symlink_link``, ``inode_link_link``,
       ``kernel_load_data_link``, ``kernel_read_file_link``,
       ``locked_down_link``
     - Links of the exec identity, directory entry and kexec guards.
   * - ``file_ioctl_link``, ``file_ioctl_compat_link``,
       ``bdev_integrity_link``, ``bdev_free_link``
     - Links of the ioctl guard and the dm-verity device recorders.
   * - ``seal_*_link``
     - Links of the seal hooks, one per hook, such as
       ``seal_file_open_link`` and ``seal_mmap_link``.
   * - ``identity``
     - Map ``shirudo_bpffs_sb``: the frozen record of this boot, such
       as the ``.bpf`` keyring serial, the runtime root hash and the NV
       index.
   * - ``tamper``
     - Map ``shirudo_tamper``: the tamper counters. See
       :doc:`/security/tamper-counters`.
   * - ``integrity``
     - Map ``shirudo_integrity``: the integrity counters. See
       :doc:`/security/integrity-counters`.
   * - ``task_authority``, ``config_roots``
     - Task storage maps of runtime authority and expected config roots.
   * - ``unlink_grant``
     - Per-task permission to remove pins in one open upatch directory.
   * - ``task_policy``, ``socket_policy``
     - Maps ``shirudo_task_slots`` and ``shirudo_sock_slots``: the
       policy slots, which the seal alone reads.
   * - ``task_policy_<slot>``, ``socket_policy_<slot>``
     - The policy bits of each task and of each socket it creates in
       one slot, which the policy-label upatches of that slot's signers
       bind. ``init`` makes slot 0 and each slot the config image names.
   * - ``policy_slot_<slot>``
     - The number of one slot, which those upatches bind read-only to
       read their slot of a file's policy label.
   * - ``devices``
     - Map of the dm-verity devices shirudo set up, with their root
       hashes.

Pins of a upatch
~~~~~~~~~~~~~~~~

Each loaded upatch has a directory ``upatches/<bpffs-name>/`` in the
private bpffs. ``<bpffs-name>`` is the upatch name with every ``.``
written as ``~d``.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Pin
     - Content
   * - ``link``
     - The link of the only attached program, when the artifact has no XDP
       or tcx program.
   * - ``link_<n>``
     - Attachment ``<n>`` when there are several programs or the artifact
       contains XDP or tcx. Those can produce multiple links per program,
       ordered by program and then ifindex; skipped devices consume no pin
       number.
   * - ``xdp_prog_<i>``
     - XDP program ``<i>`` of the artifact's signed metadata. It holds the
       program loaded whatever devices it is attached to.
   * - ``tcx_prog_<i>``
     - tcx program ``<i>`` of the artifact's signed metadata, kept as an
       XDP program is.
   * - ``test``
     - A program with the test-run role.
   * - ``serializers/<map>``
     - The serializer program of ``<map>``.
   * - ``maps/<map>``
     - The upatch's maps, less those whose name contains ``.`` or starts
       with ``obs_i_``.
   * - ``config``
     - The map a config upatch put into the slot of its base's outer
       map, its ``.rodata``. A config upatch has no other pin.

A upatch that boot restore left out, because its uprobe target was
missing or another build, has an empty directory
``unrestored/<bpffs-name>/`` instead, whose extended attributes say
which file and why. It holds no pin and lasts until the next boot. One
that it left for the tree's sync because it only observes has none,
unless that sync could not load it.

Extended attributes
-------------------

.. list-table::
   :header-rows: 1
   :widths: 30 25 45

   * - Name
     - On
     - Value and rules
   * - ``security.bpf.shirudo``
     - Every regular file and directory of shirudo's writable state:
       ``/var/lib/shirudo``, ``/run/shirudo``, ``/run/shirudo-java``.
     - 64 lowercase hex characters, the SHA-256 of the attribute name,
       the same on every build. The seal treats any value as the label.
       Only a task with runtime authority may set it (``SealLabel``).
       A file created in a labeled directory receives the label at
       creation.
   * - ``security.bpf.shirudo.policy``
     - Executable inodes carrying task policy bits.
     - A target-native ``__u64`` bitset per policy slot, from slot 0
       on, at most 32: a multiple of 8 bytes up to 256. Exec ORs the
       original file and interpreter values of each slot into that
       slot's task storage. A load labels in its signer's slot alone. Only a task with runtime authority may set, update
       or remove it (``SealLabel``).
   * - ``security.bpf.shirudo.ancestor``
     - Each directory above ``/var/lib/shirudo`` on its file system,
       ``/var/lib`` and ``/var`` when the state is on the root file
       system.
     - ``1``, set by the run of ``init`` that brings enforcement up. The
       seal refuses a task without runtime authority a rename of or over
       a directory that carries it (``SealRename``), and the setting or
       removal of it on any inode (``SealLabel``).
   * - ``security.bpf.shirudo.payload``
     - Each ``upatches/<bpffs-name>/`` directory in the private bpffs.
     - 32 bytes, the ``payload_sha256`` of the loaded upatch. Set after
       attach and pin, read by ``upatch unload`` for the
       ``payload_mismatch`` check. The bpffs guards refuse setting or
       removing it to any other task (``PinXattr``).
   * - ``security.bpf.shirudo.tree``
     - The archive ``/var/lib/shirudo/upatches/<name>.upatch`` of a
       upatch that ``bpm tree sync`` loaded.
     - The ID of the tree whose ``add`` loaded the upatch, or took it
       over loaded with the same payload, without a terminator. It stays
       on the archive boot restore holds as ``<name>.upatch.held``. Read
       by ``upatch unload``, which unloads the upatch only as a delete of
       that tree, and by ``upatch load``, which loads over it only that
       tree's add (``tree_bound``). The seal refuses setting or removing
       it to a task without runtime authority (``SealXattr``).
   * - ``security.bpf.shirudo.probed``
     - Each ``upatches/<bpffs-name>/`` directory of a upatch with a
       uprobe program.
     - 16 bytes for each such program, in program order: the device and
       the inode number of the file the load put its probes in, each a
       ``__u64`` in the target's byte order. Set after attach and pin,
       before the payload, read by ``status`` for ``BinariesCovered``.
       Guarded as the payload is (``PinXattr``).
   * - ``security.bpf.shirudo.uprobe``
     - Each ``upatches/<bpffs-name>/`` directory of a upatch with a
       ``uprobe`` or ``uretprobe`` program.
     - The path the first such program's section names, as signed and
       without a terminator. Set after attach and pin, before the
       payload. ``status``, ``upatch get`` and the map export read it
       for the location of a upatch whose first link is that program's,
       because the kernel names the file of such a link
       ``/proc/self/fd/<n>``, the descriptor the load attached through.
       Guarded as the payload is (``PinXattr``).
   * - ``security.bpf.shirudo.config``
     - Each ``upatches/<bpffs-name>/`` directory of a config upatch.
     - The 288 bytes of the signed ``UCFG`` section: the base, its outer
       map and the key. Set after the ``config`` pin and before the slot
       takes the map. ``upatch unload`` reads it to refuse a base that
       configs are loaded into (``base_in_use``), and the removal of the
       pins to empty the slot. Guarded as the payload is (``PinXattr``).
   * - ``security.bpf.shirudo.confidential``
     - Each ``upatches/<bpffs-name>/`` directory of a upatch signed as
       confidential.
     - The 4 bytes of the signed ``CONF`` section. Set before the first
       map is pinned. Every command that shows a map reads it, and seals
       what it shows of a upatch that has it, whatever its value. Guarded
       as the payload is (``PinXattr``).
   * - ``security.bpf.shirudo.target``, ``security.bpf.shirudo.why``
     - Each ``unrestored/<bpffs-name>/`` directory in the private bpffs.
     - The path of the uprobe target boot restore left the upatch out
       for, and ``not restored at boot: missing`` or ``not restored at
       boot: another build``; for a config upatch left out with its
       base, the base's name and ``not restored at boot: base not
       loaded``. For a held archive, its path and ``held for its tree``,
       or ``not loaded by its tree's sync`` when ``bpm tree sync`` could
       not. Set by ``init`` and ``bpm tree sync``, read by ``status`` for
       ``BinariesCovered``, guarded the same way. A load of the upatch
       or its unload directive removes the second, and the directory
       stays until the next boot.

Host configuration
------------------

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Path
     - Use
   * - ``/etc/shirudo/shirudo.conf``
     - On the root file system: the source of the initrd's bootstrap
       file and the settings of a host without images. In the initrd:
       the bootstrap file. See :doc:`/reference/configuration`.
   * - ``/etc/shirudo/keys/cert.der``, ``/etc/shirudo/keys/trusted/``
     - In the initrd only: the certificates the dracut module copies in.
   * - ``/etc/shirudo/bpm/registries.d/<source>.conf``
     - Repository of a host without a config image. Written by ``bpm
       config register add`` with mode ``0644``.
   * - ``/etc/shirudo/bpm/keys/<source>.der``
     - Repository certificate of a host without a config image, ``0644``.
   * - ``/etc/shirudo/bpm/upatch-tree.conf``
     - Tree source of a host without a config image.
   * - ``/etc/shirudo/node.labels``
     - Node labels of a host without a config image.
   * - ``/etc/shirudo/bpm/environment``
     - ``EnvironmentFile`` of ``shirudo-bpm-repo-update.service`` and
       ``shirudo-bpm-tree-sync.service``.

shirudo refuses a configuration file under ``/etc/shirudo`` or
``/var/lib/shirudo`` that is not a regular file, is owned by another
user than root or the caller, or is writable by group or others, and
the same for each directory its path leads through unless that
directory is root's and sticky. A symbolic link on the path must be
root's or the caller's, and the directory that holds it is checked like
the directories of its target. A ``shirudo.conf`` that sets
``tpm.owner_auth`` must also not be readable by group or others. The
``EnvironmentFile`` paths are read by systemd, not by shirudo.

Kernel and system interfaces
----------------------------

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - Path
     - Read for
   * - ``/dev/tpmrm0``
     - The TPM, through the default TCTI ``device:/dev/tpmrm0``.
   * - ``/dev/mapper/control``, ``/dev/loop-control``, ``/dev/loop*``,
       ``/dev/dm-*``
     - Creating and checking the dm-verity mappings of the images.
   * - ``/sys/kernel/security/lsm``, ``/proc/filesystems``
     - Pre-flight: BPF LSM active, bpffs supported.
   * - ``/proc/sys/kernel/random/boot_id``
     - The ``boot_id`` of eventlog records.
   * - ``/sys/kernel/security/tpm0/binary_bios_measurements``,
       ``/run/log/systemd/tpm2-measure.log``
     - The firmware and systemd event logs ``attest`` includes. ``init``
       appends the register's PCR 9 anchor to the systemd log.
   * - ``/sys/bus/event_source/devices/kprobe/type``,
       ``/sys/bus/event_source/devices/kprobe/format/retprobe``
     - Attaching kprobe and kretprobe programs.
   * - ``/sys/fs/cgroup``
     - Attaching ``cgroup_skb`` programs at the root cgroup.
   * - ``/sys/kernel/notes``, ``/boot/config-<release>``,
       ``/proc/config.gz``
     - Kernel build ID and configuration, matched by tree selectors.
   * - ``/etc/os-release``, ``/etc/machine-id``, ``/proc/meminfo``,
       ``/proc/uptime``
     - ``status --include-system``.
   * - ``/etc/initrd-release``
     - Whether ``init`` runs in the initrd.

Temporary files
---------------

The target commands create none. ``bpm info`` and ``bpm key`` keep a
downloaded package in a memory file, ``memfd:shirudo-bpm-package``, and
``upatch map`` its S3 snapshot in ``memfd:shirudo-map-snapshot``:
a file of ``/tmp`` or of ``TMPDIR``, which root chooses, could be
created in a sealed directory bound there, with the label and content
from a registry.

Related
-------

- :doc:`/operate/maintain/backup-recovery`
- :doc:`/internals/seal`
- :doc:`/security/tamper-counters`
- :doc:`/reference/environment`
- :doc:`/reference/systemd-units`
