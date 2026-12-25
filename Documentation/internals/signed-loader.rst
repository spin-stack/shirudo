..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Kernel developers, security reviewers

Signed loader path
==================

Root on a Linux host can normally load any BPF program. This page
explains how shirudo takes that away while keeping BPF usable for
upatches: what the operator signs, which ``bpf()`` calls a load makes,
which kernel checks decide each of them, how an unload works, and where
the mechanism stops.

Problem
-------

upatches are BPF, so shirudo cannot switch BPF off. It needs a kernel
that accepts BPF the operator signed and refuses BPF from anyone else,
root with every capability included. Root can issue any system call, so
the decision has to sit where root cannot step around it.

A Java upatch is the exception: it carries a jar and no loader, so it
never takes this path. The target checks its signature in userspace, as
the Java payloads section of :doc:`/reference/formats/upatch-format`
describes, and :doc:`/security/threat-model` (:ref:`T15 <tm-t15>`,
:ref:`R24 <tm-r24>`) says why that makes it a mitigation and not a
boundary against root.

Why a check in userspace fails
------------------------------

The obvious design puts a privileged service in front of ``bpf()``: the
service checks a signature and then makes the system call. The check and
the load are then two steps in two places. Root does not have to ask the
service; it calls ``bpf()`` itself, and the kernel cannot tell the vetted
call from the other one. A userspace check also checks a file, whereas the
kernel loads bytes that root can change between the two.

We need the kernel to verify the signature on the same call that loads
the code, over the bytes it loads.

What the operator signs
-----------------------

The operator does not ship the upatch program itself. ``shirudo build``
compiles the source, and libbpf's gen_loader turns the object into a
loader: a ``BPF_PROG_TYPE_SYSCALL`` program whose instructions make the
``bpf()`` calls that create the upatch's maps and load its programs. The
loader's data blob carries everything those calls need, the payload
programs' instructions included. The builder appends signed sections to
the data (the upatch name, the attach metadata, the unload target, the
decoders and the policy labels) and signs ``loader_insns || data`` with
ML-DSA-87 as a detached CMS signature. The ``.upatch`` container carries the loader instructions,
the data, the signature, and in its header the name and
``payload_sha256``, which is SHA-256 of ``loader_insns || data``.
:doc:`/reference/formats/upatch-format` has the byte layout.

One signature therefore covers every instruction that ends up attached,
because the payload instructions are part of the signed data.

Metadata map
------------

The kernel cannot verify a signature over data it has not seen, so the
data travels to the kernel before the loader does, in an array map that
only this loader can use. The target creates the map, ``__loader.map``,
with one element whose value is the data blob. It sets
``excl_prog_hash`` to SHA-256 of the loader instructions, which makes the
map exclusive: the verifier refuses to bind it to any program whose
digest differs. It writes the data and freezes the map, so nothing can
change the value after the check.

``BPF_PROG_LOAD`` passes the map in ``fd_array`` with ``fd_array_cnt``
set to 1. With ``fd_array_cnt`` set, the verifier binds the map at the
start of the load and verifies the signature over the instructions
followed by the frozen value of each such map. The kernel refuses a signed load
whose bound map is not an array, not frozen, has active writers or is not
exclusive.

Calls a load makes
------------------

``shirudo upatch load`` runs the steps of the table below. Figure 1 shows
its ``bpf()`` calls, the hook that decides each, and the order of the
kernel's checks inside the loader's ``BPF_PROG_LOAD``. The calls from
userspace reach ``lsm/bpf`` with ``kernel`` false; the loader's own calls,
made inside the test run, reach it with ``kernel`` true.

.. figure:: /images/internals-signed-load.svg
   :alt: A sequence with four lifelines: shirudo upatch load, bpf() with
         lsm/bpf at entry, bpf_check() with the .bpf keyring, and the
         loader. shirudo creates, fills and freezes __loader.map with
         runtime authority, then loads the loader. lsm/bpf checks at
         entry that it is a SYSCALL program with a signature size;
         inside bpf_check() the kernel binds the map, verifies the
         signature over the instructions and the map's value against
         .bpf, runs lsm/bpf_prog_load on the verdict and keyring kind,
         and then the analysis, which compares the map's hash. A test
         run, again with authority, starts the loader, whose nested
         map and program calls reach bpf() with kernel true and are
         allowed. Then shirudo creates and checks the links and pins
         them.

   Figure 1. The ``bpf()`` calls of a signed load. The numbers give the
   order of the checks on the loader's ``BPF_PROG_LOAD``.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Step
     - What decides it
   * - read the file
     - The file is read once, into memory, and every later step takes
       its bytes from that read: the name and payload measured, the
       loader the kernel verifies and the copy archived.
   * - pre-flight
     - The kernel ABI check passes, the ``.bpf`` keyring serial equals
       the frozen identity record, and ``lsm_link`` is pinned. With
       ``--expect-chain``, the register equals the given value.
   * - take the register lock, undo
     - The undo pass removes pins and archives this boot's records do
       not cover, and refuses when the records do not fold to the
       register.
   * - check the artifact
     - The signed name must equal the header name, ``payload_sha256``
       must equal SHA-256 of ``loader_insns || data``, and the signed
       attach metadata must parse. The header, which is not signed, says
       where the loader ends: the signed sections are read only when
       their directory ends at the trailer in the last bytes of the
       data, which no other division of the signed bytes leaves it
       doing. Each ``uprobe``, ``uretprobe``,
       ``uprobe.multi`` and ``uretprobe.multi`` target is opened and its
       GNU build ID compared before any BPF loads.
   * - ``BPF_MAP_CREATE`` of ``__loader.map``
     - ``lsm/bpf`` allows it to a task with runtime authority, else
       ``EACCES`` (``MapCreate``).
   * - ``BPF_MAP_UPDATE_ELEM``, ``BPF_MAP_FREEZE``
     - ``lsm/bpf``, runtime authority (``MapWrite``).
   * - ``BPF_PROG_LOAD`` of the loader
     - ``lsm/bpf`` at entry, then the kernel's signature check and
       ``lsm/bpf_prog_load`` inside ``bpf_check()``, in the order of
       Figure 1 (``LoadNotLoader``, ``LoadUnsigned``, ``LoadUnverified``,
       ``LoadKeyringKind``).
   * - ``BPF_PROG_TEST_RUN`` of the loader
     - ``lsm/bpf``, runtime authority (``ProgRun``).
   * - (loader) ``BPF_MAP_CREATE``, ``BPF_MAP_UPDATE_ELEM``,
       ``BPF_MAP_FREEZE``, ``BPF_PROG_LOAD`` through ``bpf_sys_bpf()``
     - ``lsm/bpf`` and ``lsm/bpf_prog_load`` see ``kernel`` true and
       allow. The verifier checks each payload program as usual.
   * - ``BPF_LINK_CREATE`` or ``BPF_RAW_TRACEPOINT_OPEN``, per program
     - ``lsm/bpf``, runtime authority (``ProgAttach``). shirudo then
       compares the link the kernel reports with the signed metadata and
       refuses ``attach_scope_mismatch`` when they differ.
   * - ``BPF_OBJ_PIN`` of each link and map
     - ``lsm/bpf``, runtime authority (``ObjPin``), and the bpffs inode
       guards.
   * - archive, extend, append
     - The artifact is copied to ``/var/lib/shirudo/upatches/``, the
       register is extended with the load event and the eventlog takes
       the record.

``shirudo bpm`` installs, upgrades and tree operations skip the
pre-flight row; the keyring comparison runs again inside the load, so
those paths keep it.

When the signed ``SHPL`` section is present, shirudo opens the pinned
maps of the signer's policy slot, its task and socket storage
``task_policy_<slot>`` and ``socket_policy_<slot>`` and its number
``policy_slot_<slot>``, checks the type, sizes, flags and name of each,
and supplies the three descriptors at their signed indices in the
loader's context, as ``shirudo_task_policy``, ``shirudo_sock_policy``
and ``shirudo_policy_slot``, before the test run. The signer scope check
gives the slot (:ref:`signer-scope`). The generated loader reuses them;
it neither creates nor pins private copies.

The loader returns the descriptors of what it created in its context
buffer, and the command attaches and pins them. Links are created in
userspace because gen_loader emits no link creation and
``bpf_sys_bpf()`` has no ``BPF_OBJ_PIN``. Each link is pinned at
``/run/shirudo/bpffs/upatches/<name>/link``, or ``link_<n>`` for several,
serializers under ``serializers/``, maps under ``maps/`` and the test-run
program at ``test`` beside it. A dot in the name is written as ``~d``
there. The directory carries the
``security.bpf.shirudo.payload`` extended attribute with the payload
digest, which only a task with runtime authority can set, and for a
uprobe ``security.bpf.shirudo.probed`` with the device and inode of
the file each program probes, written before the payload. A ``uprobe``
or ``uretprobe`` link reports its file as the descriptor the load
attached through, so the load also writes the signed path of the first
such program to ``security.bpf.shirudo.uprobe``, and the location of
the upatch names that path. ``status`` compares the probed record with
the file the signed path names, and each signed policy label with the
file's ``security.bpf.shirudo.policy``, for its ``BinariesCovered``
condition.
:doc:`kernel-interfaces` lists the attributes each call sets.
XDP expands each program's signed class mask into links on matching
interfaces in the initial network namespace, with one endpoint per veth
pair, using native driver mode only.
Artifacts containing XDP always use ``link_<n>`` pins, including when only
one link is created, and pin each XDP program at ``xdp_prog_<n>``, which
keeps it loaded while no device matches its class mask. A load that finds
no matching device succeeds without a link, and ``upatch reconcile``
attaches the program when it finds such a device. Devices without native
XDP, and devices that vanish or change during the attach, are skipped;
any other attachment failure removes all links the load created.
tcx expands each program's class mask the same way, into links at the
head of each matching device's tcx chain in the signed direction, pins
each program at ``tcx_prog_<n>``, and skips only devices that vanish or
change during the attach.

.. _signed-loader-phases:

Phases and failures
-------------------

The operation report of a load that fails names the phase it stopped in
and a failure category. Figure 2 shows the steps of ``shirudo upatch
load`` in order, with the phase each reports, the categories each can
end in, and what a failure or a stop leaves behind. A Java upatch takes
``java_verify`` in place of ``signed_loader_load``, and
``java_install`` in place of ``payload_load`` and ``link_create``.
:doc:`/reference/failure-categories` says what each category means.

.. figure:: /images/internals-load-phases.svg
   :alt: The steps of shirudo upatch load from top to bottom, each with
         its phase and the failure categories it can end in: the
         --expect-version-id check in pre_flight; reading the file and
         its header in parse; the kernel ABI, keyring, lsm_link,
         --expect-chain and eventlog checks in pre_flight; the register
         lock and the undo pass in tpm_extend; refusing a loaded name in
         pin; the signed name, payload digest and attach metadata in
         parse; the uprobe and usdt targets in target_verify;
         __loader.map and the loader's BPF_PROG_LOAD in
         signed_loader_load; the test run in payload_load; attaching and
         pinning in link_create; the archive copy in persist; the extend
         and the append in tpm_extend; then done. A failure before
         link_create leaves no pin and no archive, one in link_create
         removes the pins it made, and one in persist, or in tpm_extend
         before the extend, removes pins and archive. After the extend
         the load stays. A stop between the pins and the extend leaves
         them to the undo pass of the next load or unload.

   Figure 2. The steps of ``shirudo upatch load``, the phase each
   reports a failure in, and what a failure leaves. The tinted steps run
   under the register lock.

Telling the loader apart from root
----------------------------------

A signature check alone is not enough. The loader calls back into
``bpf()`` to create maps and load programs, and those calls look like the
ones root would make. What tells them apart is where the attributes come
from: ``bpf_sys_bpf()`` passes a kernel pointer, which the kernel hands
to ``lsm/bpf`` and ``lsm/bpf_prog_load`` as ``bool kernel``. Calls with
``kernel`` true come from a loader the kernel already verified and that
an authorized task is running, so they are allowed; userspace calls are
filtered. ``lsm/bpf_map`` and ``lsm/bpf_prog`` take no such argument.
They see the descriptors of the loader's maps and programs too, and
pass them because the task that runs the loader has runtime authority.

Admission in lsm/bpf_prog_load
------------------------------

The kernel records the result of its signature check on the program:
``prog->aux->sig.verdict``, ``sig.keyring_type`` and
``sig.keyring_serial``. ``lsm/bpf_prog_load`` runs after that check and
reads them. A userspace load is admitted only when the verdict is
``BPF_SIG_VERIFIED`` and the keyring kind is ``BPF_SIG_KEYRING_BPF``. A
program the kernel did not verify, such as one whose load sets a
signature size but no signature, is refused ``LoadUnverified``. A program
verified against the built-in, secondary or platform keyring is refused
``LoadKeyringKind``; the kernel verifies such a signature, so the kind
check is what keeps those keyrings out.

The hook also compares a non-zero serial with the keyring serial ``init``
froze. For the ``.bpf`` keyring the kernel records serial 0, because it
resolves that keyring without taking a reference, so this comparison
never runs and ``LoadKeyring`` does not count. The kind check pins the
keyring: there is one ``.bpf`` keyring, and ``init`` sealed it around the
trusted set. A caller-supplied user keyring never reaches the hook: with
``bpf.keyring_unsealed=1`` on the command line, which shirudo requires,
the kernel refuses any ``keyring_id`` other than the system selectors and
``KEY_SPEC_BPF_KEYRING`` with ``EPERM``.

Before any of that, and before it admits a signed loader's own load
from kernel context, the hook reads the program's instructions. A
loader decides at run time which programs it loads, so this is the one
place their calls are known. A call of ``bpf_set_dentry_xattr()``,
``bpf_remove_dentry_xattr()`` or ``bpf_inode_init_xattr()``, which
write ``security.bpf.*`` xattrs past the seal's xattr hooks, is refused
``LoadLabelKfunc``, whoever signed the loader.

Root without the key fails earlier than this. Creating the metadata map
needs runtime authority, so a root process with a validly signed
``.upatch`` cannot even prepare the load, and running a loaded loader
needs runtime authority too.

Unload directives
-----------------

An unload directive is a ``.upatch`` whose header marks it as an unload.
Its signed sections name the upatch it removes and the payload digest
that upatch must have. ``shirudo upatch unload`` loads the directive's
loader through the same ``BPF_PROG_LOAD`` as a load, so the kernel
verifies its signature against ``.bpf`` exactly as it verifies a load.
The command never runs that loader.

The detach is userspace work. The command reads the payload digest from
the extended attribute on the pin directory and compares it in constant
time with the signed one; a mismatch, or an attribute it cannot read, is
``payload_mismatch``. It then extends the register with the unload
event, and only then removes the map pins, the link pins and the
directory, and the archived copy. A process stopped between the two
leaves a register that records an unload that did not finish, never a
detach the register does not know. A missing pin directory is
``already_unloaded`` and adds no event to the register.

Figure 3 sets the steps of an unload beside those of a load and of a
revocation's purge, with the span each holds the register lock and what a
stop between two steps leaves.

.. figure:: /images/internals-register-lock.svg
   :alt: Three lanes. A upatch load takes the lock, undoes what the records
         do not cover, loads and attaches, pins, archives, extends the
         register and appends to the eventlog, then lets the lock go. An
         unload undoes, verifies its directive, compares the payload,
         extends, appends, and only then removes the pins and the archive.
         A revocation's purge reads the archive, checks its signer,
         extends, appends, and removes the pins and the archive. Markers
         show that a load stopped before its extend leaves pins the next
         command undoes, that a failed archive or extend undoes the load,
         that a failure between extend and append is a desync, and that an
         unload stopped after its append leaves pins the next command
         removes.

   Figure 3. The steps of a load, an unload and a purge, the span each
   holds the register lock, and what an interruption leaves.

A upatch a tree loaded is that tree's to unload. ``bpm tree sync``
loads an ``add`` with the tree ID the node holds and records it on the
upatch's archive, ``/var/lib/shirudo/upatches/<name>.upatch``, in the
``security.bpf.shirudo.tree`` extended attribute. The archive and not
the pin directory carries it because the pins live in ``/run`` and
every boot makes them again from the archive, and the seal refuses a
change to the attribute without runtime authority. Boot restore never
removes such an archive: when it does not find a uprobe target as
built, it leaves the upatch out of that boot and renames the archive to
``<name>.upatch.held``, which keeps the record. It does the same with one
that is signed to only observe, whose load the boot does not wait for:
``upatch_verify()`` has the kernel load the signed loader, which checks
the signature, and does not run it. Every ``bpm tree sync`` of that tree,
before it asks a tree service or a registry, loads each held archive
again as the tree's add, a load the register measures like any other,
which takes the held archive away; one that does not load, because its
target is still not as built, stays held. The sync loads again only the
held archive of an add its
``state.json`` still holds with that payload, which the write that
applies the tree's delete drops, and it reaches the held archive, like
every lookup of the archives and of the tree's state here, through
directories opened below the verified state root that refuse a mount on
the way. The record holds across reboots only as far as the state disk
does, which root can change between boots (R19 of the
:doc:`/security/threat-model`). An add whose
payload is already loaded under the name takes the upatch over the same
way, unless another tree's ID is recorded there, which is
``already_loaded``. After the directive's signature check, an unload
refuses ``tree_bound`` when the archive records a tree and the unload is
not a ``bpm tree sync`` delete of the node's tree with that ID. So
``shirudo upatch unload`` by hand, a ``bpm`` package removal, and the
delete of another tree that loaded the same payload, which is the same
directive, all leave the upatch loaded. A held archive goes with the tree's
delete as well, and is no one else's to remove. That delete opens it
with the seal check, and refuses ``detach_failed`` while the archive or
the held archive cannot be removed, as one root binds a file over
cannot: the delete stays pending, and is not applied with a held
archive left to load again. A load by hand or a
``bpm`` install under the name refuses ``tree_bound`` while the archive
or the held archive records a tree, as it would write the archive anew
without the record. A upatch no tree loaded unloads as before.

Removing the pins detaches because a pin is the only reference shirudo
keeps to a link, and the link detaches when its last reference goes.
``lsm/bpf`` refuses ``BPF_OBJ_GET`` and ``BPF_LINK_GET_FD_BY_ID`` to
tasks without runtime authority, and ``lsm/file_open`` refuses to open a
pin as a file, so root cannot take a second reference to a shirudo link
by pin or by id. ``BPF_LINK_DETACH`` is refused to every userspace
caller, shirudo included.

Limits
------

The unload directive authorizes the detach, but it does not perform it.
The detach runs in userspace because ``bpf_sys_bpf()`` offers no detach
or unpin command; :src:`bpf/unload.c` is a placeholder for the in-kernel
version. An unload directive is bound to the upatch name and payload
digest, not to the key that signed the load, and to a tree only through
the record on the archive, which tells trees apart by their ID alone.

The ``kernel`` argument is true for every call through a kernel pointer,
which includes BPF that kernel code loads with ``kern_sys_bpf()``, such
as a light skeleton in a module. shirudo admits those as it admits a
loader's calls. A signed loader can issue every command
``bpf_sys_bpf()`` allows, ``BPF_MAP_GET_FD_BY_ID`` and
``BPF_LINK_CREATE`` among them, and the guards do not limit what it does
with them: a upatch does what its signer wrote.

The two enforcement objects are loaded without a signature from the
authenticated initrd; their trust comes from the boot chain. Pins keep
upatches attached, so the pins depend on the private bpffs staying
mounted, which the mount guards in :doc:`enforcement` protect.

:doc:`/security/threat-model` states the residual risks.

Related
-------

- :doc:`/concepts/background/bpf-signing` for the kernel's signed BPF
  support
- :doc:`enforcement` for every hook and counter
- :doc:`kernel-interfaces` for the exact ``bpf()`` attributes
- :doc:`/reference/formats/upatch-format` for the container
