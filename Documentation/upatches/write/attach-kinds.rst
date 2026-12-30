..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

Attach kinds
============

The section name of a program decides where it attaches. ``shirudo build``
reads it, refuses the sections below the table, and records the attach
kind and target in the signed attach metadata. After the signed loader
has created the programs, ``shirudo upatch load`` attaches each one, checks
the link against the metadata and pins it.

.. list-table::
   :header-rows: 1
   :widths: 27 18 33 22

   * - Section
     - Program type
     - Attached by
     - Target kernel needs
   * - ``fentry/<function>``, ``fentry.s/<function>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``fexit/<function>``, ``fexit.s/<function>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``fmod_ret/<function>``, ``fmod_ret.s/<function>``
     - tracing
     - ``BPF_LINK_CREATE``, ``BPF_MODIFY_RETURN``
     - ``CONFIG_FUNCTION_ERROR_INJECTION`` for functions marked for error
       injection, ``CONFIG_BPF_FMODRET_SCAN`` for functions the kernel
       build tags
   * - ``lsm/<hook>``, ``lsm.s/<hook>``
     - LSM
     - ``BPF_LINK_CREATE``, ``BPF_LSM_MAC``
     - the base requirements
   * - ``tp_btf/<tracepoint>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``kprobe/<symbol>``, ``kprobe/<symbol>+<offset>``
     - kprobe
     - ``perf_event_open`` on the kprobe PMU, ``BPF_LINK_CREATE``,
       ``BPF_PERF_EVENT``
     - ``CONFIG_KPROBES``, ``CONFIG_KPROBE_EVENTS``
   * - ``kretprobe/<symbol>``
     - kprobe
     - as ``kprobe``, with the return-probe bit set
     - ``CONFIG_KPROBES``, ``CONFIG_KPROBE_EVENTS``
   * - ``kprobe.multi/<symbol>[,<symbol>...]``
     - kprobe
     - ``BPF_LINK_CREATE``, ``BPF_TRACE_KPROBE_MULTI``
     - ``CONFIG_FPROBE``
   * - ``kretprobe.multi/<symbol>[,<symbol>...]``
     - kprobe
     - as ``kprobe.multi``, with ``BPF_F_KPROBE_MULTI_RETURN``
     - ``CONFIG_FPROBE``
   * - ``uprobe/<path>:<function>[+<offset>]``, ``uprobe/<path>:0x<offset>``,
       their ``uprobe.s`` forms
     - kprobe
     - ``perf_event_open`` on the uprobe PMU, ``BPF_LINK_CREATE``,
       ``BPF_PERF_EVENT``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uretprobe/<path>:<function>``, ``uretprobe/<path>:0x<offset>``,
       their ``uretprobe.s`` forms
     - kprobe
     - as ``uprobe``, with the return-probe bit set
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uprobe.multi/<path>:<glob>``, ``uprobe.multi.s/<path>:<glob>``
     - kprobe
     - ``BPF_LINK_CREATE``, ``BPF_TRACE_UPROBE_MULTI``,
       ``BPF_F_UPROBE_MULTI_PATH_FD``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uretprobe.multi/<path>:<glob>``,
       ``uretprobe.multi.s/<path>:<glob>``
     - kprobe
     - as ``uprobe.multi``, with ``BPF_F_UPROBE_MULTI_RETURN``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``usdt/<path>:<provider>:<name>``,
       ``usdt.s/<path>:<provider>:<name>``
     - kprobe
     - as ``uprobe.multi``, with a cookie and a semaphore offset per site
     - ``CONFIG_UPROBE_EVENTS``
   * - ``cgroup_skb/ingress``, ``cgroup_skb/egress``
     - cgroup skb
     - ``BPF_LINK_CREATE`` on ``/sys/fs/cgroup``,
       ``BPF_CGROUP_INET_INGRESS`` or ``BPF_CGROUP_INET_EGRESS``
     - ``CONFIG_CGROUP_BPF``, cgroup v2 at ``/sys/fs/cgroup``
   * - ``netfilter``
     - netfilter
     - ``BPF_LINK_CREATE``, ``BPF_NETFILTER``, IPv6 pre-routing
     - ``CONFIG_NETFILTER``, ``CONFIG_NETFILTER_BPF_LINK``
   * - ``xdp/<decimal-mask>``
     - XDP
     - ``BPF_LINK_CREATE``, ``BPF_XDP``, native driver mode
     - native XDP and multi-buffer support on selected devices
   * - ``tcx/ingress/<decimal-mask>``, ``tcx/egress/<decimal-mask>``
     - sched_cls
     - ``BPF_LINK_CREATE``, ``BPF_TCX_INGRESS`` or ``BPF_TCX_EGRESS``,
       ``BPF_F_BEFORE``
     - ``CONFIG_NET_XGRESS``
   * - ``syscall``, named ``shirudo_serialize__<map>``
     - syscall
     - not attached, run by ``shirudo upatch map``
     - the base requirements
   * - ``syscall``, named ``shirudo_test__<id>``
     - syscall
     - not attached, run once at load
     - the base requirements

The base requirements are the kernel options shirudo itself needs,
listed in :doc:`/operate/plan/system-requirements`. They include BPF
trampolines, BTF and the BPF LSM, which is why the BTF-based kinds need
no other kernel option.

Every attached program becomes one link pinned at
``/run/shirudo/bpffs/upatches/<name>/link`` when the upatch has one attach
program, and at ``link_0``, ``link_1`` and so on, in the order of the
object, when it has several. ``<name>`` has every ``.`` written as ``~d``.
A upatch with an eXpress Data Path (XDP) or a tcx program always uses
``link_0``, ``link_1`` and so on, because one program can attach to
several interfaces.

fentry and fexit
----------------

``fentry`` runs at the entry of a kernel function with its arguments,
``fexit`` at its return with the arguments and the return value. Write
the program with ``BPF_PROG()`` and the function's parameters. The
verifier checks the prototype against the kernel's BTF.

The signed loader looks the function up in the target's BTF and loads the
program with that BTF id as its attach target. shirudo calls
``BPF_RAW_TRACEPOINT_OPEN`` with no name, so the kernel attaches at the
BTF id the program carries. A function that is not in the target's BTF,
often because the compiler inlined it, fails inside the loader, as
``verifier_rejected`` in phase ``payload_load``, and never reaches the
attach step. The signed attach metadata records the function, which
``bpm import`` reports and the `Attach-scope check`_ holds the link to,
as it does for ``fmod_ret``, ``lsm`` and ``tp_btf``.

``fentry.s`` and ``fexit.s`` declare sleepable programs. The kernel admits
them only on functions it allows to sleep in: system call entry points
and, with ``CONFIG_FUNCTION_ERROR_INJECTION``, the functions marked for
error injection that may sleep.

.. _function-of-a-module:

Functions of a module
---------------------

The module has to be loaded before the upatch, at boot too. Every load
writes the upatch to the archive, and ``init`` restores the archive in the
initrd, which has the TPM drivers and the modules that the runtime image
needs and no other. Without the module ``init`` fails at that boot and at
every later one (:ref:`boot-restore-lockout`). So load a upatch at a
module's function, of any kind, only on a target whose initrd loads the
module. Generate the initrd with ``-- --force-drivers "<module>"`` at the
end of the ``shirudo-gen-initrd`` command, build a UKI with it and boot that
(:doc:`/operate/deploy/boot-integration`). dracut then loads the modules it
names, in that order: where two modules have a function of the name, name
both, the one of the section first.

In the section, write the module and a colon before the function, as
``fentry/veth:veth_open``, with the name of the module that ``lsmod``
prints. ``fentry``, ``fexit``, ``fmod_ret`` and their ``.s`` forms take a
module, and so do ``kprobe`` and ``kretprobe``. ``lsm`` and ``tp_btf`` do
not.

An ``fentry``, ``fexit`` or ``fmod_ret`` function with no module is the
kernel's. The kernel looks up the name of the function alone, in its own
BTF and then in that of each module, in the order they were loaded. When it
finds another function than the signed one, the load refuses the link with
``attach_scope_mismatch``, and the journal names the function with its
module. This has one of three causes:

- The section names no module, and the function is a module's. Add the
  module.
- The section names no module, and the kernel's BTF leaves the kernel's
  function out, as it does some, while a module has a function of that
  name. Attach to another function.
- The kernel, or a module loaded before the one the section names, has a
  function of that name. These three kinds do not reach the second function
  of a name. Use a ``kprobe``, as ``kprobe/veth:veth_open``, which the
  kernel looks up in that module alone, attach to another function or,
  where two modules have the name, load the one the section names first.

fmod_ret
--------

``fmod_ret`` runs at the entry of a function. A non-zero return skips the
function body, and the caller receives that value. This is the kind for a
shield that refuses a call before the vulnerable code runs.

shirudo attaches with ``BPF_LINK_CREATE`` and attach type
``BPF_MODIFY_RETURN``, without a fallback. The kernel admits ``fmod_ret``
on two sets of functions:

- Declared targets: ``security_*`` hooks, system call entry points and
  functions marked for error injection or return modification. The
  error-injection marks take effect only with
  ``CONFIG_FUNCTION_ERROR_INJECTION``. The kernel does not check the
  value the program returns.
- Functions the kernel build tagged with the errors they return, on an
  x86-64 or arm64 kernel built with ``CONFIG_BPF_FMODRET_SCAN``. The
  program returns 0 or an error of the function's list, each as a
  constant. For a function that returns ``long``, declare the program
  ``long BPF_PROG(...)``. A program that returns anything else fails to
  load.

On any other function the load fails in phase ``payload_load``.
``fmod_ret.s`` declares the sleepable variant, which the kernel admits
on the functions that take ``fentry.s``, and not on a function that is
a target by its tag alone.

The tag is a ``DECL_TAG`` in the kernel's BTF that points at the
function. Print the function's id, then the tag with that id. ``<btf>``
is the BTF of the target's kernel, ``/sys/kernel/btf/vmlinux`` on the
target or a copy of that file. The ids and the list differ from kernel
to kernel. These are the test VM's:

.. code-block:: console

   $ bpftool btf dump file <btf> format raw | \
       grep -F "FUNC 'vfs_fallocate'"
   [97236] FUNC 'vfs_fallocate' type_id=41205 linkage=static
   $ bpftool btf dump file <btf> format raw | \
       grep 'bpf_fmodret_retval:.* type_id=97236 '
   [57548] DECL_TAG 'bpf_fmodret_retval:-95,-29,-27,-22,-21,-19,-9,-1' type_id=97236 component_idx=-1

A function without such a line is not tagged, and a ``vmlinux.h`` does
not show the tags. :doc:`/concepts/background/fmod-ret` explains how the
build finds the functions and their errors, and what a skipped call can
break.

The kernel skips a run of an ``fmod_ret`` program that is already running
on the CPU, and the call then goes through. :doc:`pitfalls` says when, and
why an ``lsm`` program is the place to refuse an operation where a hook
covers it.

lsm
---

``lsm/<hook>`` attaches a program to the LSM hook ``security_<hook>``
calls, for example ``lsm/file_open`` or ``lsm/socket_connect``. The
program receives the hook's arguments and one more, ``ret``. A non-zero
return on a hook that returns ``int`` refuses the operation. The kernel
then runs no later BPF LSM program on the hook and returns that value,
so ``ret`` is ``0`` in every program that runs
(:ref:`bpf-lsm-order-figure`). ``lsm.s/<hook>`` declares a sleepable
program, which the kernel admits only on hooks it lists as sleepable.

shirudo attaches with ``BPF_LINK_CREATE`` and ``BPF_LSM_MAC``. Every
target that runs shirudo has the BPF LSM active, because shirudo's own
enforcement programs are LSM programs.

tp_btf
------

``tp_btf/<tracepoint>`` attaches to a kernel tracepoint, for example
``tp_btf/sched_process_exec``, and receives the tracepoint's raw
arguments with their BTF types. Tracepoints are stable observation points
that the kernel maintains on purpose.

The loader resolves the tracepoint by BTF, and shirudo attaches with
``BPF_RAW_TRACEPOINT_OPEN`` as for ``fentry``. The metadata and the link
name the tracepoint and no module, so the load does not tell a module's
tracepoint from the kernel's.

kprobe and kretprobe
--------------------

``kprobe/<symbol>`` and ``kretprobe/<symbol>`` attach at the entry or the
return of any kernel function that kallsyms lists, whether or not it is in
BTF. ``kprobe/<module>:<symbol>`` names one of a module, see `Functions of
a module`_. ``kprobe/<symbol>+<offset>`` probes an instruction inside the
function. The offset is decimal or ``0x`` hexadecimal. A leading zero is
refused rather than read as octal, and a ``kretprobe`` takes no offset.
The program reads its arguments from ``struct pt_regs``, so the source
defines the ``__TARGET_ARCH_*`` macro for ``bpf_tracing.h``.

shirudo reads the kprobe PMU's type from
``/sys/bus/event_source/devices/kprobe/type`` and, for a return probe, the
return-probe bit from ``.../kprobe/format/retprobe``, opens a perf event
for the symbol and offset, and attaches the program to it with
``BPF_LINK_CREATE`` and ``BPF_PERF_EVENT``.

A kprobe may call ``bpf_override_return()`` to refuse a call. The kernel
allows that only at the entry of a function on its error-injection list
and with ``CONFIG_BPF_KPROBE_OVERRIDE``. Elsewhere the kernel refuses
the link, and the load fails in phase ``link_create``.

kprobe.multi and kretprobe.multi
---------------------------------

``kprobe.multi/<symbol>[,<symbol>...]`` and
``kretprobe.multi/<symbol>[,<symbol>...]`` attach one program to the
entry or return of each named kernel function. The builder records the
distinct symbol names in sorted order in signed attach metadata. Globs
and empty list elements are unsupported. The target creates a
``BPF_TRACE_KPROBE_MULTI`` link; return probes set
``BPF_F_KPROBE_MULTI_RETURN``. Programs receive ``struct pt_regs`` as
regular kprobes do.

The kernel takes the first function of each name that ftrace can trace,
its own before a module's. Where ftrace cannot trace the kernel's, the
link is at a module's function of the same name, and the load refuses it
with ``attach_scope_mismatch``. A ``kprobe`` on such a name fails to
attach.

uprobe and uretprobe
--------------------

``uprobe/<path>:<function>`` and ``uretprobe/<path>:<function>`` attach to
the entry or the return of one function in a userspace binary, in every
process, for example ``SEC("uprobe//usr/bin/example:fooFunc")``.
``<path>`` is absolute. ``uprobe/<path>:<function>+<offset>`` probes an
instruction inside the function; the offset is decimal or ``0x``
hexadecimal, a leading zero is refused rather than read as octal, and a
``uretprobe`` takes none. ``<path>:0x<offset>`` in place of a function
probes that file offset in the binary, for code no symbol names. The
program reads its arguments and, in a ``uretprobe``, the return value from
``struct pt_regs``, as a ``kprobe`` does.

A ``uprobe`` program may also write the registers of the task in
``struct pt_regs``: the general-purpose registers, the stack pointer and
the instruction pointer. When it changed the instruction pointer, the
kernel continues the task there and does not run the probed instruction.
The ``tls-pqc-kex`` package (:doc:`/upatches/learn/examples`) returns
from a function that way, with a result it chooses. The kernel refuses
a ``kprobe`` program that writes a register.

The builder resolves the function as libbpf does, refusing a name that
matches no symbol or several at different addresses, adds the offset and
records the one file offset it gets with the binary's GNU build ID in the
signed metadata, as for ``uprobe.multi``. It refuses an offset that lies
outside the file, and one beyond 4 GiB, because the kernel reports a
uprobe link's offset in 32 bits.

On the target, shirudo opens and checks the binary as for
``uprobe.multi``, then reads the uprobe PMU's type from
``/sys/bus/event_source/devices/uprobe/type`` and, for a return probe, the
return-probe bit from ``.../uprobe/format/retprobe``, and opens a perf
event on every CPU for ``/proc/self/fd/<n>``, the descriptor it checked,
at the recorded offset. The kernel resolves that path to the inode
shirudo checked, not to whatever ``<path>`` names later. shirudo attaches
the program to the event with ``BPF_LINK_CREATE`` and ``BPF_PERF_EVENT``.

The kernel reports the descriptor path as the file of the link, so the
load records ``<path>`` on the pin directory. ``status`` and ``upatch
get`` show a upatch whose first program is such a probe at
``uprobe/<path>+0x<offset>`` or ``uretprobe/<path>+0x<offset>``, with
the file offset in hexadecimal.

``uprobe.s`` and ``uretprobe.s`` declare sleepable programs, as the
``.s`` forms of ``uprobe.multi`` do, with the same attach kinds, 10 and 11.

uprobe.multi and uretprobe.multi
--------------------------------

``uprobe.multi/<path>:<glob>`` and ``uretprobe.multi/<path>:<glob>``
attach to the entry or the return of every function in a userspace binary
whose symbol matches the glob, in every process, for example
``SEC("uprobe.multi//usr/bin/example:*Func")``. ``<path>`` is absolute.
The glob has libbpf's syntax: ``*`` matches any sequence and ``?`` one
character. A return program reads the return value with
``PT_REGS_RC()``; by then the registers no longer hold the arguments.

These kinds are resolved on the operator host. The builder opens the
binary at ``<path>``, matches the glob against its function symbols,
converts the matches to sorted file offsets and records them with the
binary's GNU build ID in the signed metadata. It refuses a glob that
matches no function symbol and a binary without a build ID. With
``--sysroot`` or ``--uprobe-file``, it reads a copy of the target's
binary in place of the one at ``<path>`` on the operator host
(:doc:`/reference/cli/build`), and still records ``<path>``.

On the target, shirudo opens ``<path>``, requires a regular file, opens it
again through ``/proc/self/fd`` and compares device and inode, checks that
every offset lies inside the file, and compares the build ID. A different
binary fails with ``binary_mismatch`` in phase ``target_verify``, before
any BPF is loaded, and the journal names both builds:

.. code-block:: text

   upatch: uprobe target <path> has build ID <hex>, the upatch was built for <hex>
   upatch: uprobe target verification failed (binary_mismatch): Stale file handle

shirudo keeps that descriptor open and attaches with
``BPF_LINK_CREATE``, ``BPF_TRACE_UPROBE_MULTI`` and
``BPF_F_UPROBE_MULTI_PATH_FD``, and ``BPF_F_UPROBE_MULTI_RETURN`` for
``uretprobe.multi``, so the probes land in the inode it checked, not in
whatever the path names later. There is no path fallback.

A binary that a package upgrade or a reinstall replaces after the load
is another inode, without the probes: what starts from the path runs
unprobed while the upatch stays loaded. ``status`` names the file under
``BinariesCovered`` and gives the verdict ``degraded`` until the upatch
is loaded again; :doc:`/operate/run/read-status` gives each reason.

Boot restore runs in the initrd and opens ``<path>`` in the root file
system below ``/sysroot``, with the same checks. When the binary is
gone, lies on a file system the initrd does not mount, or has another
build ID than at the load, as after a package upgrade, the restore
leaves the upatch out and removes its archive: the target boots without
it, ``status`` lists it under ``BinariesCovered`` until the next boot,
and it stays unloaded until someone loads it again. A upatch a tree
loaded keeps its archive, held for the tree, whose next sync loads it
once the binary is that build again. Unload a upatch
before you upgrade a binary it probes, and load one built for the new
binary afterwards. A upatch for a binary on a file system the initrd
does not mount does not survive a reboot: keep such a binary on the
root file system. A tree sync does not load the upatch again, because it
applies an operation once.

``uprobe.multi.s`` and ``uretprobe.multi.s`` declare sleepable programs,
which may call ``bpf_copy_from_user()`` and fault in the user memory they
read. They take the same attach kinds, 7 and 9: ``BPF_F_SLEEPABLE`` is a
load flag the signed loader sets, so the signature covers it, and the
target attaches them as it does the others.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Limit
     - Value
   * - path
     - absolute, shorter than 4096 bytes
   * - build ID
     - 1 to 64 bytes
   * - offsets per program
     - 1 to 1,048,576
   * - glob
     - one pattern, without ``,`` or ``|`` alternation

usdt
----

``usdt/<path>:<provider>:<name>`` attaches to every site of a statically
defined tracepoint (USDT) in a userspace binary, in every process, for
example ``SEC("usdt//usr/bin/example:example:request")``. ``<path>`` is
absolute. The program is written with libbpf's ``usdt.bpf.h``: it
declares its arguments with ``BPF_USDT()`` or reads them with
``bpf_usdt_arg()``, and defines the ``__TARGET_ARCH_*`` macro for
``bpf_tracing.h``, as a kprobe does.

.. code-block:: c

   #define __TARGET_ARCH_x86
   #include "vmlinux.h"
   #include <bpf/bpf_helpers.h>
   #include <bpf/usdt.bpf.h>

   SEC("usdt//usr/bin/example:example:request")
   int BPF_USDT(on_request, int id, long size)
   {
           return 0;
   }

The builder reads the binary's ``.note.stapsdt`` notes on the operator
host. For each site of ``<provider>:<name>`` it records the file offset of
the probe, the file offset of the semaphore if the probe has one, and the
argument spec, where each argument is a constant, a register, or memory at
a register plus an offset, and on x86-64 also at a base register plus a
scaled index register. It reads the argument strings of x86-64, arm64 and
riscv64 binaries, records the binary's machine and GNU build ID, and
refuses a probe that is not there, a binary without a build ID, a binary
of another machine, an argument form it cannot read and two usdt programs
of one upatch on binaries of different machines.

Every usdt program of a upatch shares libbpf's ``__bpf_usdt_specs`` map.
The builder gives each distinct spec of the upatch an id, refuses more
specs than the map holds, which ``BPF_USDT_MAX_SPEC_CNT`` sets before
``usdt.bpf.h`` is included, and creates the map and
``__bpf_usdt_ip_to_spec_id`` with ``BPF_F_RDONLY_PROG``, because no program
writes them.

On the target, shirudo checks the binary as it does for
``uprobe.multi``, every semaphore offset included, and refuses a upatch
built for binaries of another machine than its own with
``binary_mismatch``. After the loader has run, it writes each spec into
``__bpf_usdt_specs`` with its registers at their offsets in this kernel's
``struct pt_regs``, and freezes the map. It then attaches with
``BPF_TRACE_UPROBE_MULTI`` through the checked descriptor, with each
site's spec id as the BPF cookie that ``usdt.bpf.h`` reads, and each
site's semaphore offset, so that the kernel counts the semaphore up while
the link exists and the application runs the code behind its probe.

``usdt.s`` declares a sleepable program and takes the same attach kind,
14.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Limit
     - Value
   * - path
     - absolute, shorter than 4096 bytes
   * - ``<provider>:<name>``
     - both present, no other ``:``, shorter than 128 bytes together
   * - build ID
     - 1 to 64 bytes
   * - sites per program
     - 1 to 1,048,576
   * - arguments per site
     - 12
   * - distinct specs per upatch
     - 4096, and no more than ``__bpf_usdt_specs`` holds

cgroup_skb
----------

``cgroup_skb/ingress`` and ``cgroup_skb/egress`` see every IP packet that
a socket on the host receives or sends, as a ``struct __sk_buff``. The
program returns 1 to pass the packet and 0 to drop it.

shirudo opens ``/sys/fs/cgroup`` and attaches with ``BPF_LINK_CREATE``
and ``BPF_CGROUP_INET_INGRESS`` or ``BPF_CGROUP_INET_EGRESS``, so the link
sits on the root of the unified cgroup hierarchy. The kernel runs every
program attached there and drops a packet if one of them says so.

netfilter
---------

``netfilter`` attaches a program as a netfilter hook for IPv6 at
``NF_INET_PRE_ROUTING`` with priority ``NF_IP6_PRI_RAW_BEFORE_DEFRAG``
(-450). The program runs before connection tracking and before IPv6
defragmentation, so it sees fragments as they arrive. It receives a
``struct bpf_nf_ctx`` and returns ``NF_ACCEPT`` or ``NF_DROP``.

shirudo fixes the family, hook and priority. The section name carries
none of them. A shield that needs another family or hook is written as a
``cgroup_skb`` or ``lsm`` program.

XDP
---

``xdp/<decimal-mask>`` signs a selection of device classes, not a device
name or an ifindex. The target attaches the program to every device of
those classes in the initial network namespace, at load, at boot restore
and whenever a device appears.

Mask and classes
~~~~~~~~~~~~~~~~

The mask is mandatory, non-zero and contains only the bits below. For
example, ``SEC("xdp/3")`` selects network ports and virtual devices;
``SEC("xdp/27")`` selects all classes. Bare ``xdp``, ``xdp.frags``,
devmap and cpumap sections are refused; ``xdp/<decimal-mask>`` already
means multi-buffer.

.. list-table::
   :header-rows: 1
   :widths: 12 22 66

   * - Bit
     - Class
     - Devices
   * - 1
     - Network-facing
     - Hardware-backed NICs and physical devlink ports.
   * - 2
     - Virtual
     - Software interfaces, host tap devices, devlink representors and
       Xen netback interfaces in dom0.
   * - 8
     - VM
     - Guest adapters using virtio-net, vmxnet3, Hyper-V netvsc or Xen
       netfront. Emulated hardware and passthrough NICs use their
       hardware class.
   * - 16
     - Unknown
     - Devices without sufficient classification evidence. This bit is
       a catchall class, not a wildcard; 27 selects every class.

Bit 4 is not a class, and a mask with it is refused. Loopback has no
native XDP, so it has no class and no mask selects it. Every other
interface has exactly one class.

How a device is classified
~~~~~~~~~~~~~~~~~~~~~~~~~~

The first rule that matches decides:

#. Loopback has no class.
#. A device whose parent bus is ``xen-backend``, Xen's netback in dom0,
   is virtual: it is the host end of a guest's link, though its driver
   is named ``vif`` as netfront's is.
#. A device whose driver is ``virtio_net``, ``vmxnet3``, ``hv_netvsc``,
   ``xen-netfront`` or ``vif`` is a VM adapter.
#. A device whose driver is ``netdevsim`` is virtual, whatever its
   devlink port says.
#. A device with a devlink port takes its class from the port's
   flavour: physical is network-facing; CPU, DSA, PCI PF, PCI VF, PCI SF
   and virtual are virtual; any other flavour is unknown.
#. A device with a parent bus, a hardware bus, is network-facing.
#. A device with a link kind, a kernel software link, is virtual.
#. Any other device is unknown.

The parent bus and the link kind come from rtnetlink, the driver name
from ethtool and the port flavour from devlink, without interface-name or
sysfs heuristics.

Classes two upatches share
~~~~~~~~~~~~~~~~~~~~~~~~~~

A device runs one native XDP program at a time, so the XDP programs of
one upatch must select disjoint classes, and so should two upatches. A
shared class is checked at these places:

.. list-table::
   :header-rows: 1
   :widths: 24 46 30

   * - Place
     - Check
     - Result
   * - ``shirudo build``
     - Two XDP programs of one upatch select the same class, as
       ``SEC("xdp/3")`` beside ``SEC("xdp/2")``.
     - The build is refused.
   * - ``upatch load``
     - The same, when the target reads the signed attach metadata of
       the artifact.
     - ``parser_rejected``
   * - ``bpm tree append``
     - A upatch selects a class another upatch of the tree selects on
       the same nodes.
     - The append is refused and nothing is published.
   * - ``upatch load``
     - None across loaded upatches. The kernel refuses the second link
       on a device both select.
     - ``xdp_device_occupied``, and the load is undone.

``upatch load`` does not compare the classes of the loaded upatches. It
would have to read and verify every loaded archive on each load, and the
checks above and the kernel's refusal already cover the case. So two
upatches loaded another way than through one tree can still select the
same device. While such a device is there, the second one's ``upatch
load`` fails with ``xdp_device_occupied``. When the device appears after
both loaded, reconcile attaches the first, ``status`` lists the device
for the second under ``XdpCovered`` as ``another XDP program attached``,
and the next boot restore fails on it.

Device discovery
~~~~~~~~~~~~~~~~

Load and boot restore each take one snapshot of the interfaces in the
initial network namespace, select the matching classes and attach in
increasing ifindex order. A veth pair gets one attachment: the endpoint
in the initial namespace when its peer is elsewhere, or the lower
ifindex when both ends are in that namespace. Peer namespace information
prevents equal ifindexes in separate namespaces from being mistaken for
a pair. Pairs entirely outside the initial namespace are excluded.

Discovery tolerates interfaces changing under it: a snapshot the kernel
reports as interrupted is retried, and an interface renamed or removed
during the snapshot, or a veth whose peer is not in it, is left out
rather than failing the load. So is a device whose driver name or
devlink port cannot be read, with a warning naming it: it need not be
one the upatch selects, so it does not fail the load or the boot
restore, and ``status`` lists it under ``XdpCovered`` as ``not
classified`` until a later read succeeds, unless it runs the upatch. A
lookup that cannot be made at all, out of memory or descriptors, timed
out, refused with ``EPERM`` or ``EACCES``, still fails the load: it would
leave every device out. A kernel that does not answer a netlink request
within 5 seconds fails the load with ``ETIMEDOUT``, and is not asked
again.

Attachment
~~~~~~~~~~

shirudo attaches in the driver only, never replaces an XDP program a
device runs, and checks each link before it pins it. `Outcomes`_ gives
what each condition does; this section adds what the table cannot.

Links use ``XDP_FLAGS_DRV_MODE``. Generic XDP, which runs in the stack
after the socket buffer is built, is not supported, because it filters too
late to be of use, so a driver without native XDP is not covered. A
device that runs a generic or offloaded program, which shirudo never
attaches, holds its XDP slot: it is occupied like one running another
driver-mode program.

A device without native XDP refuses with ``EOPNOTSUPP`` and reports no
XDP features, as a bridge does. Any other refusal is the driver ruling
XDP out in its current settings, ``xdp_driver_refused``: ``EOPNOTSUPP``
from a device that reports native XDP, as ``virtio_net`` gives while the
host does GRO_HW or checksum offload and ``bnxt`` with header-data
split, ``EINVAL`` from ``mlx5`` with LRO or hardware GRO on, ``ENOSPC``
from a veth with fewer rx queues than its peer has tx queues, and
``ERANGE`` from a driver whose MTU is too large. The journal names the
driver's own errno.

An XDP program with no device to attach to still loads: a program pin,
``xdp_prog_<i>``, keeps it. Boot restore attaches the same way:
it skips what a load skips and fails where a load fails, and ``init``
then stops with the register unbound. A device that a upatch restored
before this one holds fails the restore like any other, also one that
reconcile only warned about before the reboot.
When root makes such a setting after boot, the reconcile pass finds it
instead, leaves the device unattached, warns, and lets ``status`` list
it.

Device classification and peer identity are rechecked around
attachment, and the returned link's ifindex is checked before pinning.
The link reports no namespace, so the load checks its own before it
reads the devices.

Multi-buffer drivers
~~~~~~~~~~~~~~~~~~~~

Every XDP program is loaded with ``BPF_F_XDP_HAS_FRAGS``, so it can run on
a device whose MTU does not fit one buffer, and a selected device with
native XDP must report multi-buffer support, ``NETDEV_XDP_ACT_RX_SG``.
One that does not fails ``upatch load`` with
``xdp_multibuf_unsupported``, and the load is undone, so a single such
device under the signed mask stops it: narrow the mask. Boot restore
fails on such a device too. Reconcile leaves it unattached, logs a
warning, and ``status`` lists it under ``XdpCovered``. In a tree, a
failed ``add`` stops ``bpm tree sync`` at that operation, so scope it
with a node label.

These drivers report multi-buffer XDP in Linux bpf-next at 53435562a725:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Driver
     - Hardware or use
   * - ``veth``
     - Virtual Ethernet pairs
   * - ``virtio_net``
     - Virtio guest adapters, with mergeable receive buffers
   * - ``ice``, ``i40e``, ``idpf``
     - Intel
   * - ``mlx5``
     - NVIDIA ConnectX, with LRO and hardware GRO off
   * - ``bnxt``
     - Broadcom NetXtreme
   * - ``ionic``
     - AMD Pensando
   * - ``fbnic``
     - Meta
   * - ``atlantic``
     - Marvell (Aquantia) AQtion
   * - ``mvneta``
     - Marvell Armada, without hardware buffer management
   * - ``enetc``
     - NXP
   * - ``bonding``
     - When every slave supports it

The list is a guide. What counts is what the device reports when it is
attached, and that can depend on its configuration: a ``veth`` with
fewer rx queues than its peer has tx queues reports no XDP feature.
``ena``, ``gve``, ``mana``, ``netvsc``, ``vmxnet3``, ``xen-netfront``,
``igb``, ``igc``, ``ixgbe`` and ``mlx4`` have native XDP without
multi-buffer.

Reconcile
~~~~~~~~~

The signed artifact and the TPM measurement cover the class policy, not
a fixed device inventory, so the devices a upatch runs on change after
its load. :doc:`/reference/cli/upatch-reconcile` repeats the discovery
of load and restore later: it attaches a loaded upatch to any selected
device it does not run on yet and removes the pin of a link whose device
has gone. Removing a device detaches its XDP or tcx link, so ``init`` and
``status`` do not count those link pins as they do other links: they
require the ``xdp_prog_<i>`` or ``tcx_prog_<i>`` pin of each such
program and a link for each other attach program of the upatch. The location ``status`` and
``upatch get`` report names the first device still attached and how
many more there are, as in ``xdp/eth0 (+1)``, or ``xdp (waiting for a
device)`` when there is none.

Outcomes
~~~~~~~~

The table sums up what each condition does at load and boot restore, at
reconcile and in ``status``. Skipped means the program is not attached
to that device and the operation carries on with the others; reconcile
tries the device again on its next pass. Failed means the operation
stops: a load is undone, ``init`` stops with the register unbound, and
a reconcile pass exits 1.

.. list-table::
   :header-rows: 1
   :widths: 17 15 24 12 12 20

   * - Condition
     - Load category
     - Journal
     - Load and boot restore
     - Reconcile
     - ``status``
   * - No native XDP, such as a bridge
     - none
     - ``xdp: skipping <device> (ifindex <n>, class <c>): native XDP
       unsupported``
     - Skipped
     - Skipped
     - ``degraded``, ``no native XDP``
   * - No multi-buffer support
     - ``xdp_multibuf_unsupported``
     - ``xdp: cannot attach to <device> (ifindex <n>): the device does
       not report multi-buffer XDP support``
     - Failed
     - Skipped, with a warning on every pass
     - ``degraded``, ``no multi-buffer XDP``
   * - The driver refuses in its current settings
     - ``xdp_driver_refused``
     - ``xdp: the driver of <device> refused the program: <error>``
     - Failed
     - Skipped, with a warning on every pass
     - ``degraded``, ``not attached``
   * - Another XDP program on the device, in any mode
     - ``xdp_device_occupied``
     - ``xdp: cannot attach to <device> (ifindex <n>): the device runs
       another XDP program``
     - Failed
     - Skipped, without a warning
     - ``degraded``, ``another XDP program attached``
   * - A link on another device, or a run outside the initial network
       namespace
     - ``attach_scope_mismatch``
     - ``xdp: cannot attach to <device> (ifindex <n>): the link is not on
       the device it was made for``
     - Failed
     - Failed
     - No separate condition
   * - The device changed or went away during the attach
     - none
     - ``xdp: skipping <device> (ifindex <n>): <reason>``
     - Skipped
     - Skipped
     - None
   * - The driver name or devlink port cannot be read
     - none
     - ``xdp: cannot classify <device> (ifindex <n>), it sits out:
       <error>``
     - Skipped
     - Skipped
     - ``degraded``, ``not classified: <error>``
   * - No device matches the mask
     - none
     - ``xdp: no attachable interface matches signed class mask <n> yet``
     - Loads and waits
     - Attaches when a device appears
     - ``ok``, location ``xdp (waiting for a device)``
   * - The archive differs from the loaded payload
     - not a load failure
     - ``upatch reconcile: the archive of <name> is not what was loaded
       (tampered)``
     - Not checked
     - Failed, ``tampered``
     - ``tampered``, ``UpatchesMeasured``
   * - An ``xdp_prog_<i>`` pin is missing
     - not a load failure
     - ``upatch reconcile: an XDP program of <name>: <error>``
     - Not checked
     - Failed, ``tampered``
     - ``tampered``, ``UpatchesMeasured``
   * - An ``xdp_prog_<i>`` pin holds no XDP program
     - not a load failure
     - The same line
     - Not checked
     - Failed, ``tampered``
     - None: ``status`` checks that the pin exists, not what it holds
   * - The guards refuse the pin or the link
     - not a load failure
     - The same line, or the report message ``the guards refused the XDP
       link``
     - Not checked
     - Failed, ``lsm_denied``
     - No change to the verdict (the tamper counters count a refusal
       by shirudo's own guards)
   * - The pin cannot be opened for lack of descriptors or memory
     - not a load failure
     - The same line
     - Not checked
     - Failed, ``unknown``
     - None

``status`` reports what it finds itself, not the result of a reconcile
pass, and the keepalive carries the verdict of ``status``. A load that
fails is undone, so it does not change the verdict; the journal, the
report and the tree sync report carry the failure. A boot restore that
fails leaves the host ``reboot-pending``. :doc:`/reference/failure-categories`
has the errno and the remedy of each category, and
:doc:`/operate/run/read-status` each reason ``XdpCovered`` gives.

tcx
---

``tcx/ingress/<decimal-mask>`` and ``tcx/egress/<decimal-mask>`` are tc
programs (``sched_cls``) that run on a device's receive or transmit path
through the kernel's tcx hook, after the socket buffer is built, with
the packet helpers tc has: ``bpf_skb_store_bytes()``,
``bpf_l3_csum_replace()``, ``bpf_skb_load_bytes()`` and the socket
helpers among them. The program returns ``TCX_NEXT`` to hand the packet
on, ``TCX_PASS`` to accept it there, ``TCX_DROP`` to drop it or
``TCX_REDIRECT``.

The mask signs device classes, as ``xdp/<decimal-mask>`` does, with the
same bits, the same classification, the same discovery in the initial
network namespace and the same choice of one endpoint per veth pair:
`Mask and classes`_, `How a device is classified`_ and `Device
discovery`_ apply as written. Bare ``tcx/ingress`` and ``tcx/egress``,
the ``tc/ingress`` and ``tc/egress`` aliases, ``tc``, ``classifier`` and
``action`` are refused. Loopback has no class, so no mask selects it.

What is not XDP's:

- **Several programs per device.** A device's tcx hook runs a chain of
  programs, so a device is never occupied, two programs of one upatch
  and two upatches may select the same class, and ``upatch load`` neither
  refuses nor checks a shared class. There is no driver mode, no
  multi-buffer requirement and no driver refusal: every device runs tcx.
- **The head of the chain.** Each link is made with ``BPF_F_BEFORE`` and
  no other program named, so the kernel puts it before every program
  already on the chain. Whichever link is made last on a device runs
  first: load and boot restore put a later upatch's link before an
  earlier one's, but reconcile attaches a device that appears later in
  an order of its own, so shirudo promises no order between two tcx
  upatches on one device. A chain the kernel holds full, 64 programs,
  refuses the link with ``ERANGE``, and the load fails and is undone, as
  an occupied device fails an XDP load. Nothing else can attach there:
  a load of any program but a signed loader is refused,
  ``BPF_PROG_ATTACH`` and
  ``BPF_LINK_CREATE`` are refused to tasks without runtime authority,
  and ``lsm/bpf_prog`` keeps the descriptor of a tc program from them,
  so ``tc filter ... bpf fd`` cannot place it elsewhere either.
- **Its pin.** A tcx program with no device to run on is kept by a pin
  of its own, ``tcx_prog_<i>``, as an XDP program by ``xdp_prog_<i>``.
- **Coverage.** ``status`` asks each selected device's chain, in the
  program's direction, whether it holds the program, and lists a device
  whose chain does not under ``XdpCovered`` as ``not attached``.
  ``XdpCovered`` covers tcx upatches as it does XDP ones.
- **Location.** ``status`` and ``upatch get`` name ``tcx/egress/eth0
  (+1)``, or ``tcx (waiting for a device)`` when no device runs it. A
  device is named only when it holds the link, so a link on a device that
  moved to another network namespace reads ``tcx/egress/ifindex:<n>``,
  whether or not a device of this namespace carries that ifindex.

Load, boot restore and :doc:`/reference/cli/upatch-reconcile` attach it
to the devices it selects as they do XDP: a device that vanishes or
changes during the attach is skipped, any other failed attach undoes the
load, and reconcile attaches a device that appears later and removes the
pin of a link whose device is gone. The link's ifindex and direction are
checked before it is pinned (``attach_scope_mismatch``).

Programs that attach nowhere
----------------------------

Two roles are recognized by the program's name, and both must be in
``SEC("syscall")``. Any other ``syscall`` program is refused.

``shirudo_serialize__<map>``
    Renders ``<map>`` into records for export. shirudo pins it at
    ``serializers/<map>`` under the upatch's pin directory, and
    ``shirudo upatch map`` runs it with ``BPF_PROG_TEST_RUN``. The upatch
    must also define the ``shirudo_ser`` output map. One serializer per
    map. :doc:`/upatches/write/maps-arenas-serializers` describes the interface.
``shirudo_test__<id>``
    Pinned as ``test`` and run once with ``BPF_PROG_TEST_RUN`` and a
    zeroed 16-byte context, after all attachments. A negative return fails
    the load. At most one per upatch.

The LSM allows ``BPF_PROG_TEST_RUN`` from userspace only to tasks with
shirudo's runtime authority, so root cannot run a pinned serializer or
test-run program itself.

Refused sections
----------------

``shirudo build`` refuses these sections with the message shown, before
it generates a loader.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Section
     - Message
   * - ``kprobe`` or ``kretprobe`` without a symbol, ``kprobe.multi`` or
       ``kretprobe.multi`` without a function list, other
       ``kprobe.multi*`` and ``kretprobe.multi*`` forms
     - ``unsupported kprobe section '<section>'; use kprobe/<symbol>,
       kretprobe/<symbol>, kprobe.multi/<symbol>[,<symbol>...] or
       kretprobe.multi/<symbol>[,<symbol>...]``
   * - ``kprobe.multi`` or ``kretprobe.multi`` with ``*`` or ``?`` in
       the list
     - ``invalid kprobe multi section '<section>': globs are
       unsupported; name each function``
   * - ``kprobe.multi`` or ``kretprobe.multi`` naming a function twice
     - ``invalid kprobe multi section '<section>': a function is named
       twice``
   * - ``kprobe.multi`` or ``kretprobe.multi`` with an empty name, a
       space, ``|``, a control or a non-ASCII byte in a name, a name of
       512 bytes or more, or more than 1,048,576 names
     - ``invalid kprobe multi section '<section>'; expected a
       comma-separated list of 1 to 1048576 function names of at most
       511 bytes``
   * - ``uprobe`` and ``uretprobe`` without a binary, other ``uprobe.*``
       and ``uretprobe.*`` forms, ``uprobe.session`` and
       ``uprobe.session.s`` among them
     - ``unsupported uprobe section '<section>'; use
       uprobe[.s]//absolute/path:function[+offset],
       uretprobe[.s]//absolute/path:function,
       uprobe.multi[.s]//absolute/path:function_glob or
       uretprobe.multi[.s]//absolute/path:function_glob``
   * - ``uprobe`` or ``uretprobe`` with a relative path, no function or a
       malformed offset
     - ``invalid uprobe section '<section>'; expected
       uprobe[.s]//absolute/path:function[+offset],
       uretprobe[.s]//absolute/path:function or a 0x file offset in place
       of the function``
   * - ``uretprobe`` or ``uretprobe.s`` with ``+<offset>``
     - ``uretprobe offsets are unsupported in section '<section>'``
   * - ``usdt`` without a probe and other ``usdt.*`` forms
     - ``unsupported usdt section '<section>'; use
       usdt[.s]//absolute/path:provider:name``
   * - ``usdt`` or ``usdt.s`` with a relative path, or without a provider
       or a name
     - ``invalid usdt section '<section>'; expected
       usdt[.s]//absolute/path:provider:name``
   * - ``usdt`` on a probe the binary does not have
     - ``usdt probe '<provider>:<name>' not found in <path> (or the ELF
       has no GNU build ID)``
   * - ``usdt`` on a binary of another machine, or with an argument the
       builder cannot read
     - ``usdt probe '<provider>:<name>' in <path>: the binary's machine or
       an argument form is unsupported``
   * - usdt programs on binaries of two machines
     - ``usdt section '<section>': <path> is built for another machine
       than the binaries of the other usdt programs``
   * - usdt programs with more distinct specs than ``__bpf_usdt_specs``
       holds
     - ``the usdt programs need <n> argument specs; define
       BPF_USDT_MAX_SPEC_CNT to at least that before including
       usdt.bpf.h``
   * - usdt programs without ``usdt.bpf.h``
     - ``usdt programs need map __bpf_usdt_specs; include usdt.bpf.h and
       read arguments with bpf_usdt_arg()``
   * - ``sk_skb``, ``sk_skb/*``
     - ``unsupported sk_skb section '<section>'; supported network packet
       sections are cgroup_skb/ingress, cgroup_skb/egress, and netfilter``
   * - ``socket``, ``socket_filter`` and their ``/`` forms
     - ``unsupported socket filter section '<section>'; shirudo upatches
       require a pinnable bpf_link lifecycle``
   * - ``cgroup_skb``, ``cgroup/skb``, other ``cgroup_skb/*``
     - ``unsupported cgroup_skb section '<section>'; use cgroup_skb/ingress
       or cgroup_skb/egress``
   * - ``fmod_ret``, ``fmod_ret.s`` without a function
     - ``unsupported fmod_ret section '<section>'; use fmod_ret/<symbol> or
       fmod_ret.s/<symbol>``
   * - ``fentry``, ``fexit`` or ``fmod_ret`` with a colon and no module or
       no function, with a second colon or with ``vmlinux`` for the module,
       and ``lsm`` or ``tp_btf`` with a colon
     - ``invalid section '<section>': expected a name, or
       <module>:<function> for fentry, fexit and fmod_ret``
   * - ``tc``, ``classifier``, ``action`` and their ``/`` forms,
       ``tc/*``, ``tcx/ingress`` and ``tcx/egress`` without a mask, and
       other ``tcx*`` forms
     - ``unsupported tc section '<section>'; use
       tcx/ingress/<decimal-mask> or tcx/egress/<decimal-mask>``
   * - ``tcx/ingress/<mask>`` or ``tcx/egress/<mask>`` with a mask that
       is 0, not decimal or sets a bit outside 27
     - ``invalid tcx device class mask in section '<section>'; use
       tcx/ingress/<decimal-mask> or tcx/egress/<decimal-mask>, a sum of
       1, 2, 8 and 16``
   * - every other section, ``tp/``, ``raw_tp/`` and ``xdp`` among them
     - ``unsupported section '<section>'; supported are fentry, fexit,
       fmod_ret, lsm, tp_btf, kprobe, kretprobe, kprobe.multi,
       kretprobe.multi, uprobe[.s], uretprobe[.s], uprobe.multi[.s],
       uretprobe.multi[.s], usdt[.s], cgroup_skb, netfilter, xdp/<mask>,
       tcx/ingress/<mask> and tcx/egress/<mask>``
   * - ``syscall`` with another program name
     - ``SEC("syscall") program '<name>' must be named shirudo_test__<id>``

Attach-scope check
------------------

The site a kprobe, uprobe, cgroup or netfilter program attaches at depends
on state that root can arrange on the target: the mount of
``/sys/fs/cgroup``, the network namespace of the loading process, the
sysfs files that name the kprobe and uprobe PMUs. The function, hook or
tracepoint of a BTF-based kind is the one its signed loader finds in the
kernel's BTF, which the metadata must name too. Before shirudo pins a
link, it asks the kernel about the link and compares the answer with the
signed metadata:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Kind
     - The kernel must report
   * - ``cgroup_skb``
     - a cgroup link on cgroup id 1, the root of the unified hierarchy
   * - ``netfilter``
     - a netfilter link for IPv6, pre-routing, priority -450, created by a
       task in the initial network namespace
   * - ``kprobe``, ``kretprobe``
     - a perf event link of the kprobe or kretprobe type, with the same
       symbol and offset
   * - ``kprobe.multi``, ``kretprobe.multi``
     - a kprobe multi link with the same symbol count and direction, at
       the kernel's function for each symbol the kernel has
   * - ``uprobe``, ``uretprobe``
     - a perf event link of the uprobe or uretprobe type, with the recorded
       file offset and no reference counter. Not the file name: the
       descriptor the event was opened through fixes the inode, and the
       name the kernel reports can differ from the signed path by a
       symlink
   * - ``uprobe.multi``, ``uretprobe.multi``
     - a uprobe multi link with as many offsets as recorded and the same
       direction
   * - ``usdt``
     - a uprobe multi link for entry with the recorded offsets, semaphore
       offsets and cookies, site by site
   * - ``fentry``, ``fexit``, ``fmod_ret``, ``lsm``
     - a tracing link with attach type ``BPF_TRACE_FENTRY``,
       ``BPF_TRACE_FEXIT``, ``BPF_MODIFY_RETURN`` or ``BPF_LSM_MAC``, at
       the recorded function or LSM hook as the kernel's own BTF names
       it, or at the recorded function of the recorded module
   * - ``tcx/ingress``, ``tcx/egress``
     - a tcx link on the selected device's ifindex, in the signed
       direction
   * - ``tp_btf``
     - a raw tracepoint link of the recorded tracepoint
   * - ``raw_tracepoint``, an ``fentry``, ``fexit``, ``lsm`` or
       ``tp_btf`` entry that records no name
     - a raw tracepoint link, or a tracing link with attach type
       ``BPF_TRACE_FENTRY``, ``BPF_TRACE_FEXIT`` or ``BPF_LSM_MAC``

On a mismatch shirudo closes the link, which detaches it, removes the pins
this load made and fails with ``attach_scope_mismatch`` in phase
``link_create``.

Missing attach targets
----------------------

``attach_target_missing`` reports a site that does not exist on this
target: a ``kprobe`` symbol that kallsyms does not list, often because the
module that holds it is not loaded, a kernel without the kprobe PMU, a
missing ``/sys/fs/cgroup``, or the binary of a uprobe, uretprobe, their
multi forms or a usdt program that is not there. ``shirudo upatch load``
exits with status 1 for it, as for any other refusal.

The BTF-based kinds never report it. ``fentry``, ``fexit``, ``fmod_ret``,
``lsm`` and ``tp_btf`` targets are looked up inside the signed loader, and
a missing one fails the load as ``verifier_rejected`` in phase
``payload_load`` with errno ``ENOENT``.

``bpm tree sync`` treats an ``add`` that fails with
``attach_target_missing`` as applied: it logs ``bpm tree: skipped <id>:
module not loaded``, measures the operation and moves past it, and does
not retry it when the module loads later. ``bpm install`` and ``bpm
upgrade`` fail and roll back instead. Narrow tree selectors keep an entry
away from targets that lack its site.

Related
-------

- :doc:`/upatches/learn/concepts` for the roles, pins and names
- :doc:`/upatches/test/debugging` for every failure category of a load
- :doc:`/internals/kernel-interfaces` for the system calls in detail
