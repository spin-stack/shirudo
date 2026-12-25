..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: upatch authors

Test a upatch on a target
==========================

Load a upatch on a real target before it ships, read what it records,
and unload it again. The test VM in a shirudo checkout is such a target:
it boots the dm-verity runtime image and a signed config image from a
dracut initrd, with a software TPM, and runs ``shirudo init`` there as a
production target does. This page uses it, and the commands on the target
are the same elsewhere.

Before you begin
----------------

- A shirudo checkout built with ``make`` and ``make shirudo-build``
- A Linux host with KVM and the host packages the test VM needs, listed
  in :doc:`/contribute/testing/testing`
- A upatch and its unload directive, built as in
  :doc:`/upatches/learn/kernel-fix-tutorial`, or one of the signed fixtures
  below

Boot the test VM
----------------

1. Boot an interactive VM from the checkout's root:

   .. code-block:: console

      operator$ make -C testing vm VM_NAME=upatch-dev

   ``VM_NAME`` is optional and names the VM for the commands below. The VM
   boots a bpf-next kernel by default. ``KERNEL=7.4``, or a later release,
   boots that release instead. The first run builds the kernel and the
   bundle of signed images and fixtures, which takes a while. The command
   returns once the VM is ready.

2. Open a shell on it:

   .. code-block:: console

      operator$ make -C testing vm-ssh VM_NAME=upatch-dev

   Without ``VM_NAME``, ``vm-ssh`` opens the most recently started VM.

3. Check that enforcement is up:

   .. code-block:: console

      target# shirudo status
      Host:                  upatch-dev
      Roles:                 target
      Status:                ok
      ...

   The ``Status:`` line reads ``ok``. In the shell ``vm-ssh`` opens,
   ``shirudo`` is an alias of ``shirudo-runtime``, which executes shirudo
   from the verified runtime image. Only a process started from that image
   has shirudo's runtime authority. ``/usr/local/bin/shirudo`` in the VM
   is the same binary outside the runtime image, and every command of it
   that reads shirudo's state stops with ``<command>: image state:
   Permission denied``. In a shell you reach another way, such as the
   console, run ``alias shirudo=shirudo-runtime`` first.

Get the upatch into the VM
--------------------------

4. Sign the upatch and its unload directive with the key the VM enrolled.
   The bundle keeps it outside the checkout, which the VM can read, in
   ``/tmp/shirudo-test-vm-private-<uid>/operator-keys/keys``, where
   ``<uid>`` is your user ID, or under ``TEST_VM_HOST_PRIVATE_DIR`` when
   you set it. Pass that directory to ``shirudo build --keys-dir`` as the
   user who built the VM, the only user who can open it.

5. Put both files under the checkout, for example under ``build/``. The VM
   sees the checkout at ``/workspace/shirudo``, so
   ``build/rpl-shield/cve-2026-63984-rpl.upatch`` on the host is
   ``/workspace/shirudo/build/rpl-shield/cve-2026-63984-rpl.upatch``
   in the VM. Files you change in the VM stay in the VM.

Load and observe it
-------------------

6. Load the upatch and keep the report:

   .. code-block:: console

      target# shirudo upatch load --report=/tmp/load.json \
          /workspace/shirudo/<path>.upatch

   ``<path>`` is the upatch's path in the checkout. The command exits with 0
   on success, 2 when an attach target is missing or the command line is
   wrong, and 1 on any other failure. The report's ``category`` says why,
   and :doc:`/upatches/test/debugging` goes through each one. To refuse the load
   unless the measurement register still holds a value you read before, add
   ``--expect-chain=<chain>``, with ``<chain>`` the ``tpm.chain`` field of
   ``shirudo status --json``.

7. List what is loaded and archived:

   .. code-block:: console

      target# shirudo upatch list

8. Show where the upatch attached, its maps and its program source lines:

   .. code-block:: console

      target# shirudo upatch get <name> --source

   ``<name>`` is the upatch name, which ``shirudo upatch info`` shows on
   the operator host.

9. Run the workload or the reproducer that should reach the hooked code,
   then read a map without draining it:

   .. code-block:: console

      target# shirudo upatch map <name> <map>

   ``shirudo upatch map <name>`` lists the upatch's maps. The
   command shows what the map's decoder returns, or the map as read when
   it has none; ``--raw`` shows it as read either way. A map with a
   serializer is read through it, which leaves the records for the
   exporter. Add ``--json`` for the same as one JSON line.

Unload it
---------

10. Apply the unload directive:

    .. code-block:: console

       target# shirudo upatch unload --report=- \
           /workspace/shirudo/<path>.unload.upatch

    The report shows category ``ok``. ``already_unloaded``, with exit
    status 0, means nothing of that name was loaded. ``payload_mismatch``,
    with exit status 1, means the directive was built for another build of
    the upatch, and the upatch stays loaded.

11. Verify that the upatch is gone and the target is still healthy:

    .. code-block:: console

       target# shirudo upatch list
       target# shirudo status

    The upatch is not listed, and ``status`` still reads ``ok``. Every
    load and unload moved the measurement register forward.

12. Leave the VM shell, and stop the VM on the host when you are done:

    .. code-block:: console

       operator$ make -C testing vm-stop VM_NAME=upatch-dev

    Without ``VM_NAME``, ``vm-stop`` stops every VM it tracks. The VM's
    state stays under ``build/test-vm/vms/``.

Use the signed fixtures
-----------------------

The bundle carries upatches signed with the same key, in the VM at
``/mnt/shirudo-bundle/fixtures/``, those below with an ``.unload.upatch``
beside them. Their sources are in :src:`testing/fixtures/`. They are handy for
trying the commands above or for comparing your upatch with a known good
one.

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Fixture
     - What it shows
   * - ``shirudo-test-basic``, ``shirudo-test-marker``
     - only an ``fentry`` program on ``do_nanosleep``
   * - ``shirudo-test-map-export``
     - two maps, one with a log decoder and one with a metric decoder
   * - ``shirudo-test-otel-backend``
     - log and metric decoders for the OTLP export
   * - ``shirudo-test-serialized-metric``
     - a serializer over an array map, with a metric decoder
   * - ``shirudo-test-arena-tree``
     - a binary tree in an arena, rendered by a serializer
   * - ``shirudo-test-uprobe-multi``
     - ``uprobe.multi`` on ``/tmp/shirudo-test-uprobe-target``, which you
       copy there from the fixtures first
   * - ``shirudo-test-uretprobe-multi``
     - ``uretprobe.multi`` on the same binary and functions, counting in
       the map ``hits``
   * - ``shirudo-test-uprobe``, ``shirudo-test-uretprobe``
     - ``uprobe`` and ``uretprobe`` on ``fooFunc`` of the same binary,
       counting in ``hits``
   * - ``shirudo-test-uprobe-multi-sleepable``
     - sleepable ``uprobe.multi.s`` on the same binary and functions,
       counting in ``hits`` each call whose ``bpf_copy_from_user()`` of the
       task's arguments succeeds
   * - ``shirudo-test-scope-cgroup``, ``shirudo-test-scope-netfilter``,
       ``shirudo-test-scope-kprobe``
     - ``cgroup_skb``, ``netfilter`` and ``kprobe`` attachments and the
       attach-scope check
   * - ``shirudo-test-scope-fentry``
     - the ``fentry`` program of ``shirudo-test-basic`` with ``do_exit``
       in its signed attach metadata, which the attach-scope check refuses
   * - ``kernel-obs``
     - the upatch of the ``kernel-obs`` package

The test VM's kernel configuration has no kprobes, so the kprobe fixture
fails there with ``attach_target_missing``, which shows what that
category looks like.

Test the Rust BPF examples
--------------------------

Functional CI shard 1 downloads and verifies the experimental BPF
sysroot release for the pinned stable Rust toolchain. It installs the
sysroot in Shirudo's search directory and builds the AF_ALG object with
``shirudo build --bpf
--emit-artifacts`` and the other three objects with
``testing/Makefile.rust``.
The VM bundle builder signs the objects and their unload directives with
the same key as the C fixtures before the upatch VM boots.
To run that guest test locally with a prepared toolchain, pass
``TEST_BPF_SYSROOT`` and ``TEST_VM_RUST_OBJECTS`` in
the environment of ``make -C testing functional/upatch``.
``TEST_VM_RUST_OBJECTS`` is the absolute output directory of
``make -C testing rust-upatches``.
Set ``TEST_BPF_RELEASE_SYSROOT=1`` in place of ``TEST_BPF_SYSROOT`` to
exercise automatic lookup of the installed release.

The Rust fixtures in :src:`testing/fixtures/` and upatches in
:src:`upatches/` use Rust
``nightly-2026-09-17`` with ``rust-src``, clang 23 and LLVM 23. The
fixtures use nightly Cargo with ``-Z build-std``. For a ``.bpf.rs`` input,
``shirudo build`` uses the pinned stable toolchain and can use the published sysroot;
see :doc:`/operate/plan/system-requirements`. On the
operator, build the objects and sign them with the test VM's key. Set
``KEYS`` to an absolute path. Sign from the output directory so the
user-namespace counter can find its Lua decoder. The Makefile prefers
LLVM tools with the ``-23`` suffix and otherwise uses the unversioned
names. Set ``CLANG``, ``LLVM_LINK``, ``OPT`` or ``LLC`` to select an
LLVM 23 executable explicitly:

.. code-block:: sh

   make -C testing rust-upatches
   (
       set -e
       cd build/rust-bpf
       for name in af-alg rust-noatime rust-userns-unshare-counter rust-fentry-fexit; do
           shirudo build "$name.bpf.o" --keys-dir "$KEYS" -o "$name.upatch"
           digest=$(shirudo upatch info --json "$name.upatch" | jq -er .payload_sha256)
           shirudo build --unload "$name" --payload-sha256 "$digest" --keys-dir "$KEYS"
       done
   )

To test a toolchain that supplies its own ``bpfel-unknown-none`` core
library, select its Cargo and rustc and clear ``BUILD_STD``:

.. code-block:: sh

   make -C testing rust-upatches CARGO="$DIST_CARGO" RUSTC="$DIST_RUSTC" BUILD_STD=

Set ``DIST_CARGO`` and ``DIST_RUSTC`` to the corresponding executable
paths. A published sysroot from :doc:`/operate/plan/system-requirements` also works
with ``BUILD_STD=`` and the pinned compiler. Sign the objects from
``build/rust-bpf-sysroot/`` for this run.

Stable rustc can use a BPF sysroot built with the same compiler.
Install the pinned toolchain and its Rust sources on the operator:

.. code-block:: sh

   version=$(make -s rust-version)
   rustup toolchain install "$version" --profile minimal --component rust-src

From the checkout root, use the fixture manifest to build ``core`` and
``compiler_builtins`` in a fresh directory. Copy both libraries into
the layout rustc expects under ``--sysroot``:

.. code-block:: sh

   mkdir -p build
   prep=$(mktemp -d "$PWD/build/rust-sysroot.XXXXXXXX")
   unset RUSTC_BOOTSTRAP
   BPF_SYSROOT="$prep/sysroot"
   target=bpfel-unknown-none
   lib="$BPF_SYSROOT/lib/rustlib/$target/lib"
   mkdir -p "$lib"
   RUSTC_BOOTSTRAP=1 RUSTFLAGS='-C target-cpu=v4 -C jump-tables=no -C embed-bitcode=yes' \
       cargo "+$version" build --manifest-path testing/Cargo.toml --lib --locked \
       --release --target "$target" --target-dir "$prep/target" -Z build-std=core
   deps="$prep/target/$target/release/build"
   for ext in rlib rmeta; do
       cp "$deps"/core/*/out/libcore-*."$ext" \
           "$deps"/compiler_builtins/*/out/libcompiler_builtins-*."$ext" "$lib/"
   done

The file-open example uses Clang to emit the relocation for ``file.f_flags``.

Keep the C field accessors until the supported Rust toolchain can emit
CO-RE field offsets directly. This keeps the operator build independent
of e.g. a separate LLVM postprocessor.

When the field-offset API proposed in
`Rust RFC 3966 <https://github.com/rust-lang/rfcs/pull/3966>`_ is
available on the supported toolchain, migrate ``file.f_flags`` first.
Check that the Rust object carries the field relocation, then run the
signed file-open fixture in the guest. An ordinary open must succeed
throughout, and an open with ``O_NOATIME`` must return ``EPERM`` only
while the hook is attached.

The AF_ALG example can also go straight from Rust source to a signed
upatch. With the prepared sysroot and its matching rustup toolchain:

.. code-block:: sh

   shirudo build upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.rs --name af-alg \
       --rust-sysroot "$BPF_SYSROOT" --keys-dir "$KEYS" -o af-alg.upatch
   digest=$(shirudo upatch info --json af-alg.upatch | jq -er .payload_sha256)
   shirudo build --unload af-alg --payload-sha256 "$digest" --keys-dir "$KEYS"

On the disposable target, run ``python3 testing/helper/check_socket_file.py
baseline`` from the mounted checkout. Load ``af-alg.upatch`` as above and
repeat the check with ``af-alg``. An AF_ALG socket must fail with EPERM
and an AF_UNIX socket must open. Load ``rust-noatime.upatch`` and repeat
with ``both``. Opening the caller's file with O_NOATIME must now fail with
EPERM and an ordinary read-only open must succeed. The file hook reads
``file.f_flags`` through a C accessor that supplies the CO-RE relocation.
From the directory containing each directive, run
``shirudo-runtime upatch unload rust-noatime.unload.upatch`` and
``shirudo-runtime upatch unload af-alg.unload.upatch``, then repeat the
baseline check.

Test each tracing upatch separately with
``python3 testing/helper/check_tracing.py <name> --shirudo shirudo-runtime --unloaded``
before load and after unload, and omit ``--unloaded`` while attached. The
``rust-userns-unshare-counter`` test checks the per-CPU sum and its Lua
metric. The ``rust-fentry-fexit`` test checks the paired file allocation
hooks, including a successful call and an error return.

Test the experimental Rust CO-RE path
-------------------------------------

With a prepared Rust BPF sysroot, the existing Rust fixture objects and
the staged test kernel, run:

.. code-block:: sh

   export TEST_BPF_SYSROOT="$BPF_SYSROOT"
   export TEST_VM_RUST_OBJECTS="<rust-fixture-objects>"
   export KERNEL_DIR="$PWD/artifacts/bpf-next-kernel-debs"
   testing/fixtures/rust-core/run.sh

The script prints the directory under ``~/dev/scratch/shirudo/bpf-rs-e2e``
that holds its logs. It builds the Cargo example and the single-command
path, loads with ``bpftool``, checks a relocated inode read against
``stat``, and runs the signed fixture in the upatch VM. Pass
``--host-only`` to stop before the guest run. The two kernels must have
different ``inode.i_ino`` offsets, and the host kernel must provide
``bpf_strlen``.
The test uses the pinned stable Rust toolchain and the vendored ``bpf-progs`` crate.

Next steps
----------

- :doc:`/upatches/test/debugging` when a load fails
- :doc:`/upatches/publish/publishing` once the upatch works
- :doc:`/contribute/testing/testing` for the automated tests that boot the same
  VM
