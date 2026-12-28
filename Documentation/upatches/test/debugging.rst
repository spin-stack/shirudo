..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: upatch authors

Debug a failed load
===================

When ``shirudo upatch load`` or ``unload`` fails, its JSON report says
how far the operation got and why it stopped. This page shows how to get
the report, how to read the phase, the category and the verifier log, and
what to change for each failure. Its last section finds why a upatch that
loaded never runs.

Before you begin
----------------

- Root on the target where the load failed, and the ``.upatch`` file
- The source and the ``vmlinux.h`` the upatch was built from, on the
  operator host

Get the report
--------------

1. Load the upatch again with a report:

   .. code-block:: console

      target# shirudo upatch load --report=- <file>.upatch

   ``<file>`` is the upatch. ``--report=<path>`` writes the report to a
   file instead of standard output. Log lines, including the verifier log,
   go to standard error and to the journal. In a test VM shell that
   ``make -C testing vm-ssh`` did not open, run
   ``alias shirudo=shirudo-runtime`` first.

   A failed load is undone: shirudo removes whatever it pinned, and a load
   that the measurement register did not record is taken back out. You can
   load again after every change.

2. Read three fields of the report: ``phase``, the step that failed,
   ``category``, the kind of failure, and ``errno_name``, the error the
   kernel or shirudo returned. ``message`` adds a short description.
   :doc:`/reference/failure-categories` defines every category and the
   exit status of each command.

   The test fixture ``shirudo-test-fmod-ret-unlisted`` attaches
   ``fmod_ret`` to ``vfs_fallocate()``. The kernel of the test VM has no
   BTF tag for that function, so its load fails:

   .. code-block:: console

      target# shirudo upatch load --report=- shirudo-test-fmod-ret-unlisted.upatch
      upatch load: signed loader accepted, keyring 613867975, 124 instructions
      upatch: the signed loader returned -22
      upatch: runtime log of the signed loader, 125 bytes, the first 4096:
      vfs_fallocate() is not modifiable
      processed 0 insns (limit 0) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0

      {"schema":1,"result":"failed","op":"upatch_load","phase":"payload_load","errno":22,"errno_name":"EINVAL","category":"verifier_rejected","message":"inner loader returned error","verifier_log":"vfs_fallocate() is not modifiable\nprocessed 0 insns (limit 0) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n","loader_return":-22,"upatch":{"path":"shirudo-test-fmod-ret-unlisted.upatch","name":"shirudo-test-fmod-ret-unlisted","payload_sha256":"68c045ef493593c4ac5081aee956127ae46c91a2b48467f0ba75e44f72581a44"},"kernel":{"release":"7.4-shirudo-ci-20261123"},"tpm":null}

   The log lines on standard error come first, and the report is the
   last line. The first log line says the signature verified and the
   loader ran. In the report, ``phase`` is ``payload_load``, so a load
   the loader made failed, ``category`` is ``verifier_rejected`` and
   ``errno_name`` is ``EINVAL``. For that category, read
   ``verifier_log`` and ``loader_return`` next, as step 4 says. Look up
   the last line of the verifier log that names a cause, here
   ``vfs_fallocate() is not modifiable``, in the table of step 5.

   For a upatch that a package or the tree delivered, the same failure
   is in the journal:

   .. code-block:: console

      target# journalctl -t shirudo -p err

Find the cause
--------------

3. Look up the phase and the category. A load goes through the phases in
   this order and stops at the first failure.

   .. list-table::
      :header-rows: 1
      :widths: 20 24 56

      * - Phase
        - Category
        - Cause and what to do
      * - ``pre_flight``
        - ``version_mismatch``
        - ``--expect-version-id`` names another shirudo build than the
          target runs. Build with the target's version, or drop the
          option.
      * - ``pre_flight``
        - ``kernel_abi_unsupported``
        - The kernel's BTF lacks the signed-loader fields shirudo needs.
          ``message`` names the field. Boot a kernel that meets
          :doc:`/operate/plan/system-requirements`.
      * - ``pre_flight``
        - ``keyring_missing``
        - ``shirudo init`` has not frozen a trust anchor this boot. The
          target is not initialized.
      * - ``pre_flight``
        - ``tampered``
        - The ``.bpf`` keyring is not the one ``init`` froze, shirudo's
          LSM link is not pinned, or the register is not the
          ``--expect-chain`` value. Do not retry. Follow
          :doc:`/operate/troubleshoot/incident-tampered`.
      * - ``pre_flight``
        - ``eventlog_full``
        - The eventlog would grow past ``eventlog.max_bytes``. Nothing was
          loaded. The operator has to make room.
      * - ``pre_flight``
        - ``upatches_full``
        - 4096 upatches are loaded, the most a target holds. Nothing was
          loaded. Unload one the target no longer needs.
      * - ``parse``
        - ``parser_rejected``
        - The file is not a valid upatch, is an unload directive, has a
          name that is not signed or not allowed, a payload digest that
          does not match its content, or attach metadata that is missing
          or invalid. Rebuild it with ``shirudo build`` and check that you
          passed the right file.
      * - ``pin``
        - ``already_loaded``
        - A upatch of that name is loaded. Unload it with its signed
          directive first; nothing was touched.
      * - ``target_verify``
        - ``attach_target_missing``, ``binary_mismatch``,
          ``parser_rejected``, ``lsm_denied``
        - The binary of a ``uprobe``, ``uretprobe``, ``uprobe.multi`` or
          ``uretprobe.multi`` upatch is missing,
          differs from the one the upatch was built against, is shorter
          than a recorded offset, or could not be read. The line
          ``upatch: uprobe target <path> ...`` before the failure names
          the binary and which of these it is. Rebuild against the
          binary the target runs.
      * - ``signed_loader_load``
        - ``signature_rejected``
        - The signature does not verify against the ``.bpf`` keyring: the
          upatch was signed with a key the target did not enroll, or it
          changed after signing. Compare ``shirudo keys`` on the target
          with your certificate.
      * - ``signed_loader_load``
        - ``keyring_missing``
        - The keyring holds no key for the signer.
      * - ``signed_loader_load``
        - ``signature_unsupported``
        - The kernel cannot verify ML-DSA signatures, because it lacks
          ``CONFIG_CRYPTO_MLDSA``.
      * - ``signed_loader_load``
        - ``lsm_denied``
        - The LSM refused a BPF command, usually because the command did
          not run as shirudo's runtime binary.
      * - ``signed_loader_load``
        - ``verifier_rejected``
        - The verifier refused the loader itself. Read the verifier log.
      * - ``payload_load``
        - ``verifier_rejected``
        - The loader ran and failed: the verifier refused a payload
          program, a CO-RE relocation found no match, a BTF attach target
          does not exist, or a map could not be created. Read the
          verifier log and ``loader_return``.
      * - ``link_create``
        - ``attach_target_missing``
        - A ``kprobe`` symbol that kallsyms does not list, often in a
          module that is not loaded, a kernel without the kprobe PMU, or a
          missing ``/sys/fs/cgroup``. The command exits with 2.
      * - ``link_create``
        - ``attach_scope_mismatch``
        - The kernel attached somewhere else than the metadata names,
          because the command ran in another cgroup or network namespace
          or with a changed sysfs, or because it took a module's function
          for the kernel's of the same name. Load from the host's initial
          namespaces, and see :doc:`/upatches/write/attach-kinds` for the
          names.
      * - ``link_create``
        - ``kernel_abi_unsupported``, ``lsm_denied``, ``binary_mismatch``
        - The kernel does not support the attachment, the LSM refused it,
          or the uprobe binary changed.
      * - ``link_create``
        - ``unknown``
        - Any other error. ``EEXIST``: a upatch of the same name is
          loaded. Unload it first. ``EINVAL``: the kernel refused the
          attachment, such as ``bpf_override_return()`` outside an
          error-injection function. ``EADDRNOTAVAIL``: kallsyms lists the
          ``kprobe`` symbol more than once.
      * - ``persist``
        - ``unknown``
        - The archive copy could not be written. The load was undone.
      * - ``tpm_extend``
        - ``tampered``
        - The register refused the extend because it is not the one
          ``init`` bound. The load was undone. Treat it as an incident.
      * - ``tpm_extend``
        - ``tpm_error``
        - The TPM or the eventlog failed. When the extend itself failed,
          the load was undone.

   An unload reports these besides the shared ones:

   .. list-table::
      :header-rows: 1
      :widths: 20 24 56

      * - Phase
        - Category
        - Cause and what to do
      * - ``parse``
        - ``parser_rejected``
        - The file is a load directive, or its target name is not signed.
      * - ``pin``
        - ``payload_mismatch``
        - The loaded upatch has another payload digest than the directive
          expects, or its recorded digest cannot be read. Build the
          directive with ``--payload-sha256`` set to the digest of the
          loaded build, from ``shirudo upatch info --json``.
      * - ``done``
        - ``already_unloaded``
        - Nothing of that name is loaded. Exit status 0, nothing measured.
      * - ``pin``
        - ``detach_failed``
        - The unload was measured, but the pins could not be removed, or
          the archive could not be removed. Apply the directive again.

   Figure 1 shows the order behind these rows. A load pins before it
   extends the register, so a failed archive copy or extend undoes it. An
   unload extends before it removes the pins, so an unload that ends in
   ``detach_failed`` is already measured.

   .. figure:: /images/internals-register-lock.svg
      :alt: Three lanes. A upatch load takes the lock, undoes what the
            records do not cover, loads and attaches, pins, archives,
            extends the register and appends to the eventlog, then lets the
            lock go. An unload undoes, verifies its directive, compares the
            payload, extends, appends, and only then removes the pins and
            the archive. A revocation's purge reads the archive, checks its
            signer, extends, appends, and removes the pins and the archive.
            Markers show that a load stopped before its extend leaves pins
            the next command undoes, that a failed archive or extend undoes
            the load, that a failure between extend and append is a desync,
            and that an unload stopped after its append leaves pins the
            next command removes.

      Figure 1. The steps of a load, an unload and a purge, the span each
      holds the register lock, and what an interruption leaves.

Read the verifier log
---------------------

4. For ``verifier_rejected``, read the report's ``verifier_log``, which
   keeps up to 16 MiB of the kernel's log. In phase
   ``signed_loader_load`` it is the log of the loader's own load. In phase
   ``payload_load`` it is the log of the last load the loader made, because
   the loader passes the same buffer to each map, BTF and program load,
   so its end is about the step that failed. The log on standard error is
   cut at 4096 bytes when the loader returned an error. The report has
   all of it. ``loader_return`` is the loader's negative error.

5. Match the last lines of the log:

   .. list-table::
      :header-rows: 1
      :widths: 42 58

      * - Log
        - Cause and what to do
      * - ``invalid func unknown#195896080``
        - A CO-RE relocation found no matching type or field in the
          target's BTF, and the kernel replaced the instruction. Build
          against the target kernel's ``vmlinux.h``, or test for the field
          with ``bpf_core_field_exists()`` and skip the access.
      * - ``<function>() is not modifiable``
        - ``fmod_ret`` on a function the kernel does not admit: nobody
          declared it a target, and this kernel's BTF has no tag for it.
          Attach elsewhere. :doc:`/upatches/write/attach-kinds` lists the
          rules.
      * - ``At program exit the register R0 should be 0 or one of
          <list>``
        - An ``fmod_ret`` program on a function the kernel build tagged
          can return a value that is not in the function's list. Return 0
          or one of the listed errors, each as a constant, and declare
          the program ``long BPF_PROG(...)`` when the function returns
          ``long``.
      * - ``tail calls are not allowed in fmod_ret programs with
          restricted return values``
        - A tail call in an ``fmod_ret`` program on a function the kernel
          build tagged. Call the code directly.
      * - ``<function> is not sleepable``
        - A ``.s`` section on a function or hook that cannot sleep. Use
          the section without ``.s``.
      * - ``LSM programs must have a GPL compatible license``, ``cannot
          call GPL-restricted function from non-GPL compatible program``
        - Declare ``char _license[] SEC("license") = "Dual BSD/GPL";``.
      * - no log, ``errno_name`` ``ENOENT``, ``loader_return`` -2
        - The loader did not find the ``fentry``, ``fexit``,
          ``fmod_ret``, ``lsm`` or ``tp_btf`` target in the kernel's BTF.
          The function does not exist on this kernel, has another name, or
          is inlined. Choose another attach point, or limit the upatch to
          kernels that have it.
      * - any other verifier message
        - The verifier's own diagnosis of the program. Fix the source.
          The kernel's BPF documentation explains the messages.

Fix and load again
------------------

6. Change the source or the build, rebuild and sign, and load the new
   file. A rebuilt upatch has a new payload digest, so build its unload
   directive again too.

7. Confirm the result with the report's category ``ok`` and with:

   .. code-block:: console

      target# shirudo upatch get <name>

   ``<name>`` is the upatch name. Use shirudo's own commands to look at a
   loaded upatch: the LSM refuses every other tool a descriptor of
   shirudo's maps and links, by pin or by id, and counts each attempt as
   ``ObjGet``.

Find why a loaded upatch never runs
-----------------------------------

A load that reports ``ok`` has attached each program where its section
says. No step of the load checks that the kernel or a process ever
reaches that point. Take these steps when the upatch is loaded and its
maps stay empty or its counters stay at 0.

1. Check that the upatch is loaded on this target:

   .. code-block:: console

      target# shirudo upatch list

   A upatch that a tree delivers loads only on a target its selector
   matches. For an operation the selector passes over, the target writes
   outcome 2 in ``/var/lib/shirudo/bpm/upatch-tree/outcomes`` and never
   comes back to it, also after a kernel upgrade or a label change. An
   ``add`` whose kprobe symbol, its module or uprobe binary is absent
   gets outcome 3, and the target does not load its upatch.
   :doc:`/reference/formats/upatch-tree` lists the outcomes.

2. Read where each program is attached:

   .. code-block:: console

      target# shirudo upatch get <name>

   LOCATION gives each link's attach point in ``SEC()`` form, and a
   uprobe as ``uprobe/<path>+0x<offset>``. Compare it with the function,
   hook or binary you meant. MISSED counts the runs the kernel skipped.
   A count that grows means the program is reached but does not run every
   time, as :ref:`runs-the-kernel-skips` explains.

3. Count the runs. shirudo does not report how often a program ran, so
   give the program a counter in a map while you test, as
   :src:`upatches/kernel-obs/userns-unshare-counter.bpf.c` does with a
   per-CPU array, and read it:

   .. code-block:: console

      target# shirudo upatch map <name> <map>

   ``<map>`` is the counter's map. Make the event happen on the target
   and read the map again. A count that stays at 0 means the program did
   not run.

4. Find the cause among these:

   .. list-table::
      :header-rows: 1
      :widths: 34 66

      * - Cause
        - How to tell and what to do
      * - A ``kprobe`` on a function that the compiler inlined into some
          callers, or a probe on a system call's entry point
        - The calls through the inlined copies, through ``io_uring`` or
          from inside the kernel do not reach the probe. Attach to an
          ``lsm`` hook or a ``tp_btf`` tracepoint on the operation
          itself, as :doc:`/upatches/write/pitfalls` explains.
      * - An LSM before the BPF LSM refuses the operation
        - An ``lsm`` program never sees an operation that SELinux,
          AppArmor or Landlock refused first. Read the order in
          ``/sys/kernel/security/lsm``.
      * - A process that runs another copy of a binary a ``uprobe`` or
          ``usdt`` program probes
        - The probes sit in the file the load checked. A copy in a
          container image, a statically linked build and a file that a
          package upgrade put at the path after the load run without
          them. ``shirudo status`` names a replaced file under
          ``BinariesCovered``. Load a upatch built for the binary the
          process runs.
      * - A task without the policy bit the program tests
        - A task gets the bit when it executes a file the load labeled.
          A process that ran before the load has none until it executes
          the file again, so restart it. A label path that names no file
          leaves the journal line ``upatch: cannot label <path> for
          policy <id>: ...`` at the load, and ``status`` lists a labeled
          file that lost its bit under ``BinariesCovered``.
      * - A device an ``xdp`` program does not reach
        - The target attaches only to devices of the signed classes in
          the initial network namespace, and the program sees only what a
          device receives. ``status`` lists a selected device that runs
          without it under ``XdpCovered``.
      * - A JVM that does not start with a Java upatch's agent
        - A JVM gets the agent only from a user manager that started
          after the load. :doc:`/upatches/write/java-agents` lists what
          else keeps the agent from a JVM.

   :doc:`/operate/run/read-status` gives each detail of
   ``BinariesCovered`` and ``XdpCovered``.

Next steps
----------

- :doc:`/reference/cli/upatch-load` for the report's fields
- :doc:`/concepts/background/co-re-btf` for how relocations resolve
- :doc:`/upatches/test/testing` for the test VM
