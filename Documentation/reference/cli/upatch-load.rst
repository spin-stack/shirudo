..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch load
===================

Load a signed ``.upatch`` into the target kernel: verify the signature, run
the loader, pin the resulting links and extend this boot's measurement
register.

Runs on: target, as root with the runtime binary. Requires: ``init``
completed this boot. Changes measured state: yes, one ``upatch_load``
event.

Usage
-----

.. code-block:: none

   shirudo upatch load [--expect-chain <register>]
                       [--expect-version-id <version-id>]
                       [--report <path>] [--no-java-attach]
                       [--get <path>] <file>

Every option with a value takes it after ``=`` or as the next argument.
``--help`` anywhere on the line prints the help. Progress and error
messages go to standard error, so with ``--report=-`` or ``--get=-``
standard output carries only that document. The two cannot name the
same file, standard output included, and ``--get`` cannot name the
``<file>`` loaded.

Description
-----------

#. With ``--expect-version-id``, ``load`` compares the value with this
   binary's ``SHIRUDO_VERSION_ID`` and refuses on a difference
   (``version_mismatch``).
#. It copies the file to a private staging file and reads it once. Every
   later step uses that copy. It refuses an unsigned BPF object from
   ``shirudo build --bpf``, an unload directive and an unsafe name
   (``parser_rejected``).
#. Pre-flight: the kernel has the signed-loader interface
   (``kernel_abi_unsupported``), ``init`` froze a trust anchor this boot
   (``keyring_missing``), the ``.bpf`` keyring is the frozen one and the
   LSM link is pinned (``tampered``), and with ``--expect-chain`` the
   register holds that value (``tampered``, message ``chain_drift``, or
   ``tpm_error`` when the register cannot be read).
#. It refuses when the eventlog would exceed ``eventlog.max_bytes``
   (``eventlog_full``).
#. It takes the register lock, an ``flock`` on the root of the private
   bpffs, ``/run/shirudo/bpffs``, which it holds to the end, and undoes the pins and archives this boot's
   records do not cover: those of a load stopped before its extend, of
   an unload stopped after it, and an archive brought back after its
   unload, which ``status`` reports under ``UpatchesMeasured``. It takes
   only the records the register vouches for, which fold to the value
   the TPM reports, and refuses (``tampered``) when they do not, and
   (``tpm_error``) when it cannot read this boot's records or cannot
   undo one of them. It refuses (``upatches_full``) when 4096 upatches
   are loaded and the artifact names another. A upatch of the same name
   that is loaded, BPF or Java, is refused (``already_loaded``), a Java
   one also when its jar is missing or another, until its signed
   directive unloads it. A name whose archive, or the archive boot
   restore holds for it (``<name>.upatch.held``), records the tree whose
   sync loaded it is refused (``tree_bound``): the load would write the
   archive anew without the record.
#. It parses the artifact: a LOAD artifact, a safe and signed name, a
   payload digest that matches the payload, valid attach metadata
   (``parser_rejected``). When a certificate of the trust set has a
   scope in the config image (:ref:`signer-scope`), it finds the
   certificate that signed the loader and data and refuses a name its
   scope leaves out (``signer_scope`` phase, ``scope_rejected``), or a
   signature no certificate of the set verifies alone
   (``signature_rejected``). For a uprobe or a usdt program it checks
   each target binary against its recorded build ID (``target_verify``
   phase).
#. For a config upatch, one with a ``UCFG`` section, it checks that the
   base the section names is loaded and pins the outer map the section
   names (``base_missing``), and that the base was signed by the same
   key and is no config itself, and the map is an array of maps with
   4-byte keys that has the key and the slot free (``base_mismatch``),
   also in the ``target_verify`` phase.
#. It loads the loader with ``BPF_PROG_LOAD`` against the ``.bpf``
   keyring. The kernel checks the signature before the verifier runs
   (``signed_loader_load`` phase).
#. It runs the loader, which loads the payload programs and maps
   (``payload_load`` phase). The kernel refuses a program that calls
   ``bpf_set_dentry_xattr()``, ``bpf_remove_dentry_xattr()`` or
   ``bpf_inode_init_xattr()``, whoever signed it, and the loader
   returns ``-13`` (``EACCES``, counted as ``LoadLabelKfunc``).
   For usdt programs it then writes their signed argument specs into
   the spec map and freezes it.
#. It attaches every program and pins the links under
   ``/run/shirudo/bpffs/upatches/<name>/``, where a dot in the name becomes
   ``~d``, with the payload digest in the directory's
   ``security.bpf.shirudo.payload`` extended attribute and, for a
   uprobe, the file each program probes in
   ``security.bpf.shirudo.probed`` and the signed path of the first
   ``uprobe`` or ``uretprobe`` program in
   ``security.bpf.shirudo.uprobe`` (``link_create`` phase). A config
   upatch attaches no program: its map goes in the ``config`` pin there,
   its binding in ``security.bpf.shirudo.config``, and the map into the
   slot of the base's outer map. A upatch signed as confidential gets
   the mark on its pin directory, ``security.bpf.shirudo.confidential``,
   before its first map is pinned.
#. It copies the artifact to ``/var/lib/shirudo/upatches/<name>.upatch``,
   the archive that ``init`` restores at boot (``persist`` phase).
#. It extends the register with the ``upatch_load`` event for the name and
   payload digest, and appends the event to the eventlog (``tpm_extend``
   phase).
#. With ``--get``, it reads the upatch back from its pins and writes the
   document :doc:`upatch-get` prints with ``--json --show-full``, so that
   a caller that checks what it loaded runs no second command. The
   report, written before, does not cover this step. ``load`` opens the
   ``--get`` file, truncated, before the pre-flight, and refuses with
   nothing loaded when it cannot (``parse`` phase, ``unknown``); a load
   that fails later leaves it empty. It refuses the same way a upatch
   signed as confidential on a target without a records key, whose maps
   the document could not show
   (:doc:`/reference/formats/sealed-records`).

A Java upatch (see :doc:`/upatches/write/java-agents`) takes these steps
in place of loading, running and attaching a loader: ``load`` checks its
signature over the signed data against the certificates of the
runtime that the ``.bpf`` keyring holds (``java_verify`` phase,
``signature_rejected``), and its signed name, type and payload digest
(``parser_rejected``), then the scope of its signer as above, then that
its jar names no ``Shirudo-Agent-Version`` other than ``1``
(``parser_rejected``), then writes its jar
to ``/run/shirudo-java/<name>.jar`` (``java_install`` phase). It
archives and extends as above, with the ``java_load`` event, then
rewrites ``/run/environment.d/shirudo.conf``. A failure to write that
file is a warning: the upatch is loaded and measured. Last, when the jar
names an ``Agent-Class`` and ``--no-java-attach`` is not given, ``load``
asks each JVM already running to load the agent through its attach
listener (:ref:`java-agents-running`). It prints ``agent loaded into running JVM
<pid>`` for each that did, ``JVM <pid> runs without the agent until it
restarts`` with the reason for each that did not, and ``JVM <pid> runs
an earlier agent of this name until it restarts`` for each that has the
agent of another payload, which are warnings too.

When the copy to the archive or the register extend fails, ``load``
removes the pins or the jar and the archive again, so that no upatch runs
unmeasured. When the extend succeeded and only the eventlog append failed,
the upatch stays loaded and the report says ``tpm_error``. A ``load``
stopped between its pins and its extend leaves the pins: ``status``
reports them as ``tampered`` and the next ``load`` or ``unload`` undoes
them before it acts.

``bpm`` skips step 3 when it loads the upatches of a package. The
kernel signature check and the LSM still apply.

For XDP, the signed device-class mask selects interfaces present in the
initial network namespace at load time, with one endpoint per veth pair.
Each program can produce several ``link_<n>`` pins. Native XDP is
required: a device without it is logged and skipped. A device that has
native XDP but refuses it in its current settings is an error. A upatch with no
attachable device yet still loads, and
:doc:`/reference/cli/upatch-reconcile` attaches it when one appears. A
device that is occupied or does not report multi-buffer XDP, and any other
error, undoes all links the load
created. :doc:`/upatches/write/attach-kinds` defines the classes and limits.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 24 20 10 46

   * - Option
     - Argument
     - Default
     - Description
   * - ``--expect-chain``
     - ``<register>``, 64 hex characters
     - none
     - Refuse unless the register holds this value before the load, for
       example ``Register at boot:`` from :doc:`attest-predict`.
   * - ``--expect-version-id``
     - ``<version-id>``
     - none
     - Refuse unless this binary's ``SHIRUDO_VERSION_ID`` equals the
       value (string comparison).
   * - ``--report``
     - ``<path>`` or ``-``
     - none
     - Write the JSON report to ``<path>`` (mode 0644), or to standard
       output with ``-``. A path in sealed state is refused.
   * - ``--no-java-attach``
     - none
     - off
     - Do not ask the JVMs already running to load the agent of a Java
       upatch. The upatch is loaded and measured as without the option,
       and a JVM that starts later takes the agent. No effect on a BPF
       upatch.
   * - ``--get``
     - ``<path>`` or ``-``
     - none
     - Once the upatch is loaded, write what ``upatch get <name> --json
       --show-full`` prints of it, every map's entries included, to
       ``<path>``, made mode 0600 before the load whether it was there
       or not, or to standard output with ``-``. A path in sealed state is refused,
       and so is a Java upatch, which has no pins to read
       (``parser_rejected``).

.. _upatch-report:

Report
------

``--report`` writes one JSON object, also when the command fails:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Key
     - Value
   * - ``schema``
     - ``1``
   * - ``result``
     - ``ok`` or ``failed``
   * - ``op``
     - ``upatch_load``, ``upatch_unload`` or ``upatch_reconcile``
   * - ``phase``
     - ``pre_flight``, ``parse``, ``target_verify``,
       ``signed_loader_load``, ``java_verify``, ``java_install``,
       ``payload_load``, ``link_create``, ``pin``, ``persist``,
       ``tpm_extend`` or ``done``
   * - ``errno``, ``errno_name``
     - the error number and its name, or ``null``
   * - ``category``
     - the failure category, ``ok`` on success
   * - ``message``
     - a short description
   * - ``verifier_log``
     - the kernel verifier's log, when it gave one
   * - ``loader_return``
     - the loader's return value
   * - ``upatch``
     - ``path``, ``name`` and ``payload_sha256`` of the artifact
   * - ``kernel``
     - ``release``, the running kernel
   * - ``tpm``
     - ``nv_index`` and ``chain_after``, the register after the event, on
       success, ``null`` otherwise
   * - ``java_attach``
     - only after the load of a Java upatch whose jar names an
       ``Agent-Class``, without ``--no-java-attach``: ``attached``, the JVMs already running that
       loaded the agent, ``present``, those that had the agent's
       property with this payload before, and ``unreached``, those that
       run without it or with the agent of an earlier payload

Exit status and failure categories
----------------------------------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The upatch is loaded and measured.
   * - 1
     - Refused or failed. The report and the message name the category.
       With ``--get``, also a upatch loaded and measured that could not
       be read back or written: the report says ``ok``, and the message
       says what failed.
   * - 2
     - A usage error: an unknown option or one given twice, a value
       missing or empty, a second file, no file, an
       ``--expect-chain`` that is not 64 hexadecimal characters,
       ``--report`` and ``--get`` naming the same file, or ``--get``
       naming ``<file>``.

``load`` reports these categories: ``version_mismatch``,
``kernel_abi_unsupported``, ``keyring_missing``, ``tampered``,
``eventlog_full``, ``upatches_full``, ``already_loaded``, ``tree_bound``,
``parser_rejected``,
``signature_rejected``, ``signature_unsupported``, ``lsm_denied``,
``verifier_rejected``, ``attach_target_missing``, ``binary_mismatch``,
``attach_scope_mismatch``, ``xdp_multibuf_unsupported``,
``xdp_driver_refused``, ``xdp_device_occupied``, ``base_missing``,
``base_mismatch``, ``tpm_error`` and ``unknown``.
:doc:`/reference/failure-categories` gives the cause and the action for
each. Handle ``tampered`` as an incident
(:doc:`/operate/troubleshoot/incident-tampered`).

Files and environment
---------------------

- Reads the artifact, ``/var/lib/shirudo/eventlog`` and
  ``eventlog.max_bytes``
- Writes ``/run/shirudo/bpffs/upatches/<name>/``,
  ``/var/lib/shirudo/upatches/<name>.upatch``, the eventlog and the
  register

Examples
--------

Load an artifact and print the report:

.. code-block:: console

   target# shirudo upatch load --report=- shirudo-test-basic.upatch
   upatch load: signed loader accepted, keyring 272801410, 124 instructions
   upatch load: loader ran, 0 maps and 1 program
   upatch load: program 0 (fentry) pinned at /run/shirudo/bpffs/upatches/shirudo-test-basic/link
   upatch load: shirudo-test-basic loaded, 1 program, keyring 272801410
   upatch load: shirudo-test-basic measured, register 7f63313a31ac8ddd3a6a16fce2038322c9c782d5787155d2dc18dfa582dff548

Load only when the register holds the value you predicted:

.. code-block:: console

   target# shirudo upatch load --expect-chain <register> fix.upatch

``<register>`` is the ``Register at boot:`` or ``Register after events:``
line of :doc:`attest-predict` for the state you expect. When the register
differs, ``load`` refuses before it touches the kernel:

.. code-block:: none

   upatch load: pre-flight refused (category: tampered, message: chain_drift): live register c50b22ac27c5bb6a90ee5ff9b440fbbd5bb60b84a2aa7b395daec3f330886fcd is not the expected one

A register that differs from your prediction is an incident
(:doc:`/operate/troubleshoot/incident-tampered`): do not repeat the
command with the live value.

A refusal for an artifact signed by a key the target does not trust:

.. code-block:: console

   target# shirudo upatch load --report=- shirudo-test-foreign.upatch
   upatch: BPF_PROG_LOAD of the signed loader failed: Required key not available
   upatch: verifier log of the signed loader:
   signature verification failed: -126

The report of that refusal names ``"phase":"signed_loader_load"``,
``"errno_name":"ENOKEY"`` and ``"category":"keyring_missing"``.

Related
-------

- :doc:`upatch-unload`
- :doc:`build`
- :doc:`attest-predict`
- :doc:`/reference/failure-categories`
- :doc:`/internals/signed-loader`
- :doc:`/upatches/test/debugging`
- :doc:`/reference/json-output`
