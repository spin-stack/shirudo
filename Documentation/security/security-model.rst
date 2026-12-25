..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Security reviewers, Operators

Security model
==============

shirudo restricts the ``bpf()`` system call so that only loaders signed
with the operator's key install BPF code, root included. Every change to
the set of loaded upatches is measured in the TPM, and an operator
checks that measurement with evidence the TPM signs. This page is the short
version of the :doc:`threat-model`, which states each mechanism, its
limits and the gaps not closed yet.

What shirudo provides
---------------------

.. list-table::
   :header-rows: 1
   :widths: 20 32 30 18

   * - Goal
     - Mechanism
     - Limit
     - Threat model
   * - Only signed BPF enters the kernel
     - ``lsm/bpf`` admits only signed loaders from userspace. The kernel
       verifies them against the sealed ``.bpf`` keyring, and
       ``lsm/bpf_prog_load`` admits only that keyring.
     - Any artifact the key ever signed loads. In-kernel BPF users and
       classic BPF are outside the gate.
     - :ref:`T1 <tm-t1>`, :ref:`R16 <tm-r16>`, :ref:`R18 <tm-r18>`
   * - Enforcement stays attached
     - Detach, update and foreign attach commands are refused; pins,
       descriptors and the private bpffs mount are guarded.
     - The pins depend on the mount tree; a stopped runtime command
       keeps its descriptors.
     - :ref:`T2 <tm-t2>`, :ref:`R3 <tm-r3>`, :ref:`U17 <tm-u17>`
   * - Only shirudo changes its state
     - The seal labels ``/var/lib/shirudo`` and checks every change to
       a labeled inode; keyrings and authorized processes are guarded.
     - Offline writes bypass it.
     - :ref:`T3 <tm-t3>`, :ref:`R19 <tm-r19>`
   * - Every change is measured
     - Loads, unloads, revocations and tree operations extend a TPM NV
       register whose writes ``lsm/tpm_command`` keeps to shirudo;
       salted sessions authenticate TPM acknowledgments and readbacks.
     - Initial session-key enrollment trusts the initrd; the config
       PCR is not guarded.
     - :ref:`T5 <tm-t5>`, :ref:`R4 <tm-r4>`, :ref:`U9 <tm-u9>`
   * - A verifier can tell
     - ``shirudo attest`` returns a TPM quote and a certification of the
       register; ``shirudo attest verify`` checks them offline.
     - Only the TPM-signed parts are evidence, and only with the
       verifier pinning the key, the binding and the expected state.
     - :ref:`T9 <tm-t9>`, :ref:`U1 <tm-u1>`
   * - Attempts leave a trace
     - Guards count their refusals in a frozen map that ``shirudo
       status`` and the keepalive report.
     - Some refusals move no counter; telemetry is the target's own
       account.
     - :ref:`T10 <tm-t10>`, :ref:`R17 <tm-r17>`
   * - Root does not read, forge or drop unseen what a confidential
       upatch records
     - Every command seals its maps to the key in the signed config
       image, and each export extends a TPM NV index whose writes
       ``lsm/tpm_command`` keeps to shirudo.
     - Only for a upatch signed with the mark. Root can stop the exports,
       and a restored checkpoint takes back the exports since.
     - :ref:`T13 <tm-t13>`, :ref:`R2 <tm-r2>`, :ref:`R17 <tm-r17>`
   * - Delivered content is authentic
     - Indexes, tree publications and configs are signed; the kernel
       verifies loaders and config roots.
     - A registry can withhold and replay signed content.
     - :ref:`T7 <tm-t7>`, :ref:`T11 <tm-t11>`, :ref:`R8 <tm-r8>`

Main adversary
--------------

The adversary shirudo is built against is root on the target without
the signing key: a compromised administrator account, a container
escape, a persistence implant. Capabilities do not stop it, so shirudo
does not rest on capabilities. A task gains authority only by a
successful exec of a file on the dm-verity runtime image, and the
guards let only such tasks through. Root can still run the runtime binary,
so the command interface is the boundary: root can make shirudo do
anything a shirudo command does, and every such change to the loaded
set is measured.

The other adversaries are unprivileged code, root with mount-namespace
and device control, the network and the registries, a malicious
collector, and the holder of a compromised signing key. The
:ref:`adversaries <tm-adversaries>` section says what each can do.

Figure 1 shows where these parties stand, where trust ends between them,
and the boundary each threat of the :doc:`threat-model` crosses.

.. figure:: /images/security-trust-boundaries.svg
   :alt: The operator host and the verifier on the left, the untrusted
         network with the registry and the collector in the middle, and the
         target on the right with its TCB of runtime tasks, kernel and TPM
         below the untrusted root processes and the sealed state. The
         evidence box splits the TPM-signed quote and NV certification from
         the target's own account. Threat IDs sit on the boundaries: T3,
         T12 and T15 on the sealed state; T1, T2, T3, T4, T5, T6, T10, T11,
         T13 and T14 on the TCB; T7 and T8 at the pull from the registry;
         T9 on the evidence boundary.

   Figure 1. Trust boundaries, the evidence boundary and the threats that
   cross each.

What shirudo assumes
--------------------

The properties above hold only on a deployment that provides the
:ref:`assumptions <tm-assumptions>`. In brief:

- A trusted kernel with the BPF LSM, the signed-loader ABI and the
  kernel project patches
- Module signatures, no 32-bit compatibility, no resume device in the
  UKI and no writes under mounted file systems
- Secure Boot with a signed, measured UKI and an authenticated kernel
  command line
- Config signing keys chosen by the authenticated runtime image
- A TPM 2.0 reachable only through the kernel driver
- A runtime image without generic tools
- An operator host that keeps the signing key safe

shirudo checks only some of these. The pre-flight of ``shirudo init``
checks that the BPF LSM is active, that the kernel has the
signed-loader ABI and that it checks module signatures. The target
checks a config's signature against the runtime image's keys itself. It
does not check the rest of the kernel configuration or the boot chain
(:ref:`U10 <tm-u10>`).

What you must do
----------------

The deployer and the verifier each have duties that shirudo leaves to
them. The :ref:`duties <tm-duties>` section lists them all, and these
are the main ones:

- Build and boot the kernel as :doc:`/operate/plan/hardening` describes.
- Start every shirudo unit from the runtime image, and keep the units'
  environment files empty.
- Verify each target with ``shirudo attest verify`` and always pass
  ``--ak-name``, the binding PCRs, an expected state and the expected
  config root, as :doc:`/operate/run/attest` describes.
- Treat ``shirudo status``, keepalives and tamper counters as the
  target's own account, and a ``tampered`` status as an incident
  (:doc:`/operate/troubleshoot/incident-tampered`).

Related
-------

- :doc:`threat-model` for every mechanism, limit and open gap
- :doc:`tamper-counters` for what the counters record
- :doc:`cryptography` for the algorithms
