..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Troubleshoot by symptom
=======================

This page starts from what you see: a message a command prints, the
failure category of a upatch load or unload, the phase of a failed tree
sync, a status verdict, a check that the example backend fails, or the
reason it refused a keepalive. Each entry says what the symptom means,
what causes it and what to do. The output shown was captured from the
test VM.

:doc:`/reference/failure-categories` lists every category and exit
status. :doc:`/operate/run/read-status` explains the status report.

Before you begin
----------------

- On the target, ``shirudo`` means the binary on the runtime image,
  ``/run/shirudo/runtime/usr/bin/shirudo``, see
  :ref:`runtime-invocation`.
- Run ``shirudo status`` first. It is the target's own report, and it
  still runs when most other commands refuse. The ``Status`` line gives
  the verdict, and the conditions below it the checks the verdict
  is derived from. A healthy target starts its report like this:

  .. code-block:: console

     target# shirudo status
     Host:                  docs
     Roles:                 target
     Status:                ok
     Version ID:            f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3
     Initialized:           2026-12-11T16:41:31Z, in the initrd

     Conditions:
       TYPE               STATUS  DETAIL
       LsmAttached        OK      lsm/bpf link present and pinned
       KeyringSealed      OK      bpf serial 225748000, dm-verity serial 1067510859, pins match
       ChainIntact        OK      live register equals the eventlog replay
       UpatchesMeasured   OK      every pinned or archived upatch is in this boot's records
       TpmMeasured        OK      NV index 0x01818E00 readable
       ConfigActive       OK      config 0bf6491fdc7b.. is active
       XdpCovered         OK      every device an XDP or tcx upatch selects runs it
       BinariesCovered    OK      every labeled or probed file has its label or its probes
       TreeApplied        OK      no upatch tree configured
     ...

  A verdict other than ``ok`` is followed by its reason in parentheses,
  and the condition that raised it shows ``WARN`` or ``ALERT`` with a
  detail. Look the verdict up under `Status verdicts`_. ``status`` exits
  0 whatever the verdict unless you pass ``--check``, so read the
  ``Status`` line, not the exit status. If ``status`` itself prints
  ``<command>: image state:``, start from that message under `Commands
  refused before they run`_.
- Every message shirudo prints also goes to the journal under the
  identifier ``shirudo``. Read the messages of this boot, and the two
  ``init`` runs, with:

  .. code-block:: console

     target# journalctl -b -t shirudo
     target# journalctl -b -u shirudo-initrd.service -u shirudo.service

- ``upatch load`` and ``upatch unload`` print a JSON report with the
  category, the phase and the verifier log when you pass
  ``--report=-``, see :doc:`/reference/cli/upatch-load`.

Commands refused before they run
--------------------------------

Every ``shirudo`` command passes the checks of Figure 1, in order,
before it acts. The left of the figure names what skips the checks
below the point where its line leaves, and ``attest`` reaches the check
of the identity pin only once it has read its input. A refusal prints
the lines the figure shows and exits 1, or 2 for a name that is not a
command, without doing anything. ``<command>`` stands for the command
and its subcommand, such as ``upatch load``. The entries below give the
causes of each refusal and what to do.

.. _troubleshoot-gate-figure:

.. figure:: /images/operate-command-gate.svg
   :alt: The checks from top to bottom, each with what its refusal
         prints: harden the process; find the command, which prints
         shirudo: '<name>' is not a command and exits 2; skip the rest
         for init, genkey, build, help, version, image build and image
         verify; read the identity pin, where no enforcement and no pin
         skips the rest, enforcement without a readable pin prints
         image state: Permission denied and a pin without enforcement
         Protocol error; check the guard links and the runtime image;
         refuse the nine environment variables with bootstrap override
         <name> is forbidden and Operation not permitted; refuse
         --keys-dir, --cert and --tcti; check the TPM, Permission
         denied after tpm: not the TPM init bound; take the config
         operation lock, which image skips the rest after, waiting
         after 1 s and Resource temporarily unavailable after 30 s;
         check the config activation, Operation now in progress,
         Structure needs cleaning, Stale file handle or Key was
         rejected by service, in which status still runs; then the
         command runs.

   Figure 1. The checks a command passes before it acts, and the lines
   each refusal prints.

``<command>: image state: Permission denied``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# /usr/local/bin/shirudo status
   status: image state: Permission denied

Meaning
   The command has no runtime authority, or the TPM is not the one
   ``init`` bound.

Causes
   - You ran a copy of the binary other than the runtime image's, for
     example the one a package installed under ``/usr/bin``. The LSM
     refuses it the identity pin, which also counts as ``ObjGet``.
   - A drop-in or override you added runs a binary outside the
     runtime image.
   - The message follows ``tpm: not the TPM init bound (session key
     name differs)``: the TPM that answers is not the TPM ``init`` bound
     this boot.

Action
   - Run ``/run/shirudo/runtime/usr/bin/shirudo``, see
     :ref:`runtime-invocation`.
   - Point every ``ExecStart=`` at the runtime image's binary, see
     :ref:`unit-drop-ins`.
   - A different TPM is an incident, see
     :doc:`/operate/troubleshoot/incident-tampered`.

``<command>: --cert is refused on a target``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The command carries an option whose value a production target takes
   only from its authenticated images: ``--keys-dir``, ``--cert`` or
   ``--tcti``. ``attest verify`` and ``attest predict`` with ``--cert``
   run on the operator host, not on a target.

Action
   - Drop the option, or run the command on the operator host.

``<command>: image state: Operation not permitted``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The environment sets a variable that a production target refuses:
   a setting it takes only from its authenticated images, or a file
   that a library or ``init`` would write with the command's authority.

Causes
   - The message follows ``bootstrap override <name> is forbidden``: the
     environment sets one of ``SHIRUDO_KEYS_DIR``, ``SHIRUDO_TPM_TCTI``,
     ``SHIRUDO_TPM_OWNER_AUTH``, ``SHIRUDO_EVENTLOG_PATH``,
     ``SHIRUDO_EVENTLOG_PENDING_PATH``, ``SHIRUDO_INITRD_RELEASE``,
     ``TSS2_LOGFILE``, ``SSLKEYLOGFILE`` or
     ``SYSTEMD_MEASURE_LOG_USERSPACE``.
     ``init`` refuses the same variables with
     ``init: authenticated image settings: Operation not permitted``.

Action
   - Unset the variable in your shell, or remove it from the
     environment of the unit: ``/etc/shirudo/bpm/environment``, a
     drop-in, or ``map-export.env`` in the config image, which takes a
     new config image.

``<command>: image state: Operation now in progress``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   A config activation is pending until the next reboot. Only
   ``status`` and ``image status`` run, and ``status`` reports
   ``reboot-pending``.

Causes
   - ``shirudo image update`` was interrupted after it recorded the
     pending selection.
   - ``init`` failed after it measured this boot's config, while it
     restored the archived upatches or bound the register. The journal
     shows ``image: activation is pending; further changes are blocked``
     for a re-run of ``init``.

Action
   Reboot. Nothing clears the pending state within the boot. See
   :ref:`status-reboot-pending`.

``<command>: image state: Structure needs cleaning``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The config PCR, the activation records and the mounted config
   disagree. ``status`` runs and reports ``tampered`` with the reason
   ``the selected config cannot be verified against its records``. Two
   other errors belong to the same state: ``Stale file handle`` when the
   activation record belongs to another TPM boot, and ``Key was rejected
   by service`` when the mounted config is not the selected one.

Causes
   - Something extended the config PCR after this boot's config
     measurement, either an attacker or other software that measures
     into the same PCR.
   - The TPM was reset or restarted without a reboot, for example by a
     resume from hibernation.
   - The config mount was replaced.

Action
   Do not retry. Handle the target as an incident, see
   :doc:`/operate/troubleshoot/incident-tampered`, and reboot once you have the
   evidence. If other software extends the PCR, choose another config
   PCR, see :doc:`/operate/plan/hardening`.

``<command>: waiting for another shirudo command to release the config operation lock``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   Every target command holds ``/var/lib/shirudo/config-update/lock``
   for its whole run. Your command waits for the one that holds it, and
   prints this message, prefixed with its own name, such as ``status``
   or ``bpm upgrade``, after one second. After 30 seconds it gives up
   with ``<command>: another shirudo command still holds the config
   operation lock /var/lib/shirudo/config-update/lock after 30 seconds``
   and ``<command>: image state: Resource temporarily unavailable``.

Causes
   A long command runs, typically a timer service: a package update or
   tree sync against a slow registry, or a map export.

Action
   1. See which shirudo services run:

      .. code-block:: console

         target# systemctl list-units 'shirudo-*'

   2. Wait for the active one to finish, then run your command again.

``hardening: cannot lock process memory``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   Every ``shirudo`` and ``shirudo-build`` invocation locks its memory
   with ``mlockall`` before it dispatches a command. The lock failed and
   the command exited 1.

Causes
   The process has no ``CAP_IPC_LOCK`` and its memory-lock limit is too
   small: an unprivileged operator shell, a container or a unit without
   ``LimitMEMLOCK=infinity``.

Action
   Raise the limit in the shell (``ulimit -l unlimited`` as root) or
   set ``LimitMEMLOCK=infinity`` in the unit. The shipped units set it.

Files refused
-------------

shirudo reads a settings, repository, tree or certificate file under
``/etc/shirudo`` or ``/var/lib/shirudo``, and the registry auth file or
CA certificate the environment names there, only when no user but root
or the one running the command could change or replace it, see
:ref:`trusted-files`. A refusal names the path the command was given,
then what fails the check, and the command fails.

``<path>: link <link>, owner <uid>: refusing a file another user could replace``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# REGISTRY_AUTH_FILE=/etc/shirudo/bpm/auth.json shirudo bpm tree sync
   /etc/shirudo/bpm/auth.json: link /etc/shirudo/bpm/auth.json, owner 65534: refusing a file another user could replace
   bpm tree sync: publication_fetch failed: Operation not permitted

Meaning
   A symbolic link on the path belongs to a user other than root and
   the one running the command, who could point it at another file.
   The same message names a directory on the path, the one that holds a
   link included, as ``directory <dir>, owner <uid>, mode <mode>``,
   when another user owns it or it is writable by group or others and
   not root's and sticky, and the file itself as ``owner <uid>, mode
   <mode>``.

Causes
   - The link was made as another user, or copied with its owner by
     ``tar``, ``rsync -a`` or ``cp -a`` run as root.
   - A link leads through a directory that another user can write. A CA
     certificate linked to a local one in ``/etc/ssl/certs``, which
     ``update-ca-certificates`` links on into
     ``/usr/local/share/ca-certificates``, is refused where a directory
     on the way is writable by its group, as Debian's ``root:staff``
     mode ``2775`` layout of ``/usr/local`` leaves it. The message names
     that directory.

Action
   - Give the link to root, ``chown -h root:root <link>``, or make it
     again as root.
   - Make each directory on the path root's and not writable by group
     or others, or keep the file in a directory that is, such as
     ``/etc/shirudo`` itself.

``<path>: names another file than the one opened; refusing it``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The name kept changing while the command read it. Between each open
   and its check, a new file was renamed over the name, or a new link
   over a link on its path, so the path led to another file than the
   one opened. A file renamed over once, as a configuration manager, a
   package or shirudo's own state writes replace one, is opened again
   and checked in full, up to three more times; only a name that
   changes on every attempt ends here. The command closes each file it
   opened without reading it and fails, most commands with
   ``Stale file handle``.

Causes
   Something renames new files over the file, or over a link on its
   path, in a loop: a configuration manager that rewrites it on every
   run, or a script.

Action
   Find what rewrites the file that often and stop it, then run the
   command again.

upatch load and unload failures
-------------------------------

Each failure has one category, which the JSON report of ``--report``
carries. The journal holds the messages, but not every load failure
names its category there, so pass ``--report`` when you need it. Nothing
changed on the target unless the entry says otherwise.

``tampered``, message ``chain_drift``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# shirudo upatch load --expect-chain=0000000000000000000000000000000000000000000000000000000000000000 --report=- /mnt/shirudo-bundle/fixtures/shirudo-test-lifecycle.upatch
   upatch load: pre-flight refused (category: tampered, message: chain_drift): live register c50b22ac27c5bb6a90ee5ff9b440fbbd5bb60b84a2aa7b395daec3f330886fcd is not the expected one
   {"schema":1,"result":"failed","op":"upatch_load","phase":"pre_flight","errno":1,"errno_name":"EPERM","category":"tampered","message":"chain_drift",...}

Meaning
   The live register is not the value you passed with
   ``--expect-chain``. The command stopped before it loaded anything.
   ``tampered`` also ends a load whose pre-flight finds the ``lsm/bpf``
   link unpinned (message ``lsm_detached``) or the ``.bpf`` keyring
   different from the one ``init`` sealed.

Causes
   - Something changed the register after you read the value: another
     operator, or a timer that installed or upgraded a package or
     applied a tree operation.
   - Something changed the register outside shirudo.

   The target cannot tell you which, and root can change what it
   reports.

Action
   Do not repeat the command with the value the message prints. Keep the
   journal and the eventlog, and follow
   :doc:`/operate/troubleshoot/incident-tampered`. TPM-signed evidence, checked
   against the events you expect, decides whether the change was yours.

``version_mismatch``
~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# shirudo upatch load --expect-version-id=0000000000000000000000000000000000000000000000000000000000000000 --report=- /mnt/shirudo-bundle/fixtures/shirudo-test-lifecycle.upatch
   upatch load: version mismatch, the operator expects 0000000000000000000000000000000000000000000000000000000000000000 and the target is 58b05ab35a2bcefaa649faf15f8c6be0211e24cea710450c1a29298c3b5c7de0; deploy a matching shirudo
   {"schema":1,"result":"failed","op":"upatch_load","phase":"pre_flight","errno":1,"errno_name":"EPERM","category":"version_mismatch","message":"SHIRUDO_VERSION_ID mismatch (operator vs target)",...}

Meaning
   The target runs a shirudo build other than the one
   ``--expect-version-id`` names. The check runs first, before anything
   else.

Causes
   - The target was not upgraded, or was upgraded to another build.
   - The id you expect comes from a binary built on another host. The
     identifier covers the build configuration, so two builds of one
     commit on different hosts differ, see :doc:`/operate/maintain/upgrade`.

Action
   1. Read the identifier of the target:

      .. code-block:: console

         target# shirudo version --version-id
         58b05ab35a2bcefaa649faf15f8c6be0211e24cea710450c1a29298c3b5c7de0

   2. Compare it with the build you deployed to this target. If the
      target runs the wrong build, upgrade it. If your expectation came
      from another host's build, record the target's identifier as the
      expected one.

``keyring_missing``
~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# shirudo upatch load --report=- /mnt/shirudo-bundle/fixtures/shirudo-test-foreign.upatch
   upatch: BPF_PROG_LOAD of the signed loader failed: Required key not available
   upatch: verifier log of the signed loader:
   signature verification failed: -126

   {"schema":1,"result":"failed","op":"upatch_load","phase":"signed_loader_load","errno":126,"errno_name":"ENOKEY","category":"keyring_missing","message":"BPF_PROG_LOAD of signed loader failed",...}

Meaning
   The kernel found no key in the ``.bpf`` keyring that verifies the
   loader's signature (``ENOKEY``). The artifact is signed by a key the
   target does not trust. In the pre-flight phase the same category
   means that no keyring was recorded this boot: ``no trust anchor
   frozen this boot``.

Causes
   - The artifact was signed with another operator key.
   - The signing key is not in the target's trusted set. A key enters
     the ``.bpf`` keyring only at boot, from the runtime image and the
     config selected for that boot.
   - The signing key was revoked.

Action
   1. Print the fingerprints the target trusts:

      .. code-block:: console

         target# shirudo keys

   2. Print the fingerprint of the key that signed the artifact, on the
      operator host:

      .. code-block:: console

         operator$ shirudo keys --keys-dir=<keys-dir>

   3. Compare the ``Fingerprint`` of the operator's certificate
      with the members of the target's ``Trusted set``. Sign with a
      trusted key, or see :doc:`/operate/maintain/keys` for how a key becomes
      trusted.

``<keys-dir>`` is the directory that holds the signing key the artifact
was built with.

``payload_mismatch``
~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   target# shirudo upatch unload --report=- /mnt/shirudo-bundle/fixtures/shirudo-test-basic-mismatch.unload.upatch
   upatch unload: signed loader accepted, keyring 225748000, 165 instructions
   upatch unload: refused (category: payload_mismatch): the upatch loaded under 'shirudo-test-basic' is not what the directive expects
   upatch unload: shirudo-test-basic was not unloaded (phase: pin, category: payload_mismatch): loaded payload does not match directive
   {"schema":1,"result":"failed","op":"upatch_unload","phase":"pin","errno":1,"errno_name":"EPERM","category":"payload_mismatch","message":"loaded payload does not match directive",...}

Meaning
   The unload directive is signed for one payload, and the upatch loaded
   under that name has another. The upatch stays loaded.

Causes
   - The directive was built for another version of the upatch, for
     example before a package upgrade replaced it.
   - The payload record of the loaded upatch cannot be read, which the
     journal reports as ``cannot read the payload recorded for``.

Action
   1. Read the payload digest of the loaded upatch:

      .. code-block:: console

         target# shirudo upatch get <name>

   2. Build a directive for that payload on the operator host:

      .. code-block:: console

         operator$ shirudo build --unload <name> --payload-sha256 <payload> --keys-dir <keys-dir> -o <name>.unload.upatch

``<name>`` is the upatch name, ``<payload>`` the 64-character digest
from the ``Payload sha256:`` line, and ``<keys-dir>`` the directory of a
trusted signing key.

``attach_target_missing``
~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The kernel has no attach point where the upatch's metadata names one:
   a kprobe function, a module, or the binary of a uprobe. The journal
   shows ``upatch: cannot attach program <n> (<kind> <target>): No such
   file or directory``, or ``upatch: uprobe target <path> cannot be
   opened: No such file or directory`` and ``upatch: uprobe target
   verification failed (attach_target_missing)``. Nothing stays loaded, and ``upatch load``
   exits 1.

Causes
   - The function does not exist in the running kernel, or its module is
     not loaded.
   - The binary of a uprobe is not at the path the upatch names.
   - The upatch was built for another kernel.

Action
   Check the attach point on the target, load the module first if the
   upatch needs one, in the initrd too (:ref:`function-of-a-module`), or
   ship a upatch built for this kernel.

``attach_scope_mismatch``
~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The kernel created the link, but not at the site the metadata names,
   so shirudo refused to pin it (``EXDEV``). The journal shows ``upatch:
   program <n> (<kind> <target>) is not linked at the site the metadata
   names``. A link whose site cannot be read is refused as well: the
   journal shows ``upatch: cannot read where program <n> (<kind>) is
   linked: <error>``, and the category is the error's, such as
   ``unknown``.

Causes
   The command ran in a namespace other than the host's initial ones: a
   ``cgroup_skb`` link not at the root cgroup, a ``netfilter`` link in
   another network namespace, a kprobe at another function or offset.
   Or a ``kprobe.multi``, ``fentry``, ``fexit`` or ``fmod_ret`` program
   names a kernel function the kind cannot attach to, and a loaded module
   has a function of the same name. Or an ``fentry``, ``fexit`` or
   ``fmod_ret`` program is meant for a module's function and does not name
   the module. For these three the journal has the function the kernel
   found, with its module: ``upatch: <kind> <target> is linked at
   <module>:<function>``, or ``at a function that shirudo cannot name``
   where another function has that name first or the name is too long.

Action
   Run the load from the host's initial namespaces, not from a container
   or from a unit with private namespaces. ``grep -w <function>
   /proc/kallsyms`` shows whether a module has a function of the name. If
   one does, ship a upatch at another function, or one that names the
   module (:ref:`function-of-a-module`). For a link that could not
   be read, correct the error the line names and load again. The load
   reads the kernel's symbols and the link's ``fdinfo`` from a procfs
   mount of its own, which takes ``CAP_SYS_ADMIN``.

``verifier_rejected``
~~~~~~~~~~~~~~~~~~~~~

Meaning
   The kernel rejected the payload, or the signed loader failed to load
   it. The journal shows ``upatch: the signed loader returned <n>`` and
   the loader's runtime log, or ``upatch: BPF_PROG_TEST_RUN of the signed
   loader failed`` with the error. The report
   carries the log in ``verifier_log``.

Causes
   - The upatch was built against another kernel's BTF, and a CO-RE
     relocation or an attach target does not resolve on this kernel.
   - The kernel lacks a helper, kfunc or program type the payload uses.

Action
   Read ``verifier_log`` in the report. Rebuild the upatch against the
   target kernel's ``vmlinux.h``, or ship a version for this kernel.

``kernel_abi_unsupported``
~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The kernel lacks the signed-loader interfaces shirudo requires. The
   pre-flight prints ``upatch: pre-flight refused (category:
   kernel_abi_unsupported, message: <detail>)``, where the detail names
   the missing piece, for example ``struct bpf_map.excl_prog_sha is
   missing; boot a shirudo-patched kernel``. The same category ends a
   load whose attach kind the kernel does not support.

Causes
   The target booted a kernel without the required ABI.

Action
   Boot a kernel that meets :doc:`/operate/plan/system-requirements`.

``upatches_full``
~~~~~~~~~~~~~~~~~

Meaning
   The target has 4096 upatches loaded, the most it holds, and the load
   would add another. The command refused before it loaded or extended
   anything: ``upatch load: 4096 upatches are loaded, the most a target
   holds; refused, nothing loaded or extended``. ``bpm tree sync`` stops
   at the operation, under ``upatch_install``.

Causes
   Loads without unloads, by hand or from a upatch tree that adds more
   upatches than a node holds.

Action
   Unload a upatch the target no longer needs, or publish the delete
   in the tree before the add. A signed config that names another tree
   takes the node off the tree and unloads what it loaded.

``eventlog_full``
~~~~~~~~~~~~~~~~~

Meaning
   The next record would take the eventlog past ``eventlog.max_bytes``.
   The command refused before it loaded or extended anything:
   ``upatch load: eventlog /var/lib/shirudo/eventlog would exceed
   eventlog.max_bytes <n>; refused, nothing loaded or extended``.

Causes
   The eventlog grows by one record per boot, load, unload, revocation
   and tree operation, and shirudo never rotates it.

Action
   Raise ``eventlog.max_bytes`` in a signed config and activate it, see
   :doc:`/reference/configuration`. Keep the cap below 8 MiB:
   every reader of the eventlog fails on a larger log. This works only
   while ``init`` completes: once the eventlog reaches the cap, ``init``
   fails at every boot and leaves the activation pending, and ``image
   update`` and ``image stage`` refuse a pending activation, so the
   target has to be provisioned again.
   :doc:`/operate/maintain/backup-recovery` covers the eventlog's lifetime.

Boot and init
-------------

``init: pre-flight failed``
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   ``init`` runs its pre-flight checks before it loads a BPF object, and
   one of them failed.
   ``init`` prints a table with ``FAIL`` and a detail for each failed
   check, then ``init: pre-flight failed, <failed> of <total> checks``.
   In the initrd the table is in the journal of
   ``shirudo-initrd.service``. A passing run looks like this:

   .. code-block:: console

      target# shirudo init --check-only
      Pre-flight checks (14):
        OK    the authenticated image settings load
        OK    init runs as root
        OK    the BPF LSM is active
        OK    the kernel supports bpffs
        OK    the kernel has the signed-loader interface
        OK    the kernel has every LSM hook shirudo attaches to
        OK    the kernel checks module signatures or loads none
        OK    kernel lockdown is not at confidentiality
        OK    the primary certificate exists
        OK    every trusted certificate holds an ML-DSA-87 key
        OK    the kernel can parse every trusted certificate
        OK    the kernel has keyrings and a .bpf keyring
        OK    the embedded enforcement objects are present
        OK    a TPM 2.0 answers: TCTI from the config: device:/dev/tpmrm0
      Verdict:               OK

Causes
   The check names the requirement that is missing: the authenticated
   image settings, root, the BPF LSM in the kernel's active LSM list,
   bpffs, the signed-loader ABI, an LSM hook only the kernel project
   patches add, module signatures in a kernel that loads modules, the
   certificate and its algorithm, the kernel keyring, the embedded loader
   or the TPM.

Action
   Fix the requirement, see :doc:`/operate/plan/system-requirements`, and
   reboot. :doc:`/operate/deploy/initialize` describes the init runs.

``keys: <certificate> is <algorithm>; shirudo accepts only ML-DSA-87``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   A trusted set holds a certificate whose key is not ML-DSA-87: the
   runtime image's ``keys/cert.der``, or a signer under ``keys/trusted``
   of the config image. The whole set is refused. In the initrd ``init``
   then fails with ``init: BPF keyring initialization failed: Key was
   rejected by service`` before it enrolls a certificate, and the target
   runs without enforcement. ``shirudo image update`` refuses such a
   config before it extends the config PCR, and the active config stays
   as it was.

Causes
   The image was built with a certificate that ``shirudo genkey`` did
   not make, an RSA or ECDSA one or one of a smaller ML-DSA parameter
   set.

Action
   Build the image again with ML-DSA-87 certificates only and boot it,
   see :doc:`/operate/maintain/keys`.

``init: boot-restore failed; further changes and attestation remain blocked``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   ``init`` could not load one of the archived upatches, preceded by
   ``boot-restore: failed to apply <file>``. It stops at the first
   failure. The upatches it loaded before stay loaded, and the register
   is not bound. The config activation stays pending, so every command
   except ``status`` and ``image status`` refuses until the next boot,
   and ``status`` reports ``reboot-pending``.

Causes
   The archived upatch does not load on this kernel, typically after a
   kernel upgrade. The load failure before this message carries its
   category. For an XDP upatch, a line ``xdp: the driver of <device>
   refused the program`` before it names that device: a NIC added since
   the load, or a setting that survived the reboot, in the NIC's firmware
   or the hypervisor, such as LRO, header-data split or a device without
   multi-buffer XDP. A upatch whose uprobe target is gone, lies on a
   file system the initrd does not mount, or is another build since a
   package upgrade does not stop ``init``: the restore leaves it out,
   see :ref:`status-degraded`. A uprobe target that cannot be read, for
   another reason than those, stops it, and a line ``upatch: uprobe
   target <path> ...`` before this message names the binary and what
   the check found.

Action
   A reboot restores the same archive and fails the same way.
   :ref:`boot-restore-lockout` describes what works and what does not.

Registries and packages
-----------------------

``bpm repo update``, ``bpm install``, ``bpm upgrade`` and ``bpm tree
sync`` fetch from OCI registries and verify what they fetch. A failure
prints the command and the system's text for the error, and the command
exits 1. When the transfer itself failed, a line ``bpm OCI request
<url>: <reason>`` comes first. ``bpm repo update`` without a source
prints ``bpm repo update: source <name>: <error>`` for each source that
fails and goes on with the next.

The timers run these commands. Read their messages in the journal of
their services:

.. code-block:: console

   target# journalctl -b -u shirudo-bpm-repo-update.service -u shirudo-bpm-tree-sync.service

systemd reads the registry credentials and transport settings in
``/etc/shirudo/bpm/environment`` for these two services alone. A command
you run in a shell does not see them. To run one with them, start its
service:

.. code-block:: console

   target# systemctl start shirudo-bpm-tree-sync.service

``bpm <command>: Permission denied``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The registry refused a download: it answered with a status other
   than success and other than 404, most often 401 or 403. A download
   prints no line with the status. ``bpm tree sync`` names its phase
   before the error, as in ``bpm tree sync: publication_fetch failed:
   Permission denied``.

Causes
   - The registry requires credentials, and the command has none or
     has ones the registry refuses.
   - The credentials do not allow pulls from the repository.
   - The command ran in a shell without the variables of
     ``/etc/shirudo/bpm/environment``.

Action
   - Set the credentials in ``/etc/shirudo/bpm/environment``:
     ``BPM_OCI_USERNAME`` with ``BPM_OCI_PASSWORD``,
     ``BPM_OCI_BEARER_TOKEN``, or an auth file that
     ``REGISTRY_AUTH_FILE`` names, see :doc:`/reference/environment`.
   - Let the credentials pull from every repository the target reads:
     the packages, their index and the tree.

``bpm <command>: No such file or directory``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The registry answered 404 for the repository, tag or digest asked
   for. ``bpm install`` reports the same error when the source is not
   registered, when its cached index does not list the package or the
   version, or when no ``bpm repo update`` has cached the index yet.

Causes
   - ``endpoint``, ``index_repository`` or ``reference`` in the signed
     config names a repository or tag that was never pushed.
   - A retention policy of the registry removed a tag, or an untagged
     manifest that a target still fetches by digest.
   - ``bpm install`` ran before ``bpm repo update`` for the source, or
     for a package or version that the source's index does not list.

Action
   - Compare the names in ``etc/shirudo/bpm/registries.d/<name>.conf``
     and ``etc/shirudo/bpm/upatch-tree.conf`` of the config with what
     you pushed.
   - Keep the tags that "Segments and registry retention" in
     :doc:`/upatches/publish/publishing` lists.
   - Run ``shirudo bpm repo update <source>``, then the install again.

.. _troubleshoot-registry-tls:

``bpm <command>: Protocol error``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The TLS handshake with the registry failed. The line before names
   the request and the TLS library's error. Run on a host against an
   OpenSSL server that offers none of the key exchange groups shirudo
   uses, ``bpm pull`` printed:

   .. code-block:: none

      bpm OCI request https://<registry-host>/v2/<repository>/manifests/<reference>: OpenSSL/<version>: error:0A000410:SSL routines::ssl/tls alert handshake failure

Causes
   - The registry, or a proxy in front of it, offers none of the hybrid
     groups ``SecP384r1MLKEM1024``, ``X25519MLKEM768`` and
     ``SecP256r1MLKEM768``. Every HTTPS connection to a registry uses
     TLS 1.3 with one of them, see
     :doc:`/operate/plan/system-requirements`.
   - The registry does not speak TLS 1.3.
   - The registry redirects the download to a storage host that offers
     none of these groups.

Action
   - Turn on a hybrid group on the registry, its proxy or its storage
     host.
   - Where you cannot, list the host's exact DNS name in
     ``tls.classical_hosts`` of the runtime image's
     ``etc/shirudo/shirudo.conf``, see :doc:`/reference/configuration`.
     That takes a new runtime image and a reboot. The target then also
     offers ``secp384r1``, ``secp521r1`` and ``X25519`` to that host, and
     logs ``TLS non-hybrid key exchange with <host>: <group>`` for each
     connection that uses one of them. A host the registry redirects
     downloads to needs its own entry.

``bpm install: Key was rejected by service``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   What the registry served does not verify, and nothing of it was
   installed. ``bpm upgrade`` and ``bpm repo update`` fail with the same
   error under their names.

Causes
   - ``bpm repo update``: the index is not signed by the key whose
     certificate ``key_file`` names, or a layer of its manifest does not
     match its digest.
   - ``bpm install`` and ``bpm upgrade``: the manifest or the package does
     not match the digest or size the index gives, or the package's
     ``cert.der`` holds another public key than
     ``/var/lib/shirudo/keys/cert.der``.

Action
   1. Compare the certificate of the package with the target's:

      .. code-block:: console

         target# shirudo bpm key fingerprint oci://<registry-host>/<repository>:<version>
         target# shirudo bpm key fingerprint /var/lib/shirudo/keys/cert.der

   2. If they differ, build the package with the target's signing key
      and push it under a new version: ``bpm push`` refuses a name and
      version it listed before with other digests. If they match, the
      manifest or the package the registry serves is not the one the
      index names.
   3. For the index, copy the certificate you pass to ``bpm push`` to
      ``etc/shirudo/bpm/keys/<name>.der`` of the config, as
      :doc:`/operate/run/deliver-packages` shows.

``bpm: package signer fingerprint mismatch``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   On the operator host, ``bpm push`` or ``bpm tree append`` refused a
   package whose ``cert.der`` holds another public key than the one its
   ``build-environment.json`` names. The whole message is ``bpm:
   package signer fingerprint mismatch: certificate=<fingerprint>
   build-environment.json=<fingerprint>``, followed by ``bpm push:
   cannot read the build environment of package <package>: Key was
   rejected by service``, or the same under ``bpm tree append``.
   ``bpm config update`` refuses such a base package as well. Nothing is
   published.

Causes
   ``bpm build`` writes both from the certificate it signs with, so the
   package was changed after it was built: its ``cert.der`` or its
   ``build-environment.json`` was replaced.

Action
   1. Print the fingerprint of the package's certificate and that of the
      certificate you publish with:

      .. code-block:: console

         operator$ shirudo bpm key fingerprint <package>.bee
         operator$ shirudo bpm key fingerprint <keys-dir>/cert.der

   2. Build the package again with ``shirudo bpm build`` and the keys you
      publish with, and push the file it writes unchanged.

.. _troubleshoot-tree-sync:

upatch tree sync
----------------

A failed ``bpm tree sync`` prints ``bpm tree sync: <phase> failed at
seq <seq>, operation <id>: <error>``, or ``bpm tree sync: <phase>
failed: <error>`` when it failed before it reached an operation, often
after a line that says what it refused, and exits 1.
:doc:`/reference/failure-categories` says what each phase covers. The
sync applies no operation past the failure, and the target keeps loaded
what the tree loaded before it. ``shirudo-bpm-tree-sync.timer`` starts
the next sync 60 to 75 seconds after the failed sync started, so a sync that
fails the same way at every run holds the node at its ``last_seq``. The
entries below group the phases by what to do.

Before you change the node, compare what the node recorded with what the
registry serves. ``status`` prints the tree's ID, generation and last
``seq`` under ``upatch tree``, and a dry run reports what the next sync
would apply:

.. code-block:: console

   target# shirudo status --show-full
   target# shirudo bpm tree sync --dry-run
   operator$ shirudo bpm tree show oci://<registry-host>/<repository> --cert <cert.der> --reference <reference> --walk

``bpm tree show`` verifies the publication, and with ``--walk`` the open
segment and the sealed segments behind it, as a node does, and refuses
with the error a sync reports for the same publication.

``tree_config``
~~~~~~~~~~~~~~~

Meaning
   ``upatch-tree.conf`` cannot be read or holds keys that do not go
   together. Nothing is fetched or applied.

Causes
   - An ``oci://`` endpoint without ``reference``, or with ``ca_file``.
   - A ``shirudo://`` endpoint with ``reference`` or ``tree_id``, or with
     a ``ca_file`` that is not an absolute path, which a line before
     names: ``bpm tree sync: ca_file <path> is not an absolute path``.
   - A ``tree_id`` that is not a package name, or a value with an
     opening quote and no closing quote.

Action
   Correct ``etc/shirudo/bpm/upatch-tree.conf`` in the config source
   directory and activate the config, see
   :ref:`deliver-packages-config-update`. :doc:`/reference/configuration`
   lists the keys under "Tree subscription".

``assignment_identity``, ``assignment_fetch``, ``assignment_parse``, ``assignment_check``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The subscription names a tree service, and the sync got no
   assignment from it. The node keeps the tree it follows and what that
   tree loaded, and asks again at the next run.

Causes
   - ``assignment_identity``: the TPM did not give the name of the
     attestation key, or ``tenant.token_file`` is not set, is invalid or
     cannot be read. A line before names the file's problem, such as
     ``bpm tree sync: tenant.token_file is not set; a tree service
     answers a node only with its tenant's token``, or ``bpm tree sync:
     tenant.token_file <path> cannot be read from the config image:
     <error>``, where the error ``it holds no tenant token`` means a file
     that holds no valid token.
   - ``assignment_fetch``: the service cannot be reached within 30
     seconds, its certificate does not chain to ``ca_file`` or to a
     system authority (``Key was rejected by service``), the handshake
     fails (``Protocol error``) as it does for a registry above, or the
     service answers with more than 4 KiB or with a status other than
     200. A line before names the status: ``bpm tree sync: <url>
     answered HTTP <status>``.
   - ``assignment_parse`` and ``assignment_check``: the answer is not an
     assignment the node takes, see :doc:`/reference/formats/tree-service`.

Action
   - Set ``tenant.token_file`` in the config image's
     ``etc/shirudo/shirudo.conf`` to the file that holds the tenant's
     token in the image, see :doc:`/reference/configuration`.
   - Check that the node reaches
     ``https://<host>[:<port>][/<prefix>]/v1/tree`` and that the
     service's certificate chains to the authority ``ca_file`` names.
   - For a status other than 200 or an answer the node refuses, read the
     tree service's log and correct its answer.

``publication_fetch``, ``segment_fetch``, ``snapshot_fetch``, ``artifact_fetch_or_verify``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The sync could not fetch the publication, a segment, a snapshot or
   an artifact, or what it fetched does not verify.
   ``operation_validate`` and ``operation_digest_parse`` refuse an
   operation of the publication.

Causes
   - A registry error as under `Registries and packages`_:
     ``Permission denied``, ``No such file or directory``, ``Protocol
     error``, or a network error. A segment and a snapshot are fetched
     by digest, and a line before names the one that failed, such as
     ``bpm tree sync: the segment <digest>, which ends at seq <seq>,
     cannot be fetched or does not verify``.
   - ``Key was rejected by service``: the publication at the reference
     is not signed by a BPF signer of the active config, a segment does
     not hash to the digest that names it, a layer does not match its
     digest, or an operation does not match its digest.
   - An operation is malformed, or its digest is.
   - ``Invalid argument`` under ``publication_fetch``: the publication
     is of another tree than the one the node follows, and the
     subscription names no ``tree_id``. Without ``tree_id``, a node that
     follows a tree never leaves it.

Action
   - Fix the registry access as the entries above describe.
   - Sign the tree with a key in the target's signer set, see
     :doc:`/operate/maintain/keys`.
   - To move the node to the tree served, follow "Move a target to
     another tree" in :doc:`/operate/run/deliver-packages`.

``tree_identity``
~~~~~~~~~~~~~~~~~

Meaning
   The publication is of another tree than the subscription names. The
   line before names both: ``bpm tree sync: the publication is of tree
   <id>, the subscription names <id>``. Nothing is recorded or applied.

Causes
   ``endpoint`` and ``reference`` lead to the repository of a tree other
   than the one ``tree_id`` names, or a tree service assigned a tree ID
   and a repository that holds a different tree.

Action
   Point ``endpoint`` and ``reference`` at the tree that ``tree_id``
   names, or correct the tree service's assignment.

``tree_node``
~~~~~~~~~~~~~

Meaning
   The publication is not for this node. The line before says why:
   ``bpm tree sync: the publication of tree <id> is for node <ak-name>,
   this node is <ak-name>``, or ``... names no node, and
   upatch-tree.conf has node_bound = yes``. Nothing is recorded or
   applied, and the node keeps what it has loaded.

Causes
   - The node is a clone and is served its source's tree, or the source
     is served the clone's.
   - The node has a new attestation key since the tree was published
     for it, as after its TPM was replaced.
   - The tree was published without ``--node`` and the config has
     ``node_bound = yes``.
   - The line before ends in ``the TPM did not give the name of this
     node's attestation key``: the TPM or the key cannot be used, see
     ``shirudo status --show-full``.

Action
   - Compare the ``node`` that ``bpm tree show`` prints with ``ak.name``
     in the target's evidence. When the node is served another node's
     tree, correct ``endpoint`` and ``reference`` or the tree service's
     assignment.
   - For a clone, publish a tree of its own, and for a new attestation
     key, enroll the key and name it in the tree. "Bind a tree to one
     target" in :doc:`/operate/run/deliver-packages` has both.

``segment_chain``, ``history_base``, ``history_prefix``, ``tree_rejoin``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The registry serves a publication that does not continue the history
   the node recorded. ``publication_fetch`` and ``pending_recovery``
   report it as ``Numerical result out of range``, and the other phases
   after a line that says what does not match, such as ``bpm tree sync:
   the operations of the publication up to seq <seq> are not the ones
   this node processed``. The node refuses every sync of that
   publication and keeps what it has loaded.

Causes
   - The reference names a publication of an older generation than the
     node recorded, or of the same generation with another manifest, or
     one whose head is before the node's ``last_seq``.
   - A segment is not the one its successor names, or does not start
     from the node's history at its base.
   - An operation that a sync left in flight is not in the publication
     (``pending_recovery``).
   - The node left this tree, and the publication is older than the
     publication it left the tree at (``tree_rejoin``): ``bpm tree sync:
     the node left tree <id> at a later generation or cursor than this
     publication holds``.

Action
   1. Compare the generation and ``seq`` of the node, under ``upatch
      tree`` in ``shirudo status --show-full``, with those ``bpm tree
      show`` prints for the publication.
   2. Serve, at the reference, the publication the node recorded or a
      later generation appended to it. A node that left the tree takes
      a publication no older than the one it left the tree at.

``segment_walk``
~~~~~~~~~~~~~~~~

Meaning
   The node is further behind the publication than a sync walks back.
   The line before gives the distance: ``bpm tree sync: the publication
   that starts after seq <seq> is more than 65536 operations past seq
   <seq>, where this node is``, or 1048576 for a node that has
   processed no operation. Nothing is fetched further or applied.

Causes
   The tree grew by more than the limit while the node did not sync: it
   was off, or its syncs failed.

Action
   The limits are compile-time defines, and a node further behind than
   its limit is refused at every sync of the tree, see
   :ref:`upatch-tree-limits`. Moving the node to another tree, as "Move
   a target to another tree" in :doc:`/operate/run/deliver-packages`
   shows, unloads what this tree loaded and joins the other tree as a
   node that has applied none of its operations.

``tree_state_read``, ``outcomes_check``, ``pending_recovery``, ``leave_pending``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The node's own records of the tree under ``/var/lib/shirudo/bpm``
   cannot be read or do not agree with each other: ``state.json``, the
   ``outcomes`` record, ``pending.json`` and the tree eventlog.
   ``pending_recovery`` and ``leave_pending`` report a tree eventlog
   that does not replay to the state as ``Key was rejected by
   service``, and ``projection_root_decode`` a malformed projection root
   in ``state.json``. Nothing is applied. The keepalive sets
   ``tree_log_mismatch``, bit 2 of ``flags``, when the tree eventlog or
   the ``outcomes`` record disagrees with ``state.json``.

Causes
   The seal refuses writes to these files to every task without
   shirudo's authority, so a record that does not parse or does not
   agree comes from the storage, from a write that got past the seal,
   or from a fault in shirudo.

Action
   1. Save the journal and a copy of ``/var/lib/shirudo``, as "Back up a
      target" in :doc:`/operate/maintain/backup-recovery` shows.
   2. Run ``shirudo status``. A ``tampered`` verdict is an incident, see
      :doc:`/operate/troubleshoot/incident-tampered`.
   3. No command repairs these records, and the seal refuses root's
      writes below ``/var/lib/shirudo``. Provisioning the target again,
      as "Restore" in :doc:`/operate/maintain/backup-recovery` describes,
      starts its tree state afresh.

``pending_write``, ``tree_outcome_append``, ``tree_state_commit``, ``leave_record``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   A file of the tree under ``/var/lib/shirudo/bpm`` could not be
   written. ``tree_event_append``, ``tree_status_write``, ``leave_mark``
   and ``leave_commit`` fail the same way, and so do
   ``tree_state_commit_accept``, ``tree_state_commit_final`` and
   ``tree_state_commit_join``, which write ``state.json`` as
   ``tree_state_commit`` does. The error is the system's, such as ``No
   space left on device``.

Causes
   The file system of ``/var/lib/shirudo`` is full, read-only or fails.

Action
   Free space or repair the file system. The next sync finishes the
   operation a sync left in flight, from ``pending.json`` and the
   eventlog, and goes on from there. A leave goes on from
   ``tree-leaving.json``.

``register_extend``, ``leave_measure``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The sync could not measure the operation, or the leave, into the TPM
   measurement register and the eventlog.

Causes
   The TPM did not answer the extend, or the eventlog could not be
   written.

Action
   Run ``shirudo status``. ``TpmMeasured`` and ``ChainIntact`` give the
   state of the register. With a ``tampered`` verdict, follow
   :doc:`/operate/troubleshoot/incident-tampered`. Otherwise the next
   sync starts with the operation again.

``selector_evaluate``, ``upatch_install``, ``projection_root_hash``, ``operation_apply``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The sync stopped at an operation: it could not evaluate its
   selector, or the load or unload failed, which the line ``bpm tree
   sync: upatch_install failed at seq <seq>, operation <id>: the upatch
   command exited with status <status>`` reports after the errors of the
   load. The cursor stays on the operation, and the operations after it
   wait. ``status`` shows ``TreeApplied`` at ``WARN`` while a load or an
   unload is left in flight.

Causes
   - ``selector_evaluate``: the node labels or the kernel config cannot
     be read. A label file with a line longer than 511 bytes, more than
     64 labels, or a key or value longer than 255 bytes is an error for
     the operation being matched. The kernel config is read from
     ``/proc/config.gz``, else ``/boot/config-<release>``.
   - ``upatch_install``: the target refuses the load or the unload, for
     one of the reasons under `upatch load and unload failures`_.
   - ``projection_root_hash`` and ``operation_apply``: the next
     projection root could not be computed, or a step that no other
     phase names failed, with the error shown.

Action
   - Correct ``etc/shirudo/node.labels`` in the config, or make the
     kernel config readable.
   - Fix the cause the load failure names. The next sync tries the
     operation again. :ref:`status-degraded` describes the state in
     between.

``leave_check``, ``leave_unload``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The node is told to follow another tree and did not leave its own.
   ``leave_check`` prints ``bpm tree sync: the node follows tree <id>
   and cannot join tree <id>; it stays``: nothing is unloaded.
   ``leave_unload`` reports an unload of what the old tree loaded that
   failed, or a node that cannot tell what to unload and unloads no
   upatch: ``bpm tree sync: cannot tell what tree <id> loaded; the
   node stays on it``.

Causes
   - The new tree's publication cannot be fetched or does not verify,
     as for ``publication_fetch`` above.
   - A tree service named the new tree, and its publication does not
     list the old tree in ``accepts``: ``bpm tree sync: tree <id> does
     not accept nodes from tree <id>``.
   - The new tree's publication is for another node, or for none while
     the config has ``node_bound = yes``, as under ``tree_node`` above.
   - The node left the new tree before, and its publication is older
     than the one the node left it at.
   - A cached artifact of the old tree is gone or damaged, and the
     registry no longer serves the old tree at the reference the node
     synced it from. Warnings before name the artifact and why the cache
     was not repaired.
   - The unload of a upatch failed, as under `upatch load and unload
     failures`_.

Action
   - Publish the new tree with ``--accept-from <old-tree-id>``, as "Move
     a target to another tree" in :doc:`/operate/run/deliver-packages`
     describes.
   - Keep the old tree and its artifacts in the registry until every
     node has left it.
   - Fix a failed unload as its category says. The next sync goes on
     with the leave.

``bpm tree sync: <package> has a pending package change; retry a package command first``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   An install, upgrade or uninstall of the package stopped before it
   finished, and the sync waits for it. A dry run still runs.

Action
   Run ``shirudo bpm upgrade``, which finishes the pending change first.
   The repository timer runs it every minute too.

.. _troubleshoot-fail-stuck:

``5 head: FAIL stuck``
~~~~~~~~~~~~~~~~~~~~~~

Meaning
   Check 5 of the example backend found the node behind the head of its
   tree longer than ``stuck_seconds`` after the backend loaded the
   oldest publication the node has not finished, see
   :doc:`/operate/backend/read/status`. The line reads ``5 head: FAIL
   stuck, seq <last_seq> of <head>, generation <generation>``. The
   node's keepalives arrive, so the target runs, but its syncs fail or
   do not run.

Causes
   - Every sync fails at the same step.
   - ``shirudo-bpm-tree-sync.timer`` does not run on the node.
   - The node moves, but the rollout takes longer than
     ``stuck_seconds``.

Action
   1. On the node, read the failures of the last syncs:

      .. code-block:: console

         target# journalctl -b -u shirudo-bpm-tree-sync.service

      The line ``bpm tree sync: <phase> failed`` names the phase. Look
      it up under `upatch tree sync`_.

   2. Check that the timer runs:

      .. code-block:: console

         target# systemctl list-timers shirudo-bpm-tree-sync.timer

   3. For a rollout that takes longer than ``stuck_seconds``, raise it,
      see :doc:`/operate/backend/run/maintain`.

.. _troubleshoot-telemetry:

Telemetry
---------

``shirudo-keepalive.service`` runs ``shirudo status --otel``, and
``shirudo-map-export.service`` runs ``shirudo upatch map --all``, see
:doc:`/operate/run/telemetry`. Both read their environment from
``/run/shirudo/config/etc/shirudo/map-export.env``, the file
``etc/shirudo/map-export.env`` of the config image. Read their messages
with:

.. code-block:: console

   target# journalctl -b -u shirudo-keepalive.service -u shirudo-map-export.service

Each request the collector does not accept prints a warning first:
``otel: export attempt <n>/<attempts> failed: <reason>`` when no answer
came, or ``otel: export attempt <n>/<attempts> received HTTP
<status>``. The target retries timeouts, connection errors and the
statuses 429, 502, 503 and 504, as often as ``map_export.otel_retries``
allows, and no other failure. When ``status --otel`` waits more than
30 seconds for the config operation lock, it gives up and sends no
keepalive, as the entry on the lock under
`Commands refused before they run`_ describes.

``status: quote the keepalive: <reason>; nothing is sent``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The TPM did not quote the keepalive body, and ``status`` exits 1
   without sending it: a backend cannot check a keepalive without its
   quote. Lines starting with ``tpm:`` before it give the TPM's error.

Causes
   - The TPM stopped answering while ``status`` ran, or refused to
     create the attestation key or to quote.
   - ``tpm: not the TPM init bound (session key name differs)``: the TPM
     that answers is not the TPM ``init`` bound this boot.

Action
   Run ``shirudo status`` and read ``TpmMeasured``. A different TPM is an
   incident, see :doc:`/operate/troubleshoot/incident-tampered`.

``status: send the keepalive: <reason>``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The keepalive was quoted, and no collector took it. ``status`` exits
   1. The reason is the system's text for the error:

   .. list-table::
      :header-rows: 1
      :widths: 30 70

      * - Reason
        - Meaning
      * - ``Remote I/O error``
        - The collector answered with a status other than 200, or with
          200 and a ``partialSuccess`` that rejects the record: ``otel:
          Collector partially rejected <n> log record(s)``, with ``:
          <message>`` appended when the answer carries an
          ``errorMessage``.
      * - ``Connection refused``, ``No route to host``, ``Connection
          timed out``, ``Connection reset by peer``
        - The collector cannot be reached: nothing listens at the port,
          the host name does not resolve, which also reads ``No route to
          host``, no answer came within ``OTEL_EXPORTER_OTLP_TIMEOUT``,
          10000 ms by default, or the connection broke.
      * - ``Key was rejected by service``
        - The collector's certificate does not verify, or the client
          certificate cannot be used.
      * - ``Protocol error``
        - The TLS handshake failed, as it does for a registry that offers
          no hybrid group, see :ref:`troubleshoot-registry-tls`.
      * - ``Operation not permitted``
        - The endpoint is ``http://`` to a host other than
          ``localhost``, ``127.0.0.1`` and ``[::1]`` without
          ``map_export.otel_insecure``, or the tenant token would
          go without TLS that verifies the collector: ``otel: the tenant
          token is not sent to <host> without TLS that verifies the
          collector; drop map_export.otel_insecure``.
      * - ``Invalid argument``
        - A setting is refused: an endpoint with a user name or password,
          a compression other than ``none`` and ``gzip``, a client
          certificate without its key or the reverse, a timeout outside 1
          to 120000, or a header pair that is malformed, names a header
          the target sets itself, or names ``authorization`` while
          ``tenant.token_file`` is set.
      * - ``Protocol not supported``
        - ``OTEL_EXPORTER_OTLP_PROTOCOL`` is not ``http/json``, or the
          endpoint is neither ``http://`` nor ``https://``.
      * - ``Bad message``
        - The collector answered 200 with a body that does not parse
          as an OTLP response.

Action
   Correct ``map_export.otel_endpoint`` in the config image's
   ``etc/shirudo/shirudo.conf``, or the variables in its
   ``etc/shirudo/map-export.env``, as :doc:`/operate/run/telemetry`
   describes. Build, sign and activate the config, as described in
   :ref:`deliver-packages-config-update`, then send one keepalive by
   hand:

   .. code-block:: console

      target# systemctl start shirudo-keepalive.service

``status: no keepalive is sent``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The whole warning reads ``status: no keepalive is sent: with the
   config activation <state>, no export endpoint is known, since a
   config image is used only when its activation record vouches for it;
   OTEL_EXPORTER_OTLP_ENDPOINT in the config image's map-export.env
   still names one``, where ``<state>`` is ``pending`` or
   ``unverifiable``. ``status`` sends no keepalive and exits 0.

Causes
   - ``pending``: a config activation waits for a reboot, and ``status``
     reports ``reboot-pending``.
   - ``unverifiable``: the config cannot be verified against its
     records, and ``status`` reports ``tampered``.

Action
   Follow the verdict: reboot for ``reboot-pending``, see
   :ref:`status-reboot-pending`, and handle ``tampered`` as an incident,
   see :doc:`/operate/troubleshoot/incident-tampered`.

``<command>: invalid map_export configuration``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   A ``map_export`` setting in ``shirudo.conf`` holds a value the target
   refuses, so ``status --otel`` sends no keepalive and
   ``upatch map --all`` sends no map snapshot. A line before names it:
   ``config: <key>: bad value '<value>' (<reason>)``. The tenant
   settings stop both commands the same way, with ``<command>: the
   tenant settings are invalid; see shirudo config`` or ``<command>:
   tenant.token_file <path> cannot be read from the config image:
   <error>``.

Action
   Print the settings the target uses with ``shirudo config``. Correct
   the key in the config image's ``etc/shirudo/shirudo.conf``, then
   build, sign and activate the config, as described in
   :ref:`deliver-packages-config-update`. :doc:`/reference/configuration`
   lists the values each key takes.

``upatch map: OTLP export <upatch>/<map>: <error>``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Meaning
   The export of one map failed. ``upatch map --all`` goes on with the
   next map and exits 1 at the end, so ``shirudo-map-export.service``
   reports a failure. The run took the records of a map with a
   serializer before it sent them, and no later run sends those again.

Causes
   - The reasons of ``status: send the keepalive`` above.
   - ``No data available``: a per-CPU map whose value is an unsigned
     BTF integer has no decoder, see :doc:`/operate/run/telemetry`.
   - ``Argument list too long``: a decoded snapshot is longer than
     ``map_export.log_record_max_bytes``, or a request longer than
     ``map_export.otlp_max_bytes``. For a map with a decoder, the target
     uploads such a snapshot to ``map_export.s3_uri`` instead when it is
     set.
   - ``Stale file handle``, after ``upatch map: the archive of <upatch>
     is not the upatch loaded; its decoders do not run``.
   - The upatch's decoder failed, which a line before reports as
     ``upatch map: decoder load failed: <message>``, ``upatch map:
     decoder failed: <message>`` or ``upatch map: decoder entrypoint
     <name> not found``.
   - The S3 upload failed: ``otel.s3: upload attempt <n>/<attempts>
     failed: <reason>`` or ``received HTTP <status>``.

Action
   - Correct the destination as for the keepalive above.
   - Give a per-CPU map a decoder, see :doc:`/upatches/write/decoders`.
   - Raise the size limits, up to 8388608 bytes each, or set
     ``map_export.s3_uri`` for a map with a decoder, see
     :doc:`/operate/run/telemetry`.
   - For a decoder that fails, see :doc:`/upatches/write/decoders`.

.. _troubleshoot-backend-ingest:

Backend ingest
--------------

The example backend of :src:`tools/backend` checks the quote of every
keepalive with ``shirudo-quote-check`` and files a record it refuses in
``shirudo.rejected``, with the reason, see
:doc:`/operate/backend/tables/ingest`. A node whose records are all
refused turns ``stale``. List the latest refusals:

.. code-block:: sql

   SELECT received, reason, host_name, ak_name
   FROM shirudo.rejected
   ORDER BY received DESC
   LIMIT 20;

A record the quote checker refuses, ``malformed``, ``bad_signature`` or
``body_mismatch``, has no ``ak_name``: the checker names the key only
when the quote verifies. Check 1 of a node therefore counts only its
``schema`` and ``clock_range`` refusals. A record refused for one of the
other three names its sender only by ``host_name``, which the sender
chooses.

``malformed``
~~~~~~~~~~~~~

Meaning
   The quote is missing or does not parse, its key is not a P-384 ECDSA
   key, or it is not a quote with an empty PCR selection. The checks are
   those of :doc:`/reference/cli/quote-check`.

Causes
   - The collector dropped or changed the ``shirudo.quote`` attribute,
     which carries ``attest=<base64>;sig=<base64>;ak=<base64>``.
   - The record was not sent by ``shirudo status --otel``.

Action
   Check that the collector passes the attribute ``shirudo.quote`` and
   the event name ``shirudo.keepalive`` unchanged, as "Check the
   pipeline" in :doc:`/operate/run/telemetry` shows.

``bad_signature``
~~~~~~~~~~~~~~~~~

Meaning
   The quote is not signed by the key the record carries, as an
   endorsement primary: its signer is another key, or the signature does
   not verify.

Causes
   The quote or the key was changed after the target sent the record,
   or the record was made elsewhere than by a target's TPM.

Action
   Check the target the ``host_name`` names with evidence from its TPM,
   see :doc:`/operate/run/attest`. A target whose records are all
   refused turns ``stale``.

``body_mismatch``
~~~~~~~~~~~~~~~~~

Meaning
   The quote verifies, and it covers another body than the record
   carries: the body changed after the target's TPM quoted it.

Causes
   - A processor of the collector parsed the body into a structure or
     rewrote it. The quote covers the exact bytes the target sent.
   - Something between the target and the backend changed the body on
     purpose.

Action
   Keep the keepalive body a string from the target to the backend, as
   "Set up the collector" in :doc:`/operate/run/telemetry` says. Compare
   the stored ``body`` with what ``shirudo status --keepalive`` prints on
   the target: one compact JSON object.

``schema``
~~~~~~~~~~

Meaning
   The quote verifies, and the body names a schema other than
   ``shirudo.keepalive/1`` or ``shirudo.keepalive/1.<minor>``.

Causes
   The node runs a shirudo build that writes another major version of
   the keepalive than this backend reads.

Action
   Run the backend from the same shirudo source as the build the node
   runs.

``clock_range``
~~~~~~~~~~~~~~~

Meaning
   The quote verifies, but its ``reset_count`` is 16,777,216 or more, or
   its ``clock`` 1,099,511,627,776 or more. The backend orders a node's
   records by ``reset_count << 40 | clock``, which holds 24 bits of the
   reset count and 40 bits of the clock. The backend refuses every
   record of the node while its counters are that high, and the node
   turns ``stale``.

Causes
   The counters are the TPM's count of resets and of milliseconds, as
   the quote carries them, and a key outside a TPM can sign any values.
   The example row of :doc:`/reference/cli/quote-check`, made with a
   software key, carries a ``reset_count`` of 2309737967.

Action
   The record names the key in ``ak_name``. Before you trust records
   that key signs, check by credential activation that it lives in a
   TPM, as "Enroll a node" in :doc:`/operate/backend/run/maintain`
   describes.

Status verdicts
---------------

:ref:`status-verdicts` explains every verdict in full. The short form:

``tampered``
   Handle as an incident, see :doc:`/operate/troubleshoot/incident-tampered`. Do
   not retry and do not reboot before you have the evidence.

``reboot-pending``
   A config activation is pending. Reboot.

``degraded``
   Enforcement is up, but there is no register to check, or a device an
   XDP or tcx upatch selects does not run it. Read the reason on the
   ``Status`` line, see :ref:`status-degraded`.

``lsm-off``
   Enforcement did not come up this boot and the target is unprotected.
   Read the journal of ``shirudo-initrd.service``, fix the cause and
   reboot, see :ref:`status-lsm-off`.

``init-pending``
   ``init`` did not finish this boot. The ``lsm/bpf`` link is pinned,
   but no keyring is recorded. Read the journal of
   ``shirudo-initrd.service``, fix the cause and reboot, see
   :doc:`/operate/deploy/initialize`.

Next steps
----------

- :doc:`/reference/failure-categories` for every category and exit
  status
- :doc:`/operate/troubleshoot/incident-tampered` for a ``tampered`` refusal or
  verdict
- :doc:`/operate/run/read-status` for the status report
- :doc:`/operate/run/deliver-packages` for repositories, packages and
  the upatch tree
- :doc:`/operate/run/telemetry` for the keepalive and the map export
- :doc:`/operate/backend/tables/ingest` for the backend's ingest tables
