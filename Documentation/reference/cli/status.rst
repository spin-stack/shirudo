..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo status
==============

Report the local readiness and state of this host, and optionally send the
keepalive, the status record the TPM quotes, as an OTLP log, or print
its body.

Runs on: any host, and on a target as root with the runtime binary. It is the
only command that runs while a config activation is pending or cannot be
verified. Requires: nothing. It runs before ``init`` too. Changes measured
state: no.

Usage
-----

.. code-block:: none

   shirudo status [--json | --otel | --keepalive] [--check]
                  [--show-full] [--include-system] [--include-eventlog]

Description
-----------

``status`` reads the state of the host without changing it and prints a
report. The roles come from what is present:

- target: the runtime image's certificate
  ``/run/shirudo/runtime/keys/cert.der``, the pinned LSM link
  ``/run/shirudo/bpffs/lsm_link`` or the ``.bpf`` keyring that ``init``
  froze
- operator: ``/var/lib/shirudo/keys/signing_key.pem``

The report shows nine conditions, each ``OK``, ``WARN`` or ``ALERT``:
``LsmAttached``, ``KeyringSealed``, ``ChainIntact``,
``UpatchesMeasured``, ``TpmMeasured``, ``ConfigActive``, ``XdpCovered``,
``BinariesCovered`` and ``TreeApplied``. The verdict is the first that applies of
``tampered``, ``lsm-off``, ``init-pending``, ``reboot-pending``,
``degraded`` and ``ok``, and its reason the first cause that applies:
:ref:`status-json-verdicts` lists them with the condition each raises.

The human report follows the verdict, the time of this boot's ``init``
and where it ran, with the conditions, the tamper and integrity
counters that moved this boot, the loaded upatches and this boot's
events. Five sections are folded unless ``--show-full`` asks for them:
the ``.bpf`` and ``.dm-verity`` keyrings with the certificates each
should hold and the key that holds each one, the TPM measurement state,
the config activation, the upatch tree where one is configured, has
state or is being left, and the assets under ``/var/lib/shirudo``. On a
target the keyrings unfold when ``KeyringSealed`` is not ``OK``, the TPM
measurement when ``ChainIntact`` or ``TpmMeasured`` is not, the config
when ``ConfigActive`` is not and the upatch tree when ``TreeApplied``
is not. The last line names the sections that stayed folded. :doc:`/operate/run/read-status` explains
each field and :doc:`/reference/formats/status-json` the JSON document.

With ``enroll.url`` set, the summary has an ``Enrollment:`` line:
``enrolled as <node>, as reported by <url>``, followed by ``AK name:``
with the attestation key's TPM name, when
``/var/lib/shirudo/enrolled`` names the configured enrollment service,
the tenant token ``tenant.token_file`` holds, or none while it is
unset, and the attestation key of this TPM, ``not enrolled`` otherwise.

- A record that came with a disk image or outlived its TPM names
  another key and counts as not enrolled.
- A token file that holds another token, or no valid token, counts as
  not enrolled: ``attest enroll`` enrolls the target again, or fails on
  the file.
- A token file that cannot be opened or read leaves the record as it
  reads. The file is a secret, so that is the case for a user other
  than root, and for a file that is missing or that others can read.
- When the TPM does not answer for its attestation key, the line reads
  ``unconfirmed, the TPM did not answer for its attestation key``: a
  record the TPM cannot check never counts as enrolled. A user other
  than root usually has no access to the TPM either.

The line repeats what the service answered
``attest enroll`` (:doc:`attest-enroll`) and is no evidence of
enrollment, which only the backend holds.

With ``--otel``, ``status`` sends the keepalive, only when an endpoint
is configured: ``map_export.otel_endpoint``, else
``OTEL_EXPORTER_OTLP_LOGS_ENDPOINT``, else
``OTEL_EXPORTER_OTLP_ENDPOINT``. It builds the keepalive body described
below, has the TPM's attestation key quote the SHA-256 of the body, and
sends one OTLP log record named ``shirudo.keepalive`` with the body as a
string and the quote as its one attribute, ``shirudo.quote``
(:doc:`/reference/formats/keepalive`). When ``tenant.token_file`` names
a file, the request carries its tenant token as ``Authorization:
Bearer``, for a backend that checks it. ``status`` reads the token only
when an endpoint is set. The attestation key is the one :doc:`attest`
uses, created for the quote and flushed after it. When no TPM answers or
the quote fails, ``status`` sends no keepalive, says why on standard
error and exits 1, because the backend cannot verify a keepalive without
a quote. Without an endpoint it neither quotes nor sends, and prints
nothing but a warning while a config activation is pending or
unverifiable. ``--otel`` alone leaves standard output empty. Add
``--json`` to print the JSON report too; it is the full document, not
the keepalive body, and ``--include-system`` and ``--include-eventlog``
change only it.

With ``--keepalive``, ``status`` prints the keepalive body, the compact
status record a node's TPM quotes, as one line on standard output. It
neither quotes nor sends it and needs no TPM, so an operator can see
what a node reports. Its keys, their order and their encoding are in
:ref:`keepalive-body-format`.

``status`` holds the config operation lock for its whole run, as every
target command does, a ``bpm tree sync`` included. It therefore never
reads a tree a sync is changing: while one runs, ``status`` waits up to
30 seconds for the lock and then fails, and no body is printed or
sent. A sync writes ``pending.json`` before it loads or unloads anything
and removes it only after ``state.json`` has the new ``last_seq``, so
``tree_op_pending`` says a sync stopped in the middle of an operation.
The next sync starts with that operation and removes the file once it
completes the operation or passes it. The same file makes
``TreeApplied`` a warning that names the operation, and the verdict
``degraded``. ``status`` still reads ``state.json``,
looks for ``pending.json``, reads the outcomes up to that ``last_seq``
and the loaded upatches, then looks for ``pending.json`` and reads
``state.json`` again, and starts over when the second ``state.json``
differs from the first, three times in all, printing the last read with
``snapshot_unsettled`` set; under the lock that happens only if
something writes the tree without it. With both flags clear the tree
keys and the loaded set describe one point.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 26 14 12 48

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print the report as one JSON document.
   * - ``--otel``
     - none
     - off
     - Quote the keepalive body with the TPM and send it as an OTLP log
       record.
   * - ``--keepalive``
     - none
     - off
     - Print the keepalive body without quoting or sending it. Not with
       ``--json`` or ``--otel``.
   * - ``--include-system``
     - none
     - off
     - Add the system section: operating system, kernel release, version
       and build ID, architecture, CPUs, memory, disk, uptime, machine ID
       and boot ID. The JSON ``system`` object carries the host name too.
   * - ``--include-eventlog``
     - none
     - off
     - List the eventlog records of every boot in place of this boot's
       last 10. The JSON gains ``tpm.eventlog.events``.
   * - ``--check``
     - none
     - off
     - Exit 1 when the verdict is ``tampered``.
   * - ``--show-full``
     - none
     - off
     - Print the folded sections, the keyrings, the TPM measurement and
       the assets, whatever their conditions say, and turn on
       ``--include-system`` and ``--include-eventlog``.

Exit status
-----------

``status`` exits with 0 whatever the verdict, ``tampered`` included,
unless ``--check`` is given, which exits 1 for ``tampered``. Monitoring
reads ``.status`` and the conditions from the JSON document.

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The report was produced.
   * - 1
     - With ``--check``: the verdict is ``tampered``. With ``--otel``:
       the configuration cannot be loaded, its ``map_export`` section or
       the tenant settings are invalid, an endpoint is set and the tenant token cannot be read
       or would go out without TLS that verifies the collector, the body
       cannot be built, no TPM answered, the quote failed or the OTLP
       request failed.
       With ``--json``: the document does not fit the output buffer.
       With ``--keepalive``: the body cannot be built. Also an allocation
       failure.
   * - 2
     - A usage error: an unknown option, an option given twice or an
       argument, ``--keepalive`` with ``--json`` or ``--otel``.

Files and environment
---------------------

- Reads ``/run/shirudo/bpffs`` (pins, identity, tamper and integrity
  counters), the
  ``.bpf`` and ``.dm-verity`` keyrings, the TPM register,
  ``/var/lib/shirudo/eventlog``, ``/var/lib/shirudo/keys``, the config
  certificate the runtime image's bootstrap names and the config
  activation records
- For the trusted set it reports, the directory every load is checked
  against and no other: the active config image's ``keys/``, else
  ``/run/shirudo/runtime/keys`` less
  ``/var/lib/shirudo/keys/revoked``
- With ``--keepalive`` or ``--otel``: ``state.json``, ``pending.json``, ``outcomes``,
  ``tree-eventlog`` and ``status/`` under
  ``/var/lib/shirudo/bpm/upatch-tree``, ``/etc/os-release`` (else
  ``/usr/lib/os-release``), ``/proc/cmdline`` and
  ``/proc/sys/kernel/random/boot_id``
- With ``--otel``: the TPM, ``map_export.*`` and the
  ``OTEL_EXPORTER_OTLP_*`` variables (see :doc:`/reference/environment`).
  ``shirudo-keepalive.service`` reads them from
  ``/run/shirudo/config/etc/shirudo/map-export.env``, in the config
  image

Examples
--------

Show the state of a target:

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

   Tamper attempts (this boot):
     COUNTER               COUNT  MEANING
     LoadNotLoader            15  program load that is not a signed loader
     MapCreate                 1  map creation by another executable
     BpfCommand                8  detach, update, delete or unclassified bpf() command

   Integrity attempts (this boot):
     none

   Loaded upatches (1):
     NAME                      LOCATION                       MAPS  MISSED  AGE
     shirudo-test-basic        fentry/do_nanosleep               0       0  2s

   Events (this boot, 2):
     TIME                  TYPE           NAME                DIGEST
     2026-12-11T16:41:31Z  init           -                   781f2bbe0f725a1d..
     2026-12-11T16:41:48Z  upatch_load    shirudo-test-basic  e318631b0aa5c94e..

   Folded: keyrings, TPM measurement, config, assets (--show-full)

Show the folded sections too. ``--show-full`` adds the eventlog and the
system as well:

.. code-block:: console

   target# shirudo status --show-full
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

   Tamper attempts (this boot):
     COUNTER               COUNT  MEANING
     LoadNotLoader            15  program load that is not a signed loader
     MapCreate                 1  map creation by another executable
     BpfCommand                8  detach, update, delete or unclassified bpf() command

   Integrity attempts (this boot):
     none

   Loaded upatches (1):
     NAME                      LOCATION                       MAPS  MISSED  AGE
     shirudo-test-basic        fentry/do_nanosleep               0       0  2s

   Eventlog (2):
     TIME                  TYPE           NAME                DIGEST
     2026-12-11T16:41:31Z  init           -                   781f2bbe0f725a1d..
     2026-12-11T16:41:48Z  upatch_load    shirudo-test-basic  e318631b0aa5c94e..

   Keyring (.bpf):
     Serial:                225748000
     Frozen serial:         225748000  (matches)
     Certificates:          2 trusted, 0 revoked, 0 unvouched, 2 in the bpf keyring
       b05c204841940197307fef256b1171ef2bd88f1a86edabf70e6e5979e2aa6be8
         CN=shirudo, ML-DSA-87, not before 2026-12-11
         scope none (any upatch, vouch, tree)
         key 710010506  shirudo: ac503d1d4549af97f120b364345f9b44beece361  (frozen)
       af822c422b1f76f693acb053239b5e857065273f56ba2b0fc5bfa15bbee4e158  (primary)
         CN=shirudo, ML-DSA-87, not before 2026-12-11
         key 674288312  shirudo: 7c9c3997362817b28db8da4de13994332a76e04d  (frozen)

   Keyring (.dm-verity):
     Serial:                1067510859
     Frozen serial:         1067510859  (matches)
     Certificates:          2 trusted, 2 in the dm-verity keyring
       abd6a17e30cfc66ab6378a833634dc8aefef45740b40f2b95c3dd27bd0058a6f  (config)
         CN=shirudo, ML-DSA-87, not before 2026-12-11
         key 556735921  shirudo: f4a90d592af1fbfd6c09b28f9b18c7f6e7853551  (frozen)
       3614ae1c56ee4a2649fcd3269404a9513d6cb0fc4af4dfcf7fd509569aa1c317  (config)
         CN=shirudo, ML-DSA-87, not before 2026-12-11
         key 925186133  shirudo: ad412363f8802bfc6a37e4cbbd1c0202fd4401f8  (frozen)

   TPM measurement:
     TPM:                   reachable (device:/dev/tpmrm0)
     NV index:              0x01818E00 (anchored in PCR 9)
     Chain:                 6f6a0b5cdcfe12ad13bb711286984c347952dee69a0c83a1979f60012dcd67b0
     NV name:               000b724675a5fab9d764014241d56a29cbc2741c8904232bad1b6ee6917a8f11c5d6
     Anchored:              yes, name on record
     PCR before init:       0000000000000000000000000000000000000000000000000000000000000000
     Phase at init:         0000000000000000000000000000000000000000000000000000000000000000 (PCR 11)
     Bound in:              initrd
     Chain vs eventlog:     matches
     Eventlog:              /var/lib/shirudo/eventlog  (2 entries, 2324 bytes)

   Config:
     Root hash:             0bf6491fdc7bf8035c6a2ab68f205e966fd6e930003968d76b68c7cd357ad1cc
     Next boot root hash:   none
     Activation pending:    no

   Assets (/var/lib/shirudo):
     Certificate:           present  (/run/shirudo/runtime/keys/cert.der)
     Signing key:           absent  (keys/signing_key.pem)
     Eventlog:              present, 2324 bytes  (eventlog)
     Archive:               1 upatch  (upatches/)
     bpffs:                 mounted  (/run/shirudo/bpffs)

   System:
     OS:                    Ubuntu 26.04.1 LTS
     Kernel:                7.4-shirudo-ci-20261123
     Kernel version:        #202611231625.g2bf3351c5f89 SMP PREEMPT Sat, 21 Nov 2026 23:32:3
     Kernel build ID:       b411a49a038d5d4f0857d14e72c4ee67101c23c5
     Architecture:          x86_64
     CPUs:                  2
     Memory:                308M/3.85G
     Disk:                  2.24G/6.61G
     Uptime:                0d 0h 0m
     Machine ID:            991016883828272e86bcaaaf1c25b474
     Boot ID:               fe726ff4-b0dc-456f-bbc8-3b084ca0b823

Read the verdict in a script:

.. code-block:: console

   target# shirudo status --json | jq -r .status
   ok

Print the keepalive body of the same target, which follows no tree:

.. code-block:: console

   target# shirudo status --keepalive
   {"schema":"shirudo.keepalive/1","boot_id":"fe726ff4-b0dc-456f-bbc8-3b084ca0b823","version_id":"f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3","config_root":"0bf6491fdc7bf8035c6a2ab68f205e966fd6e930003968d76b68c7cd357ad1cc","kernel_release":"7.4-shirudo-ci-20261123","image_id":"test-vm","image_version":"20ca4aaf2e1b","image_root":null,"verdict":"ok","cond":21845,"flags":0,"tamper":[15,0,0,0,0,1,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"integrity":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":null,"generation":null,"base_seq":null,"last_seq":null,"base_root":null,"projection_root":null,"mask":null,"set_sha256":"e464f91ada7cce247eba6d4e32b657ac4c4619c456bef78fa3b37ecc475acf4e","count":1,"not_ok":0}

List the records of every boot in place of this boot's last 10:

.. code-block:: console

   target# shirudo status --include-eventlog

The eventlog section of that report:

.. code-block:: none

   Eventlog (3):
     TIME                  TYPE           NAME                DIGEST
     2026-12-11T16:41:31Z  init           -                   781f2bbe0f725a1d..
     2026-12-11T16:41:48Z  upatch_load    shirudo-test-basic  e318631b0aa5c94e..
     2026-12-11T16:41:56Z  upatch_unload  shirudo-test-basic  0c4aa8c914e97b02..

Related
-------

- :doc:`/operate/run/read-status`
- :doc:`/reference/formats/status-json`
- :doc:`/security/tamper-counters`
- :doc:`/operate/troubleshoot/incident-tampered`
- :doc:`/operate/run/telemetry`
- :doc:`/reference/json-output`
