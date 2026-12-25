..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

status JSON
===========

``shirudo status --json`` prints one JSON object on one line. The
status keepalive that ``status --otel`` sends carries a smaller record,
the keepalive body that ``status --keepalive`` prints, see
:ref:`keepalive-body-format`. Options and exit status are in
:doc:`/reference/cli/status`. How to read a report is in
:doc:`/operate/run/read-status`.

.. code-block:: console

   target# shirudo status --json

``status`` exits ``0`` for every verdict, ``tampered`` included, unless
``--check`` is given, which exits ``1`` for ``tampered``. A monitor
reads ``status`` and the fields in `Fields to alert on`_, never the
exit status alone.

Top-level fields
----------------

Fields appear in this order. ``null`` stands for a value that cannot be
determined, as noted.

.. list-table::
   :header-rows: 1
   :widths: 26 16 58

   * - Field
     - Type
     - Value
   * - ``schema``
     - integer
     - ``1``
   * - ``version_id``
     - string
     - The binary's ``SHIRUDO_VERSION_ID``, as
       ``shirudo version --version-id`` prints it.
   * - ``host``
     - string
     - The host name, with U+FFFD for each byte that is no UTF-8.
   * - ``initialized``
     - string or ``null``
     - The time of this boot's ``init`` event in the eventlog. ``null``
       without one.
   * - ``image_id``, ``image_version``
     - string or ``null``
     - ``IMAGE_ID`` and ``IMAGE_VERSION`` of ``/etc/os-release``, as the
       keepalive carries them. ``null`` when it has none.
   * - ``is_target``
     - boolean
     - ``true`` when ``/run/shirudo/runtime/keys/cert.der``, the
       primary of the trusted set, exists, the LSM link is pinned or the
       ``.bpf`` keyring ``init`` recorded exists.
   * - ``is_operator``
     - boolean
     - ``true`` when ``/var/lib/shirudo/keys/signing_key.pem`` exists.
   * - ``status``
     - string
     - The verdict, see `Verdicts`_.
   * - ``reason``
     - string or ``null``
     - The reason the human report prints after the verdict, ``null``
       for ``ok``, see `Verdicts`_.
   * - ``conditions``
     - array of object
     - Nine conditions, each with ``type``, ``status`` and ``detail``,
       see `Conditions`_.
   * - ``lsm_attached``
     - boolean
     - ``true`` when the pin ``/run/shirudo/bpffs/lsm_link`` opens.
   * - ``certs_revoked``
     - integer
     - Certificates under ``keys/revoked``.
   * - ``certs_unvouched``
     - integer
     - Certificates under ``keys/trusted`` without a valid vouch.
   * - ``certs_enrolled``
     - integer or ``null``
     - Asymmetric keys in the ``.bpf`` keyring. ``null`` when the
       keyring is absent.
   * - ``bpf_keyring``
     - object
     - The ``.bpf`` keyring, its trusted certificates and their keys,
       see `Keyrings`_.
   * - ``dm_verity_keyring``
     - object
     - The ``.dm-verity`` keyring, its config certificates and their keys,
       see `Keyrings`_.
   * - ``upatches_loaded``
     - array of object
     - One object per upatch pinned under
       ``/run/shirudo/bpffs/upatches``, then one per loaded Java agent,
       see `upatches_loaded`_.
   * - ``deferred``
     - array of object or ``null``
     - The upatches this boot's ``init`` record lists as left for the next
       ``bpm tree sync`` that no record says is loaded since, each with
       ``name`` and ``payload_sha256``. They are not loaded and not a
       reason for another verdict than ``ok``. ``null`` when this boot's
       records cannot be read against the register.
   * - ``assets``
     - object
     - Persistent state, see `assets`_.
   * - ``tamper_attempts``
     - object or ``null``
     - Attempts counted this boot, refused except ``SealSignal``, see
       `tamper_attempts`_. ``null``
       until ``init`` has pinned the counters.
   * - ``integrity_attempts``
     - object or ``null``
     - Changes or reads of the running kernel refused this boot, see
       `integrity_attempts`_. ``null`` until ``init`` has pinned the
       counters.
   * - ``config``
     - object or ``null``
     - Config image activation, see `config`_. ``null`` on a host
       without config activation state.
   * - ``system``
     - object
     - Only with ``--include-system``, see `Optional blocks`_.
   * - ``tpm``
     - object
     - The measurement register, see `tpm`_.
   * - ``upatch_tree``
     - object
     - The upatch tree, see `upatch_tree`_.
   * - ``enrollment``
     - object
     - What an enrollment service enrolled the target as, see
       `enrollment`_.

.. _status-json-verdicts:

Verdicts
--------

``status`` takes the first verdict in this order whose condition holds,
and ``reason`` names the first of its causes that applies, in the order
of the table. ``reason`` is ``null`` for ``ok``. The third column names
the condition that is not ``OK`` with it.

.. list-table::
   :header-rows: 1
   :widths: 16 50 34

   * - ``status``
     - ``reason``
     - Condition
   * - ``tampered``
     - ``live register differs from the eventlog replay``
     - ``ChainIntact`` ``ALERT``
   * -
     - ``the archive of a loaded XDP upatch differs from what was
       loaded``
     - ``UpatchesMeasured`` ``ALERT``
   * -
     - ``a loaded upatch is missing a link or its archive``
     - ``UpatchesMeasured`` ``ALERT``
   * -
     - ``a upatch is pinned or archived without a record of this boot``
     - ``UpatchesMeasured`` ``ALERT``
   * -
     - ``this boot's records do not fold to the measurement register``
     - ``UpatchesMeasured`` ``ALERT``
   * -
     - ``the selected config cannot be verified against its records``
     - ``ConfigActive`` ``ALERT``
   * -
     - ``the keyring init froze is gone``: the ``.bpf`` keyring
     - ``KeyringSealed`` ``ALERT``
   * -
     - ``keyring serial swap detected``: the ``.bpf`` keyring's serial
       differs from the one ``init`` pinned
     - ``KeyringSealed`` ``ALERT``
   * -
     - ``the dm-verity keyring init froze is gone``
     - ``KeyringSealed`` ``ALERT``
   * -
     - ``dm-verity keyring serial swap detected``
     - ``KeyringSealed`` ``ALERT``
   * -
     - ``a keyring holds a link init did not freeze``: ``.bpf`` or
       ``.dm-verity``
     - ``KeyringSealed`` ``ALERT``
   * -
     - ``the config key init froze is gone``: from ``.dm-verity``
     - ``KeyringSealed`` ``ALERT``
   * - ``lsm-off``
     - ``LSM not attached, enforcement off``: the LSM link is not pinned
     - ``LsmAttached`` ``ALERT``
   * - ``init-pending``
     - ``.bpf keyring absent before init``: ``init`` has not completed
     - ``KeyringSealed`` ``WARN``
   * - ``reboot-pending``
     - ``a config activation is pending until the next reboot``
     - ``ConfigActive`` ``WARN``
   * - ``degraded``
     - ``no TPM answered``
     - ``ChainIntact`` and ``TpmMeasured`` ``WARN``
   * -
     - ``no register bound this boot``: a TPM answered, but the NV index
       is not written
     - ``ChainIntact`` and ``TpmMeasured`` ``WARN``
   * -
     - ``a device an XDP or tcx upatch selects does not run it``
     - ``XdpCovered`` ``WARN``
   * -
     - ``a file a upatch labels or probes runs without it``
     - ``BinariesCovered`` ``WARN``
   * -
     - ``a tree operation did not complete``: ``pending.json`` is
       there
     - ``TreeApplied`` ``WARN``
   * - ``ok``
     - ``null``: none of the above
     - No condition at ``ALERT``

Conditions
----------

``conditions`` always holds these nine types, in this order. ``status``
is ``OK``, ``WARN`` or ``ALERT``. ``<serial>``, ``<n>`` and ``<root>``
stand for a keyring serial, a number of links and the first 12 hex
digits of the config root hash. ``KeyringSealed`` reports the first of
its details that applies, in the order listed. A detail is at most 191
bytes: a longer one, such as a long list of names, is cut and ends with
``...``.

.. list-table::
   :header-rows: 1
   :widths: 18 10 72

   * - ``type``
     - ``status``
     - ``detail``
   * - ``LsmAttached``
     - ``OK``
     - ``lsm/bpf link present and pinned``
   * -
     - ``ALERT``
     - ``lsm/bpf link absent, enforcement off``
   * - ``KeyringSealed``
     - ``ALERT``
     - ``pinned serial <serial>, the .bpf keyring is gone``
   * -
     - ``WARN``
     - ``.bpf keyring absent before init``
   * -
     - ``ALERT``
     - ``pinned serial <serial>, live serial <serial>: swapped``
   * -
     - ``ALERT``
     - ``the BPF keyring holds <n> link(s) init did not freeze``
   * -
     - ``ALERT``
     - ``dm-verity pinned serial <serial>, the dm-verity keyring is
       gone``
   * -
     - ``ALERT``
     - ``dm-verity pinned serial <serial>, live serial <serial>:
       swapped``
   * -
     - ``ALERT``
     - ``the dm-verity keyring holds <n> link(s) init did not freeze``
   * -
     - ``ALERT``
     - ``a config key init froze is gone from the dm-verity keyring``
   * -
     - ``OK``
     - ``bpf serial <serial>, dm-verity serial <serial>, pins match``
   * -
     - ``OK``
     - ``bpf serial <serial>, pin matches``, when ``init`` recorded no
       ``.dm-verity`` serial
   * -
     - ``OK``
     - ``bpf serial <serial>, no pin recorded``
   * - ``ChainIntact``
     - ``OK``
     - ``live register equals the eventlog replay``
   * -
     - ``WARN``
     - ``no register bound this boot (init incomplete)``
   * -
     - ``WARN``
     - ``no TPM answered, no register to replay``
   * -
     - ``WARN``
     - ``chain present, replay not evaluated``
   * -
     - ``ALERT``
     - ``live register differs from the eventlog replay``
   * - ``UpatchesMeasured``
     - ``OK``
     - ``every pinned or archived upatch is in this boot's records``
   * -
     - ``WARN``
     - ``no record of this boot to check the pins against``
   * -
     - ``WARN``
     - ``pins not checked against the records: <error>``
   * -
     - ``WARN``
     - ``links or archives not checked: <error>``
   * -
     - ``ALERT``
     - ``<n> XDP archives differ from the loaded payload: <names>``
   * -
     - ``ALERT``
     - ``<n> upatches are missing a link or their archive: <names>``
   * -
     - ``ALERT``
     - ``<n> pinned or archived without a record of this boot: <names>``
   * -
     - ``ALERT``
     - ``this boot's records do not fold to the measurement register``
   * - ``TpmMeasured``
     - ``OK``
     - ``NV index 0x01818E00 readable``
   * -
     - ``WARN``
     - ``NV index 0x01818E00 not bound this boot``
   * -
     - ``WARN``
     - ``no TPM answered``
   * - ``ConfigActive``
     - ``OK``
     - ``config <root>.. is active``
   * -
     - ``WARN``
     - ``no config activation state before init``
   * -
     - ``WARN``
     - ``the activation of config <root>.. is pending until the next
       reboot``
   * -
     - ``ALERT``
     - ``the config activation record does not belong to this TPM
       boot``
   * -
     - ``ALERT``
     - ``the mounted config does not match the selected root``
   * -
     - ``ALERT``
     - ``the config PCR, activation records and mounted config
       disagree``
   * - ``XdpCovered``
     - ``OK``
     - ``every device an XDP or tcx upatch selects runs it``
   * -
     - ``WARN``
     - ``<n> selected devices run without their XDP or tcx upatch: <upatch>
       on <device> (<why>), ...``
   * -
     - ``WARN``
     - ``device coverage not checked: <error>``
   * - ``BinariesCovered``
     - ``OK``
     - ``every labeled or probed file has its label or its probes``
   * -
     - ``WARN``
     - ``<n> files run without their upatch: <upatch> on <path>
       (<why>), ...``, with ``<why>`` one of ``replaced by a copy of
       the same build``, ``replaced by another build``, ``rewritten in
       place``, ``no policy label``, ``not restored at boot: missing``,
       ``not restored at boot: another build``, ``not restored at
       boot: base not loaded``, with the base's name for ``<path>``, and
       for a held archive, with its path, ``held for its tree`` and ``not
       loaded by its tree's sync``
   * -
     - ``WARN``
     - ``file coverage not checked: <error>``, with ``<error>`` an
       error of the system, ``an archive differs from the loaded
       payload`` or ``a load left no record of the files it probes``
   * - ``TreeApplied``
     - ``OK``
     - ``no upatch tree configured``
   * -
     - ``OK``
     - ``no operation left incomplete``
   * -
     - ``WARN``
     - ``operation <seq> for <upatch> did not complete``, with the
       sequence number and the upatch of ``pending.json``
   * -
     - ``WARN``
     - ``an operation did not complete, pending.json unreadable``
   * -
     - ``WARN``
     - ``incomplete operations not checked: <error>``

Keyrings
--------

``bpf_keyring`` and ``dm_verity_keyring`` have the same shape. A link
is one entry of the keyring: the key of a certificate, or anything else
the keyring holds, another keyring included (see
:doc:`/concepts/background/keyrings`). A link is frozen when ``init``
recorded its serial: every key of ``.bpf`` and the config key of
``.dm-verity``.

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``present``
     - boolean
     - ``true`` when ``init`` recorded the keyring and it exists.
   * - ``serial``
     - integer or ``null``
     - Serial of the live keyring. ``null`` when it is absent.
   * - ``frozen_serial``
     - integer or ``null``
     - Serial ``init`` froze in the identity pin. ``null`` before
       ``init``.
   * - ``serial_matches``
     - boolean or ``null``
     - ``serial`` equals ``frozen_serial``. ``null`` unless both are
       known.
   * - ``certs``
     - array of object
     - The certificates the keyring should hold: the trusted set for
       ``.bpf``, the config certificates the runtime image names for
       ``.dm-verity``. Each is described below.
   * - ``other_links``
     - array of object
     - Every link that holds none of ``certs``, each with ``serial``,
       ``type`` (``asymmetric``, ``keyring`` and so on), ``description``
       and ``frozen``. ``type`` and ``description`` are ``null`` for a
       link shirudo cannot describe. Empty on a healthy target.

Each entry of ``certs``:

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``fingerprint``
     - string
     - SHA-256 of the certificate's public key, the SPKI.
   * - ``cert_sha256``
     - string
     - SHA-256 of its DER file.
   * - ``primary``
     - boolean
     - In ``bpf_keyring`` only: the runtime image's certificate.
   * - ``scope``
     - object or ``null``
     - In ``bpf_keyring`` only: what the member may sign
       (:ref:`signer-scope`). ``null`` for a member without a ``.scope``
       file, which may sign everything the primary may, the primary
       included. Otherwise ``upatch`` and ``upatch_denied``, arrays of the
       patterns that allow and deny names in the file's order, the
       booleans ``vouch`` and ``tree``, and ``policy``, the policy slot
       or ``null`` when the file names none.
   * - ``config``
     - boolean
     - In ``dm_verity_keyring`` only: always ``true``.
   * - ``subject``
     - string or ``null``
     - The certificate's subject on one line, for example
       ``CN=shirudo``.
   * - ``algorithm``
     - string or ``null``
     - The public key algorithm, for example ``ML-DSA-87``.
   * - ``not_before``
     - string or ``null``
     - The start of the certificate's validity period, in UTC to the
       second, ``YYYY-MM-DDThh:mm:ssZ``; the text report shows its
       date. Nothing compares it with the clock, and the end of the
       period is not reported.
   * - ``key_serial``
     - integer or ``null``
     - Serial of the key in the keyring that holds the certificate.
       ``null`` when the keyring holds none: for ``.bpf`` a certificate
       added by a config update, enrolled at the next boot.
   * - ``key_description``
     - string or ``null``
     - The kernel's description of that key, ``<subject>: <key id>``.
   * - ``frozen``
     - boolean or ``null``
     - ``init`` froze that key. ``null`` without a key.

``subject``, ``algorithm`` and the dates are ``null`` when the
certificate cannot be parsed.

upatches_loaded
---------------

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``name``
     - string
     - The upatch name.
   * - ``location``
     - string or ``null``
     - The attach point, for example ``fentry/do_nanosleep``; ``java``
       for a Java agent, ``config/<base>/<map>/<key>`` for a config
       upatch, the slot it fills, ``null`` when it cannot be read.
   * - ``n_maps``
     - integer
     - Maps pinned for the upatch.
   * - ``missed_runs``
     - integer or ``null``
     - Runs of the upatch's programs the kernel skipped since the load,
       a lower bound. ``null`` for a upatch of no attach kind that
       counts them, or when they cannot be read.
   * - ``loaded_at``
     - string or ``null``
     - Change time of the upatch's pin directory, or of a Java agent's
       jar, ISO 8601 UTC. ``null`` when it cannot be read.
   * - ``age_sec``
     - integer or ``null``
     - Seconds since ``loaded_at``.
   * - ``payload_sha256``
     - string or ``null``
     - The loaded payload's digest, as in the eventlog.

assets
------

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``root``
     - string
     - ``/var/lib/shirudo``
   * - ``cert``
     - boolean
     - ``/run/shirudo/runtime/keys/cert.der``, the primary of the trusted
       set, exists, with or without an active config image.
   * - ``signing_key``
     - boolean
     - Same test as ``is_operator``.
   * - ``eventlog``
     - boolean
     - ``/var/lib/shirudo/eventlog`` exists.
   * - ``eventlog_bytes``
     - integer
     - Its size, all boots.
   * - ``upatches``
     - integer or ``null``
     - ``.upatch`` files in ``/var/lib/shirudo/upatches``. ``null``
       when the directory is absent.
   * - ``bpffs_mounted``
     - boolean
     - ``/run/shirudo/bpffs`` is the root of a bpffs mount, not
       hidden under another mount.

tamper_attempts
---------------

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``total``
     - integer
     - Sum of all counters.
   * - ``counters``
     - object
     - Every counter by name, zero or not, so the keys are the same in
       every report. :doc:`/security/tamper-counters` lists them.

The counters live in a pinned BPF map under ``/run/shirudo/bpffs`` and
start at zero at every boot.

integrity_attempts
------------------

The same two fields as `tamper_attempts`_, ``total`` and ``counters``,
for the integrity counters, which :doc:`/security/integrity-counters`
lists. They live in their own pinned map and start at zero at every
boot.

config
------

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Field
     - Type
     - Value
   * - ``root_hash``
     - string
     - Root hash of the selected config image, 64 hex digits.
   * - ``next_boot_root_hash``
     - string or ``null``
     - The root a staged config selects at the next boot. ``null``
       without one.
   * - ``activation_pending``
     - boolean
     - ``true`` while an activation waits for the next reboot.
   * - ``error``
     - string or ``null``
     - Why the selected config cannot be verified, as an ``strerror``
       text. ``null`` when it is active or pending.

tpm
---

.. list-table::
   :header-rows: 1
   :widths: 26 18 56

   * - Field
     - Type
     - Value
   * - ``reachable``
     - boolean
     - A TPM answered.
   * - ``tcti``
     - string
     - The TCTI the TPM is reached through, ``device:/dev/tpmrm0`` by
       default.
   * - ``nv_index``
     - string
     - ``0x01818E00``
   * - ``chain``
     - string or ``null``
     - The live register value. ``null`` when no register is bound.
   * - ``chain_error``
     - string or ``null``
     - Why ``chain`` is ``null``: ``no TPM answered``, ``register not
       bound this boot`` or ``TPM error: <error>``. ``null`` with a
       value.
   * - ``nv_name``
     - string or ``null``
     - The register's TPM name. ``null`` when no register is bound.
   * - ``register_bound``
     - boolean
     - The NV index is defined and written.
   * - ``register_anchored``
     - boolean
     - The register's name equals the name this boot's ``init``
       record gives, for the TPM's current reset count, and the
       recorded PCR values and writer key give that name.
   * - ``init_records``
     - integer
     - ``init`` records this boot.
   * - ``register_rebound``
     - boolean
     - Two ``init`` records this boot name the same TPM reset count.
   * - ``pcr``
     - integer
     - ``9``
   * - ``phase_pcr``
     - integer
     - ``11``
   * - ``pcr_before``
     - string or ``null``
     - PCR 9 before the binding, from the ``init`` record. ``null``
       without one.
   * - ``phase_before``
     - string or ``null``
     - PCR 11 at the binding, from the ``init`` record. ``null``
       without one.
   * - ``bound_in``
     - string or ``null``
     - ``initrd`` or ``root``, from the ``init`` record. ``null``
       without one.
   * - ``chain_matches_eventlog``
     - boolean or ``null``
     - The register is anchored, not rebound, and equals this boot's
       eventlog replay. ``null`` when no register is bound.
   * - ``eventlog``
     - object
     - ``path`` (``/var/lib/shirudo/eventlog``), ``present`` (boolean),
       ``entries`` (lines in the eventlog, all boots), ``bytes``, and
       ``events`` with ``--include-eventlog``.

:doc:`/reference/eventlog` defines the records and the replay.

upatch_tree
-----------

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Field
     - Type
     - Value
   * - ``configured``
     - boolean
     - A tree configuration exists, in the config image on an image
       target.
   * - ``pending``
     - boolean
     - ``/var/lib/shirudo/bpm/upatch-tree/pending.json`` exists.
   * - ``tree_id``, ``generation``, ``last_seq``, ``projection_root``,
       ``manifest_digest``
     - string, integer, integer, string, string
     - The tree state, present when it can be read.
   * - ``state``
     - ``null``
     - Present instead of the five fields above when there is no tree
       state.
   * - ``eventlog_projection_root``
     - string or ``null``
     - Replay of the tree's projection log. ``null`` when it cannot be
       replayed.
   * - ``eventlog_matches_state``
     - boolean or ``null``
     - The replay equals ``projection_root``; ``false`` when the tree
       state cannot be read, as the keepalive's ``tree_log_mismatch``
       has it, and ``null`` when the log cannot be replayed.
   * - ``leaving``
     - object or ``null``
     - The leave ``/var/lib/shirudo/bpm/tree-leaving.json`` records.
       ``tree_id`` is the tree the node is leaving, ``last_seq`` the
       cursor it left it at, and ``to`` the tree it leaves it for.
       ``null`` without that file, and an empty object when the file
       cannot be read.

:doc:`upatch-tree` defines the tree state.

enrollment
----------

The target's own record of what an enrollment service answered
(``/var/lib/shirudo/enrolled``). It is not evidence that the target is
enrolled: the backend's ``shirudo.nodes`` and the enrollment service's
records are.

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Field
     - Type
     - Value
   * - ``state``
     - string
     - ``not_configured`` when ``enroll.url`` is unset or the
       ``enroll.*`` settings are invalid; ``enrolled`` when the record
       names the configured service, the configured tenant token and
       the attestation key of this TPM, where a token file that cannot
       be opened or read, as by a user other than root, leaves the
       record as it reads and counts as named; ``unconfirmed`` when it
       names the first two and the TPM does not answer for its
       attestation key; ``not_enrolled`` otherwise, as for a token file
       that holds another token or no valid one.
   * - ``node_id``
     - string
     - With ``enrolled`` only. The name the service gave the node, with
       U+FFFD for each byte that is no UTF-8.
   * - ``ak_name``
     - string
     - With ``enrolled`` only. The attestation key the service
       enrolled, 68 hex digits.
   * - ``service``
     - string
     - With ``enrolled`` only. The ``enroll.url`` of the service.

Optional blocks
---------------

``--show-full`` turns on both blocks below.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Option
     - Adds
   * - ``--include-system``
     - ``system``: ``os`` (``PRETTY_NAME`` from
       ``/etc/os-release``), ``kernel_release``, ``kernel_version``,
       ``kernel_build_id`` (from ``/sys/kernel/notes``),
       ``architecture``, ``machine_id``, ``boot_id``,
       ``nproc``, ``mem_total_kb``, ``mem_avail_kb``, ``disk_total_kb``
       and ``disk_used_kb`` (of ``/``), ``uptime_seconds``. A number
       that cannot be read is ``-1`` and a text that cannot be read is
       empty. The text the kernel and these files give is written with
       U+FFFD for each byte that is no UTF-8. The host name is ``host``
       at the top level.
   * - ``--include-eventlog``
     - ``tpm.eventlog.events``: one object per line of
       ``/var/lib/shirudo/eventlog``, all boots, with ``ts``, ``type``
       and ``digest``, plus ``set_digest`` for ``init`` and ``upatch``
       (``name``, ``payload_sha256``) for upatch events. A line that
       does not parse, one that holds a NUL byte among them, gives
       ``{"type": "unparseable"}``, and the lines after it follow. A
       last line without its newline, an append that did not finish,
       gives none, so that ``events`` holds ``entries`` objects.

``status`` sizes its output buffer from the options, the eventlog size
and the number of loaded upatches, at most 8 MiB. A document that does
not fit is not printed: ``status`` writes ``status: json encode failed:
<reason>`` to standard error, leaves standard output empty and exits 1.
With ``--otel`` the keepalive is sent all the same: it does not carry
this document.

Fields to alert on
------------------

.. list-table::
   :header-rows: 1
   :widths: 34 22 44

   * - Field
     - Alert when
     - Next step
   * - ``status``
     - ``tampered``
     - Handle as an incident: :doc:`/operate/troubleshoot/incident-tampered`.
   * - ``status``
     - any value but ``ok``
     - :doc:`/operate/run/read-status`
   * - ``conditions[].status``
     - ``ALERT``
     - The ``detail`` names the cause.
   * - ``tamper_attempts.total``
     - rises
     - The counter that moved names the refused action,
       :doc:`/security/tamper-counters`.
   * - ``tamper_attempts``
     - ``null`` on a target
     - ``init`` has not pinned the counters this boot.
   * - ``integrity_attempts.total``
     - rises
     - The counter that moved names the refused change of the running
       kernel, :doc:`/security/integrity-counters`.
   * - ``integrity_attempts``
     - ``null`` on a target
     - ``init`` has not pinned the counters this boot.
   * - ``lsm_attached``
     - ``false``
     - Enforcement is off.
   * - ``bpf_keyring.serial_matches``, ``dm_verity_keyring.serial_matches``
     - ``false``
     - The keyring was replaced.
   * - ``other_links[].frozen`` in either keyring
     - ``false``
     - A link ``init`` did not freeze is trusted for signatures.
   * - ``tpm.chain_matches_eventlog``
     - ``false``
     - The register and the eventlog disagree.
   * - ``tpm.register_rebound``
     - ``true``
     - The register was bound twice in one TPM reset period.
   * - ``deferred``
     - not empty for longer than a sync takes to come
     - A upatch that only observes is not loaded, because no ``bpm tree
       sync`` ran since the boot.
   * - ``tpm.bound_in``
     - ``root``
     - The register was bound after the initrd.
   * - ``config.error``
     - not ``null``
     - The selected config cannot be verified.
   * - ``config.activation_pending``
     - ``true``
     - Every command but ``status`` is refused until a reboot.
   * - ``upatch_tree.eventlog_matches_state``
     - ``false``
     - The tree state and its projection log disagree.
   * - ``version_id``
     - differs from the expected build
     - A different shirudo build runs on the target.

A collector that stops receiving the keepalive from a target has lost
the target or its export, see :doc:`keepalive`.

Example
-------

``shirudo status --json`` on a test target with one upatch loaded,
indented here:

.. code-block:: json

   {
     "schema": 1,
     "version_id": "d8c208588c501c50aae0345fe64085d5b1fb4b6b7c6fa5ddb3141e76fe446222",
     "host": "interactive-FT11wI",
     "image_id": "test-vm",
     "image_version": "6da6469689d6",
     "initialized": "2026-12-15T09:47:32Z",
     "is_target": true,
     "is_operator": false,
     "status": "ok",
     "reason": null,
     "conditions": [
       {
         "type": "LsmAttached",
         "status": "OK",
         "detail": "lsm/bpf link present and pinned"
       },
       {
         "type": "KeyringSealed",
         "status": "OK",
         "detail": "bpf serial 12845764, dm-verity serial 235928168, pins match"
       },
       {
         "type": "ChainIntact",
         "status": "OK",
         "detail": "live register equals the eventlog replay"
       },
       {
         "type": "UpatchesMeasured",
         "status": "OK",
         "detail": "every pinned or archived upatch is in this boot's records"
       },
       {
         "type": "TpmMeasured",
         "status": "OK",
         "detail": "NV index 0x01818E00 readable"
       },
       {
         "type": "ConfigActive",
         "status": "OK",
         "detail": "config 228ca44968a5.. is active"
       },
       {
         "type": "XdpCovered",
         "status": "OK",
         "detail": "every device an XDP or tcx upatch selects runs it"
       },
       {
         "type": "BinariesCovered",
         "status": "OK",
         "detail": "every labeled or probed file has its label or its probes"
       },
       {
         "type": "TreeApplied",
         "status": "OK",
         "detail": "no operation left incomplete"
       }
     ],
     "lsm_attached": true,
     "certs_revoked": 0,
     "certs_unvouched": 0,
     "certs_enrolled": 2,
     "bpf_keyring": {
       "present": true,
       "serial": 12845764,
       "frozen_serial": 12845764,
       "serial_matches": true,
       "certs": [
         {
           "fingerprint": "ad0327e6fc56317cae63a7848245a4ec4d03e12eed03cd3a0b45e7d26cee72ec",
           "cert_sha256": "42e70ca522ae5f691a5de5c4a8305612b737c365affda9ac807ae4f2bfde98cd",
           "primary": false,
           "scope": null,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-15T09:46:35Z",
           "key_serial": 1009332908,
           "key_description": "shirudo: fb692c26dfccc6312bd8aef2dd371001602010a3",
           "frozen": true
         },
         {
           "fingerprint": "63f6371ac642849d152bc15603b1a1e3d1b959bc202b0c0976ad57e1b91253d2",
           "cert_sha256": "bd35d805bafae107b65499c3a1abb6cd9c22c828357b31098fde871ecff74fc3",
           "primary": true,
           "scope": null,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-15T09:46:35Z",
           "key_serial": 19494626,
           "key_description": "shirudo: ebb93b670b3d581cdb9d7f0cd1045e13fba888ab",
           "frozen": true
         }
       ],
       "other_links": []
     },
     "dm_verity_keyring": {
       "present": true,
       "serial": 235928168,
       "frozen_serial": 235928168,
       "serial_matches": true,
       "certs": [
         {
           "fingerprint": "85ca3c6ee039166986043193e1c44d0625aa7e0269a53f3ec8a54b82e84932c7",
           "cert_sha256": "a533be424639dc797f1fa8068790c26da89c1d3f7fe48c8fa1e1bd88e77d52ac",
           "config": true,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-15T09:46:47Z",
           "key_serial": 165617448,
           "key_description": "shirudo: f58ab1a563d52e03ee590c5da6ef38b1d5eb4439",
           "frozen": true
         },
         {
           "fingerprint": "340b823c506792c1da875edbd1cb41eaa287b5badc115bd2431e0f27cd247594",
           "cert_sha256": "e32d1d7442ac89bac85390b239169d1d6f70907f7400bab54d1ae7f0cca474ba",
           "config": true,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-15T09:46:47Z",
           "key_serial": 1044494520,
           "key_description": "shirudo: 31a4fc06024b256507616a18eb8baf62f2fb492c",
           "frozen": true
         }
       ],
       "other_links": []
     },
     "upatches_loaded": [
       {
         "name": "shirudo-test-basic",
         "location": "fentry/do_nanosleep",
         "n_maps": 0,
         "missed_runs": 0,
         "loaded_at": "2026-12-15T09:47:59Z",
         "age_sec": 3,
         "payload_sha256": "82a34bab05a16d6068d867b679317f0373b7c529fc75b4be4ebd92d747b990a4"
       }
     ],
     "deferred": [],
     "assets": {
       "root": "/var/lib/shirudo",
       "cert": true,
       "signing_key": false,
       "eventlog": true,
       "eventlog_bytes": 2324,
       "upatches": 1,
       "bpffs_mounted": true
     },
     "tamper_attempts": {
       "total": 24,
       "counters": {
         "LoadNotLoader": 15,
         "LoadUnsigned": 0,
         "LoadUnverified": 0,
         "LoadKeyringKind": 0,
         "LoadKeyring": 0,
         "MapCreate": 1,
         "MapWrite": 0,
         "MapFdWrite": 0,
         "ProgRun": 0,
         "ProgAttach": 0,
         "ObjPin": 0,
         "BpfCommand": 8,
         "ExeIdentity": 0,
         "KeyringWrite": 0,
         "PinUnlink": 0,
         "PinRename": 0,
         "PinXattr": 0,
         "BpffsUmount": 0,
         "BpffsUmountAbove": 0,
         "BpffsMount": 0,
         "SealWrite": 0,
         "SealUnlink": 0,
         "SealRename": 0,
         "SealSetattr": 0,
         "SealXattr": 0,
         "SealLabel": 0,
         "SealPtrace": 0,
         "SealPerf": 0,
         "ExecTraced": 0,
         "SealEntry": 0,
         "PerfAttach": 0,
         "PinEntry": 0,
         "SealCopyUp": 0,
         "Kexec": 0,
         "TpmExtend": 0,
         "ObjGet": 0,
         "SealSignal": 0,
         "SealCoreDump": 0,
         "SealUprobe": 0,
         "ExecShared": 0,
         "XattrHandle": 0,
         "SealRlimit": 0,
         "TpmWrite": 0,
         "LoadLabelKfunc": 0
       }
     },
     "integrity_attempts": {
       "total": 0,
       "counters": {
         "ModuleSignature": 0,
         "DevMem": 0,
         "EfiTest": 0,
         "KexecSignature": 0,
         "PciAccess": 0,
         "IoPort": 0,
         "Msr": 0,
         "AcpiTables": 0,
         "DeviceTree": 0,
         "PcmciaCis": 0,
         "Tiocsserial": 0,
         "ModuleParameters": 0,
         "Mmiotrace": 0,
         "Debugfs": 0,
         "XmonWrite": 0,
         "BpfWriteUser": 0,
         "DbgWriteKernel": 0,
         "RtasErrorInjection": 0,
         "XenUserActions": 0,
         "Kcore": 0,
         "HibernateLocation": 0,
         "Other": 0
       }
     },
     "config": {
       "root_hash": "228ca44968a59533115a1d5be2127aecc6eabb04b18def3949c110dac15f7afe",
       "next_boot_root_hash": null,
       "activation_pending": false,
       "error": null
     },
     "tpm": {
       "reachable": true,
       "tcti": "device:/dev/tpmrm0",
       "nv_index": "0x01818E00",
       "chain": "9283dea73dadc3ba081acaec88f26dd457785133c7a87b5fd24b4868b6e2232d",
       "chain_error": null,
       "nv_name": "000b4a1e541dd3caaba0a3c05de529d63b8b99b8d199d9c5cc0899d15770f3f9b7a9",
       "register_bound": true,
       "register_anchored": true,
       "init_records": 1,
       "register_rebound": false,
       "pcr": 9,
       "phase_pcr": 11,
       "pcr_before": "0000000000000000000000000000000000000000000000000000000000000000",
       "phase_before": "0000000000000000000000000000000000000000000000000000000000000000",
       "bound_in": "initrd",
       "chain_matches_eventlog": true,
       "eventlog": {
         "path": "/var/lib/shirudo/eventlog",
         "present": true,
         "entries": 2,
         "bytes": 2324
       }
     },
     "upatch_tree": {
       "configured": true,
       "pending": false,
       "state": null,
       "eventlog_projection_root": null,
       "eventlog_matches_state": null,
       "leaving": null
     },
     "enrollment": {
       "state": "not_configured"
     }
   }

After refused tamper attempts as root (reading and removing a pin,
unmounting the private bpffs, appending to the eventlog), the counters
of the same target read:

.. code-block:: json

   {
     "total": 44,
     "counters": {
       "LoadNotLoader": 27, "LoadUnsigned": 0, "LoadUnverified": 0, "LoadKeyringKind": 0,
       "LoadKeyring": 0, "MapCreate": 1, "MapWrite": 0, "MapFdWrite": 0,
       "ProgRun": 0, "ProgAttach": 0, "ObjPin": 0, "BpfCommand": 12,
       "ExeIdentity": 0, "KeyringWrite": 0, "PinUnlink": 1, "PinRename": 0,
       "PinXattr": 0, "BpffsUmount": 1, "BpffsUmountAbove": 0, "BpffsMount": 0,
       "SealWrite": 1, "SealUnlink": 0, "SealRename": 0, "SealSetattr": 0,
       "SealXattr": 0, "SealLabel": 0, "SealPtrace": 0, "SealPerf": 0,
       "ExecTraced": 0, "SealEntry": 0, "PerfAttach": 0, "PinEntry": 0,
       "SealCopyUp": 0, "Kexec": 0, "TpmExtend": 0, "ObjGet": 1,
       "SealSignal": 0, "SealCoreDump": 0, "SealUprobe": 0, "ExecShared": 0,
       "XattrHandle": 0, "SealRlimit": 0, "TpmWrite": 0,
       "LoadLabelKfunc": 0
     }
   }

Related
-------

- :doc:`/reference/cli/status`
- :doc:`/operate/run/read-status`
- :doc:`/security/tamper-counters`
- :doc:`/reference/eventlog`
- :doc:`otlp`
- :doc:`keepalive`
- :doc:`/reference/json-output`
