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
   * - ``is_target``
     - boolean
     - ``true`` when ``cert_present`` is ``true``, the LSM link is
       pinned or the ``.bpf`` keyring ``init`` recorded exists.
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
   * - ``keyring_mode``
     - string
     - ``bpf`` when the ``.bpf`` keyring is present, else ``none``.
   * - ``keyring_present``
     - boolean
     - ``true`` when ``init`` recorded a keyring serial and the
       ``.bpf`` keyring exists.
   * - ``keyring_serial``
     - integer or ``null``
     - Serial of the live ``.bpf`` keyring. ``null`` when it is absent.
   * - ``keyring_serial_pinned``
     - integer or ``null``
     - Serial ``init`` froze in the identity pin. ``null`` before
       ``init``.
   * - ``keyring_serial_matches``
     - boolean or ``null``
     - ``keyring_serial`` equals ``keyring_serial_pinned``. ``null``
       unless both are known.
   * - ``cert_present``
     - boolean
     - ``true`` when ``/run/shirudo/runtime/keys/cert.der``, the
       primary of ``certs``, exists, with or without an active config
       image.
   * - ``certs``
     - array of object
     - The trusted certificate set every load and unload is checked
       against, read from the active config image's ``keys/``, else from
       ``/run/shirudo/runtime/keys``. Each entry has ``sha256`` (of the
       DER), ``fingerprint`` (SHA-256 of the public key), ``primary``
       (boolean) and ``scope``, as in ``bpf_keyring``. Empty when the set
       cannot be loaded.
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
   * - ``signing_key_present``
     - boolean
     - Same value as ``is_operator``.
   * - ``upatches_loaded``
     - array of object
     - One object per upatch pinned under
       ``/run/shirudo/bpffs/upatches``, then one per loaded Java agent,
       see `upatches_loaded`_.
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
       place``, ``no policy label``, ``not restored at boot: missing``
       and ``not restored at boot: another build``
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
   * - ``serial_pinned``
     - integer or ``null``
     - Serial ``init`` froze in the identity pin. ``null`` before
       ``init``.
   * - ``serial_matches``
     - boolean or ``null``
     - ``serial`` equals ``serial_pinned``. ``null`` unless both are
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
   * - ``sha256``
     - string
     - SHA-256 of the certificate's DER file.
   * - ``fingerprint``
     - string
     - SHA-256 of its public key.
   * - ``primary``
     - boolean
     - In ``bpf_keyring`` only: the runtime image's certificate.
   * - ``scope``
     - object or ``null``
     - In ``bpf_keyring`` only: what the member may sign
       (:ref:`signer-scope`). ``null`` for a member without a ``.scope``
       file, which may sign everything the primary may, the primary
       included. Otherwise ``upatch`` and ``upatch_denied``, arrays of the
       patterns that allow and deny names in the file's order, and the
       booleans ``vouch`` and ``tree``.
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
     - The date the certificate was issued, the start of its validity
       period, ``YYYY-MM-DD`` in UTC. Nothing compares it with the
       clock, and the end of the period is not reported.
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
     - string
     - The attach point, for example ``fentry/do_nanosleep``; ``java``
       for a Java agent, ``?`` when it cannot be read.
   * - ``status``
     - string
     - ``success``
   * - ``n_maps``
     - integer
     - Maps pinned for the upatch.
   * - ``missed_runs``
     - integer or ``null``
     - Runs of the upatch's programs the kernel skipped since the load,
       a lower bound. ``null`` for an upatch of no attach kind that
       counts them, or when they cannot be read.
   * - ``loaded_at``
     - string
     - Change time of the upatch's pin directory, or of a Java agent's
       jar, ISO 8601 UTC.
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
     - Same test as ``cert_present``.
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
   * - ``nv_index``
     - string
     - ``0x01818E00``
   * - ``chain``
     - string or ``null``
     - The live register value. ``null`` when no register is bound.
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
     - ``present`` (boolean), ``entries`` (lines in
       ``/var/lib/shirudo/eventlog``, all boots), ``bytes``, and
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
     - ``system``: ``hostname``, ``os`` (``PRETTY_NAME`` from
       ``/etc/os-release``), ``kernel_release``, ``kernel_version``,
       ``kernel_build_id`` (from ``/sys/kernel/notes``),
       ``kernel_config`` (every ``CONFIG_*`` in
       ``/boot/config-<release>``, ``n`` for one not set, empty without
       the file), ``architecture``, ``machine_id``, ``boot_id``,
       ``nproc``, ``mem_total_kb``, ``mem_avail_kb``, ``disk_total_kb``
       and ``disk_used_kb`` (of ``/``), ``uptime_seconds``. A number
       that cannot be read is ``-1`` and a text that cannot be read is
       empty. A NUL byte where a value is read counts as a read error:
       ``kernel_config`` then ends with the line before it. A line of
       the kernel config longer than 8191 bytes is left out. The text
       the kernel and these files give is written with U+FFFD for each
       byte that is no UTF-8.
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
<reason>`` to standard error, nothing to standard output, and exits 1.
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
   * - ``keyring_serial_matches``
     - ``false``
     - The ``.bpf`` keyring was replaced.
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
     "version_id": "f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3",
     "host": "docs",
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
         "detail": "bpf serial 225748000, dm-verity serial 1067510859, pins match"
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
         "detail": "config 0bf6491fdc7b.. is active"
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
         "detail": "no upatch tree configured"
       }
     ],
     "lsm_attached": true,
     "keyring_mode": "bpf",
     "keyring_present": true,
     "keyring_serial": 225748000,
     "keyring_serial_pinned": 225748000,
     "keyring_serial_matches": true,
     "cert_present": true,
     "certs": [
       {
         "sha256": "271110ae6c27a6c072bf4b4bb057b7423ef31910630ba7273cacec6979dbfbd1",
         "fingerprint": "b05c204841940197307fef256b1171ef2bd88f1a86edabf70e6e5979e2aa6be8",
         "primary": false,
         "scope": null
       },
       {
         "sha256": "ff9831085d363d840e9273e329932894e5dc941214cc899334ab104a445a46cf",
         "fingerprint": "af822c422b1f76f693acb053239b5e857065273f56ba2b0fc5bfa15bbee4e158",
         "primary": true,
         "scope": null
       }
     ],
     "certs_revoked": 0,
     "certs_unvouched": 0,
     "certs_enrolled": 2,
     "bpf_keyring": {
       "present": true,
       "serial": 225748000,
       "serial_pinned": 225748000,
       "serial_matches": true,
       "certs": [
         {
           "sha256": "271110ae6c27a6c072bf4b4bb057b7423ef31910630ba7273cacec6979dbfbd1",
           "fingerprint": "b05c204841940197307fef256b1171ef2bd88f1a86edabf70e6e5979e2aa6be8",
           "primary": false,
           "scope": null,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-11",
           "key_serial": 710010506,
           "key_description": "shirudo: ac503d1d4549af97f120b364345f9b44beece361",
           "frozen": true
         },
         {
           "sha256": "ff9831085d363d840e9273e329932894e5dc941214cc899334ab104a445a46cf",
           "fingerprint": "af822c422b1f76f693acb053239b5e857065273f56ba2b0fc5bfa15bbee4e158",
           "primary": true,
           "scope": null,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-11",
           "key_serial": 674288312,
           "key_description": "shirudo: 7c9c3997362817b28db8da4de13994332a76e04d",
           "frozen": true
         }
       ],
       "other_links": []
     },
     "dm_verity_keyring": {
       "present": true,
       "serial": 1067510859,
       "serial_pinned": 1067510859,
       "serial_matches": true,
       "certs": [
         {
           "sha256": "40f8a8c67dfcbdbe90772116f323e13377e10d0fde10588a9a329950bed5bdbe",
           "fingerprint": "abd6a17e30cfc66ab6378a833634dc8aefef45740b40f2b95c3dd27bd0058a6f",
           "config": true,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-11",
           "key_serial": 556735921,
           "key_description": "shirudo: f4a90d592af1fbfd6c09b28f9b18c7f6e7853551",
           "frozen": true
         },
         {
           "sha256": "a85e154348d98e807345d0e1f492faedffff8011a7ee00ecdc6a2d1efd6c9898",
           "fingerprint": "3614ae1c56ee4a2649fcd3269404a9513d6cb0fc4af4dfcf7fd509569aa1c317",
           "config": true,
           "subject": "CN=shirudo",
           "algorithm": "ML-DSA-87",
           "not_before": "2026-12-11",
           "key_serial": 925186133,
           "key_description": "shirudo: ad412363f8802bfc6a37e4cbbd1c0202fd4401f8",
           "frozen": true
         }
       ],
       "other_links": []
     },
     "signing_key_present": false,
     "upatches_loaded": [
       {
         "name": "shirudo-test-basic",
         "location": "fentry/do_nanosleep",
         "status": "success",
         "n_maps": 0,
         "missed_runs": 0,
         "loaded_at": "2026-12-11T16:41:48Z",
         "age_sec": 5,
         "payload_sha256": "e58d3918ca67b7b6dcc02baaf44a12f3eb0c5c26ca9a67e1ad1fd3324da51c12"
       }
     ],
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
         "TpmWrite": 0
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
       "root_hash": "0bf6491fdc7bf8035c6a2ab68f205e966fd6e930003968d76b68c7cd357ad1cc",
       "activation_pending": false,
       "error": null
     },
     "tpm": {
       "reachable": true,
       "nv_index": "0x01818E00",
       "chain": "6f6a0b5cdcfe12ad13bb711286984c347952dee69a0c83a1979f60012dcd67b0",
       "nv_name": "000b724675a5fab9d764014241d56a29cbc2741c8904232bad1b6ee6917a8f11c5d6",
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
         "present": true,
         "entries": 2,
         "bytes": 2324
       }
     },
     "upatch_tree": {
       "configured": false,
       "pending": false,
       "state": null,
       "eventlog_projection_root": null,
       "eventlog_matches_state": null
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
       "XattrHandle": 0, "SealRlimit": 0, "TpmWrite": 0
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
