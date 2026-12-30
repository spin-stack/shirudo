..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Keepalive
=========

The keepalive is the status record a target's TPM quotes and sends to
its collector: one OTLP log record that ``shirudo status --otel`` sends
when ``shirudo-keepalive.timer`` runs it. The transport, the endpoint
and the resource it shares with the map documents are in :doc:`otlp`.

.. _keepalive-format:

Log record
----------

One log record in ``resourceLogs[0].scopeLogs[0].logRecords``:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Field
     - Value
   * - ``timeUnixNano``, ``observedTimeUnixNano``
     - Wall clock when shirudo builds the document, nanoseconds since
       the epoch, decimal string.
   * - ``severityNumber``, ``severityText``
     - ``9`` ``INFO`` for ``ok``. ``13`` ``WARN`` for ``degraded``,
       ``init-pending`` and ``reboot-pending``. ``17`` ``ERROR`` for
       every other verdict, ``tampered`` and ``lsm-off`` included.
   * - ``eventName``
     - ``shirudo.keepalive``
   * - ``body``
     - ``{"stringValue": <body>}``: the keepalive body
       (:ref:`keepalive-body-format`) as one string, never a
       ``kvlistValue``. A collector
       may re-encode a structure, and the quote covers these exact
       bytes.
   * - Attribute ``shirudo.quote``
     - The one attribute, a string: the TPM quote of the body, below.

``timeUnixNano`` and the resource attributes are for display only. Only
the quote identifies the node and orders its keepalives.

``shirudo.quote`` has three fields in this order, separated by ``;``
with no blanks, each in standard base64 with padding:

.. code-block:: none

   attest=<TPMS_ATTEST>;sig=<TPMT_SIGNATURE>;ak=<TPMT_PUBLIC>

.. list-table::
   :header-rows: 1
   :widths: 14 86

   * - Field
     - Value
   * - ``attest``
     - The ``TPMS_ATTEST`` the TPM signed, without the ``TPM2B`` size: a
       ``TPM2_Quote`` whose qualifying data is the SHA-256 of the body
       bytes and whose PCR selection is one SHA-256 bank with no PCR set.
       Its clock information, ``resetCount`` and ``clock``, orders the
       keepalives of one node.
   * - ``sig``
     - The marshalled ``TPMT_SIGNATURE`` over ``attest``: ECDSA with
       SHA-384.
   * - ``ak``
     - The marshalled ``TPMT_PUBLIC`` of the attestation key, without
       the ``TPM2B`` size: the fixed-template P-384 ECDSA primary under
       the endorsement hierarchy that :doc:`/reference/cli/attest` uses.
       ``000b`` and the SHA-256 of these bytes is the key's name, which
       identifies the node. The quote's signer is the key's qualified
       name under the endorsement hierarchy.

:doc:`/reference/cli/quote-check` checks a quote against its body without
a TPM. An attestation quote always selects a PCR, so it cannot pass as
a keepalive quote. A quote that checks proves that the body is
unchanged since the key signed it, not that the key lives in a TPM.

When no TPM answers or the quote fails, ``status --otel`` sends no
keepalive. A body that JSON cannot carry unchanged, one with a NUL byte
or malformed UTF-8, is not sent either; the body ``status`` builds is
never one.

The keepalive uses ``map_export.otel_endpoint``,
``map_export.otel_insecure``,
``map_export.otel_retries`` and ``map_export.otlp_max_bytes``.
``status --otel`` exits ``1`` when the export fails and ``2`` when the
``map_export.*`` settings are invalid.

.. _keepalive-body-format:

Keepalive body
--------------

The body is the record the quote covers, the bytes that ``status
--keepalive`` prints. It is one compact JSON object in UTF-8: no blank
or newline between tokens, no trailing newline, at most 4095 bytes. Its
23 keys are always present and come in the order of the tables below,
which group them as identity, health, upatch tree and loaded set; a key
that does not apply is ``null``, never left out. A node that joined its
tree through a snapshot, or is joining it through one, has ``join_seq``
after ``mask`` as a 24th. A hash is 64 lowercase hex digits. An integer
is a JSON number with no sign, fraction or exponent.

.. code-block:: none

   Identity      schema boot_id version_id config_root kernel_release
                 image_id image_version image_root
   Health        verdict cond flags tamper integrity
   upatch tree   tree_id generation base_seq last_seq base_root
                 projection_root mask [join_seq]
   Loaded set    set_sha256 count not_ok

A collector reads a condition, a tamper counter and an integrity counter
by its place. A new one is added after the last, never put between two.

Identity
~~~~~~~~

Which boot, build, configuration, kernel and image the record speaks
for. Nothing in the body names the host: the attestation key of the
quote identifies the node.

.. list-table::
   :header-rows: 1
   :widths: 18 16 66

   * - Key
     - Type
     - Value
   * - ``schema``
     - string
     - ``shirudo.keepalive/1``.
   * - ``boot_id``
     - string
     - The kernel's ``/proc/sys/kernel/random/boot_id``, a UUID.
   * - ``version_id``
     - hash
     - The binary's ``SHIRUDO_VERSION_ID``, as ``shirudo version
       --version-id`` prints it (:doc:`/reference/versions`).
   * - ``config_root``
     - hash or ``null``
     - The dm-verity root of the selected signed config image. ``null``
       unless that config is active.
   * - ``kernel_release``
     - string
     - The kernel release, as ``uname -r`` prints it.
   * - ``image_id``
     - string or ``null``
     - ``IMAGE_ID`` of ``/etc/os-release``, else of
       ``/usr/lib/os-release``. ``null`` when neither has it.
   * - ``image_version``
     - string or ``null``
     - ``IMAGE_VERSION`` of the same file. ``null`` when it has none.
   * - ``image_root``
     - hash or ``null``
     - ``roothash=`` of the kernel command line, else ``usrhash=``,
       lowercased. ``null`` when neither is there or the one taken is
       not 64 hex digits.

Health
~~~~~~

What the node reports about itself, as ``shirudo status`` evaluates it.
The detail strings of the conditions stay in ``status --json``; the body
carries only the outcomes.

.. list-table::
   :header-rows: 1
   :widths: 18 16 66

   * - Key
     - Type
     - Value
   * - ``verdict``
     - string
     - The verdict of :doc:`/reference/cli/status`: ``tampered``,
       ``lsm-off``, ``init-pending``, ``reboot-pending``, ``degraded``
       or ``ok``.
   * - ``cond``
     - integer
     - The first eight conditions of ``status``, two bits each, 0 to
       65,535.
   * - ``flags``
     - integer
     - Bits that qualify what the body reports.
   * - ``tamper``
     - array of integers or ``null``
     - Every counter of :doc:`/security/tamper-counters`, zeros
       included, in the order of that page. ``null`` with
       ``tamper_unavailable``.
   * - ``integrity``
     - array of integers or ``null``
     - Every counter of :doc:`/security/integrity-counters` the same
       way. ``null`` with ``integrity_unavailable``.

``cond`` holds two bits per condition, condition *i* at bits ``2i`` and
``2i+1``:

.. list-table::
   :header-rows: 1
   :widths: 10 30 60

   * - *i*
     - Condition
     - Bits
   * - 0
     - ``LsmAttached``
     - 0 and 1
   * - 1
     - ``KeyringSealed``
     - 2 and 3
   * - 2
     - ``ChainIntact``
     - 4 and 5
   * - 3
     - ``UpatchesMeasured``
     - 6 and 7
   * - 4
     - ``TpmMeasured``
     - 8 and 9
   * - 5
     - ``ConfigActive``
     - 10 and 11
   * - 6
     - ``XdpCovered``
     - 12 and 13
   * - 7
     - ``BinariesCovered``
     - 14 and 15

Each pair is ``00`` not evaluated, ``01`` ``OK``, ``10`` ``WARN`` or
``11`` ``ALERT``. All eight ``OK`` is ``21845``. ``TreeApplied``, the
ninth condition of ``status``, has no pair: it warns when
``pending.json`` is there, which ``tree_op_pending`` of ``flags`` says.

The bits of ``flags``:

.. list-table::
   :header-rows: 1
   :widths: 8 24 68

   * - Bit
     - Name
     - Set when
   * - 0
     - ``register_rebound``
     - The register was bound more than once for this TPM reset.
   * - 1
     - ``bound_late``
     - This boot's ``init`` record says the register was bound from the
       root file system, not from the initrd.
   * - 2
     - ``tree_log_mismatch``
     - The tree eventlog does not replay to the ``projection_root`` of
       ``state.json``, or the outcomes record lacks a line the window
       needs; ``base_root`` and ``mask`` are then ``null``.
   * - 3
     - ``tamper_unavailable``
     - The tamper counters cannot be read; ``tamper`` is ``null``.
   * - 4
     - ``tree_op_pending``
     - A tree operation was left in flight: ``pending.json`` existed
       before or after the read, after a sync stopped mid-operation.
       ``verdict`` is then not ``ok``.
   * - 5
     - ``snapshot_unsettled``
     - ``state.json`` kept changing while the body was read, which the
       config operation lock leaves to a writer outside it.
   * - 6
     - ``integrity_unavailable``
     - The integrity counters cannot be read; ``integrity`` is ``null``.
   * - 7
     - ``tree_leaving``
     - The node is leaving its tree: the record of the leave existed
       before or after the read. The tree keys and the loaded set are
       then of a node between two trees.

upatch tree
~~~~~~~~~~~

Where the node is in the upatch tree it follows and what it did at each
operation of a window of the last 512. The seven keys that are always
present are ``null`` when the node follows no tree or its tree state
cannot be read. The window
and the outcomes come from the outcomes record of
:doc:`/reference/formats/upatch-tree`, which keeps every operation the
node processed, those of sealed segments included. A node that joined
its tree through a snapshot processed the operations of the snapshot
first, in rising ``seq``, and every operation past ``join_seq`` after
them: its window is the last 512 of them in that order.

.. list-table::
   :header-rows: 1
   :widths: 18 16 66

   * - Key
     - Type
     - Value
   * - ``tree_id``
     - string or ``null``
     - The ``tree_id`` of the upatch tree the node follows
       (:ref:`upatch-tree-format`).
   * - ``generation``
     - integer or ``null``
     - The ``generation`` of the publication the node recorded.
   * - ``base_seq``
     - integer or ``null``
     - The operation the node processed right before the window, 0
       when the window holds every operation the node has to process up
       to the head of the recorded publication. On a node that took its
       tree from its first operation it is the head less 512 past that.
       On a node that joined its tree through a snapshot it is an
       operation of the snapshot while the window starts with
       operations of the snapshot or right after the last of them, and
       a ``seq`` above ``join_seq`` after that.
   * - ``last_seq``
     - integer or ``null``
     - The last operation the node processed, 0 until a join through a
       snapshot is done.
   * - ``base_root``
     - hash or ``null``
     - The node's projection root after the operation at ``base_seq``,
       64 zeros at 0. ``null`` with ``tree_log_mismatch`` and during a
       join through a snapshot.
   * - ``projection_root``
     - hash or ``null``
     - The node's projection root after ``last_seq``, as ``state.json``
       records it.
   * - ``mask``
     - string or ``null``
     - The outcome of every operation of the window. ``""`` for a
       window of no operation, ``null`` with ``tree_log_mismatch`` and
       during a join through a snapshot.
   * - ``join_seq``
     - integer
     - The ``seq`` of the snapshot the node joined its tree through,
       or is joining it through (:doc:`upatch-tree`), 1 or more. The
       one key that is not always present: a node that joined at
       ``seq`` 1, or that follows no tree, has none.

A node works through its snapshot before it has an outcome of the
window to report, and a join that one sync did not finish goes on at
the next. Until the join is done the record has ``join_seq``, a
``last_seq`` of 0, and ``null`` for ``base_root`` and ``mask``, and its
``base_seq`` is where a window past the join would start.
``tree_log_mismatch`` is not set for that, because a join that is not
done has no window and no line of one is missing.
``projection_root`` is then the root after the operations of the
snapshot the node has applied.

``mask`` is standard base64 with padding of two bits per operation of
the window, in the order the node processes them. With a ``base_seq``
of ``join_seq`` or more, or without a ``join_seq``, they are every
``seq`` from ``base_seq + 1`` to the head of the recorded publication.
With a ``base_seq`` below ``join_seq`` they are the operations of the
snapshot above ``base_seq``, in rising ``seq``, of which there may be
none, then every ``seq`` from ``join_seq + 1`` to the head: a reader
needs the snapshot the node joined through to tell which operation a
pair is of. Each pair is ``01``
applied, ``10`` passed over, ``11`` module absent, ``00`` not reached,
which every operation past ``last_seq`` is. The first operation takes
the two highest bits of the first byte, the next the two below them,
and the last byte is padded with ``00``. A full window of 512 operations
is 128 bytes, 172 characters.

Loaded set
~~~~~~~~~~

What is loaded now, as one hash and two counts, the same size for one
upatch or a thousand.

.. list-table::
   :header-rows: 1
   :widths: 18 16 66

   * - Key
     - Type
     - Value
   * - ``set_sha256``
     - hash
     - SHA-256 over a ``<payload_sha256> <name>`` line for every loaded
       upatch, sorted by name: the ``set_digest`` form of the ``init``
       event (:doc:`/reference/eventlog`), without the ``java`` prefix
       that event gives a Java upatch, because a tree operation names no
       payload type. upatches loaded outside the tree are included.
   * - ``count``
     - integer
     - The upatches loaded.
   * - ``not_ok``
     - integer
     - The loaded upatches the tree holds a status file for.

Example
~~~~~~~

The body of a target with verdict ``ok`` that follows no tree:

.. code-block:: json

   {"schema":"shirudo.keepalive/1","boot_id":"fe726ff4-b0dc-456f-bbc8-3b084ca0b823","version_id":"f6bdf3bac00f389e530f79e9c13ecb59df583dd60b6c2e491fb641f7c3e9b7d3","config_root":"0bf6491fdc7bf8035c6a2ab68f205e966fd6e930003968d76b68c7cd357ad1cc","kernel_release":"7.4-shirudo-ci-20261123","image_id":"test-vm","image_version":"20ca4aaf2e1b","image_root":null,"verdict":"ok","cond":21845,"flags":0,"tamper":[15,0,0,0,0,1,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"integrity":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":null,"generation":null,"base_seq":null,"last_seq":null,"base_root":null,"projection_root":null,"mask":null,"set_sha256":"e464f91ada7cce247eba6d4e32b657ac4c4619c456bef78fa3b37ecc475acf4e","count":1,"not_ok":0}

Keepalive document
------------------

The test VM sent this keepalive to a collector on ``127.0.0.1``. It is
printed with ``jq``, and the three base64 values of the quote are cut
after 16 characters. The node has verdict ``ok``, follows no tree and
has no upatch loaded:

.. code-block:: json

   {
     "resourceLogs": [
       {
         "resource": {
           "attributes": [
             {
               "key": "service.name",
               "value": {
                 "stringValue": "shirudo"
               }
             },
             {
               "key": "service.version",
               "value": {
                 "stringValue": "dcc65160f"
               }
             },
             {
               "key": "host.name",
               "value": {
                 "stringValue": "docs-outputs"
               }
             }
           ]
         },
         "scopeLogs": [
           {
             "scope": {
               "name": "shirudo.keepalive",
               "version": "dcc65160f"
             },
             "logRecords": [
               {
                 "timeUnixNano": "1797524191620069488",
                 "observedTimeUnixNano": "1797524191620069488",
                 "severityNumber": 9,
                 "severityText": "INFO",
                 "eventName": "shirudo.keepalive",
                 "body": {
                   "stringValue": "{\"schema\":\"shirudo.keepalive/1\",\"boot_id\":\"8b984a54-ab93-414f-96d8-ec0f9ca48ba0\",\"version_id\":\"b0b5b3f50ea8efca9c0530ea08c589a8d511673a5b469450521a60ec8296fd7f\",\"config_root\":\"e7b3abb7ac491138c986131374201925cf36533de30dea11630098b5a54c962c\",\"kernel_release\":\"7.4-shirudo-ci-20261123\",\"image_id\":\"test-vm\",\"image_version\":\"233efb20569e\",\"image_root\":null,\"verdict\":\"ok\",\"cond\":21845,\"flags\":0,\"tamper\":[39,0,0,0,0,1,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],\"integrity\":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],\"tree_id\":null,\"generation\":null,\"base_seq\":null,\"last_seq\":null,\"base_root\":null,\"projection_root\":null,\"mask\":null,\"set_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"count\":0,\"not_ok\":0}"
                 },
                 "attributes": [
                   {
                     "key": "shirudo.quote",
                     "value": {
                       "stringValue": "attest=/1RDR4AYACIAC3Eg...;sig=ABgADAAwEvD08rtH...;ak=ACMACwAFAHIAAAAQ..."
                     }
                   }
                 ]
               }
             ]
           }
         ]
       }
     ]
   }

A backend reads these fields first, in the order of its checks
(:doc:`/operate/backend/read/status`):

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Field
     - What the backend reads in it
   * - ``shirudo.quote``
     - Checks 1 and 2. The quote must check against the body. The name
       of the ``ak`` key identifies the node, and ``resetCount`` and
       ``clock`` in ``attest`` decide which of its records is the newest.
   * - ``verdict``, ``cond``, ``flags``
     - Check 3. These values pass it: ``verdict`` ``ok``, ``cond``
       ``21845``, which is ``0x5555``, every condition pair OK, and
       ``flags`` 0.
   * - ``tamper``
     - Check 3. The backend compares the total, 56 here, with the total
       of the first record of this boot that read the counters, not
       with zero.
   * - ``version_id``
     - Check 3. It must be in ``shirudo.expected_builds``.
   * - ``tree_id``
     - ``null``: the node follows no tree, and checks 4 to 7 pass with
       ``no tree``.
   * - ``set_sha256``, ``count``
     - The loaded set. ``count`` is 0, and ``set_sha256`` is the SHA-256
       of no input.

``host.name``, ``service.version`` and ``timeUnixNano`` are for display
only.

Related
-------

- :doc:`otlp`
- :doc:`/reference/cli/status`
- :doc:`/reference/cli/quote-check`
- :doc:`/operate/run/telemetry`
- :doc:`/operate/backend/index`
