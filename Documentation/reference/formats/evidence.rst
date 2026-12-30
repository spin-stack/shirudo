..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Evidence and challenge
======================

The two JSON documents of remote attestation: the evidence a target
writes with ``shirudo attest`` and the operator checks with ``shirudo
attest verify``, and the credential challenge the operator makes with
``shirudo attest challenge`` for the target to activate.
:doc:`/reference/cli/attest`, :doc:`/reference/cli/attest-verify` and
:doc:`/reference/cli/attest-challenge` describe the commands, and
:doc:`/operate/run/attest` the procedure.

Both are one JSON object on one line, written through shirudo's own
encoder, with ``schema`` first. Binary values are lowercase hex unless
a row says otherwise. Nothing in either document is trusted for being
there: ``attest verify`` checks every value it uses against a TPM
signature, the certificates and artifacts it is given, or a value the
operator pinned.

Evidence
--------

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Key
     - Value
   * - ``schema``
     - ``1``.
   * - ``kind``
     - ``shirudo-attestation``.
   * - ``version_id``
     - The ``SHIRUDO_VERSION_ID`` of the binary that wrote the evidence,
       as ``shirudo version --version-id`` prints it.
   * - ``ts``
     - When the target wrote the evidence, UTC, as
       ``2026-11-07T07:04:10Z``.
   * - ``boot_id``
     - ``/proc/sys/kernel/random/boot_id`` of the target's boot.
   * - ``nonce``
     - The ``--nonce`` value, up to 64 bytes, ``""`` without one.
   * - ``pcr_bank``
     - ``sha256``.
   * - ``pcr_mask``
     - The quoted PCRs as a bitmask, bit 0 for PCR 0. The default
       ``--pcrs`` are 0 to 7, 9 and 11 to 15. The PCR of an active
       config image joins them when it is not an NvPCR.
   * - ``pcrs``
     - An array of ``{"index": <n>, "value": <hex>}``, one for each
       PCR in ``pcr_mask``, in increasing order: the values the quote
       covers.
   * - ``ak``
     - The attestation key: ``public``, its ``TPMT_PUBLIC`` area, and
       ``name``, its TPM name.
   * - ``ek``
     - The endorsement key: ``type``, ``ecc-p384`` or ``rsa``,
       ``public`` and ``name`` as for ``ak``.
   * - ``quote``
     - The quote of the PCRs: ``attest``, the ``TPMS_ATTEST`` the TPM
       signed, and ``signature``, its ``TPMT_SIGNATURE``.
   * - ``register``
     - The measurement register: ``nv_index``, ``0x01818E00``; ``pcr``,
       ``9``, the PCR its name is extended into; ``name``, the index's
       TPM name; ``value``, the 32 bytes it held; and two
       certifications of it, ``attest`` and ``signature`` before the
       quote and ``after_attest`` and ``after_signature`` after it.
   * - ``config_nvpcr``
     - Only when the active config image is measured into an NvPCR:
       its ``name`` and the four certification fields of ``register``.
   * - ``records_index``
     - Only when the target exported a map of a confidential upatch since
       its last TPM reset (:doc:`sealed-records`): ``nv_index``,
       ``0x01818E05``; the ``name`` and the ``value`` in its
       certification; and that certification, ``attest`` and
       ``signature``.
   * - ``eventlog``
     - This boot's records of the eventlog, each the object
       :doc:`/reference/eventlog` describes, as the log holds it. A
       boot without an ``init`` record gives ``[]``.
   * - ``config``
     - Only when a config image is active: ``schema``, ``1``; ``pcr``,
       the PCR it is measured into, or the NV index of its NvPCR;
       ``reset_count`` and
       ``restart_count``, the TPM's counters of the boot; ``initial_pcr``,
       the value before the first event; and ``events``, an array of
       ``{"sequence": <n>, "kind": <n>, "root_hash": <hex>}``, kind
       ``1`` for the image of the boot and ``2`` for a live update, in
       the order they were measured.
   * - ``credential``
     - ``{"value": <hex>}``, the credential ``--challenge`` activated,
       or ``null``.
   * - ``ek_certificate``
     - The endorsement certificate the TPM holds for ``ek``, DER in
       standard base64, or ``null``.
   * - ``logs``
     - ``firmware``
       (``/sys/kernel/security/tpm0/binary_bios_measurements``) and
       ``systemd`` (``/run/log/systemd/tpm2-measure.log``), each in
       standard base64, or ``null`` when the file is missing, empty or
       larger than 2 MiB.

The evidence holds at most 8 MiB, the limit of shirudo's JSON reader.

Signatures and freshness
~~~~~~~~~~~~~~~~~~~~~~~~

The attestation key signs these statements, each over a value that ties
it to the one before:

#. The opening certifications of ``register`` and ``config_nvpcr``
   carry the ``--nonce`` value as their qualifying data.
#. The quote's qualifying data is ``SHA256(SHA256(register.signature)
   || SHA256(config_nvpcr.signature))``, 32 zero bytes in place of the
   second digest without an NvPCR.
#. The closing certifications carry ``SHA256(quote.signature)``. So does
   the certification of ``records_index``, which has no opening one: an
   export can extend that index at any time.
#. ``attest verify`` requires the opening and closing certification of
   ``register`` and of ``config_nvpcr`` to agree on its name, value and
   the TPM's reset and restart counters and firmware version. The
   certification of ``records_index`` must have the name of
   :ref:`records-chain`, and the counters and version of the quote.

A register that changes between the opening and the closing
certification makes ``attest`` fail rather than write evidence that
disagrees with itself.

Challenge
---------

``shirudo attest challenge`` writes this document, and ``shirudo attest
--challenge`` reads it:

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Key
     - Value
   * - ``schema``
     - ``1``.
   * - ``kind``
     - ``shirudo-credential``.
   * - ``ek``
     - The endorsement key the credential is protected for: ``type``,
       ``ecc-p384`` or ``rsa``, and ``name``, its TPM name.
   * - ``ak_name``
     - The TPM name of the attestation key the credential is bound to.
   * - ``credential_blob``
     - The contents of the ``TPM2B_ID_OBJECT`` that
       ``TPM2_ActivateCredential`` takes: the integrity HMAC and the
       32-byte credential encrypted under keys derived from the seed
       and ``ak_name``.
   * - ``secret``
     - The contents of the ``TPM2B_ENCRYPTED_SECRET`` it takes with the
       blob: the seed, encrypted to the RSA key or as the ephemeral
       point of an ECDH exchange with the P-384 key.

The target refuses a challenge whose ``ak_name`` or ``ek.name`` is not
that of its keys before it asks the TPM to activate it.

Example
-------

An evidence document, its long values cut short, with the eventlog
reduced to its ``init`` record:

.. code-block:: none

   {"schema":1,"kind":"shirudo-attestation",
    "version_id":"799fed360e9a167e81baf3a3e521d22231afb983a112422353ac3d9548c07092",
    "ts":"2026-11-07T07:04:10Z","boot_id":"568ab7c1-ca0c-48c3-8a32-b4ee55081a88",
    "nonce":"f6d8f7743a3692c548c41920b217a29e","pcr_bank":"sha256","pcr_mask":64255,
    "pcrs":[{"index":0,"value":"e21b703e..."},...],
    "ak":{"public":"0023000b...","name":"000b1eed..."},
    "ek":{"type":"ecc-p384","public":"0023000c...","name":"000c6550..."},
    "quote":{"attest":"ff544347...","signature":"0018000b..."},
    "register":{"nv_index":"0x01818E00","pcr":9,"name":"000b3d9f...",
                "value":"d4b5e324...","attest":"ff544347...","signature":"0018000b...",
                "after_attest":"ff544347...","after_signature":"0018000b..."},
    "eventlog":[{"schema":1,"ts":"2026-11-07T07:03:39Z","type":"init",...}],
    "credential":null,"ek_certificate":null,
    "logs":{"firmware":"AAAAAAMA...","systemd":null}}

Related
-------

- :doc:`/reference/cli/attest`
- :doc:`/reference/cli/attest-verify`
- :doc:`/reference/cli/attest-challenge`
- :doc:`/reference/eventlog`
- :doc:`sealed-records`
- :doc:`/internals/measurement-register`
