..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo attest
==============

Produce a TPM-signed evidence document for this target, and activate the
operator's credential challenge when given one.

Runs on: target, as root with the runtime binary. Requires: a TPM and a
measurement register bound this boot by ``init``. Changes measured state:
no.

Usage
-----

.. code-block:: none

   shirudo attest [--nonce <nonce>] [--pcrs <list>] [--challenge <challenge>]
                  [-o <path>]
   shirudo attest verify ...
   shirudo attest predict ...
   shirudo attest challenge ...
   shirudo attest enroll ...
   shirudo attest --list-cmds

Every option takes its value after ``=`` or as the next argument, and
``-o`` is ``--output``. ``attest`` with no argument produces evidence. It
does not print help. Three subcommands run on the operator host:
:doc:`attest-verify`, :doc:`attest-predict`, :doc:`attest-challenge`.
:doc:`attest-enroll` runs on the target and has an enrollment service
enroll its attestation key.

Description
-----------

``attest`` collects and signs, with the TPM's attestation key:

- opening certifications of the measurement register (NV index ``0x01818E00``)
  and optional config NvPCR with the verifier's nonce,
- a quote of the selected PCRs bound to the opening signatures,
- closing certifications of the same registers bound to the quote signature,
- a certification of the records index (NV index ``0x01818E05``), bound to
  the quote signature, when the target exported a map of a confidential
  upatch since its last TPM reset (:doc:`/reference/formats/sealed-records`),
- this boot's eventlog, the config activation records, and the firmware
  and systemd measurement logs,
- the public areas and names of the attestation key and the endorsement
  key, and the endorsement certificate when the TPM holds one.

Figure 1 shows one run, with the credential activation that ``--challenge``
adds.

.. figure:: /images/internals-attest-evidence.svg
   :alt: The operator runs attest predict and sends a nonce, with a
         credential challenge at enrollment. The target has the TPM create
         the attestation key from its fixed template, activate the
         credential when there is a challenge, certify the register with
         the nonce, quote the PCRs over the opening signatures and certify
         the register again over the quote signature. It returns an
         evidence document with this boot's eventlog, the EK and the logs,
         and the operator runs attest verify.

   Figure 1. Collecting evidence, signed by the attestation key (AK) and
   carrying the endorsement key (EK). The operator holds no TPM; the nonce,
   the challenge and the document travel by whatever channel the operator
   uses to reach the target.

The attestation key is a fixed-template primary under the endorsement
hierarchy. With ``--challenge``, ``attest`` activates the credential the
operator made for that key and includes it, which proves that the key
lives in the same TPM as the endorsement key (:doc:`attest-challenge`).
A challenge names both keys. ``attest`` creates the endorsement key of
the challenge's type and compares the two names with those of its keys
before it asks the TPM to activate the credential. It fails when one
differs (``attest: the challenge was made for another attestation key``
or ``attest: the challenge was made for another endorsement key``).

Both keys are primaries under the endorsement hierarchy, created from the
templates below, so one TPM always yields the same keys and names. A
builder that creates them from the same templates in the same TPM reads
the names the evidence will carry. The endorsement key is the P-384 one,
or the RSA one when the TPM holds only an RSA endorsement certificate;
a TPM's P-256 endorsement key is not used. ``--require-p384-ek`` of
``attest verify`` and ``attest challenge`` refuses the RSA one.

.. list-table::
   :header-rows: 1
   :widths: 16 28 28 28

   * - Field
     - Attestation key
     - Endorsement key
     - RSA endorsement key
   * - Type
     - ECC
     - ECC
     - RSA
   * - Name algorithm
     - SHA-256
     - SHA-384
     - SHA-256
   * - Attributes
     - ``0x00050472``: ``fixedTPM``, ``fixedParent``,
       ``sensitiveDataOrigin``, ``userWithAuth``, ``noDA``,
       ``restricted``, ``sign``
     - ``0x000300F2``: ``fixedTPM``, ``fixedParent``,
       ``sensitiveDataOrigin``, ``userWithAuth``, ``adminWithPolicy``,
       ``restricted``, ``decrypt``
     - ``0x000300B2``: as the endorsement key's, without
       ``userWithAuth``
   * - Authorization policy
     - Empty
     - ``b26e7d28d11a50bc53d882bcf5fd3a1a074148bb35d3b4e4cb1c0ad9bde419ca``
       ``cb47ba09699646150f9fc000f3f80e12``
     - ``837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa``,
       ``PolicySecret`` on the endorsement hierarchy
   * - Symmetric
     - Null
     - AES-256 in CFB mode
     - AES-128 in CFB mode
   * - Scheme
     - ECDSA with SHA-384
     - Null
     - Null
   * - Key
     - NIST P-384, KDF null
     - NIST P-384, KDF null
     - RSA-2048, exponent 0 (65537)
   * - ``unique``
     - Empty
     - Empty
     - 256 zero bytes

The endorsement key templates are the TCG EK Credential Profile's
high-range P-384 template, the one ``tpm2_createek -G ecc384`` makes,
and its low-range RSA template, L-1.

Without ``--nonce``, ``attest`` warns that the evidence proves no
freshness. :doc:`/reference/formats/evidence` describes the document.

:doc:`/operate/run/attest` describes the procedure from enrollment to
verification.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 26 18 38

   * - Option
     - Argument
     - Default
     - Description
   * - ``--nonce``
     - ``<nonce>``, hexadecimal, up to 64 bytes
     - none
     - Freshness value from the verifier, carried in the quote and the
       certification.
   * - ``--pcrs``
     - ``<list>``, comma-separated PCRs 0 to 23
     - 0-7, 9, 11-15
     - PCRs to quote.
   * - ``--challenge``
     - ``<challenge>``, a file, or ``-``
     - none
     - Credential challenge from ``attest challenge`` to activate; ``-``
       reads it from standard input, before ``attest`` waits for the
       config operation lock, so another shirudo command can write it.
   * - ``--output``, ``-o``
     - ``<path>``, or ``-``
     - standard output
     - Write the evidence to ``<path>`` with mode 0600; ``-`` writes it to
       standard output. A path in sealed state is refused.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The evidence was written.
   * - 1
     - No TPM answered (``attest: no TPM answered (tpm_error)``), the
       register is not bound this boot, the TPM refused the challenge
       (``attest: the TPM refused the challenge; the attestation key or
       the endorsement key is not this TPM's``), this boot's eventlog
       could not be read to its end (``attest: eventlog <path>
       unreadable: <error>``), or producing or writing the evidence
       failed. A boot without an ``init`` record is no error: its
       evidence carries an empty ``eventlog``, which ``attest verify``
       fails.
   * - 2
     - A usage error: an unknown option, an option given twice, a value
       missing or empty, or an argument. An invalid ``--nonce`` or
       ``--pcrs``, or a ``--challenge`` file that is not a shirudo
       credential challenge. A challenge without the name of its
       endorsement key is none, and neither is one whose name or blob
       does not have the length that key's has.

Files and environment
---------------------

- Reads the TPM, ``/var/lib/shirudo/eventlog``, the config activation
  records, and the firmware and systemd event logs
- Writes ``--output``

Examples
--------

On the operator host, make a nonce:

.. code-block:: console

   operator$ openssl rand -hex 32

On the target, produce evidence for that nonce:

.. code-block:: console

   target# shirudo attest --nonce=a707993af885f29e88a1f9e936a3ccf9806b8d8b02c43dfe56fe571ce0f200d3 --output=ev.json

``attest`` prints no message on success and writes ``ev.json`` with mode
0600. The document is JSON with the keys ``schema``, ``kind``
(``shirudo-attestation``), ``version_id``, ``ts``, ``boot_id``,
``nonce``, ``pcr_bank``, ``pcr_mask``, ``pcrs``, ``ak``, ``ek``,
``quote``, ``register``, ``records_index``, ``eventlog``, ``config``,
``credential``, ``ek_certificate`` and ``logs``. Read the attestation
key name to pin at enrollment:

.. code-block:: console

   operator$ jq -r .ak.name ev.json
   000b6e354140b22198138167393ecd1233cfc27e8b16ef0b2b60cce88563c5588dbc

Related
-------

- :doc:`attest-verify`
- :doc:`attest-challenge`
- :doc:`attest-predict`
- :doc:`/operate/run/attest`
- :doc:`/internals/measurement-register`
