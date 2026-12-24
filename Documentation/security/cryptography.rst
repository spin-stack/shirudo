..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Security reviewers

Cryptography
============

Every cryptographic algorithm shirudo uses, where it uses it, and what
accepts other algorithms. OpenSSL 3.5 or newer provides the userspace
side, tpm2-tss talks to the TPM, and the kernel verifies loader
signatures and config roots. The :doc:`threat-model` gives the threats
each use answers.

Signatures
----------

.. list-table::
   :header-rows: 1
   :widths: 18 22 20 40

   * - Object
     - What is signed
     - Signed by
     - Verified by
   * - upatch loader, load or unload directive
     - The loader's instructions followed by the data of its frozen
       metadata map
     - ``shirudo build`` and ``shirudo bpm build`` on the operator
     - The kernel at ``BPF_PROG_LOAD``, against the ``.bpf`` keyring
       that ``attr.keyring_id`` names
   * - Repository index
     - The index document
     - ``shirudo bpm push``
     - ``shirudo bpm`` on the target, against the repository
       certificate in the signed config image
   * - Tree publication
     - The publication document
     - ``shirudo bpm tree create`` and ``shirudo bpm tree append``
     - ``shirudo bpm tree sync``, against the active config's trusted
       set, each member also in ``.bpf``
   * - Config root
     - The 64 lowercase hex characters of the dm-verity root hash
     - The operator's image tooling, with the config key
     - shirudo against the runtime bootstrap's config certificates
       before it creates the mapping, then the kernel against the
       keyrings of assumption :ref:`A7 <tm-a7>`; ``shirudo image
       verify`` offline
   * - Vouch
     - The bytes ``shirudo-key-vouch``, a NUL byte, and the DER of the
       vouched certificate
     - ``shirudo keys vouch``
     - ``init`` and ``shirudo image update``, against the certificates
       already in the trusted set

All five use one format, produced by one function on the operator:

- Algorithm: ML-DSA-87 (FIPS 204). The signing code refuses any other
  key, the smaller ML-DSA parameter sets included
- Container: a detached Cryptographic Message Syntax (CMS)
  ``SignedData`` with no certificates; the signer is named by its
  subject key identifier. shirudo's own checks take the signer only from
  the certificate they are given, never from one the container carries
- With OpenSSL 3.x: signed attributes with a SHA-512 message digest and
  no signing time, because OpenSSL 3.x cannot sign ML-DSA without
  signed attributes and the kernel accepts only SHA-512 for ML-DSA in
  that form
- With OpenSSL 4: no signed attributes; ML-DSA signs the content
  directly

``shirudo genkey`` creates the ML-DSA-87 key and a self-signed X.509
certificate. ``shirudo keys vouch``, ``shirudo keys add``, ``shirudo bpm
config register add``, ``shirudo bpm key add`` and the image generators,
for every certificate a target of the image is to trust, refuse a
certificate whose key is not ML-DSA-87.

What accepts other algorithms
-----------------------------

The ML-DSA-87 rule is enforced where shirudo signs, where it checks a
signature itself and where it enrolls a certificate for the kernel,
which does not know the rule:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Verifier
     - Accepts
   * - Kernel, loader signatures
     - Any algorithm the kernel's X.509 and PKCS#7 code supports for a
       certificate in ``.bpf``. ``init`` enrolls only ML-DSA-87
       certificates there: it refuses a trusted set in which the runtime
       image's certificate or a vouched signer holds any other key
       (threat model :ref:`T8 <tm-t8>`).
   * - shirudo, indexes, tree publications, vouches and Java upatches
     - ML-DSA-87 alone. With a certificate of any other key, no
       signature verifies, whatever signed the content.
   * - Target, config roots
     - ML-DSA-87 under one of the runtime bootstrap's config certificates.
       The target checks this exact set before the kernel's dm-verity
       signature check, which otherwise accepts any algorithm the kernel
       supports (threat model :ref:`A7 <tm-a7>`).
   * - TLS peers
     - Whatever their certificate authorities use (residual risk
       :ref:`R9 <tm-r9>`).
   * - Endorsement key certificates
     - A certificate for the P-384 or RSA-2048 endorsement key of the
       evidence, with a chain that passes authentication level 2 (the TPM
       table below, residual risks :ref:`R9 <tm-r9>` and
       :ref:`R10 <tm-r10>`).

Certificate validity
--------------------

No verifier enforces a certificate's validity period. shirudo's own
CMS and chain checks for signatures set ``X509_V_FLAG_NO_CHECK_TIME``.
The kernel compares a signature's signing time with the signer's
validity only when the signature carries a signing time, and shirudo's
signatures carry none: every one is made with OpenSSL's
``CMS_NO_SIGNING_TIME``. ``shirudo genkey`` writes no expiration date;
the certificate's ``notAfter`` is ``99991231235959Z``, the value RFC 5280
gives a certificate with no well-defined expiration. ``shirudo status``
and ``shirudo keys`` show only the date a certificate was issued. Retire
a key by revoking it (residual risks :ref:`R13 <tm-r13>` and
:ref:`R16 <tm-r16>`).

Digests
-------

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - Use
     - Algorithm
     - Input
   * - Payload digest of a upatch (``payload_sha256``)
     - SHA-256
     - The signed bytes: loader instructions followed by the map data,
       or the data alone for a Java upatch
   * - ``excl_prog_hash`` of the metadata map
     - SHA-256
     - The loader's instructions
   * - Register events
     - SHA-256
     - A domain tag (``shirudo-init``, ``shirudo-upatch``,
       ``shirudo-unload``, ``shirudo-java``, ``shirudo-java-unload``,
       ``shirudo-key-revoke``, ``shirudo-tree``, ``shirudo-tree-leave``)
       followed by the event's fields
   * - Register value
     - SHA-256
     - The TPM's NV extend: the old value followed by the event
   * - Register anchor in PCR 9
     - SHA-256
     - The string ``nvpcr-init:shirudo:0x1818e00:<name>``, where
       ``<name>`` is the index's TPM name in hex
   * - Config activation events
     - SHA-256
     - ``shirudo-config-root-v1``, the event kind and the root hash
   * - Certificate identity
     - SHA-256
     - The certificate's DER (``cert_sha256``) and its public key
       (fingerprint)
   * - OCI manifests and blobs
     - SHA-256
     - The content, compared with the ``sha256:`` digest that references
       it
   * - dm-verity images
     - SHA-256
     - Hash tree format 1 with 4096-byte data and hash blocks
   * - CMS signed attributes, OpenSSL 3.x
     - SHA-512
     - The signed content
   * - Seal label
     - SHA-256
     - The xattr name; the label is a public constant, not a secret

TLS
---

Every HTTPS connection, to a registry, an image download or a
collector, uses the same policy:

- TLS 1.3 only.
- Key exchange groups ``SecP384r1MLKEM1024`` (preferred),
  ``X25519MLKEM768`` and ``SecP256r1MLKEM768``. All three are hybrid.
  The first combines ECDH with ML-KEM-1024, the other two with
  ML-KEM-768. The client sends key shares for the first two, and the
  server selects the group.
- ``tls.classical_hosts`` in the runtime image's bootstrap settings
  lists exact host names that may also use ``secp384r1``, ``secp521r1``
  and ``X25519``. For such a host the client sends a third key share,
  for ``secp384r1``, which a server that has the curve can select
  without a second round trip. The other two are for a server without
  that curve, and the server selects the group. Plain ``secp256r1`` is
  not offered. Each host of a redirect must be listed itself, and
  shirudo logs a warning when a classical group is negotiated.
- Cipher suites: OpenSSL's TLS 1.3 defaults; shirudo does not set them.
- The peer certificate is verified against the system's certificate
  authorities, or a CA file that ``BPM_OCI_CA_FILE`` or the export
  settings name. ``map_export.otel_insecure`` turns verification off
  for a collector.
- For mutual TLS with a collector,
  ``OTEL_EXPORTER_OTLP_[<SIGNAL>_]CLIENT_CERTIFICATE`` and
  ``OTEL_EXPORTER_OTLP_[<SIGNAL>_]CLIENT_KEY`` name a client certificate
  and its key, both or neither. shirudo passes the two PEM files to
  libcurl and does not restrict the key's algorithm.

Sealed records
--------------

The maps of a upatch signed as confidential leave the target in HPKE
messages (RFC 9180), base mode, one per map, to the public key in the
signed config image:

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Part
     - Algorithm
     - Use
   * - KEM
     - ``MLKEM1024-P384``, ``0x0051``: ML-KEM-1024 and ECDH on NIST
       P-384, combined with SHA3-256.
     - The records stay secret as long as either of the two holds.
   * - KDF
     - ``SHAKE256``, ``0x0011``
     - The key and the nonce of the message.
   * - AEAD
     - ``AES-256-GCM``, ``0x0002``
     - The records, with the interval's number and the value of the
       records index before it as associated data.
   * - Records index
     - NV extend index ``0x01818E05`` with SHA-256
     - The number of each interval and the SHA-256 of its envelope.

Base mode does not authenticate the sender: the records index does, see
:doc:`/reference/formats/sealed-records`.

TPM
---

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Object
     - Algorithm
     - Use
   * - Attestation key
     - ECDSA on NIST P-384 with SHA-384; a restricted signing primary
       with a fixed template under the endorsement hierarchy.
     - Signs ``TPM2_Quote`` and ``TPM2_NV_Certify`` with the verifier's
       nonce, up to 64 bytes. The operator pins its name after enrollment.
   * - Endorsement key
     - The TCG high-range template on NIST P-384, named with SHA-384,
       with AES-256 in CFB mode as its symmetric algorithm, or the
       default RSA-2048 one with AES-128.
     - Credential activation for ``shirudo attest challenge``.
   * - Session key
     - The TCG default ECC endorsement key template on NIST P-384: a
       restricted decryption primary under the endorsement hierarchy,
       AES-128-CFB as its symmetric algorithm.
     - Salts TPM sessions with ECDH and KDFe with SHA-256 and the label
       ``SECRET``; its name is frozen at init.
   * - Credential
     - An ephemeral ECDH on P-384 with the endorsement key and KDFe with
       SHA-384; then KDFa with HMAC-SHA-384, AES-256-CFB and HMAC-SHA-384.
       For an RSA endorsement key, RSA-OAEP with SHA-256 and the label
       ``IDENTITY``; then KDFa with HMAC-SHA256, AES-128-CFB and
       HMAC-SHA256.
     - Made in software by ``shirudo attest challenge`` on the operator.
   * - Endorsement certificate chain
     - X.509, verified with OpenSSL against the ``--ek-ca`` bundle at
       authentication level 2. Keys with less than 112 bits of security,
       such as an RSA-1024 issuer, are refused, and so are SHA-1 and MD5
       signatures on certificates below the trust anchor. An
       intermediate in the bundle counts as a trust anchor.
     - ``shirudo attest challenge``.
   * - NV writer
     - RSA-3072, exponent 65537, RSASSA-PKCS1-v1_5 with SHA-256; an
       owner-hierarchy primary whose unique field is a 32-byte random
       seed drawn at each boot.
     - Signs, inside the TPM, the SHA-256 of the session nonce, a zero
       expiration, the command hash of the exact ``TPM2_NV_Extend`` and
       the policy reference ``shirudo-nv-writer-v1``.
   * - Measurement register
     - NV extend index ``0x01818E00`` with SHA-256 as its name algorithm.
     - The write policy: ``PolicyOR`` of ``PolicyNvWritten(YES)`` and of
       ``PolicyNvWritten(NO)`` with ``PolicyPCR`` over PCRs 9 and 11 in
       the SHA-256 bank, then ``PolicySigned`` by the NV writer and
       ``PolicyCommandCode`` for ``TPM2_NV_Extend``.
   * - PCRs
     - The SHA-256 bank.
     - Reads, quotes, the anchor in PCR 9 and the config PCR.

Sessions and authorization:

- SHA-256 HMAC and policy sessions are salted with the session key
  whose name ``init`` freezes. Successful responses,
  including NV, PCR and clock readbacks, are authenticated. The HMAC
  session has the audit attribute to cover commands without an
  authorization handle.
- The sessions are unbound and have no symmetric algorithm: parameters
  are not encrypted. The owner authorization from ``tpm.owner_auth`` is
  used in HMAC authorization, not transmitted as a password. Initial
  session key creation uses the empty endorsement authorization and
  trusts the initrd's TPM device.

Key custody
-----------

.. list-table::
   :header-rows: 1
   :widths: 24 30 46

   * - Key
     - Where it lives
     - Custody
   * - Signing key
     - ``signing_key.pem`` beside ``cert.der`` in the operator's key
       directory
     - An unencrypted PEM file. The signing code refuses one that is
       not a regular file of mode ``0600``. Only ``shirudo-build`` links
       the signing code, and no target holds the key.
   * - Config key
     - With the operator
     - Signs config roots; its certificate travels in the runtime image
       and is enrolled in ``.dm-verity``.
   * - Attestation, endorsement, session and NV writer keys
     - In the TPM
     - The private parts never leave the TPM. The primaries are
       recreated from their templates when needed. The NV writer's seed
       is in the identity map and is not secret.
   * - Records key
     - With whoever reads the records of confidential upatches
     - Opens their envelopes. The target holds the public key alone, in
       the signed config image. shirudo does not make the pair.
   * - TPM owner password
     - ``tpm.owner_auth`` in the runtime image's settings
     - Readable by root on the target (residual risk :ref:`R20 <tm-r20>`).
   * - OTLP client key
     - The PEM file that ``OTEL_EXPORTER_OTLP_[<SIGNAL>_]CLIENT_KEY``
       names, on the host that exports
     - Optional, for mutual TLS with a collector. shirudo does not
       create it. It passes the path to libcurl without a passphrase
       and checks neither the file's mode nor the key's algorithm.

Related
-------

- :doc:`threat-model`, assumption :ref:`A16 <tm-a16>`, threats
  :ref:`T5 <tm-t5>`, :ref:`T8 <tm-t8>` and :ref:`T9 <tm-t9>`, and
  residual risks :ref:`R9 <tm-r9>` and :ref:`R25 <tm-r25>`
- :doc:`/concepts/background/bpf-signing` and
  :doc:`/concepts/background/tpm` for the background
- :doc:`/concepts/background/pqc` for which uses are post-quantum and
  why the TPM keys are classical
