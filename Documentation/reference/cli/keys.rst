..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo keys
============

Show the key material this host holds, write the certificate of a key
held elsewhere, and vouch for or add a signing certificate.

Runs on: any host for the display, the operator host for ``cert``,
``vouch`` and ``add``. ``revoke`` refuses everywhere. Requires: root on a target, with
the runtime binary. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo keys [--keys-dir <dir>] [--json]
   shirudo keys add <cert.der> --vouch <file> [--keys-dir <dir>]
   shirudo keys vouch <cert.der> [-o <file>] [--keys-dir <dir>]
                      [--key <signing_key.pem> | --key-fd <n>] [--cert <cert.der>]
   shirudo keys cert <public-key.der> -o <cert.der>
   shirudo keys revoke [<fingerprint>]
   shirudo keys --list-cmds

``keys`` without a subcommand, or with an option first, shows the key
material.

Display
-------

``shirudo keys`` prints what is present:

- the certificate ``cert.der`` and the signing key ``signing_key.pem`` in
  the keys directory: subject, issuer, whether it is self-signed,
  algorithm, ``Fingerprint`` (the SHA-256 of the public key, as ``bpm
  key fingerprint`` prints it) and the start of its validity in UTC;
  ``--json`` adds ``cert_sha256``, the SHA-256 of the DER file
- the trusted set: each member's SPKI fingerprint and its ``ROLE``,
  ``primary`` or the first 16 digits of the certificate that vouched for
  it, and for a member other than the primary its scope
  (:ref:`signer-scope`) on the line below; ``--json`` adds the SHA-256
  of each certificate. ``scope none (any upatch, vouch, tree)`` is a
  member without a ``.scope`` file, which may sign everything the
  primary may. A scoped member shows the names it may sign, ``upatch
  none`` for none, the names it may never sign after ``not``, and
  whether it may vouch and sign tree publications, and its policy slot,
  as in ``scope upatch tls-* web; not tls-debug; vouch no; tree yes;
  policy none``
- the ``.bpf`` and ``.dm-verity`` keyrings ``init`` froze: each one's
  serial, the frozen serial and a table of every member, whatever its
  type, with ``FROZEN`` ``yes`` when ``init`` recorded it, ``no`` when
  it did not and ``-`` when no frozen serial is recorded for that
  keyring this boot

The keys directory is ``--keys-dir``, else ``$SHIRUDO_KEYS_DIR``, else
``/var/lib/shirudo/keys``. On a target with an active config image it is
always the runtime image's ``/run/shirudo/runtime/keys``, and the image
gate refuses ``--keys-dir``.

On a production target the trusted set comes from the runtime image and the
signed config image, as Figure 1 shows.

.. figure:: /images/operate-key-trust.svg
   :alt: The .bpf keyring holds the runtime image's primary certificate and
         the config image's vouched certificates minus its revocations; the
         .dm-verity keyring holds the runtime image's config certificates.
         Tree publications verify against the active, non-revoked BPF
         signers; package indexes use their repository certificate.

   Figure 1. The keys a target trusts and the keyrings ``init`` builds from
   them.

keys add
--------

``keys add`` installs a certificate into the trusted set of a keys
directory, so that ``init`` enrolls it at the next boot:

#. It refuses on a host with an active config image, which every
   production target has, with ``keys add: a target enrolls signers only
   from the signed config image selected for boot; add the vouched
   certificate there and reboot``. On such a target, add vouched signers
   to the signed config image, select it with ``shirudo image stage`` and
   reboot when appropriate (see :doc:`/operate/maintain/keys`).
#. It requires an ML-DSA-87 certificate and a trusted set under the keys
   directory, and refuses a certificate listed under ``<dir>/revoked``.
#. The vouch must verify under a certificate already in the set, one
   without a ``.scope`` file or whose scope says ``vouch``
   (:ref:`signer-scope`). With the default keys directory, that
   certificate must also be in the ``.bpf`` keyring this boot.
#. A certificate already in the set is reported and left alone. The set
   holds at most 16 certificates.
#. It installs the certificate and its vouch under ``<dir>/trusted``,
   logs ``keys add: <fp> installed as <path>, vouched by <fp>`` at
   audit priority, and prints the certificate's fingerprint.

The new certificate takes effect when the initrd is rebuilt with it
(``shirudo-gen-initrd``) and the target reboots.

keys vouch
----------

``keys vouch`` executes the ``shirudo-build`` helper, which signs a vouch
for another certificate with this operator's key:

#. It resolves the key and certificate like :doc:`build`.
#. It refuses a certificate that is not ML-DSA-87 and the operator's own
   certificate.
#. It writes the vouch to ``-o``, else ``<certificate>.vouch``, and prints
   the vouched certificate's fingerprint.

keys cert
---------

``keys cert`` executes the ``shirudo-build`` helper, which writes the
certificate :doc:`genkey` writes for a key whose private half stays
where it is held, in a KMS or a hardware module, and signs only through
``SHIRUDO_SIGN_COMMAND`` (:doc:`build`):

#. It refuses to run when ``SHIRUDO_SIGN_COMMAND`` is unset or empty.
#. It reads ``<public-key>``, an ML-DSA-87 SubjectPublicKeyInfo in DER,
   the form AWS KMS ``GetPublicKey`` returns, and refuses any other
   algorithm.
#. It fills the certificate as ``genkey`` does: X.509 v3, serial 1,
   subject and issuer ``CN=shirudo``, valid from its creation with
   ``notAfter`` ``99991231235959Z``, ``basicConstraints`` critical
   ``CA:FALSE``, ``keyUsage`` ``digitalSignature``, and the subject and
   authority key identifiers of the key.
#. It has the command sign the DER ``tbsCertificate``, checks the
   signature under the public key, writes the certificate in DER to
   ``-o`` with mode 0644, and prints its SPKI fingerprint.

The certificate then goes wherever ``genkey``'s ``cert.der`` goes: in a
keys directory that holds no ``signing_key.pem``, for the signing
commands, and in the config images and initrds of the targets.

keys revoke
-----------

``keys revoke`` takes an optional fingerprint, leaves the keyrings
unchanged and always fails with:

.. code-block:: none

   keys revoke: put revocation records in a signed config image, then run `shirudo image update`

A revocation is the revoked certificate, placed in a signed config image as
``keys/revoked/<fingerprint>.der``, where ``<fingerprint>`` is the
lowercase hexadecimal SHA-256 of its public key (SPKI). When :doc:`image` ``update`` activates that image, the target
removes the certificate from the ``.bpf`` keyring, measures a
``key_revoke`` event in the register and unloads every archived upatch the
certificate signed (see :doc:`/operate/maintain/keys`).

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 22 25 35

   * - Option
     - Argument
     - Default
     - Description
   * - ``--keys-dir``
     - ``<dir>``
     - ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``
     - Display, ``add`` and ``vouch``: the keys directory.
   * - ``--json``
     - none
     - off
     - Print the key material as one JSON object: ``schema`` (1),
       ``cert`` and ``signing_key`` (objects, or ``null`` when absent or
       unreadable), ``trusted_set`` (a list of ``fingerprint``,
       ``cert_sha256``, ``primary``, ``voucher`` and ``scope``: ``null``
       for a member without a ``.scope`` file, else ``upatch`` and
       ``upatch_denied``, the patterns that allow and deny in the file's
       order, the booleans ``vouch`` and ``tree``, and ``policy``, the
       slot or ``null``), ``certs_revoked``
       and ``certs_unvouched`` (its counts, ``null`` without a set) and
       ``keyrings`` (``.bpf`` and ``.dm-verity``, each with ``name``,
       ``present``, ``serial``, ``frozen_serial``, ``serial_matches``
       (``null`` unless both serials are known) and ``members``, or
       ``reason`` in place of ``members`` when the keyring is absent).
   * - ``--vouch``
     - ``<file>``
     - none, required
     - ``add``: the vouch an enrolled key signed for the certificate.
   * - ``-o``, ``--output``
     - ``<file>``, or ``<cert.der>`` for ``cert``
     - ``<cert.der>.vouch``; none, required, for ``cert``
     - ``vouch``: where to write the vouch. ``cert``: where to write the
       certificate.
   * - ``--key``
     - ``<signing_key.pem>``
     - from the keys directory
     - ``vouch``: the signing key.
   * - ``--key-fd``
     - ``<n>``
     - none
     - ``vouch``: the signing key, read from the inherited descriptor
       ``<n>`` as :doc:`build` describes. Not with ``--key``.
   * - ``--cert``
     - ``<cert.der>``
     - from the keys directory
     - ``vouch``: the signing certificate.
   * - ``--list-cmds``
     - none
     -
     - Print ``add``, ``cert``, ``revoke`` and ``vouch``, one per line.

An option takes its value as the next argument or after ``=``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Display: key material was found and the keyring is consistent.
       ``add``: the certificate is trusted. ``vouch``: the vouch was
       written. ``cert``: the certificate was written.
   * - 1
     - Display: no key material on the host, the certificate or a keyring
       cannot be read, the signing key is not the certificate's, or a
       keyring ``init`` froze is gone. ``add``: refused or failed,
       including on a host with an active config image. ``vouch``: the
       key is unusable, the certificate cannot be read, is not ML-DSA-87
       or is the signing key's own, or signing or writing failed.
       ``cert``: ``SHIRUDO_SIGN_COMMAND`` is unset, the public key cannot
       be read or is not ML-DSA-87, or the command failed, wrote no
       ML-DSA-87 signature or one that does not verify, or writing
       failed. ``revoke``: always, but for a usage error.
   * - 2
     - A usage error: an unknown option or subcommand, an option given
       twice, a value missing or empty, a missing certificate,
       ``--vouch``, public key or ``-o``, or an extra argument. Display: an unusable keys
       directory path.
   * - 127
     - ``cert`` and ``vouch``: ``shirudo`` cannot execute the helper.

Files and environment
---------------------

- ``<dir>/cert.der``, ``<dir>/signing_key.pem``, ``<dir>/trusted/``,
  ``<dir>/revoked/``
- ``/run/shirudo/runtime/keys`` on a target with a config image
- ``SHIRUDO_KEYS_DIR``: the default keys directory, refused by the image
  gate
- ``SHIRUDO_SIGN_COMMAND``: the command ``cert`` and ``vouch`` sign
  through (:doc:`build`)

Examples
--------

Show the key material on a target:

.. code-block:: console

   target# shirudo keys
   Certificate (/run/shirudo/runtime/keys/cert.der):
     Subject:               CN=shirudo
     Issuer:                CN=shirudo
     Self-signed:           yes
     Algorithm:             ML-DSA-87
     Fingerprint:           6bd6b1a28b631295a013102d358d371d52ab1c894587aedceaf02e472c88f858
     Not before:            2026-11-03T14:52:11Z

   Signing key (/run/shirudo/runtime/keys/signing_key.pem):
     Present:               no, a target holds no private key

   Trusted set (2 members, 0 revoked, 0 unvouched):
     FINGERPRINT                                                       ROLE
     a8be2bb837b0f052f7652f9edf446594a5465eed614d939964ddfcc96e61ba7f  vouched by 6bd6b1a28b631295..
       scope none (any upatch, vouch, tree)
     6bd6b1a28b631295a013102d358d371d52ab1c894587aedceaf02e472c88f858  primary

   Keyring (.bpf):
     Serial:                272801410
     Frozen serial:         272801410  (matches)
     Members (2):
       SERIAL      TYPE        FROZEN  DESCRIPTION
       465853497   asymmetric  yes     shirudo: 30dee65057025367c4c384928bcf1e4cd8fe0265
       91435879    asymmetric  yes     shirudo: 7fa1d435249690766f8b1397122775d26f1ed92e

   Keyring (.dm-verity):
     Serial:                799624487
     Frozen serial:         799624487  (matches)
     Members (1):
       SERIAL      TYPE        FROZEN  DESCRIPTION
       403194297   asymmetric  yes     shirudo: 7fa1d435249690766f8b1397122775d26f1ed92e

Vouch for a second operator's certificate:

.. code-block:: console

   operator$ shirudo keys vouch other-cert.der -o other-cert.der.vouch --keys-dir ~/shirudo-keys

Related
-------

- :doc:`/operate/maintain/keys`
- :doc:`genkey`
- :doc:`image`
- :doc:`/security/cryptography`
