..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Manage signing keys
===================

A target trusts a small set of keys, and each one enters at a different
time. Some are fixed when the target is first provisioned, some change
with a signed config, and some change only with a new runtime image and a
reboot. This page lists the keys, says how each is created, shows what
can change when, walks through vouching for a signer and revoking a
signer, and says what to do when a key is compromised.

Enroll replacement keys before switching signing to them. BPF signers
join the sealed keyring at boot; use ``shirudo image stage`` to select a
config with additional vouched signers for the next planned reboot.
Config verification certificates come from the runtime image.

Before you begin
----------------

- The operator host with the operator package, and the key directories
  you created with ``shirudo genkey``. Each holds ``signing_key.pem``
  (mode ``0600``, the signing helper refuses any other mode) and
  ``cert.der``.
- The source tree of the config image the target runs, as built in
  :doc:`/operate/deploy/boot-integration`.
- Root on the target. On the target, ``shirudo`` is the runtime image's
  binary, as :ref:`runtime-invocation` sets up.

Key inventory
-------------

Figure 1 shows how ``init`` builds the kernel's two keyrings from the
runtime image and the config image, and which key checks what. The
table lists every key.

.. figure:: /images/operate-key-trust.svg
   :alt: The .bpf keyring holds the runtime image's primary certificate
         and the config image's vouched certificates minus its
         revocations; the .dm-verity keyring holds the runtime image's
         config certificates. Tree publications verify against the active,
         non-revoked BPF signers; package indexes use their repository
         certificate.

   Figure 1. The keys a target trusts and the keyrings ``init`` builds
   from them.

.. list-table::
   :header-rows: 1
   :widths: 22 28 50

   * - Key
     - Where the target takes it from
     - What it authorizes
   * - Runtime primary BPF certificate
     - ``keys/cert.der`` in the runtime image, read as
       ``/run/shirudo/runtime/keys/cert.der``.
     - Signed loaders of upatches and, while not revoked, upatch tree
       publications.
   * - Vouched BPF certificates
     - ``keys/trusted/<name>.der`` with ``keys/trusted/<name>.vouch`` in
       the config image.
     - Signed loaders of upatches and tree publications. A certificate
       joins the set when its
       vouch verifies under a certificate already in the set, starting
       from the runtime primary. The set holds at most 16 certificates,
       each with an ML-DSA-87 key: ``init`` refuses the whole set for a
       runtime primary or a vouched certificate with any other.
       A ``keys/trusted/<name>.scope`` beside a certificate limits it to
       the upatch names it lists, and to vouches and tree publications
       only when it says so (:ref:`signer-scope`).
   * - Revocation records
     - ``keys/revoked/<fingerprint>.der`` in the config image.
     - No signature. Each record removes the certificate it holds from
       the set.
   * - Config verification certificate
     - ``etc/shirudo/config-cert.der`` in the runtime image, named by
       the repeatable ``config.verification_key`` setting.
     - Config images. Init enrolls all listed certificates in the
       kernel's ``.dm-verity`` keyring before sealing it. The runtime
       generator numbers additional files ``config-cert-2.der`` and on.
   * - Kernel trusted keys
     - The kernel's built-in trusted keyring, and the secondary and
       platform keyrings when the kernel enables them for dm-verity.
     - The kernel's dm-verity signature check also consults these rings.
       Before creating the mapping, shirudo additionally verifies the
       root signature against the runtime's config certificates, so an
       unrelated kernel-trusted key does not authorize a config.
   * - Kernel module signing certificate
     - The kernel image. ``build-kernel.sh`` builds in the certificate
       of the key ``--module-key`` names, or of a key it generates.
     - Kernel modules, live patch modules included, which run as kernel
       code outside shirudo's checks. See :ref:`Build the production
       kernel <module-signing-key>`.
   * - Secure Boot signing certificate
     - The firmware's signature database ``db``, or shim's Machine Owner
       Key list.
     - The UKI, which carries the kernel, the initrd with init and the
       command line. See :ref:`Boot integration <build-uki>`.
   * - Repository index certificates
     - ``etc/shirudo/bpm/keys/`` in the config image, named by
       ``key_file`` in ``etc/shirudo/bpm/registries.d/``.
     - The package index of that repository, which verifies under an
       ML-DSA-87 certificate alone. ``bpm config register add`` and the
       image generators refuse a certificate with any other key.
   * - Attestation key (AK) and endorsement key (EK)
     - The TPM. Both are primaries under the endorsement hierarchy with
       fixed templates, so one TPM always yields the same keys.
     - The AK signs the evidence. The EK proves at enrollment that the AK
       sits in the same TPM. You record both names when you enroll the
       target, as :doc:`/operate/run/attest` describes.
   * - NV writer key
     - The TPM. Init creates an ECDSA P-384 key from a random seed at every
       boot and freezes its public key in the kernel.
     - Extensions of the measurement register. The init record carries
       its public key as ``nv_writer_public``.

The BPF signing keys and the config signing key are ML-DSA-87 keys from
``shirudo genkey``. The config signing key may be one of the BPF signing
keys or a separate key. Keep the private signing keys on the operator
host. A signer that holds a key in memory passes it to ``shirudo-build``
on an inherited descriptor with ``--key-fd``, so that the key is never
written to a file (:doc:`/reference/cli/build`). A key that never
leaves a KMS or a hardware module signs through ``SHIRUDO_SIGN_COMMAND``
instead, and ``shirudo keys cert`` writes its certificate from its
public key (:doc:`/reference/cli/keys`). A target needs none, and ``shirudo status --show-full`` on a
target reports ``keys/signing_key.pem absent``.

Create the keys
---------------

A deployment has more keys than the ones a target trusts. The table
lists each key and credential, the command or the party that makes it,
where its private part and its certificate go, and what losing it
stops. You create the signing keys on the operator host. The TLS keys,
the registry credentials and the Secure Boot key come from your
infrastructure, and the TPM keys exist only in the TPM.

.. list-table::
   :header-rows: 1
   :widths: 15 19 24 22 20

   * - Key
     - Created with
     - Held by
     - Signs or authenticates
     - If it is lost
   * - BPF signing key, the runtime primary
     - ``shirudo genkey --keys-dir <dir>``
     - The operator host. The certificate goes into the runtime image
       (``shirudo-gen-runtime --cert``), the initrd
       (``shirudo-gen-initrd --cert``), each package it builds and the
       target's ``/var/lib/shirudo/keys/cert.der``.
     - Loaders of upatches, unload directives, tree publications, and
       vouches for further BPF signing keys.
     - An enrolled standby key signs in its place. Without a standby, a
       new key enters as the primary of a new runtime image and initrd,
       at a reboot, and every archived upatch must be signed by a key of
       the new set (`What can change when`_).
   * - Standby BPF signing key
     - ``shirudo genkey`` in a separate directory
     - The operator host. The certificate and its vouch go into
       ``keys/trusted/`` of the config image.
     - The same as the primary, once a boot has enrolled it.
     - Vouch for a new standby key.
   * - Config signing key
     - ``shirudo genkey``, or one of the BPF signing keys
     - The operator host. The certificate goes into the runtime image
       (``shirudo-gen-runtime --config-cert``), and ``init`` enrolls it
       in ``.dm-verity``.
     - The roots of config images (``shirudo-gen-image --keys-dir``),
       and of runtime images, whose signature the target does not use.
     - No new config can be signed. `Rotate a config signing key`_ needs
       only its certificate, with the new key as ``--keys-dir`` of
       ``shirudo-gen-runtime``.
   * - Repository index key
     - ``shirudo genkey``, or one of the BPF signing keys
     - The operator host. The certificate goes into
       ``etc/shirudo/bpm/keys/`` of the config image, named by
       ``key_file``.
     - The package index of a namespace (``bpm push --keys-dir``, or
       ``--index-key`` with ``--index-cert``).
     - ``bpm push`` adds no package to the index. It checks the
       published index against the key it signs with, and refuses
       ``--new-index`` where an index exists.
   * - Tenant token
     - ``openssl rand -base64 32``
     - The tree service and the enrollment service, and every config
       image of the tenant as ``etc/shirudo/tenant-token``.
     - The tenant, to both services and to the collector.
     - Every config image of the tenant holds a copy.
   * - Registry credentials
     - The registry
     - The operator's environment or auth file, for pushes. The
       targets' ``/etc/shirudo/bpm/environment`` or an auth file it
       names, for pulls.
     - The client to the registry.
     - Issue a new one at the registry.
   * - TLS keys of the registry and the services
     - Your certificate authority (CA)
     - Each server. The targets take the CA from ``BPM_OCI_CA_FILE``,
       from the config image (``enroll.ca_file``, ``ca_file`` of
       ``upatch-tree.conf``, ``OTEL_EXPORTER_OTLP_CERTIFICATE``) or from
       the system.
     - The server to the targets and the operator host. A client key
       that ``map-export.env`` names authenticates the target to the
       collector.
     - A new key with a certificate from the same CA needs no change on
       the targets.
   * - Secure Boot signing key
     - Your firmware's key hierarchy
     - The host that signs UKIs, the operator host in most deployments.
     - UKIs, which the firmware boots. shirudo does not check Secure
       Boot (:ref:`A6 <tm-a6>` in :doc:`/security/threat-model`).
     - A new shirudo build or kernel needs a new UKI, which then needs
       a key the firmware trusts.
   * - Module signing key
     - :src:`kernel/build-kernel.sh` ``--module-key``, or the kernel
       build, which generates one in its object tree
     - The kernel build host. The certificate is built into the kernel
       and written beside the packages as
       ``module-signing-cert-<release>.der``.
     - The kernel's modules. shirudo does not check which keys the
       kernel trusts for modules (:ref:`A4 <tm-a4>`).
     - The next kernel build signs with a new key.
   * - Endorsement key (EK) and attestation key (AK)
     - The TPM, from fixed templates
     - The TPM. The private parts never leave it. You record their names
       at enrollment.
     - The AK signs evidence. The EK proves at enrollment that the AK
       sits in the same TPM.
     - A new TPM needs a new enrollment.

``shirudo genkey`` writes the private key unencrypted, as PEM, to
``signing_key.pem`` with mode ``0600``, and the certificate to
``cert.der``, in a directory it creates with mode ``0700``
(:doc:`/reference/cli/genkey`). The signing commands refuse a key file
with any other mode. shirudo keeps no other copy, so the directory is
the only copy of the key until you back it up (:doc:`backup-recovery`).
``genkey --force`` deletes the previous key: create each new key in a
new directory.

A signed config revokes a BPF signing key while the target runs. It adds
one only at a boot, with a vouch from a key already in the set, and never
adds a config verification certificate.

What can change when
--------------------

.. list-table::
   :header-rows: 1
   :widths: 22 22 26 30

   * - Key
     - First provisioning
     - Signed config (``image update``)
     - New runtime image, UKI and reboot
   * - Runtime primary BPF certificate
     - Set by the runtime image.
     - Cannot change it. The config can revoke it.
     - Changes it. Every certificate in the selected config's
       ``keys/trusted`` must chain from the new primary, or init fails
       before enforcement starts. Every archived upatch must be signed
       by a key in the new set, or the boot restore fails.
   * - Vouched BPF certificates
     - Enrolled from the initial config.
     - Live activation refuses a certificate that is not in the
       ``.bpf`` keyring. Stage that config for the next boot instead.
     - Init verifies a staged config and enrolls its vouched signers
       before sealing the keyring.
   * - Revocation records
     - Applied at boot.
     - Applied at activation.
     - Kept, as part of the selected config.
   * - Config verification certificate
     - Set by the runtime image.
     - Cannot change it.
     - Use a runtime containing both old and new certificates, activate a
       config signed by the new key, then use a runtime containing only
       that key. A selected config signed by no listed key is refused.
   * - Repository index certificates
     - From the initial config.
     - Change at activation.
     - Kept, as part of the selected config.
   * - AK and EK
     - Fixed by the TPM.
     - No change.
     - No change. A different TPM needs a new enrollment.
   * - NV writer key
     - Created at boot.
     - No change.
     - A new key at every boot.

The first provisioning is the first boot with enforcement. Init has no
activation record yet and selects the config that ``config.image`` in the
runtime bootstrap file names. From then on the activation record selects
the config, and changing ``config.image`` has no effect.

Check what a target trusts
--------------------------

1. Show the certificates, the trusted set and both keyrings:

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

   ``Certificate`` is the runtime primary. The trusted set lists each
   member by its SPKI fingerprint, with the member that vouched for it.
   ``Keyring (.bpf)`` is what the kernel verifies signed loaders against:
   the serial init froze, and one key per member. ``Keyring
   (.dm-verity)`` holds the configured certificates for config roots.
   ``FROZEN`` is ``yes`` for a member ``init`` recorded; a member with
   ``no`` is trusted by the kernel all the same, and ``shirudo status``
   reports the target ``tampered``.

2. Read the same set from the status report, each certificate with the
   key that holds it. The report folds the keyring sections while
   ``KeyringSealed`` is ``OK``, so ask for them:

   .. code-block:: console

      target# shirudo status --show-full
      ...
      Keyring (.bpf):
        Serial:                272801410
        Frozen serial:         272801410  (matches)
        Certificates:          2 trusted, 0 revoked, 0 unvouched, 2 in the bpf keyring
          a8be2bb837b0f052f7652f9edf446594a5465eed614d939964ddfcc96e61ba7f
            CN=shirudo, ML-DSA-87, not before 2026-11-03
            scope none (any upatch, vouch, tree)
            key 465853497  shirudo: 30dee65057025367c4c384928bcf1e4cd8fe0265  (frozen)
          6bd6b1a28b631295a013102d358d371d52ab1c894587aedceaf02e472c88f858  (primary)
            CN=shirudo, ML-DSA-87, not before 2026-11-03
            key 91435879  shirudo: 7fa1d435249690766f8b1397122775d26f1ed92e  (frozen)
      ...

   ``unvouched`` counts certificates under ``keys/trusted`` without a
   valid vouch. A config with one is refused, so it stays 0 on a target
   that runs a config.

Vouch for a standby signer
--------------------------

A standby signer is a second BPF signing key that the initial config
enrolls, so that you can revoke the primary later and keep signing
upatches and tree publications. Include it in the first config or stage
that config on an existing target and reboot when appropriate.

1. Create the standby key in a separate directory:

   .. code-block:: console

      operator$ shirudo genkey --keys-dir=<standby-keys-dir>

2. Sign a vouch for its certificate with the primary key:

   .. code-block:: console

      operator$ shirudo keys vouch <standby-keys-dir>/cert.der \
          -o standby.vouch --keys-dir=<primary-keys-dir>

   The command prints the fingerprint of the certificate it vouched for.
   It refuses to vouch for the signing key's own certificate.

3. Put the certificate and the vouch into the config source tree under
   one name:

   .. code-block:: console

      operator$ mkdir -p config-root/keys/trusted
      operator$ cp <standby-keys-dir>/cert.der \
          config-root/keys/trusted/<standby-fingerprint>.der
      operator$ cp standby.vouch \
          config-root/keys/trusted/<standby-fingerprint>.vouch

   ``<standby-fingerprint>`` is the fingerprint that step 2 printed. Init
   pairs ``<name>.der`` with ``<name>.vouch`` by name. It refuses the whole
   config when a certificate under ``keys/trusted`` has no vouch that
   verifies, or holds a key that is not ML-DSA-87.

4. Build and sign the config as
   :doc:`/operate/deploy/boot-integration` describes. For a new target,
   use it as the initial config. For an existing target, stage it:

   .. code-block:: console

      target# shirudo image stage <prefix>
      target# shirudo image status

   Staging verifies the image and vouches but does not enroll the new
   signer, activate the config or extend the TPM. The next planned boot
   selects and verifies it before enrolling keys. Cancel a staged
   selection with ``shirudo image stage --cancel``.

5. After the planned reboot, check that ``shirudo keys`` on the target lists
   the standby signer in the trusted set and the ``.bpf`` keyring.

Once both signers are enrolled, switch signing to the standby key.
For the first tree publication signed by it, verify the previous
publication with the old certificate:

.. code-block:: console

   operator$ shirudo bpm tree append <package> oci://<registry>/<tree> \
       --tree-id <tree-id> --keys-dir <standby-keys-dir> \
       --previous-cert <primary-keys-dir>/cert.der

The new publication is signed by the standby key. Later appends use that
key for both checks and can omit ``--previous-cert``. Targets accept
either enrolled signer during the overlap. Replace upatches signed by the
old key before activating a config that revokes it.

On a target, ``shirudo keys add`` and ``shirudo bpm key add`` refuse to
change the trusted set, and ``shirudo keys revoke`` always refuses. The
signed config is the only way in.

Revoke a signer
---------------

Revocation goes through a signed config. Activation removes the key
from the kernel at once.

1. Print the fingerprint of the certificate to revoke:

   .. code-block:: console

      operator$ shirudo bpm key fingerprint <revoked-cert.der>

   The command prints the 64-character SPKI fingerprint, the value
   ``shirudo keys`` prints as ``Fingerprint``.

2. Add a revocation record to the config source tree:

   .. code-block:: console

      operator$ mkdir -p config-root/keys/revoked
      operator$ cp <revoked-cert.der> config-root/keys/revoked/<fingerprint>.der

   The file name must be the lowercase fingerprint with ``.der``, and the
   file must hold that certificate. Init and ``image update`` refuse any
   other entry under ``keys/revoked``.

3. Build and sign the config under a new prefix, and check it offline:

   .. code-block:: console

      operator$ shirudo-gen-image --source config-root --output revoke-1 \
          --keys-dir <config-keys-dir> --kind config
      operator$ shirudo image verify revoke-1 --cert <config-keys-dir>/cert.der

4. Copy ``revoke-1.img``, ``revoke-1.verity``, ``revoke-1.roothash`` and
   ``revoke-1.p7s`` to the target.

5. Activate the config on the target:

   .. code-block:: console

      target# shirudo image update <path>/revoke-1

   ``<path>`` is where you copied the files. ``image update`` also takes
   an ``https://`` prefix. On success it exits 0 and logs the revocation
   and each upatch it purges.

6. Check the result:

   .. code-block:: console

      target# shirudo keys
      target# shirudo status --include-eventlog

   The trusted set no longer lists the key, the revoked count went up, and
   the eventlog shows a ``key_revoke`` record followed by a
   ``upatch_unload`` record for each loaded upatch the key signed.

Leaving a certificate out of a config does not revoke it: its key stays
in the ``.bpf`` keyring until the next boot. Revoke it with a record.

``image update`` validates the whole config before it measures anything.
It refuses a config whose set would be empty after the revocation, a
certificate under ``keys/trusted`` without a valid vouch, and a member
that is not in the ``.bpf`` keyring. A refused config leaves the active
config, the ``.bpf`` keyring and the config PCR as they were.

What a revocation does
~~~~~~~~~~~~~~~~~~~~~~

At activation, in this order:

1. shirudo records an ``UPDATE`` event for the config in the config PCR.
2. When the revoked key is in the ``.bpf`` keyring, shirudo unlinks it,
   extends the measurement register with a ``key_revoke`` event and
   appends the record to the eventlog.
3. For every archived upatch the revoked key signed, shirudo unloads it
   when it is loaded, with a measured ``upatch_unload`` event whose
   reason is ``key_revoke``, and removes it from the archive. An archived
   upatch that is not loaded is removed without an event.

At a later boot with the same config, the revocation is not a separate
event. Init enrolls the runtime primary in any case, because the boot
needs it until the config is active, and unlinks it again when the
config revokes it. It removes the archived upatches the revoked keys
signed before it restores the archive. The init event covers the set
after revocation, so ``shirudo attest predict`` takes the remaining
certificates only. :doc:`/operate/run/attest` shows how to predict the
register, and ``--event=revoke:<label>=<cert-sha256>`` adds a revocation
made after boot.

Rotate a config signing key
----------------------------

Use an overlap period so the selected config remains verifiable while
signing changes from C to D.

1. Create D on the operator and build a runtime with both certificates:

   .. code-block:: console

      operator$ shirudo genkey --keys-dir <config-D>
      operator$ shirudo-gen-runtime --binary <runtime-binary> \
          --bootstrap-binary <target-binary> \
          --bootstrap-conf runtime.conf --cert <bpf-cert> \
          --config-cert <config-C>/cert.der \
          --config-cert <config-D>/cert.der \
          --keys-dir <config-C> --output runtime-CD

   The repeated option puts both config certificates on the runtime
   image and lists them in its bootstrap settings. Init enrolls both
   before sealing ``.dm-verity``.

2. Deploy the runtime and a UKI naming its root hash as
   :doc:`upgrade` describes, then reboot when appropriate. The selected
   C-signed config still verifies.

3. Build a config with D and activate it:

   .. code-block:: console

      operator$ shirudo-gen-image --source <config-root> --output config-D \
          --keys-dir <config-D> --kind config
      target# shirudo image update <path>/config-D

   Build a fresh image with a new root hash, not just a new signature over
   an old cached image. The cache keeps the signature already stored for
   a root. Verify ``shirudo image status`` and ``shirudo keys`` before
   retiring C.

4. Build and deploy another runtime and UKI with only D's certificate.
   After the planned reboot the selected D-signed config verifies, and
   C is no longer in the config keyring.

No target command enrolls a config certificate or removes one live.
Signatures by either enrolled key work during the overlap; two
signatures on one image are not required.

Respond to a compromised key
----------------------------

A key is compromised when someone other than you may hold its private
part. Until a target has acted on your response, the holder can do there
what :doc:`/security/threat-model` gives for :ref:`ADV-F <tm-adv-f>`,
the holder of a BPF signing key, and :ref:`A7 <tm-a7>`, the holder of a
config signing key. A target that has not received the change still
trusts the key (:ref:`R13 <tm-r13>`), so check every target with
evidence afterwards (:doc:`/operate/run/attest`). When one key holds
several roles, follow the steps of each role.

A BPF signing key
~~~~~~~~~~~~~~~~~

Every target whose ``.bpf`` keyring holds the key loads any loader it
signs, and its tree sync accepts publications it signs, until a config
that revokes the key is active there. ``image update`` refuses a config
whose set would be empty after the revocation, so the steps depend on
whether every target has a second signer enrolled.

With a second signer enrolled:

1. With the second key, sign replacements for the upatches that the
   compromised key signed, and publish them. Pass the compromised key's
   certificate as ``--previous-cert`` to the first ``bpm tree append``
   that the second key signs, as `Vouch for a standby signer`_ shows.
   Targets take every segment that the append's head reaches by digest
   on the head's signature alone, whether another key signed the segment
   or none did, so read the tree with ``bpm tree show --walk`` first and
   append only to a history you published.
   ``bpm install`` and ``bpm upgrade`` take a package only when its
   ``cert.der`` holds the key of the target's
   ``/var/lib/shirudo/keys/cert.der``, so a package that the second key
   signs installs only where that file holds the second key's
   certificate (:doc:`/reference/formats/bpm-formats`).

2. Build a config that revokes the compromised key, as `Revoke a
   signer`_ describes. Revoke as well each certificate that the
   compromised key vouched for and that you no longer trust: a revoked
   key's vouch still admits the certificate it vouched for
   (:ref:`U13 <tm-u13>`).

3. Activate the config on every target with ``shirudo image update``.
   The activation unlinks the key from ``.bpf``, extends the register
   with a ``key_revoke`` event, and unloads and removes every upatch the
   key signed (`What a revocation does`_).

4. Check each target: ``shirudo keys`` no longer lists the key, and the
   evidence passes ``shirudo attest verify`` with the new config root and
   a register predicted with ``--event=revoke:<label>=<cert-sha256>``.

5. When the compromised key is the runtime primary, ``init`` enrolls it
   at every boot and unlinks it again once the selected config revokes
   it, so an older config that a change to the selection journal brings
   back keeps it trusted (:ref:`R14 <tm-r14>`). Build a runtime image
   and an initrd with the second key's certificate as ``--cert``, and
   boot them as :doc:`upgrade` describes. Every certificate under
   ``keys/trusted`` of the selected config must then chain from the
   second key (`What can change when`_).

Without a second signer:

1. Create a new key with ``shirudo genkey`` in a new directory, and
   vouch for it with the compromised key. Build a config that lists the
   new certificate under ``keys/trusted`` and revokes the compromised
   key. The vouch still admits the new key once its voucher is revoked
   (:ref:`U13 <tm-u13>`).

2. Stage the config on each target with ``shirudo image stage``, and
   reboot the target. ``image update`` refuses the config, because the
   new key is not in ``.bpf``. From that boot on, the target trusts the
   new key and not the compromised key, and ``init`` removes the
   archived upatches the compromised key signed before it restores the
   archive. A target trusts the compromised key until it reboots.

3. Publish replacements signed by the new key, as step 1 above
   describes.

4. Check each target: ``shirudo keys`` no longer lists the compromised
   key, and the evidence passes ``shirudo attest verify`` with a register
   that ``attest predict`` gives for the remaining certificates (`What a
   revocation does`_).

5. Replace the runtime primary as step 5 above describes.

A config signing key
~~~~~~~~~~~~~~~~~~~~

Every target whose runtime image lists the certificate verifies a config
the compromised key signs. Such a config becomes active where root runs
``image update`` with it, or where a change to the selection journal
selects it from the cache at a boot (:ref:`R14 <tm-r14>`). It chooses
repositories and their certificates, the upatch tree, revocations,
export endpoints and the enrollment and tenant settings. It adds a BPF
signer only with a vouch from a key in the set (:ref:`A7 <tm-a7>`).

1. Create a new config signing key and rotate to it, as `Rotate a config
   signing key`_ describes. Until the last step of the rotation, the
   targets accept configs the compromised key signs.

2. Before the last step, verify evidence from each target with
   ``--expect-config-root`` and ``--expect-config-pcr``, naming the
   config you activated. A target that runs another config fails the
   check. A runtime image without the compromised certificate makes
   ``init`` refuse a selected config that key signed.

A tenant token
~~~~~~~~~~~~~~

Whoever holds a tenant token can send the enrollment service requests in
the tenant's name (:ref:`R26 <tm-r26>`), learn from the tree service
which tree an attestation key of the tenant follows when the holder
knows the key's name (:ref:`R28 <tm-r28>`), and send telemetry with the
token. Every config image of the tenant carries the token, so anyone who
can read one of them holds it.

1. Make a new token, and add it to both services next to the old one
   (:doc:`/operate/run/services`).

2. Build the tenant's config images with the new token, and activate
   them on every target of the tenant with ``shirudo image update``.

3. Each target enrolls again with the new token at its next run of
   ``shirudo attest enroll``: at the next boot, or when you run it.

4. Remove the old token from both services once every target of the
   tenant runs a config with the new token. The keepalive's
   ``config_root`` shows which config a target runs.

5. Read the enrollment service's records and log for requests made with
   the old token after it leaked.

A registry credential
~~~~~~~~~~~~~~~~~~~~~

A credential with write access lets its holder change what the registry
serves. The holder cannot sign, but can withhold and replay signed
content, and make the next ``bpm push`` or ``bpm tree append`` build on
an older index or publication (:ref:`R8 <tm-r8>`). The targets'
credential is in ``/etc/shirudo/bpm/environment``, or an auth file it
names, on every target, where root can read it.

1. Issue a new credential at the registry. For the targets, write it to
   ``/etc/shirudo/bpm/environment``, or to the auth file it names, on
   every target. Then revoke the old credential at the registry. A target
   that still holds the old credential then fails its package and tree
   updates.

2. Compare the index the registry serves with the versions you
   released, and the tree with your publications. Pass the manifest
   digest of your last publication as ``--parent-digest`` to the next
   ``bpm tree append``, so that it extends only that generation.

A TLS key or a certificate authority
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The key of a server, or of a CA a target trusts, lets its holder answer
in the server's place. As the registry, it can withhold and replay
signed content (:ref:`R8 <tm-r8>`). As the tree service, it names the
tree a target follows (:ref:`R28 <tm-r28>`). As the enrollment service,
it answers ``enrolled``, and the target asks no more. As the collector,
it receives the telemetry and the tenant token, so handle the token as
leaked too.

1. Replace the server's key and certificate.

2. When the CA is compromised, replace the CA file the targets take:
   ``BPM_OCI_CA_FILE`` in ``/etc/shirudo/bpm/environment`` for the
   registry, and the files of the config image for the services and the
   collector, activated with ``shirudo image update``.

A compromised Secure Boot key or module signing key is outside shirudo,
which checks neither the Secure Boot chain (:ref:`A6 <tm-a6>`) nor the
keys the kernel trusts for modules (:ref:`A4 <tm-a4>`). A UKI other than
yours changes the PCR values that ``init`` records when it binds the
register, which ``attest verify`` pins with ``--expect-bind-pcr``.

Limits
------

- A live config activation cannot enroll a BPF key. Stage the config
  and reboot instead.
- A config certificate changes only with the authenticated runtime image
  and a reboot. Removing the old key before changing the selected
  config makes init refuse that config.
- Revoking a BPF signer purges upatches it signed. Plan their replacement
  before retiring the signer.
- A config with revocation records is not activated while
  ``/var/lib/shirudo/upatches`` holds an archive no signer can be read
  from. ``shirudo image update`` then prints ``keys revoke:
  <name>.upatch names no signer: <error>; nothing revoked`` and refuses
  the config before it unlinks a key or measures the revocation. A boot
  does not refuse: ``init`` logs ``keys revoke: <name>.upatch is left
  for boot-restore to ignore`` and completes. An archive that does not
  parse is then not restored, and ``shirudo status`` does not report it:
  the node reads ``ok`` with a loaded set, in ``status`` and in the
  keepalive, that is one upatch short.
- Vouches are historical authorizations. Revoking A does not
  automatically revoke B merely because A vouched for it. After a
  compromise, the config signer must explicitly revoke any certificate
  whose authorization is no longer trusted.
- A certificate's validity dates do not end its trust. shirudo verifies
  vouches and index and tree signatures without checking them.
- Older signed configs can still be selected. Local rollback prevention
  is not provided; a verifier must check the approved config root and
  boot measurements. See :doc:`/security/threat-model`.

Next steps
----------

- :doc:`/operate/run/attest` to enroll a target and verify evidence
- :doc:`/operate/run/deliver-packages` for repositories and their keys
- :doc:`/reference/cli/keys` and :doc:`/reference/cli/image` for the
  command options
- :doc:`/security/cryptography` for the algorithms
