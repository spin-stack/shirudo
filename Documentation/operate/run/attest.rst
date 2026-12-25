..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators, SecOps

Attest targets
==============

``shirudo status`` is the target's own account of itself, and a target
that root controls can say anything. Attestation gives you an account
the target cannot forge: the TPM signs the measurement register and the
PCRs for a nonce you chose, and you check the signature and the values
on the operator host against what you installed.

This page enrolls a target once, then collects and verifies evidence.
Enrollment records the names of the TPM's attestation key and
endorsement key, and there are three ways to trust them:

- `Enroll from a target activation`_: the target answers a credential
  challenge, which the TPM can answer only when the attestation key is in
  the TPM that holds an endorsement key you vouch for. Use it when the
  TPM has a manufacturer's endorsement certificate or you hold its
  endorsement key name.
- `Enroll from a builder's records`_: the hypervisor or provisioning step
  that created the TPM's keys records their names before handover, with
  no exchange with the target. Use it when you trust that builder.
- `Enroll through an enrollment service`_: the target runs the
  activation itself, at boot, with a service that vouches for its
  endorsement key from the EC2 API or from your inventory. Use it for
  more targets than you want to enroll by hand.

Either way, every later verification pins those names. The checks
mean something only when you pin the values the target reports about
itself, so the verification step lists the options you must pass.

Before you begin
----------------

- The operator package on the operator host. ``attest verify``,
  ``attest predict`` and ``attest challenge`` run there, offline. They
  need no TPM. A target running shirudo refuses any argument that starts
  with ``--cert``, so do not run them on a target.
- A target that completed init: ``shirudo status`` reports ``ok``.
  :doc:`/operate/run/read-status` explains the report.
- On the target, ``shirudo`` is the runtime image's binary, as
  :ref:`runtime-invocation` sets up.
- For enrollment: the PEM bundle of your TPM manufacturer's
  endorsement key issuers, or the endorsement key name from an
  inventory you trust.
- Your records of what the target runs: the certificates it enrolled,
  the upatches it restored at boot, every load and unload since, and the
  root hash of the config you activated.

What a verifier must pin
------------------------

``shirudo attest verify`` checks that the evidence is consistent and
signed by a TPM. Whether it is the right TPM and the right state is up
to the options you pass. Without them, any TPM that signs a consistent
document passes, as `A verify that pins no key or state`_ shows.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Option
     - What it pins
   * - ``--ak-name=<ak-name>``
     - Required. The attestation key that signed the quote and the
       register certification is the one you enrolled. Without it, any
       TPM's key passes.
   * - ``--expect-bind-pcr=9=<pcr9>`` and ``--expect-bind-pcr=11=<pcr11>``
     - Required. The PCR values the register was bound to at init. PCR
       11 holds the ``enter-initrd`` phase only while the initrd runs, so
       the PCR 11 value proves that init bound the register from the
       initrd. Without them, verify recomputes the register's name from
       the values the target recorded about itself.
   * - ``--require-initrd``
     - Optional. The init record says the binding was made in the
       initrd. The record is the target's own word, so this option does
       not replace ``--expect-bind-pcr=11``.
   * - ``--expect-chain=<register>``, or ``--cert=`` with ``--upatch=``
     - Required, one of the two. The register equals the value you
       predicted for the certificates, the boot set and the events you
       expect. Without either, no state is checked.
   * - ``--expect-config-root=<config-root>`` with
       ``--expect-config-pcr=<config-pcr>``
     - Required. The config the target activated is the one you
       approved, recorded in the PCR the runtime bootstrap file names.
       The first option needs the second.
   * - ``--ek-name=<ek-name>``
     - Optional. The endorsement key in the evidence is the enrolled
       one.
   * - ``--require-p384-ek``
     - Optional. The endorsement key in the evidence is on P-384.
       Without it, verify notes a key on RSA-2048 and passes. Use it
       for targets whose TPM has the key on P-384, so that a target
       cannot answer with the weaker one.
   * - ``--expect-credential=<credential>``
     - At enrollment. The attestation key activated the credential you
       made for it under the endorsement key. Needs ``--ak-name``.
   * - ``--allow-runtime-events``
     - Optional. With ``--cert=``, accepts any number of loads, unloads,
       revocations and tree operations after boot, as long as each one
       replays and derives from its own fields. It does not compare them
       with anything you expect. Pin runtime events with
       ``--expect-chain`` instead.
   * - ``--strict-anchor``
     - Optional. Nothing was extended into PCR 9 after the register's
       anchor. Without it, verify notes further measurements and passes.

Record these values for each target. Each comes from its own source and
changes for its own reason, and a verify against an old value fails.

.. list-table:: Values to record for each target
   :header-rows: 1
   :widths: 22 24 30 24

   * - Value
     - Option
     - Where you get it
     - Changes when
   * - Attestation key name
     - ``--ak-name``
     - Enrollment, `Enroll from a target activation`_ or `Enroll from a
       builder's records`_.
     - The TPM changes, or a virtual TPM gets fresh state.
   * - Endorsement key name
     - ``--ek-name``
     - Enrollment, as above.
     - As above.
   * - PCR 9 and PCR 11 at the binding
     - ``--expect-bind-pcr=9=`` and ``--expect-bind-pcr=11=``
     - ``tpm.pcr_before`` and ``tpm.phase_before`` of ``shirudo status
       --json`` on a boot of the same UKI on a host you trust, see
       `Verify evidence`_.
     - The UKI changes: a new kernel, initrd, command line or runtime
       image.
   * - Register
     - ``--expect-chain=``
     - ``shirudo attest predict`` from your records, see `Predict the
       register`_.
     - Every boot set change, load, unload, revocation and tree
       operation.
   * - Config root
     - ``--expect-config-root=``
     - ``<prefix>.roothash`` of the config you activated.
     - Every config you activate, live or by staging it and a reboot.
   * - Config PCR
     - ``--expect-config-pcr=``
     - ``config.pcr`` of the runtime bootstrap file.
     - A runtime image with another ``config.pcr``.

Enroll from a target activation
-------------------------------

Enroll a target once per TPM. You record the name of its attestation
key and prove that the key sits in the same TPM as an endorsement key
you trust. When a builder you trust created the TPM's keys, its records
can take the place of these steps (`Enroll from a builder's records`_).
Figure 1 shows the steps: two runs of ``attest``, each with its own
nonce, and a challenge in between.

.. figure:: /images/operate-attest-activation.svg
   :alt: The operator sends a nonce; the target has the TPM create the
         attestation key and the endorsement key and returns enroll.json.
         The operator makes a challenge for an endorsement key it vouches
         for and sends it with a second nonce. The TPM releases the
         credential only to that attestation key under that endorsement
         key, and the target returns answer.json. The operator verifies
         the credential and records both names in its inventory.

   Figure 1. Enrolling through credential activation. The TPM proves to
   the operator that the attestation key (AK) is in it, under its
   endorsement key (EK).

1. Choose a nonce on the operator host:

   .. code-block:: console

      operator$ openssl rand -hex 32

2. Collect evidence on the target, with that nonce:

   .. code-block:: console

      target# shirudo attest --nonce=<nonce> --output=enroll.json

   ``<nonce>`` is the hex string from step 1. The command prints no
   output on success and writes the file with mode ``0600``. Copy
   ``enroll.json`` to the operator host.

3. Read the names of the attestation key and the endorsement key:

   .. code-block:: console

      operator$ jq -r .ak.name enroll.json
      operator$ jq -r .ek.name enroll.json

4. Make a credential challenge for that attestation key under the
   endorsement key:

   .. code-block:: console

      operator$ shirudo attest challenge --evidence=enroll.json \
          --ak-name=<ak-name> --ek-ca=<ek-issuers.pem> --output=challenge.json

   ``<ak-name>`` is the name from step 3. ``<ek-issuers.pem>`` is your
   manufacturer's issuer bundle. The endorsement certificate in the
   evidence must chain to it. A TPM without an endorsement certificate,
   as virtual TPMs usually are, needs ``--ek-name=<ek-name>`` from an
   inventory you trust instead. ``--trust-presented-ek`` waives the
   check and proves only that the same TPM answers each time. The
   report says whether the endorsement key is on P-384. A target
   presents that key unless the TPM's only endorsement certificate is
   for a key on RSA-2048; add ``--require-p384-ek`` to make no
   challenge for such a key. The command prints its checks and
   ``Verdict: OK``, then the path it wrote under ``Challenge:`` and the
   credential under ``Credential:``. Keep the credential on the operator
   host.

5. Copy ``challenge.json`` to the target and answer it, with a new
   nonce:

   .. code-block:: console

      target# shirudo attest --nonce=<nonce-2> --challenge=challenge.json \
          --output=answer.json

   The TPM can recover the credential only when the attestation key and
   the endorsement key are in it. The command refuses with
   ``attest: the TPM refused the challenge; the attestation key or the
   endorsement key is not this TPM's`` otherwise.

6. Verify the answer on the operator host:

   .. code-block:: console

      operator$ shirudo attest verify --evidence=answer.json --nonce=<nonce-2> \
          --ak-name=<ak-name> --ek-name=<ek-name> --expect-credential=<credential>

   The report must contain
   ``OK    attestation key: activated the credential made for it under the endorsement key``
   and end with ``Verdict: OK``.

7. Record ``<ak-name>`` and ``<ek-name>`` for this target in your
   inventory. Every later verification pins them.

8. If you run the keepalive backend, mark the key as enrolled, so that
   the node reads ``enrolled`` rather than ``untrusted``
   (:doc:`/operate/backend/index`):

   .. code-block:: console

      operator$ clickhouse-client --query "INSERT INTO shirudo.nodes \
          (ak_name, trust) VALUES ('<ak-name>', 'enrolled')"

Enroll from a builder's records
-------------------------------

Credential activation lets you learn from the target that its
attestation key is in a TPM you trust. When a builder you trust controls
the TPM before the target gets it, such as the hypervisor that creates a
virtual TPM or a provisioning step before deployment, the builder can
record the names itself, and enrollment needs no challenge.

The builder then becomes part of what you trust, and for a virtual TPM
so does the host that runs it. The attestation key's name is trusted
because the builder saw the key created in that TPM, and the key is fixed
to it, so no other TPM can sign with it. Nothing in the evidence ties the
endorsement key to the attestation key on this path: ``--ek-name`` checks
only the endorsement key the target reports.

Figure 2 shows the path: the builder records the names once, before
handover, and every attestation after that is a nonce, the evidence and a
verify that pins them.

.. figure:: /images/operate-attest-builder.svg
   :alt: Before handover, the builder has the TPM create the attestation
         key and the endorsement key from attest's templates and gives
         their names to the operator's inventory. For every attestation,
         the operator sends a nonce, the target has the TPM create the
         same attestation key, certify the registers on both sides of a
         PCR quote, and return the evidence document, which the
         operator verifies with the recorded names. There is no
         credential challenge.

   Figure 2. Enrolling from a builder's records. The builder, not the
   TPM, vouches for the names of the attestation key (AK) and the
   endorsement key (EK).

The steps below are for a virtual TPM run by swtpm, before the guest's
first boot. They need swtpm and tpm2-tools on the builder host.
``<state-dir>`` is the directory that holds the guest's TPM state, the
one QEMU's or libvirt's swtpm will use.

1. Create the TPM state, unless the guest already has some:

   .. code-block:: console

      builder$ swtpm_setup --tpm2 --tpmstate <state-dir> --createek

2. Run swtpm on that state, with the guest stopped:

   .. code-block:: console

      builder$ swtpm socket --tpm2 --tpmstate dir=<state-dir> \
          --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
          --flags not-need-init,startup-clear --pid file=swtpm.pid --daemon
      builder$ export TPM2TOOLS_TCTI=swtpm:port=2321

3. Create the attestation key from the template ``attest`` uses, and save
   its public area:

   .. code-block:: console

      builder$ tpm2_createprimary -C e -g sha256 -G ecc384:ecdsa-sha384:null \
          -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|sign' \
          -c ak.ctx
      builder$ tpm2_readpublic -c ak.ctx -o ak.pub
      builder$ tpm2_flushcontext -t

4. Create the endorsement key from the TCG high-range P-384 template,
   and save its public area:

   .. code-block:: console

      builder$ tpm2_createek -c - -G ecc384 -u ek.pub

   The evidence carries the P-384 endorsement key unless the TPM's only
   endorsement certificate is RSA; use ``-G rsa`` for such a TPM, and
   ``000b`` and the SHA-256 for its name below.

5. Compute the two names, the SHA-256 of the attestation key's public
   area and the SHA-384 of the endorsement key's:

   .. code-block:: console

      builder$ echo 000b$(tail -c +3 ak.pub | sha256sum | cut -c1-64)
      builder$ echo 000c$(tail -c +3 ek.pub | sha384sum | cut -c1-96)

   The first line is ``<ak-name>``, the second ``<ek-name>``.

6. Shut the TPM down in order and stop swtpm, which saves the state.
   swtpm releases ``<state-dir>`` only when its process exits, so wait
   for that before the guest's swtpm opens it, then start the guest:

   .. code-block:: console

      builder$ tpm2_shutdown
      builder$ pid=$(cat swtpm.pid)
      builder$ swtpm_ioctl --tcp :2322 -s
      builder$ while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done

7. Record both names for this target in your inventory. Take them from
   the builder, never from the target.

8. If you run the keepalive backend, enroll the key from the builder's
   names with :doc:`/operate/backend/run/jobs/enroll-put`, which also
   names the node, files it under its tenant and keeps the binding. The
   tenant is one you added with
   :doc:`/operate/backend/run/jobs/tenants-put`. It can run before the
   target first boots; its first keepalive joins it:

   .. code-block:: console

      operator$ printf '{"source": "%s", "tenant": "%s", "nodes": [{"ak_name": "%s", "ek_name": "%s", "node_id": "%s"}]}' \
          <builder> <tenant> <ak-name> <ek-name> <node-id> | tools/backend/jobs/enroll-put -

9. Verify every evidence document with the recorded names, as
   `Verify evidence`_ shows. There is no credential to expect:

   .. code-block:: console

      operator$ shirudo attest verify --evidence=ev.json --nonce=<nonce> \
          --ak-name=<ak-name> --ek-name=<ek-name> \
          --expect-bind-pcr=9=<pcr9> --expect-bind-pcr=11=<pcr11> \
          --require-initrd --expect-chain=<register> \
          --expect-config-root=<config-root> --expect-config-pcr=<config-pcr>

For a physical TPM a provisioning step controls, skip steps 1, 2 and 6
and leave ``TPM2TOOLS_TCTI`` unset, so that tpm2-tools uses the TPM
device. The names are the TPM's own and stay with it.

A virtual TPM cloned with its state presents the original's keys, so give
each clone fresh state and record its own names. A migration that keeps
the state keeps the names, and ``TPM2_Clear`` changes neither.

A builder that records only the endorsement key's name still saves the
endorsement certificate check: pass that name as ``--ek-name`` in step 4
of `Enroll from a target activation`_, and the challenge proves that the
attestation key is in that TPM.

Enroll through an enrollment service
------------------------------------

The two paths above take an operator for each target. With an
enrollment service a target does the activation itself: ``shirudo
attest enroll`` sends the service the name of its attestation key and
what it claims to be, answers the credential challenge the service
makes for the endorsement key it vouches for, and the service verifies
the answer and records the binding in the backend.

1. Run the service where the targets reach it, with a policy that says
   which machines are yours. shirudo ships no enrollment service, and
   :doc:`/operate/run/services` says what yours must check and answer.

2. Put the certificate of the authority that issued the service's TLS
   certificate into the config image's source tree, for example as
   ``etc/shirudo/enroll-ca.pem``, and add the settings to its
   ``etc/shirudo/shirudo.conf``:

   .. code-block:: none

      enroll.url = https://enroll.example:8443
      enroll.provider = tpm
      enroll.ca_file = /etc/shirudo/enroll-ca.pem
      tenant.token_file = /etc/shirudo/tenant-token

   ``enroll.provider`` is ``aws`` on an EC2 instance with a NitroTPM and
   ``tpm`` on a machine whose TPM holds an endorsement certificate.
   ``etc/shirudo/tenant-token`` holds the token of the tenant the node
   enrolls into, as the service's operator gave it to you, with mode
   ``0600``: anyone who can read the image can read the token
   (:doc:`/reference/configuration`). Leave ``tenant.token_file`` out
   for a service that enrolls keys without a token.
   Build, sign and activate the image
   (:doc:`/operate/run/deliver-packages`).

3. Boot the target. ``shirudo-enroll.service`` runs ``shirudo attest
   enroll`` after ``init`` and tries again until the service has
   enrolled the key. It stops when the service refuses the key or the
   settings are invalid (:doc:`/reference/systemd-units`). To enroll at
   once:

   .. code-block:: console

      target# shirudo attest enroll

   On success the command leaves standard output empty and logs
   ``attest enroll: enrolled as <node>``. A failure names its kind in
   parentheses (:doc:`/reference/cli/attest-enroll`).

4. Read the result on the target:

   .. code-block:: console

      target# shirudo status

   and in the backend, where the node reads ``enrolled`` in place of
   ``untrusted``.

The target enrolls once for its attestation key, service and tenant
token, and later boots find ``/var/lib/shirudo/enrolled`` and send the
service no request. A release that changes the attestation key's
template, as the one that gave it ``noDA`` did, changes its name: the
target enrolls again, and a name pinned before no longer matches. What
the target reports about its enrollment is what the service told it. The
evidence that the key is in a TPM of yours is the answer the service
verified, which verifies again offline with the nonce and the credential
of its challenge.

Every later verification still pins the names, as after the other two
paths: take ``ak_name`` and ``ek_name`` from ``shirudo.enrollments``.

Predict the register
--------------------

Compute the register value the target should hold from your own
records, never from the target's eventlog.

1. Read the payload digest of every upatch you loaded after boot:

   .. code-block:: console

      operator$ shirudo upatch info --json <upatch> | jq -r .payload_sha256

   ``<upatch>`` is the ``.upatch`` file you loaded.

2. Predict the register:

   .. code-block:: console

      operator$ shirudo attest predict --cert cert.der --cert own.der \
          --event load:basic=46f3d9f5f6568bddb7692cad28e99a86a3104192d8a2251f9ef9ec6d593c2035
      Set digest:            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
      Init event:            cb206abf8e514bc714fc69f372d464d2c7512f1489431aed2319551c5ed34b9a
      Register at boot:      d1bdb80f7c0cfc1560f0a5a0b974d282bfd05fc95852b7649d59a054b450aa51
      Register after events: ff0eb201e073fdeeba80a4b268f039bea58ec6dd2998e6651c4834ee99f3e103
      NV name:               none
      Anchor:                none
      PCR after anchor:      none

   Pass one ``--cert=`` for each certificate the target enrolled: the
   runtime primary and each vouched certificate of the selected config,
   without the revoked ones. Pass one ``--upatch=`` for each upatch the
   target restored at boot. Pass one ``--event=`` for each change after
   boot, in
   order: ``load:<name>=<payload-sha256>``,
   ``unload:<name>=<payload-sha256>``,
   ``revoke:<label>=<cert-sha256>``, ``tree:<seq>=<digest>`` or
   ``tree-leave:<tree-id>@<seq>=<projection-root>``.

   ``Set digest:`` covers the boot set, ``Init event:`` is the init
   record's digest and ``Register at boot:`` is the register right after
   init. ``Register after events:`` is the value to pin with
   ``--expect-chain``. Without events, pin ``Register at boot:``. The
   test target in the example enrolled two certificates, ``cert.der`` and
   ``own.der``, restored no upatch at boot and loaded one after.

A target that follows a upatch tree extends its register at every sync
that applies an operation. `Attest a target that follows a upatch
tree`_ says where its values come from.

Collect evidence
----------------

1. Choose a fresh nonce on the operator host:

   .. code-block:: console

      operator$ openssl rand -hex 32

2. Collect the evidence on the target:

   .. code-block:: console

      target# shirudo attest --nonce=<nonce> --output=ev.json

   The evidence holds the TPM quote of PCRs 0 to 7, 9 and 11 to 15, the
   certified register, this boot's eventlog records and the config
   activation history. ``--pcrs=`` selects other PCRs. The command
   refuses while a config activation is pending or cannot be verified,
   and when the register is not bound this boot.

3. Copy ``ev.json`` to the operator host.

Verify evidence
---------------

1. Get the binding values for the UKI the target booted: the PCR 9 and
   PCR 11 values at the moment init bound the register. Record them from
   a boot of the same UKI on a host you trust, where they are the
   ``tpm.pcr_before`` and ``tpm.phase_before`` fields of
   ``shirudo status --json``. systemd's
   ``systemd-measure calculate --phase=enter-initrd`` also computes the
   PCR 11 value from the UKI's sections.

2. Verify the evidence with every value pinned:

   .. code-block:: console

      operator$ shirudo attest verify --evidence=ev.json --nonce=<nonce> \
          --ak-name=<ak-name> --ek-name=<ek-name> \
          --expect-bind-pcr=9=<pcr9> --expect-bind-pcr=11=<pcr11> \
          --require-initrd --expect-chain=<register> \
          --expect-config-root=<config-root> --expect-config-pcr=<config-pcr>

   ``<register>`` is the value from `Predict the register`_.
   ``<config-root>`` is the content of ``<prefix>.roothash`` of the config
   you activated. ``<config-pcr>`` is ``config.pcr`` of the runtime
   bootstrap file.

3. Check the exit status: 0 for ``Verdict: OK``, 1 for ``Verdict: FAIL``
   and 2 for a usage error or a file that is not an evidence document.

The report prints one line per check, ``OK`` or ``FAIL``, and ``NOTE``
lines, which are not checks and do not count toward the verdict. This
is a real report from a test target, verified with ``--ak-name`` and
``--expect-chain`` only:

.. code-block:: console

   operator$ shirudo attest verify --evidence=ev.json --nonce=$NONCE \
       --ak-name=<ak-name> --expect-chain=<register>
     OK    nonce matches the request
     OK    attestation key: restricted, fixed to this TPM
     OK    attestation key: name matches its public area
     OK    attestation key: the pinned key
     OK    endorsement key: name matches its public area
     OK    endorsement key: TCG high-range P-384 template under the endorsement policy
     OK    endorsement key: on P-384
     OK    quote: ECDSA signature by the attestation key
     OK    quote: signed by the key as an endorsement primary
     OK    quote: carries the nonce
     OK    quote: covers the PCRs the document lists
     OK    quote: PCR digest matches the listed values
     OK    register: ECDSA signature by the attestation key
     OK    register: signed by the key as an endorsement primary
     OK    register: carries the nonce
     OK    register: certification names the listed index
     OK    register: certified contents match the listed value
     OK    quote and certification are of one TPM boot
     OK    register after quote: ECDSA signature by the attestation key
     OK    register after quote: signed by the key as an endorsement primary
     OK    register after quote: carries the nonce
     OK    register after quote: same index and value on both sides of the PCR quote
     OK    config: config root history matches the quoted PCR
     NOTE  config root has no operator approval; use --expect-config-root with --expect-config-pcr
     NOTE  config records a selection; operation completion depends on trusted runtime guards
     OK    eventlog: this boot has an init record
     OK    register: the document names index 0x01818E00 and PCRs 9 and 11
     OK    register: public area is bound to PCRs 9 and 11 as recorded
     NOTE  binding: made in the initrd
     OK    eventlog: one init record for this TPM reset (1 this boot)
     OK    register: init record is of the TPM's current reset count
     OK    eventlog: 2 records replay to the certified value
     OK    anchor: record digest matches the index name
     OK    anchor: PCR 9 equals the recorded value extended by the anchor
     OK    state: register equals the expected value
     NOTE  event after boot: upatch_load basic
   Verdict:               OK

Read it in groups:

- The nonce, attestation key and endorsement key lines say the TPM you
  enrolled signed this evidence for your request.
- The quote and register lines say the PCR values and the register
  value were present together when the TPM signed the quote.
- The config lines replay the config activation history to the quoted
  config PCR. The note says no root was pinned: this run left out
  ``--expect-config-root``.
- The eventlog and binding lines replay this boot's records to the
  certified register and recompute the register's name from the PCR
  values it was bound to. ``NOTE  binding: made in the initrd`` is the
  target's own claim. With ``--expect-bind-pcr``, the report adds
  ``binding: PCR 9 held the expected value`` and the same line for
  PCR 11, which check the binding against values you know.
- ``state: register equals the expected value`` is the line that ties
  the evidence to your records. The ``event after boot`` notes list what
  changed the register since init.

With ``--expect-config-root``, the config line checks that the last
activation recorded is your root.

What failure looks like
~~~~~~~~~~~~~~~~~~~~~~~

A wrong or stale nonce fails the first check, and the verdict follows:

.. code-block:: console

   operator$ shirudo attest verify --evidence=ev.json --nonce=<wrong-nonce> \
       --ak-name=<ak-name>
     FAIL  nonce matches the request
     OK    attestation key: restricted, fixed to this TPM
   ...
   Verdict:               FAIL

A target whose state differs from your records fails the state lines.
This report is from a second test target. The verifier expected the boot
set only, but a load and an unload happened after boot:

.. code-block:: console

   operator$ shirudo attest verify --evidence=ev.json --nonce=$NONCE \
       --ak-name=<ak-name> --cert=cert.der --require-initrd --strict-anchor
   ...
     OK    binding: made while the initrd ran
     OK    eventlog: one init record for this TPM reset (1 this boot)
     OK    register: init record is of the TPM's current reset count
     OK    eventlog: 3 records replay to the certified value
     OK    anchor: record digest matches the index name
     OK    anchor: PCR 9 equals the recorded value extended by the anchor
     FAIL  state: init event covers the expected certificate, set and tree root
     FAIL  state: 2 events after boot change the register
     NOTE  event after boot: upatch_load shirudo-test-basic
     NOTE  event after boot: upatch_unload shirudo-test-basic
   Verdict:               FAIL

The init event line fails too, because that target enrolled two
certificates and the verifier passed one. A failed state check does not
tell you which side is wrong. Compare the notes with your records before
you conclude anything, and follow :doc:`/operate/troubleshoot/incident-tampered`
when the target ran something you did not install.

A verify that pins no key or state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Evidence from the second test target above, verified with only the
evidence and the nonce:

.. code-block:: console

   operator$ shirudo attest verify --evidence=ev.json --nonce=$NONCE
     OK    nonce matches the request
     OK    attestation key: restricted, fixed to this TPM
     OK    attestation key: name matches its public area
     NOTE  attestation key not pinned: name 000b6e354140b22198138167393ecd1233cfc27e8b16ef0b2b60cce88563c5588dbc
   ...
     NOTE  no expected state given; the register value is e57e1428ab398e758b63f8eda52bac87b5d85c1368c2d8d786ed446448e46239
     NOTE  event after boot: upatch_load shirudo-test-basic
     NOTE  event after boot: upatch_unload shirudo-test-basic
   Verdict:               OK

The verdict is ``ok`` and the exit status 0, but the run proves only
that some TPM signed a consistent document for this nonce. A consistent
document from any TPM passes, whatever the target runs. Treat a
verification without ``--ak-name`` and without an expected state as no
verification.

Attest a target that follows a upatch tree
------------------------------------------

A target that follows a upatch tree extends its register at every
``bpm tree sync`` that applies an operation, so its expected state
depends on the tree and on what the target did with each operation.
No operator command computes a projection root. ``attest predict`` and
``attest verify`` take it as ``--tree-root`` and in ``tree-leave:``
events, and the example backend folds it in ``shirudo.node_ops``, from
the operation digests of ``shirudo.tree_ops`` over the outcome of each
operation the node reports. The backend keeps a node's rows only where
the fold ends at the root the node reported
(:doc:`/operate/backend/tables/status`).

What the register holds
~~~~~~~~~~~~~~~~~~~~~~~

- The init event covers the projection root the target held at boot,
  64 zeros without tree state, beside the certificates and the boot
  set. The boot set includes the upatches the tree loaded before the
  boot.
- An ``add`` the target applies is a ``upatch_load`` event, or
  ``java_load`` for a Java upatch, followed by a ``tree_op`` event with
  the operation's ``seq`` and ``operation_digest``. A ``delete`` is a
  ``upatch_unload`` or ``java_unload`` event followed by ``tree_op``.
- An ``add`` whose attach target is in a kernel module that is not
  loaded, an ``add`` whose upatch is loaded with its payload already
  and a ``delete`` of a upatch that is not loaded give the ``tree_op``
  event alone. An operation whose selector does not match the target
  gives no event.
- A leave is an unload with the reason ``tree_leave`` for each upatch
  the tree loaded, in name order, then a ``tree_leave`` event with the
  tree's ID and the ``seq`` and projection root the target left it at.
  The tree the target joins starts from a root of 32 zero bytes.

Order of the events
~~~~~~~~~~~~~~~~~~~

The tree's events interleave with the loads and unloads of ``bpm
upgrade``, which ``shirudo-bpm-repo-update.timer`` runs, and with those
an administrator makes. Every ``shirudo`` command holds the config
operation lock for its whole run, so the events of one run follow each
other with no event of another run between them. Which run came first
depends on when each timer fired, which your records do not hold. Take
the order of the events from the evidence and their values from your
records.

Predict and verify
~~~~~~~~~~~~~~~~~~

Each value you pass comes from your records, and the evidence tells you
only which of them to pass:

.. list-table::
   :header-rows: 1
   :widths: 22 34 44

   * - Value
     - Option
     - Where it comes from
   * - Projection root at boot
     - ``--tree-root=<root>``
     - ``root`` of the node's row in ``shirudo.node_ops`` at the
       ``seq`` it had reached at boot, in hex. 64 zeros for a node
       without tree state.
   * - Boot set
     - ``--expect=<id>=<payload>``, ``java:`` before the name of a Java
       upatch, ``deferred:`` before that of one the target's ``init``
       record lists under ``deferred``
     - The ``add`` operations the node applied (``code`` 1) up to that
       ``seq``, the newest of each ``id`` and none that an applied
       ``delete`` follows, with the ``payload_sha256`` of
       ``shirudo.tree_ops``. Add the upatches the node loaded outside
       the tree.
   * - An applied operation
     - ``--event=tree:<seq>=<digest>``
     - ``operation_digest`` of ``shirudo.tree_ops``, or of ``bpm tree
       show`` without its ``sha256:``.
   * - A load by the tree
     - ``--event=load:<id>=<payload>``, or ``java-load:``
     - ``payload_sha256`` of the ``add``.
   * - An unload by the tree, for a ``delete`` or a leave
     - ``--event=unload:<id>=<payload>``, or ``java-unload:``
     - ``payload_sha256`` of the ``add`` that loaded the upatch. The
       ``payload_sha256`` of a ``delete`` is the digest of its unload
       directive, not of the payload it unloads.
   * - A leave
     - ``--event=tree-leave:<tree-id>@<seq>=<root>``
     - ``root`` of the node's row in ``shirudo.node_ops`` for the tree
       it left, at that ``seq``.

1. Collect evidence as in `Collect evidence`_.

2. List the events after boot. Verify the evidence with the key names
   and the binding values pinned, as in `Verify evidence`_, but without
   ``--expect-chain``. The eventlog lines check that the records replay
   to the register the TPM certified, and the notes list the events in
   order: ``event after boot: upatch_load <name>``, ``event after boot:
   tree_op seq <seq> operation <digest>`` with the first 12 hex digits
   of the digest, and ``event after boot: tree_leave tree <tree-id> at
   seq <seq>``.

3. Read the projection root and the boot set the init record covers:

   .. code-block:: console

      operator$ jq -r '.eventlog[] | select(.type == "init") | .tree_root' \
          ev.json
      operator$ jq -c '.eventlog[] | select(.type == "init") | .set' \
          ev.json

4. Look the root up in the node's rows of the tree it followed at boot,
   which is the tree the first ``tree_leave`` note names when the node
   left a tree in this boot:

   .. code-block:: sql

      SELECT seq, code
      FROM shirudo.node_ops FINAL
      WHERE ak_name = '<ak-name>' AND tree_id = '<tree-id>'
        AND root = unhex('<tree-root>')
      ORDER BY seq;

   A row gives the ``seq`` the node had reached at boot. Rows with the
   same root differ by operations the node passed over, which neither
   loaded nor unloaded a upatch on it. When no row holds the root, your
   records do not have the node in that state. Stop there and compare
   the node's history with the tree.

5. Compute the boot set at that ``seq`` and compare it with the init
   record's set:

   .. code-block:: sql

      SELECT o.id AS id, argMax(o.payload_sha256, o.seq) AS payload
      FROM shirudo.node_ops AS h FINAL
      INNER JOIN shirudo.tree_ops AS o FINAL
          ON o.tenant = h.tenant AND o.tree_id = h.tree_id
          AND o.seq = h.seq
      WHERE h.ak_name = '<ak-name>' AND h.tree_id = '<tree-id>'
        AND h.code = 1 AND h.seq <= <seq>
      GROUP BY o.id
      HAVING argMax(o.op, o.seq) = 'add'
      ORDER BY id;

   A upatch whose uprobe target is missing at boot is left out of the
   restore and of the set, and ``shirudo status`` on the target reports
   it until the next boot. One the record lists under ``deferred`` is not
   in the set either: check that you signed it to only observe
   (``Observes only:`` of ``shirudo upatch info``), because ``init``
   defers no other, and that a load of it follows.

6. Predict the register with one ``--event`` for each note of step 2,
   in the order of the notes, its value taken from your records as the
   table above says:

   .. code-block:: console

      operator$ shirudo attest predict --cert=cert.der \
          --expect=<id>=<payload> --tree-root=<tree-root> \
          --event=load:<id>=<payload> --event=tree:<seq>=<digest>

   Compare each ``tree_op`` note with your records first. Its 12 hex
   digits begin the ``operation_digest`` your records give for its
   ``seq`` when the target applied the operation you published there.

7. Verify the evidence with ``--expect-chain=<register>``, the
   ``Register after events:`` of step 6, as in `Verify evidence`_.

A target that reboots after a sync appended an operation's line to
``tree-eventlog`` and before ``state.json`` moved to the operation
boots with the root from before that operation in its init record,
and with the operation's upatch in the boot set when it is an ``add``.
The next sync completes the operation without measuring it again
("Order of the writes" in :doc:`/reference/formats/upatch-tree`), so
that boot has no ``tree_op`` event for it. Leave the operation out of
the events.

To check the state at boot alone, pass ``--cert``, ``--expect`` and
``--tree-root`` to ``attest verify`` with ``--allow-runtime-events``.
The report then checks the init event and accepts the events after
boot without comparing them to anything.

A target that joined its tree through a snapshot
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A target that joins a tree through a snapshot applies the snapshot's
operations that select it, each measured with its own ``seq`` and
digest, and folds its root from 32 zero bytes over them alone. Its root
and its ``tree_op`` events therefore differ from those of a target that
walked every operation of the tree, with the same upatches loaded.
Each snapshot operation is an operation of the tree, so
``shirudo.tree_ops`` holds its values for the ``tree:`` events of the
boot of the join.

In ``shirudo.node_ops`` the node's rows start with a gap row, ``code``
0, which holds the root the node reported at the first ``seq`` the
backend knows, and the rows after it fold on from that root. The
backend checked no root before the gap, so a ``--tree-root`` from these
rows rests on the node's own report. "Join through a snapshot" in
:doc:`/reference/formats/upatch-tree` describes the join.

What a verifier cannot check
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- Which operations should have selected the target. The register holds
  an event for each operation the target applied and none for one it
  passed over, and the target decided that from its labels, kernel and
  kernel configuration. Compare the ``code`` of each of its rows in
  ``shirudo.node_ops`` with what you know of the machine.
- Why an ``add`` left no load event. Either the module of its attach
  target was not loaded or the upatch was loaded with that payload
  already, and the evidence does not say which.
- What a snapshot left out. A target that joined through a snapshot
  that leaves out an operation still in effect never sees that
  operation, and its evidence has no event for it (:ref:`R30 <tm-r30>` of
  :doc:`/security/threat-model`). ``bpm tree show --walk`` prints every
  segment to compare the snapshot with.
- Which tree a tree service named. A ``tree_op`` event covers the
  operation's ``seq`` and digest, not the tree's ID. The evidence names
  a tree only in a ``tree_leave`` event and through operation digests
  that match the tree you predicted from.
- A root that rests on a gap row, which the backend could not fold and
  no shirudo command computes.

Next steps
----------

- :doc:`/operate/troubleshoot/incident-tampered` when a target refuses with
  ``tampered`` or fails verification
- :doc:`/reference/cli/attest`, :doc:`/reference/cli/attest-verify`,
  :doc:`/reference/cli/attest-predict` and
  :doc:`/reference/cli/attest-challenge` for every option
- :doc:`/operate/run/services` to build the enrollment service
- :doc:`/concepts/measurement-register` and
  :doc:`/internals/measurement-register` for what the register records
- :doc:`/security/threat-model` for what attestation does not cover
