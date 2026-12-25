..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo attest predict
======================

Compute the measurement register value a target reaches from the
certificates it enrolls, the upatches it restores at boot and the events
after boot.

Runs on: operator host, offline. It uses no TPM and no target state.
Requires: the certificates the target enrolls. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo attest predict --cert <cert.der>... [--upatch <file.upatch>]...
                          [--expect [<kind>:]<name>=<digest>]... [--tree-root <digest>]
                          [--event <event>]...
                          [--bind-pcr 9=<value> --bind-pcr 11=<value>
                           --writer-public <modulus>] [--json]

Every option takes its value after ``=`` or as the next argument. On a
host where enforcement is up the image gate refuses ``--cert``.

Description
-----------

``predict`` recomputes what ``init`` and later commands measure:

#. The init event covers the digest of the enrolled certificate set
   (every ``--cert``, in any order), the set of upatches archived at boot
   (every ``--upatch`` and ``--expect``) and the upatch tree root.
#. The register starts at zero and is extended with the init event. The
   result is ``Register at boot:``.
#. Each ``--event``, in the order given, extends it further. The result
   is ``Register after events:``.
#. With the PCR 9 and 11 values at binding and the writer's public key,
   ``predict`` also computes the register's TPM name, the anchor record
   and the PCR 9 value after the anchor.

The certificate set must be exactly the set the target enrolls: the
primary certificate and every vouched one.

Pass ``Register at boot:`` or ``Register after events:`` to
``upatch load --expect-chain`` or ``attest verify --expect-chain``.

Events
~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - ``--event=``
     - Event
   * - ``load:<name>=<payload-sha256>``
     - ``upatch load`` of ``<name>``
   * - ``unload:<name>=<payload-sha256>``
     - ``upatch unload`` of ``<name>``, with the digest the directive
       names
   * - ``java-load:<name>=<payload-sha256>``
     - ``upatch load`` of the Java upatch ``<name>``
   * - ``java-unload:<name>=<payload-sha256>``
     - ``upatch unload`` of the Java upatch ``<name>``, with the digest
       the directive names
   * - ``tree:<sequence>=<operation-digest>``
     - an operation ``bpm tree sync`` applied
   * - ``tree-leave:<tree-id>@<sequence>=<projection-root>``
     - the leave of the tree ``<tree-id>``, of at most 127 bytes, at the
       last sequence number the node processed and the projection root
       it held there
   * - ``revoke:<label>=<certificate-sha256>``
     - a key revocation, where ``<certificate-sha256>`` is the SHA-256 of
       the revoked certificate and ``<label>`` is required but not used

The eventlog entry of each event (:doc:`/reference/eventlog`)
carries the values.

Output
~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Line
     - Value
   * - ``Set digest:``
     - digest of the upatch set archived at boot
   * - ``Init event:``
     - the init event
   * - ``Register at boot:``
     - the register after ``init``
   * - ``Register after events:``
     - the register after the ``--event`` values, ``none`` without
       ``--event``
   * - ``NV name:``, ``Anchor:``, ``PCR after anchor:``
     - the register's TPM name, the anchor record and PCR 9 after it,
       ``none`` without ``--bind-pcr`` and ``--writer-public``

With ``--json``, the document carries ``"schema":1`` and the same values
under ``set_digest``, ``init_event``, ``register_at_boot``,
``register_after_events``, ``nv_name``, ``anchor`` and
``pcr_after_anchor``, ``null`` where the text prints ``none``.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - Option
     - Argument
     - Description
   * - ``--cert``
     - ``<cert.der>``, DER
     - Required. A certificate the target enrolls. Repeat for each, up to
       16.
   * - ``--upatch``
     - ``<file.upatch>``
     - An artifact archived on the target at boot. Repeatable, each
       upatch name once across ``--upatch`` and ``--expect``.
   * - ``--expect``
     - ``[<kind>:]<name>=<digest>``
     - An archived upatch by name and payload digest. The kind is ``java``
       for a Java upatch and ``deferred`` for one that only observes and
       that boot restore leaves for its tree's sync
       (:ref:`only-observes`); any other has none. Repeatable. The name is
       one a upatch can have, see :doc:`/concepts/upatches-and-packages`,
       and comes once.
   * - ``--tree-root``
     - ``<digest>``, 64 hex characters
     - The upatch tree projection root at boot. Default: all zero.
   * - ``--event``
     - ``<event>``, see above
     - An event after boot. Repeatable, applied in order.
   * - ``--json``
     - none
     - Print the values as one JSON object with ``schema`` (1) and the
       keys above.
   * - ``--bind-pcr``
     - ``9=<value>`` or ``11=<value>``
     - PCR values the register was bound under. Give both.
   * - ``--writer-public``
     - ``<modulus>``, 768 hex characters
     - The 384-byte RSA modulus of the init record's writer key. Required
       with ``--bind-pcr``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The values were printed.
   * - 1
     - The register's write policy could not be computed, or memory ran
       out.
   * - 2
     - A usage error: no ``--cert``, an unknown option, an option given
       twice, the same PCR twice to ``--bind-pcr``, a value missing,
       empty or invalid, an argument, more than 256 ``--event``, or
       ``--bind-pcr`` without both PCRs or without ``--writer-public``.
       An unreadable file or an invalid event.

Examples
--------

Predict the register at boot for a target that enrolls one certificate
and restores no upatch:

.. code-block:: console

   operator$ shirudo attest predict --cert cert.der
   Set digest:            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
   Init event:            1014642f2d76b1eb10b4872c4299a70e191be0eb2958de65a7098bfe92a93124
   Register at boot:      33ec2c3ed20693c2e40131e693a11b169b91efd8f7438f86313c915e512121e5
   Register after events: none
   NV name:               none
   Anchor:                none
   PCR after anchor:      none

Predict the register of a target that enrolls two certificates, after one
load:

.. code-block:: console

   operator$ shirudo attest predict --cert cert.der --cert own.der --event load:basic=46f3d9f5f6568bddb7692cad28e99a86a3104192d8a2251f9ef9ec6d593c2035
   Set digest:            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
   Init event:            cb206abf8e514bc714fc69f372d464d2c7512f1489431aed2319551c5ed34b9a
   Register at boot:      d1bdb80f7c0cfc1560f0a5a0b974d282bfd05fc95852b7649d59a054b450aa51
   Register after events: ff0eb201e073fdeeba80a4b268f039bea58ec6dd2998e6651c4834ee99f3e103
   NV name:               none
   Anchor:                none
   PCR after anchor:      none

On that target, ``status`` showed ``Chain: d1bdb80f...`` after boot and
``ff0eb201...`` after ``upatch load basic.upatch``.

Related
-------

- :doc:`attest-verify`
- :doc:`upatch-load`
- :doc:`/internals/measurement-register`
- :doc:`/reference/eventlog`
