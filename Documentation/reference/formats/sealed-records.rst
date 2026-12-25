..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Sealed records
==============

What a target shows of the maps of a confidential upatch, one that
``shirudo build --confidential`` signed (:doc:`/reference/cli/build`):
each map in an envelope that only the holder of a private key opens.
The exports form a chain in the target's TPM, by which their receiver
tells whether an envelope is missing, altered or forged.

What a confidential upatch keeps from root is what it recorded, not the
events on its own machine: root can still watch those events for itself
with its own tools where the kernel leaves that open, and the maps that
hold what was recorded are kept from every read a map descriptor or the
kernel's tracing offers (:ref:`T13 <tm-t13>` in
:doc:`/security/threat-model`).

.. _records-key:

Records key
-----------

The maps are sealed to the public key at ``etc/shirudo/records.pub`` of
the active config image (:doc:`/internals/config-images`). A host
without a config image has no records key.

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Bytes
     - Content
   * - 0 to 1567
     - An ML-KEM-1024 encapsulation key.
   * - 1568 to 1664
     - A P-384 point, uncompressed: ``0x04``, then the 48 bytes of each
       coordinate.

This is the public key of the HPKE KEM ``MLKEM1024-P384`` in its wire
form, without a header or an encoding around it. Go's ``crypto/hpke``
makes a pair:

.. code-block:: go

   key, err := hpke.MLKEM1024P384().GenerateKey()
   if err != nil {
           return err
   }
   private, err := key.Bytes()
   if err != nil {
           return err
   }
   public := key.PublicKey().Bytes() // records.pub

The private key is 32 bytes and never goes to a target. A config image
with another ``records.pub`` changes the key at its activation. What was
sealed before still opens with the old private key alone.

.. _records-shown:

What a target shows
-------------------

Every command that reads the maps of a confidential upatch seals them:

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - Command
     - Shows
   * - ``upatch map <upatch> <map>`` and ``upatch map --all``, on
       standard output or in the file of ``--json=<path>``
     - The `JSON line`_, one per map. The envelope holds the interval
       being collected, which stays in the map, and is outside the chain,
       as is that of any ``--peek``.
   * - ``upatch map --otel``, ``map_export.otel_endpoint``
     - One log record per map with the JSON line as its body
       (:ref:`map-export-sealed`), whatever signal the decoder declares,
       each an interval of the chain.
   * - ``map_export.json_path``
     - The `JSON line`_, one per map, each an interval of the chain.
   * - ``upatch get``
     - ``sealed`` in place of the number of entries.
   * - ``upatch get --json``, ``upatch load --get``
     - Each map with an ``envelope`` outside the chain in place of its
       contents.

The names, types and sizes of the maps are not sealed. Without a
records key each of these commands prints ``<upatch> is confidential,
and the config image has no etc/shirudo/records.pub to seal its maps
to`` and exits 1. ``upatch load --get`` then refuses before the load,
and ``upatch map --all`` still exports the maps of the other upatches.
The upatch loads without a records key. The message of a decoder that fails is withheld,
because it can hold what the map recorded.

.. _records-json-line:

JSON line
---------

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Key
     - Value
   * - ``schema``
     - ``1``
   * - ``upatch``, ``map``
     - The names, for a reader that sorts lines. They are also in the
       envelope, where root cannot change them.
   * - ``envelope``
     - The envelope in base64.

Envelope
--------

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Bytes
     - Content
   * - 0 to 3
     - ``SRR1``
   * - 4 to 11
     - The number of the interval, big-endian. ``0`` outside the chain.
   * - 12 to 43
     - What the records index held before the interval was opened. Zeros
       before the first of a TPM reset and outside the chain.
   * - 44 to 1708
     - The encapsulated key: 1568 bytes of ML-KEM-1024 ciphertext, then
       97 bytes of the ephemeral P-384 point.
   * - 1709 to the end
     - The ciphertext, as long as the plaintext, and its 16-byte tag.

It is an HPKE message in base mode with an empty ``info``: KEM
``0x0051`` (``MLKEM1024-P384``), KDF ``0x0011`` (``SHAKE256``) and AEAD
``0x0002`` (``AES-256-GCM``), sequence number 0. Bytes 0 to 43 are its
associated data. In Go:

.. code-block:: go

   key, err := hpke.MLKEM1024P384().NewPrivateKey(private)
   if err != nil {
           return nil, err
   }
   r, err := hpke.NewRecipient(envelope[44:1709], key,
           hpke.SHAKE256(), hpke.AES256GCM(), nil)
   if err != nil {
           return nil, err
   }
   return r.Open(envelope[:44], envelope[1709:])

The plaintext is a JSON object:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Key
     - Value
   * - ``schema``
     - ``1``
   * - ``upatch``, ``map``
     - The upatch and the map the records are of.
   * - ``loaded_boottime_ns``
     - When the kernel loaded the upatch, in nanoseconds of its boot
       clock (``CLOCK_BOOTTIME``), which nothing on the target sets. In
       the first interval of a boot it is how long the target had run
       with nothing recorded, whatever the clock of its log records says.
       Absent for a upatch with no program that runs.
   * - ``records``
     - The value the map's decoder returns. Without a decoder, with
       ``--raw`` and in ``upatch get``, the map as read, with the keys of
       the undecoded body in :doc:`map-export`.

HPKE's base mode does not authenticate the sender: whoever has the
public key can make an envelope that opens. Only the chain tells the
target's envelopes from others, and those outside the chain can be
anybody's.

.. _records-chain:

Chain
-----

An interval is one export of one map to a receiver: the collector, or the
file that ``map_export.json_path`` of the config image names. A read whose
envelope goes only to standard output or to a file named on the command
line is a look. It takes no records from the map and leaves the chain as
it is, because the receiver would miss its envelope and find a cut.
:ref:`upatch-map-confidential` lists the forms of the command.

The chain is the SHA-256 value of an extend-only TPM NV index,
``0x01818E05``, that shirudo extends twice per interval:

.. code-block:: none

   before the map is read     value = SHA-256(value || SHA-256("shirudo-records-open-v1\0" || number))
   once the envelope is sent  value = SHA-256(value || SHA-256("shirudo-records-seal-v1\0" || SHA-256(envelope)))

``number`` has 8 bytes, big-endian. The second extend happens only when
the collector and the file of ``map_export.json_path`` took the envelope,
as far as the command sends to them. A copy for standard output or a file
of the command line does not count. An interval without the second extend
is one whose records may be lost: the export was stopped, the read
failed, or the file or the collector did not take the envelope. ``upatch
map`` then prints ``interval <n>, of <upatch>/<map>, stays open in the
TPM: a receiver counts it as lost``.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Property of the index
     - Value
   * - Attributes
     - ``0x0E040044``: ``TPMA_NV_AUTHWRITE``, the extend type,
       ``TPMA_NV_AUTHREAD``, ``TPMA_NV_NO_DA``, ``TPMA_NV_ORDERLY`` and
       ``TPMA_NV_CLEAR_STCLEAR``. ``0x2E040044`` once written.
   * - Size, name algorithm
     - 32 bytes, SHA-256
   * - Authorization value and policy
     - Empty. ``lsm/tpm_command`` refuses every command that extends,
       defines, undefines or locks the index from a process that is not
       shirudo's (:doc:`/internals/measurement-register`).
   * - Defined
     - At the first export of a confidential map. A target that never
       exported one has no such index.
   * - Name
     - ``000b1b6b7a57a2cb2891a9f931826b4ab54ec5cc046b83fe72e3a867cfeccc1b6ce8``
       once written, on every target: nothing in the index's public area
       is a target's own.

``/var/lib/shirudo/records/state`` keeps the number of the interval
opened last, so that the numbers go on after a TPM reset, which clears
the index. It is written before the TPM is asked, and an interval
number is used again only when the index shows that it was never opened.
The file belongs to one TPM: on another the numbers start at 1. One that
does not parse is reported and starts them at 1 too.

A lock on ``/var/lib/shirudo/records`` keeps one command on the chain at
a time, from its first interval until it ends. The others wait.

.. _records-receiver:

What a receiver checks
----------------------

The receiver keeps the next number it expects, starting at 1, and the
value of the index, starting at zeros. Each envelope names the interval
it was made in and the value before it. After it, the receiver's value
is that of the two extends above.

.. list-table::
   :header-rows: 1
   :widths: 46 54

   * - Envelope
     - Meaning
   * - Number ``0``
     - A look, outside the chain, such as one sent with ``--otel
       --peek``. The receiver leaves it out and keeps its number and its
       value. It is no cut, and root can have written it.
   * - The expected number, at the receiver's value
     - The next interval.
   * - A later number, at a value that opening the numbers in between
       gives
     - Those intervals were opened and not sealed: their records are lost.
       When the last envelope was sent and its interval not sealed, the
       value follows from the one before its seal, and that envelope does
       not count: root can have written it.
   * - The expected number, at zeros
     - The TPM was reset, and the index with it.
   * - A number and a value at which the receiver already took another
       envelope, or could have
     - The target went back to an earlier state, see
       `Resets, checkpoints and clones`_.
   * - Any other, and one received before
     - Cut: an envelope is missing, altered, forged, repeated, or another
       target's.

The value certified by the TPM must then be one the receiver passed
through. ``shirudo attest`` puts it in the evidence as
``records_index.value`` (:doc:`evidence`), and ``shirudo attest verify``
passes the evidence only when the attestation key signed that value
under the index's name. The receiver gives ``shirudo attest`` a nonce of
its own, without which older evidence would pass. Evidence without
``records_index`` says that nothing was exported since the last TPM
reset. The TPM does not sign that it is missing, so a receiver that
holds an envelope of the same boot takes such evidence for a cut.
Envelopes after the certified value are not certified yet: what they
hold counts once a later certification covers them. A certified value
that follows from the last by opening the next numbers names intervals
in progress or lost. Any other value is a cut, a dropped newest envelope
included.

Envelopes are taken in the order of the chain. A transport that reorders
them needs a receiver that sorts them by number first.

Follow the chain at the collector when the config image sets
``map_export.otel_endpoint``. Every interval then goes there, whatever
else a command names, so a cut is not the result of a map read by hand.
In two other places it can be:

- The file of ``map_export.json_path`` gets the intervals of ``upatch map
  --all`` without ``--json``. One that ``--otel`` sends for a single map,
  or ``--all --json`` for a configured collector, is missing in the file.
- Without ``map_export.otel_endpoint``, ``--otel`` sends the interval to
  the collector that the environment of the command names, or to
  ``http://localhost:4318``. A receiver elsewhere does not get it.

.. _records-restore:

Resets, checkpoints and clones
------------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Event
     - What the receiver sees
   * - Suspend to memory
     - The next number at the next value. The TPM keeps the index.
   * - TPM reset or restart
     - The next number at zeros, and a certification with another reset
       or restart count. An envelope missing before the reset is a gap in
       the numbers. The envelopes after the last certification before a
       reset are never certified.
   * - Resume from a checkpoint of the disk, the memory and the TPM
     - The interval after the checkpoint is opened a second time, at the
       value it was opened at before, with another envelope. The TPM
       clock in a certification can be behind that of an earlier one.
       When no export ran between the checkpoint and the resume, the
       chain goes on and the receiver does not see the resume.
   * - The disk or the TPM taken back without the other
     - A cut, as the number and the value no longer go together. When the
       TPM alone goes back by one interval, the same as a checkpoint.
   * - Clone with the state of the source's TPM
     - The same as a checkpoint: two targets continue one chain, and
       their certifications have one attestation key.
   * - Clone with a new TPM
     - Number 1 at zeros, under another attestation key. A clone made of a
       running target cannot use its TPM until it boots again, because
       the kernel guards know the source's: its exports refuse.

A resume is therefore not a cut, and it does not pass unseen when the
receiver got an interval that the target then repeats. Two things the
chain cannot say:

- Whether the resume was asked for. Whoever can restore the machine, its
  host's operator, can do it at any time. Only the record of the restores
  that were ordered, which the target does not have, tells one from the
  other.
- What was exported between the checkpoint and the resume and never
  arrived. The TPM went back to before those intervals, and the numbers
  with it, so an envelope withheld in that time leaves no gap. A receiver
  that takes a certification regularly bounds the time this can cover:
  what an earlier certification covered and never arrived was a cut
  before the resume.

A machine that is stopped inside an interval and whose TPM is then reset
leaves a gap in the numbers, the same as a dropped envelope.

What the chain does not show
----------------------------

- That the exports stopped. Root can stop the export timer, cut the
  network or stop the machine. The receiver's clock shows it.
- That a map lost records before the export read it. Root can make a
  upatch record more than its maps hold.
- Envelopes dropped since the last certification, when the target then
  boots onto a ``records/state`` that root rewrote outside the running
  target (:ref:`R19 <tm-r19>`): the numbers repeat, and no gap is left.
- That root learned the size of the records and the time of an export,
  which an envelope shows without being opened.

:ref:`T13 <tm-t13>` and :ref:`R2 <tm-r2>` of the threat model say what
the mark protects against.

Related
-------

- :doc:`map-export`
- :doc:`/reference/cli/upatch-map`
- :doc:`/reference/cli/build`
- :doc:`/internals/config-images`
- :doc:`/security/threat-model`
