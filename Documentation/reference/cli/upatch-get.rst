..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch get
==================

Describe a loaded upatch as the kernel holds it: when it was loaded,
its payload, its programs with where they attach, and its pinned maps,
with the program source from BTF line info on request.

Runs on: target, as root with the runtime binary. Requires: the upatch is
loaded. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch get <name> [--json] [--show-full] [--source]

Description
-----------

``get`` describes the upatch ``<name>`` while it has a pin directory,
the test ``upatch list`` and ``status`` take for loaded:

- ``Location`` and ``Program ID``: the attach point of its first link in
  ``SEC()`` form, for example ``fentry/do_nanosleep``, and its program's
  ID, ``?`` when they cannot be read, or ``none`` for a upatch of
  serializers and maps alone, which attaches no program. An ``fentry``,
  ``fexit`` or ``fmod_ret`` program at a function outside the kernel's own
  BTF, such as a module's, is named by its kind alone. A ``uprobe`` or
  ``uretprobe`` is named by its signed path and file offset,
  ``uprobe/<path>+0x<offset>``. A config upatch, which attaches no program
  either, has the slot it fills for its location,
  ``config/<base>/<map>/<key>``, and ``none`` for its program ID.
- ``Loaded at`` and ``Age``: the change time of the pin directory and the
  time since.
- ``Payload sha256``: the digest recorded on the pin.
- ``Config base``, ``Config map`` and ``Config key``: for a config
  upatch alone, the binding recorded on its pin: the base upatch, its
  outer map and the key of the slot.
- ``Missed runs``: the runs of its programs the kernel skipped since the
  load, summed over every link of a kind that counts them; ``none`` for
  a upatch of no such kind, ``?`` when a link or program cannot be read.
  :ref:`runs-the-kernel-skips` says which kinds count and what.
- ``Programs``: a table of every link, with LOCATION, PROGRAM ID and
  MISSED, ``none`` in MISSED for a link of a kind that does not count.
- ``Maps``: a table of every pinned map, with NAME, TYPE, MAX ENTRIES and
  ENTRIES. ENTRIES counts the entries read, at most 256 unless
  ``--show-full``, with ``+`` when there are more; ``none`` for a map read
  through its serializer or of a type shirudo cannot read, ``?`` when the
  read fails. ``upatch map`` and ``--json`` show the contents. For a
  confidential upatch it is ``sealed``, and the maps are not read.
- with ``--source``, the source lines from the program's BTF line info,
  which the signed loader installed. They are exact but cover only the
  lines the compiler kept.

``get`` reads serializer-backed maps without draining them, so it does not
take records from the export timer. It uses only reads the LSM allows to
the runtime binary.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 12 12 58

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print one JSON document: ``schema`` and ``upatch`` with ``name``,
       ``location`` and ``program_id`` (``null`` for a upatch that
       attaches no program, but for the location of a config upatch),
       ``loaded_at`` and ``age_sec`` (``null`` when unknown),
       ``payload_sha256``, ``config_base``, ``config_map`` and
       ``config_key`` (``null`` but for a config upatch), ``missed_runs``
       (the total, or ``null`` when no program counts them or they cannot
       be read), ``programs`` (one object per link, with its ``location``,
       ``program_id`` and ``missed_runs``), ``source``, whether or not
       ``--source`` is given, and ``maps``, one object per map as ``upatch
       map --json`` prints it, with its entries, or with ``name``,
       ``type``, ``max_entries`` and ``error`` when the read fails. A
       map of a confidential upatch has ``name``, ``type``,
       ``max_entries`` and ``envelope``, its entries sealed
       (:doc:`/reference/formats/sealed-records`).
   * - ``--show-full``
     - none
     - off
     - Read every entry of each map instead of the first 256.
   * - ``--source``
     - none
     - off
     - Print the source lines the kernel holds for the program.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The upatch was described. A map that cannot be read is reported in
       the output.
   * - 1
     - The upatch is not loaded (``upatch get: <name> is not loaded``),
       its pins or its program cannot be read (``upatch get: cannot read
       <name>: <error>``), or the JSON document could not be built. Also
       a confidential upatch on a target without a valid
       ``etc/shirudo/records.pub`` in its config image, in text and JSON
       alike.
   * - 2
     - A usage error: no name, a second name, an unknown option or one
       given twice, or an invalid name.

Examples
--------

Describe a loaded upatch:

.. code-block:: console

   target# shirudo upatch get shirudo-test-basic --source
   Name:                  shirudo-test-basic
   Location:              fentry/do_nanosleep
   Program ID:            72
   Loaded at:             2026-11-03T14:54:33Z
   Age:                   1s
   Payload sha256:        8aee7072a1a15e4dddc93ad6b253a0e2e70ad6cdf767442aa8a1c1997bc3069f
   Missed runs:           0

   Programs (1):
     LOCATION                  PROGRAM ID  MISSED
     fentry/do_nanosleep       72          0

   Maps (0):
     none

   Source:
     <checkout>/testing/fixtures/basic.bpf.c:
           9: int BPF_PROG(shirudo_test_basic)

``<checkout>`` is the path of the checkout on the operator host, where the
compiler saw the source.

Related
-------

- :doc:`upatch-list`
- :doc:`upatch-map`
- :doc:`upatch-info`
- :doc:`/upatches/test/debugging`
- :doc:`/reference/json-output`
