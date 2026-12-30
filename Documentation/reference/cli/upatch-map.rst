..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch map
==================

List the pinned maps of the loaded upatches, print one map's contents, or
export maps as JSON lines, OTLP or S3 objects.

Runs on: target, as root with the runtime binary. Requires: loaded
upatches with pinned maps. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch map [<upatch>] [--json[=<path>]]
   shirudo upatch map <upatch> <map> [--json[=<path>]] [--show-full] [--peek] [--raw]
                      [--otel]
   shirudo upatch map --all [--json[=<path>]] [--show-full] [--peek] [--otel]

``--json`` takes its path after ``=`` only.

Description
-----------

Listing
~~~~~~~

Without arguments, ``map`` lists every pinned map of every loaded upatch
in a table of UPATCH, MAP, TYPE and MAX ENTRIES. With ``<upatch>``, it
lists the maps of that upatch, and refuses one that is not loaded.
``--json`` prints the list as ``{"schema":1,"maps":[...]}`` with
``upatch``, ``name``, ``type``, ``max_entries`` and, for a per-CPU map,
``n_cpus`` per map.

One map
~~~~~~~

With ``<upatch> <map>``, ``map`` reads the map and shows what the
map's signed Lua decoder returns (:doc:`/upatches/write/decoders`), as
an outline of members and elements, or as one JSON line with
``--json``. A map without a decoder, or any map with ``--raw``, is shown
as read, in text or JSON alike:

- Its entries are typed from BTF when the build kept it (``shirudo
  build`` compiles with ``-g``). The text gives the upatch, the map, its
  type, the CPUs of a per-CPU map, the maximum and the number of entries
  read, whether the read stopped early, the key and value types, then
  each entry's ``Key`` and ``Value``. A per-CPU entry gives its ``Sum``,
  ``none`` for a value that is not 1, 2, 4 or 8 bytes wide, and each CPU
  whose value is not zero.
- When the upatch pins a serializer program for the map, ``map`` runs it
  and shows the pages it returns, in hex. Printed on standard output, the
  pages are the interval being collected, which stays for the export
  timer. An export, to a ``--json=<path>`` file or a collector with
  ``--otel``, drains the serializer: records it returns are gone for the
  next reader, the export timer included. An interruption after the
  serializer clears the records can lose the interval before the
  command saves or sends it. ``--peek`` exports the interval being
  collected without taking it. A file named with ``--json=<path>`` does
  not drain a map of a confidential upatch, see `Confidential upatches`_.
- The human output reads at most 256 entries of a map without a
  serializer unless ``--show-full``, and a decoder then sees only those.
  JSON and OTLP output have no limit.
- ``--json`` prints the JSON line to standard output. ``--json=<path>``
  appends it to ``<path>``. The map as read has ``schema``, ``upatch``
  and the keys of the undecoded body in
  :doc:`/reference/formats/map-export`.
- A decoder that fails prints its error, and the command exits 1.
- ``--otel`` sends the map to an OTLP collector with the ``map_export``
  settings (:doc:`/reference/configuration`): the endpoint, TLS, retry,
  size and S3 settings, and the tenant token of the file
  ``tenant.token_file`` names as
  ``Authorization: Bearer`` when the setting is set. A map with a signed
  Lua decoder is sent as the log or metric the decoder declares. A map
  without one is classified by shirudo (see
  :doc:`/reference/formats/map-export`).

Every map
~~~~~~~~~

``--all`` handles every map of every loaded upatch as above and loads the
``map_export`` settings (:doc:`/reference/configuration`):
``map_export.json_path`` turns on JSON output to that file and
``map_export.otel_endpoint`` turns on OTLP, together with the tenant,
TLS, retry, size and S3 settings, as for one map.

With neither a JSON nor an OTLP destination, ``--all`` prints every map in
full detail on standard output, draining every serializer-backed map
unless ``--peek``, but for those of a confidential upatch.
``shirudo-map-export.timer`` runs ``upatch map --all`` every 60 seconds,
so without a configured destination it drains the maps into the journal.

.. _upatch-map-confidential:

Confidential upatches
~~~~~~~~~~~~~~~~~~~~~

The map of a upatch signed as confidential is shown in an envelope alone,
sealed to the key in the config image: one JSON line in every form of the
command, and one log record with ``--otel``
(:doc:`/reference/formats/sealed-records`). Without that key the command
refuses and exits 1. ``--raw`` seals the map as read, and
``--show-full`` lifts the 256-entry limit of what is sealed.

Where the envelope goes decides what the read is. An interval drains the
map and extends the chain in the TPM, by which a receiver finds a missing
envelope. A look leaves the records in the map and the chain as it is,
and gives an envelope with number 0:

.. list-table::
   :header-rows: 1
   :widths: 58 42

   * - Destination
     - Read
   * - Standard output, or a file named with ``--json=<path>``
     - A look, with ``--all`` too.
   * - The collector, with ``--otel`` or, with ``--all``,
       ``map_export.otel_endpoint``
     - An interval.
   * - With ``--all`` and without ``--json``, the file of
       ``map_export.json_path``
     - An interval.
   * - The collector, and standard output or a file with
       ``--json[=<path>]``
     - An interval for the collector, and a copy of its envelope for the
       other.
   * - Any of these with ``--peek``
     - A look.

``--json[=<path>]`` replaces ``map_export.json_path``, and a ``<path>``
that is the same file gets a look too.

``map`` opens the interval before it reads the map, and seals it once the
collector and the file of ``map_export.json_path`` took the envelope, as
far as the command sends to them. When the TPM does not answer, it
refuses before it reads the map. When the export fails after that, it
names the interval, whose records a receiver counts as lost. The copy is
written after that: when it fails, the command exits 1 and the interval
stays sealed. The listing of the maps, with their names, types and sizes,
is the same as for any upatch.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 22 22 12 44

   * - Option
     - Argument
     - Default
     - Description
   * - ``--all``
     - none
     - off
     - Handle every map of every loaded upatch. Takes no positional
       argument.
   * - ``--json``
     - optional ``<path>`` after ``=``
     - off
     - Print JSON, or append it to ``<path>``.
   * - ``--show-full``
     - none
     - off
     - Lift the 256-entry limit of the human output.
   * - ``--peek``
     - none
     - off
     - Export serializer-backed maps, or print them with ``--all``,
       without draining them. For a map of a confidential upatch, a look.
   * - ``--raw``
     - none
     - off
     - Show the map as read, not what its decoder returns. Needs
       ``<upatch> <map>`` and refuses ``--otel``.
   * - ``--otel``
     - none
     - off
     - Export through OTLP to ``map_export.otel_endpoint``, else to the
       endpoint of the ``OTEL_EXPORTER_OTLP_*`` variables, else to
       ``http://localhost:4318``. Without ``--all`` it needs
       ``<upatch>`` and ``<map>``.

``--all``, ``--json`` and ``--otel`` may appear once.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Every map was read and exported.
   * - 1
     - ``<upatch>`` is not loaded or has no map ``<map>``, or a map
       could not be read, decoded, written as JSON or sent. A map of a
       confidential upatch also fails without a valid
       ``etc/shirudo/records.pub`` in the config image, and an export of
       one when its interval cannot be opened or sealed in the TPM. With
       ``--all`` the other maps are still handled. Also, with ``--all`` or
       ``--otel``, the configuration cannot be loaded or its
       ``map_export`` settings are invalid; with ``--otel``, the tenant
       settings are invalid or the tenant token cannot be read.
   * - 2
     - A usage error: an unknown or repeated option, a value missing,
       empty or invalid, positional arguments with
       ``--all``, ``--otel`` or ``--raw`` without a map, ``--raw`` with
       ``--otel``, or an invalid upatch name.

Files and environment
---------------------

- Reads the pinned maps under ``/run/shirudo/bpffs/upatches/``
- Appends to the ``--json`` or ``map_export.json_path`` file
- For a confidential upatch, reads ``etc/shirudo/records.pub`` in the
  config image, and for an interval of one writes
  ``/var/lib/shirudo/records/state``
- OTLP and S3: the ``OTEL_EXPORTER_OTLP_*`` and ``AWS_*`` variables (see
  :doc:`/reference/environment`). ``shirudo-map-export.service`` reads
  them from ``/run/shirudo/config/etc/shirudo/map-export.env``, in the
  config image

Examples
--------

List the pinned maps of a target without any:

.. code-block:: console

   target# shirudo upatch map
   Pinned maps (0):
     none

Look at a serializer-backed map, which leaves its records to the
exporter:

.. code-block:: console

   target# shirudo upatch map kernel-obs exec --json

Send one map to a collector:

.. code-block:: console

   target# shirudo upatch map kernel-obs exec --otel

Related
-------

- :doc:`/operate/run/telemetry`
- :doc:`/reference/formats/otlp`
- :doc:`/reference/formats/map-export`
- :doc:`/reference/formats/sealed-records`
- :doc:`/upatches/write/maps-arenas-serializers`
- :doc:`/upatches/write/decoders`
- :doc:`upatch-get`
- :doc:`/reference/json-output`
