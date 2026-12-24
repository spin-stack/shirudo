..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Output for scripts
==================

The JSON documents and reports that shirudo writes for programs, the
rules they share, and how a script tells success from failure. The page
each row of the table links describes the keys of its document.

Documents
---------

A document goes to standard output unless the row names a file.

.. list-table::
   :header-rows: 1
   :widths: 30 34 24 12

   * - Command or file
     - Document
     - Page
     - ``schema``
   * - ``status --json``
     - The status report.
     - :doc:`/reference/formats/status-json`
     - ``1``
   * - ``status --keepalive``
     - The keepalive body, which ``status --otel`` quotes and sends.
     - :ref:`keepalive-body-format`
     - ``"shirudo.keepalive/1"``
   * - ``init --check-only --json``
     - The pre-flight checks and their verdict.
     - :doc:`/reference/cli/init`
     - ``1``
   * - ``keys --json``
     - The key material, the trusted set and the keyrings.
     - :doc:`/reference/cli/keys`
     - ``1``
   * - ``version --json``
     - The version string, the release name and the version ID.
     - :doc:`/reference/cli/version`
     - ``1``
   * - ``image status --json``
     - The config activation.
     - :doc:`/reference/cli/image`
     - ``1``
   * - ``upatch list --json``
     - The archived and the loaded upatches.
     - :doc:`/reference/cli/upatch-list`
     - ``1``
   * - ``upatch info --json``
     - The header and the signed sections of an artifact.
     - :doc:`/reference/cli/upatch-info`
     - ``1``
   * - ``upatch get --json``
     - One loaded upatch, its links and its maps.
     - :doc:`/reference/cli/upatch-get`
     - ``1``
   * - ``upatch map [<upatch>] --json[=<path>]``
     - The list of pinned maps. With ``=<path>``, appended to that file
       as a line.
     - :doc:`/reference/cli/upatch-map`
     - ``1``
   * - ``upatch map <upatch> <map> --json[=<path>]``, ``upatch map --all
       --json[=<path>]``
     - A line for each map. With ``=<path>``, appended to that file. With
       ``--all`` and without ``--json``, appended to the file
       ``map_export.json_path`` names, when it is set.
     - :ref:`map-export-json-lines`
     - ``1``, or what the map's decoder returns. ``1`` for a map of a
       confidential upatch, whose line holds an envelope
       (:ref:`records-json-line`).
   * - ``upatch load``, ``upatch unload`` and ``upatch reconcile`` with
       ``--report=<path>``
     - The operation report, in a file of mode ``0644``, or on standard
       output with ``--report=-``.
     - :ref:`operation-report`
     - ``1``
   * - ``bpm tree sync [--report=<path>]``
     - The sync report. With ``--report=<path>``, in a file of mode
       ``0600``.
     - :ref:`tree-sync-report`
     - ``1``
   * - ``bpm list --json``
     - The installed packages and a pending package change.
     - :doc:`/reference/cli/bpm-install`
     - ``1``
   * - ``bpm key list --json``
     - The fingerprints of the package certificates.
     - :doc:`/reference/cli/bpm-key`
     - ``1``
   * - ``bpm config register list --json``
     - The registered sources.
     - :doc:`/reference/cli/bpm-config`
     - ``1``
   * - ``bpm info data --json``
     - The initial ``.rodata`` of a package member.
     - :doc:`/reference/cli/bpm-pull`
     - ``1``
   * - ``bpm tree show``
     - The verified tree publication, with ``--walk`` one for each
       segment, and with ``--snapshots`` the snapshot each names.
     - :doc:`/reference/cli/bpm-tree-show`,
       :doc:`/reference/formats/upatch-tree`
     - ``1``
   * - ``attest [--output=<path>]``
     - The evidence. With ``--output=<path>``, in a file of mode
       ``0600``.
     - :doc:`/reference/formats/evidence`
     - ``1``
   * - ``attest verify --json``
     - The checks and their verdict.
     - :doc:`/reference/cli/attest-verify`
     - ``1``
   * - ``attest challenge --json``
     - The checks, their verdict, the path of the challenge and the
       credential.
     - :doc:`/reference/cli/attest-challenge`
     - ``1``
   * - ``attest challenge --output=<path>``
     - The challenge, in a file of mode ``0600``, or on standard output
       with ``--output=-``.
     - :doc:`/reference/formats/evidence`
     - ``1``
   * - ``attest predict --json``
     - The predicted register values.
     - :doc:`/reference/cli/attest-predict`
     - ``1``
   * - ``shirudo-quote-check``
     - A verdict for each input row.
     - :doc:`/reference/cli/quote-check`
     - none
   * - ``/var/lib/shirudo/eventlog``
     - A record for each extension of the measurement register, in a
       file of mode ``0600``.
     - :doc:`/reference/eventlog`
     - ``1``

Standard output and files
-------------------------

A command writes its document to standard output as one line of compact
JSON, without a blank between tokens, and ends it with a newline.
Messages, warnings and help go to standard error, so standard output
holds the document alone, with ``--report=-`` too. Four outputs differ
from that:

- ``upatch map --all --json`` prints a line for each map.
- ``shirudo-quote-check`` prints a line for each row it reads.
- ``bpm tree show`` prints the signed document as it was published,
  which may hold newlines, and with ``--walk`` an object for each
  segment. Read its output as a sequence of JSON values, not as lines.
- ``attest challenge --output=-`` writes the challenge to standard
  output and its checks to standard error. It refuses ``--json`` there,
  because both would go to standard output.

A command that writes a document to a path you give, with
``--report=<path>`` or ``--output=<path>``, creates or truncates the
file, writes the document and a newline, and removes the file when the
write does not complete. It refuses a sealed file, a path under a sealed
directory and a symbolic link. The file is written in place, so read it
after the command exits.

``upatch map`` appends one line for each document to its file,
``--json=<path>`` or ``map_export.json_path``, and creates the file with
mode ``0644``. ``shirudo-map-export.timer`` runs ``upatch map --all`` 60
seconds after each run ends. ``upatch map`` holds an exclusive ``flock``
on the file while it appends the line and its newline, and truncates the
file to its earlier size when the write fails. After a crash in the
middle of an append, the file can end in a partial line, which the next
append ends with a newline before it writes its own. Read whole lines,
skip a line that does not parse, and take a shared ``flock`` on the file
to wait for an append in progress. In the eventlog, a last line without
its newline is an append that did not finish
(:doc:`/reference/eventlog`).

Values
------

- A document starts with ``schema``, which is the integer ``1``, or in
  the keepalive body the string ``shirudo.keepalive/1``. The evidence and
  the challenge have ``kind`` after it, ``shirudo-attestation`` or
  ``shirudo-credential``. ``bpm tree show`` follows it with
  ``manifest_digest`` and ``document``, and the signed publication in
  ``document`` starts with a ``schema`` too, as the snapshot in
  ``snapshot`` does with ``--snapshots``. Two outputs start without
  ``schema``: ``shirudo-quote-check`` prints ``ok`` first, and the line
  of a map with a decoder is the value that the decoder returns.
- The keys of a document come in a fixed order, the same in every
  document of its kind. Some pages give that order, as
  :doc:`/reference/formats/status-json` and the keepalive body do. The
  objects in the line of a map with a decoder have their keys in the
  byte order of their text, ``schema`` first. Find a key by its name,
  not by its place.
- Three parts of the keepalive body are read by position: the arrays
  ``tamper`` and ``integrity`` and the bits of ``cond``. A new counter
  or condition goes after the last one, never between two
  (:ref:`keepalive-body-format`).
- A value that cannot be determined is ``null``. Most keys are in every
  document of their kind, with ``null`` where the value is absent or
  cannot be read. Some objects hold a key only in some states, which
  their pages say. In ``status --json``, ``enrollment`` holds
  ``node_id``, ``ak_name`` and ``service`` only when its ``state`` is
  ``enrolled``, and ``upatch_tree`` holds ``state`` in place of five
  keys when there is no tree state. Treat a missing key like ``null``.
- An integer is a JSON number with no fraction or exponent, and can use
  64 bits: ``clock`` of ``shirudo-quote-check`` and the counters of the
  keepalive body are unsigned 64-bit values. An integer above 2^53 does
  not fit an IEEE 754 double, so read integers with a parser that keeps
  them exact. The line of a map with a decoder holds the numbers the
  decoder returns, and its 64-bit values as decimal strings
  (:doc:`/reference/formats/map-export`).
- A flag is ``true`` or ``false``.
- A string is UTF-8, with ``\n``, ``\r``, ``\t`` and the other control
  characters escaped. Some strings come from outside shirudo: the host
  name, a path given on the command line, a name read from an artifact
  before its signature is checked, the kernel release, the kernel's
  verifier log and the strings a decoder returns. shirudo writes them
  with U+FFFD in place of each byte that starts no UTF-8 character and
  of each NUL, and their pages say so. Every other string must be
  UTF-8. The encoder refuses one that is not, and the command then
  writes no document.
- A SHA-256 digest is 64 lowercase hex digits, and the other hex values,
  the names of TPM keys among them, are lowercase too. The NV index of
  the register is the exception, ``0x01818E00``. ``bpm tree show``
  writes the digests of OCI objects as ``sha256:<hex>``, as they were
  published.
- A time is UTC to the second, as ``2026-12-15T09:47:32Z``.

Example
-------

The report below, copied from :ref:`operation-report` and wrapped, is
that of a load that ``--expect-version-id`` refused. shirudo writes it
on one line, and ``upatch load`` exits with 1:

.. code-block:: json

   {"schema":1,"result":"failed","op":"upatch_load","phase":"pre_flight",
    "errno":1,"errno_name":"EPERM","category":"version_mismatch",
    "message":"SHIRUDO_VERSION_ID mismatch (operator vs target)",
    "verifier_log":null,"loader_return":0,
    "upatch":{"path":"/mnt/shirudo-bundle/fixtures/shirudo-test-lifecycle.upatch",
              "name":null,"payload_sha256":null},
    "kernel":{"release":"7.3.0-bpf-next+"},"tpm":null}

``name`` and ``payload_sha256`` are ``null`` because the load stopped
before it read the artifact, and ``tpm`` is ``null`` because the
register did not move.

Success and failure
-------------------

Every command exits with 0 on success, 1 on a refusal or a failure and 2
on a usage error. A command that the ``shirudo-build`` helper runs,
``bpm tree show`` among them, also exits with 127 when the helper cannot
run, and ``attest enroll`` exits with 3 for a failure that the next try
meets again. :doc:`/reference/failure-categories` lists the exit status
of every command.

A command writes no document when it exits with 2, when the image gate
refuses it before it runs (``<command>: image state: <error>``, exit
status 1), and when it cannot build or write the document. Each case
prints a message on standard error. ``bpm tree sync`` writes no report
when no tree is configured and when it stops before it reads the tree
configuration, as for a pending package change. Check that standard
output is not empty, or that the file exists, before you parse it. A
file from an earlier run stays in place when a command writes no
report, so remove it first or use ``--report=-``.

When the report file cannot be written, ``upatch load``, ``unload`` and
``reconcile`` keep the exit status of the operation and print ``report:
open <path>: <error>`` or ``report: write <path>: <error>``. ``bpm tree
sync`` exits with 1 then, also after a sync that succeeded.

``upatch load``, ``unload``, ``reconcile`` and ``bpm tree sync`` write
their report after a refusal too. ``result`` is ``failed``, ``phase``
names the step that failed, and ``errno``, ``errno_name``, ``category``
and ``message`` say why. A value of a step the command did not reach is
``null``. The report of ``bpm tree sync`` gives every failure the
category ``unknown`` and names its step in ``phase``.

For these commands, read the document as well as the exit status:

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * - Command
     - Exit status
     - What to read
   * - ``status --json``
     - 0 for every verdict, ``tampered`` included. With ``--check``, 1
       for ``tampered``.
     - ``status``, the verdict, and ``conditions[].status``. The format
       page lists the fields to alert on.
   * - ``upatch unload --report``
     - 0 also when the upatch has no pins. The unload records no event
       then.
     - ``category``, which is ``already_unloaded`` in that case.
   * - ``upatch reconcile --report``
     - 0 when the pass finishes, also when it leaves a device for the
       next pass.
     - The report names no device. The ``XdpCovered`` condition of
       ``status --json`` names each selected device that runs without
       its XDP upatch.
   * - ``bpm tree sync``
     - 0 when no tree is configured, without a report. 0 when the tree
       service assigns the target no tree.
     - ``assigned``, which is ``false`` for that answer. ``applied``
       counts the operations applied, and ``module_skipped`` the
       ``add`` operations measured but not loaded because their kprobe
       module is not loaded.
   * - ``bpm tree show --walk``
     - 1 when a sealed segment cannot be fetched again or has changed,
       or with ``--snapshots`` a snapshot fails its checks, after the
       segments before it.
     - Discard the output unless the exit status is 0.
   * - ``upatch list --json``
     - 1 when an archived artifact or the pins of an archived upatch
       cannot be read, after the whole list.
     - ``error`` and the ``null`` values of that row.
   * - ``upatch get --json``
     - 0 when a map cannot be read.
     - ``error`` of that map in ``maps``.
   * - ``upatch map --all``
     - 1 when a map cannot be read, decoded, written or sent. The other
       maps get their lines.
     - The lines written. The message on standard error names the map.
   * - ``keys --json``
     - 1, after the document, when no key material is found, a
       certificate or a keyring cannot be read, the signing key is not
       the certificate's or a keyring ``init`` froze is gone.
     - ``cert``, ``signing_key`` and ``keyrings``, with ``reason`` for
       a keyring that is absent.
   * - ``image status --json``
     - 1, after the document, when the activation is not consistent
       with its records.
     - ``consistent``, which is ``null`` while ``activation_pending``
       is ``true``.
   * - ``attest verify --json``, ``attest challenge --json``, ``init
       --check-only --json``
     - 1 for a failed check, after the document. ``attest challenge``
       also exits with 1, without a document, when it cannot write the
       challenge.
     - ``verdict``, ``failed`` and the ``checks`` whose ``result`` is
       ``fail``.
   * - ``shirudo-quote-check``
     - 0 when the input ended, whatever the verdicts.
     - ``ok`` of each line, and ``reason`` when it is 0.

Unknown keys and schema values
------------------------------

shirudo's readers ignore JSON keys they do not know. They refuse a
repository index, a tree publication and the ``config`` block of an
evidence document whose ``schema`` is not 1, and do not check the
``schema`` of an eventlog record or of the evidence itself
(:doc:`/reference/versions`).

A document can gain a key without a change of its ``schema``. A change
that renames or removes a key, or changes the type or meaning of a
value, breaks the scripts that read it, and the same commit changes the
document's page. shirudo has no release, and until one, no format
carries a compatibility promise (:doc:`/reference/versions`).

Write a script to these rules:

- Find keys by name and skip the keys the script does not know, as
  shirudo's readers do.
- Treat a missing key like ``null``.
- Check ``schema``, and ``kind`` in the evidence and the challenge, and
  stop on a value the script was not written for.
- Read the keepalive arrays up to the length the script knows.
- Run the script against the build it was tested with. ``version
  --json``, ``status --json`` and the evidence carry the ``version_id``
  of the build that wrote them.

Related
-------

- :doc:`/reference/formats/index`
- :doc:`/reference/failure-categories`
- :doc:`/reference/versions`
- :doc:`/reference/cli/index`
