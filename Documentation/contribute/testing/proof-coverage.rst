..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Proof coverage
==============

This page lists the CBMC proofs under :src:`testing/proofs/cbmc/` and the
Lean 4 proofs under :src:`testing/proofs/lean4/`, what each one proves and
for which inputs, the source files no proof reads and the parsers no
proof covers yet. The :ref:`Specifications <existing-proof-specifications>`
section explains where the properties come from. :doc:`proofs` explains
how to run and write the proofs. CI
runs every proof every night on main but the CBMC proofs
:src:`testing/proofs/cbmc/ci-skip.list` names, which need more time or
memory than CI gives a proof: only a run a developer starts checks
those.

How the proofs connect
----------------------

CBMC checks the C code for the inputs and bounds in each harness. A
harness can check an interface by passing one component's output to
another, or check that the C agrees with a Lean model on those inputs.
Lean proves properties for every input of its model under the stated
assumptions.

The ``Follows the C`` columns in `Lean 4 proofs`_ name the CBMC
harnesses that check the C against the Lean models and identifies the
steps checked by review.

Other CBMC harnesses check agreement between components:

- ``bpm-beefile-members`` and ``bpm-tar-writer`` connect the package
  builder to the archive reader. ``bpm-index-writer``,
  ``bpm-index-append`` and ``bpm-tree-manifest`` connect the publisher to
  the target's index and manifest readers.
- ``bpm-tree-reader`` checks how publication validation uses the
  acceptance or refusal of a digest decoder. ``hex`` and ``hex-digest``
  check the decoding rules separately.
- ``config-evidence-collect`` checks which journal events are exported.
  ``config-evidence-roundtrip`` checks that the exported fields read back
  through a modeled JSON interface, and ``config-evidence-verify`` checks
  that the replayed history matches the quoted or certified register.
- The ``upatch-writer-*`` harnesses connect individual format writers
  to their readers. See `Not covered yet`_ for the whole-file path.

CBMC proofs
-----------

Every CBMC proof shows that the code reads and writes no byte outside
its objects and has no undefined arithmetic for the inputs it covers,
besides the properties the tables list. "Every input" means every input
of any length. A bound such as "up to 22 bytes" means every input of
that length or shorter, and "lengths 0 to 6" every input of each of
those lengths.

.. _cbmc-coverage-strings:

Strings, hex, paths and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-strings>` :ref:`→ Lean 4 proof coverage <lean-coverage-strings>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``string-number``
     - ``parse_u64()``, ``parse_x64()``, ``parse_s64()``, ``digits()``
     - Up to 22 bytes, past the 20 digits of the largest value
     - Refuses exactly what is empty or holds a non-digit; a number
       within its bounds and of the sign the string spells; nothing
       written on refusal; ``digits()`` finds the whole run
   * - ``string-number-model``
     - ``parse_u64()``, ``parse_x64()``
     - Up to 4 bytes
     - The value of the Lean model ``Shirudo.Number``, or ``-ERANGE``
       exactly where the model refuses
   * - ``string-utf8``
     - ``utf8_width()``
     - Every input
     - Equals Table 3-7 of the Unicode Standard, the well-formed byte
       sequences, row by row
   * - ``string-sanitize``
     - ``text_sanitize()``
     - Lengths 0 to 6, with and without line breaks
     - Leaves well-formed UTF-8 without a C0, DEL or C1 control but a
       kept line break; changes a byte only to ``?``; keeps every
       printable character
   * - ``string-copy``
     - ``strscpy()``
     - Strings and buffers up to 8 bytes
     - Terminates what it writes; the whole string and its length, or
       what fits and ``-E2BIG``
   * - ``string-span``
     - ``span_to_str()``
     - Spans and buffers up to 6 bytes, apart and the span in the buffer
     - A string exactly when no byte of the span is a NUL and the bytes
       fit with a terminator, ``-EINVAL`` and ``-E2BIG`` otherwise; the
       string is the bytes, terminated behind them; nothing past the
       span read and nothing written on a refusal
   * - ``string-suffix``
     - ``name_has_suffix()``
     - Names up to 6 bytes, suffixes up to 3
     - True exactly when the name's last bytes are the suffix and at
       least one byte comes before them
   * - ``string-prefix``
     - ``str_after_prefix()``, ``str_has_prefix_nocase()``,
       ``str_skip_prefix_nocase()``, ``span_equals_str()``,
       ``span_has_prefix_nocase()``
     - Strings and spans up to 5 bytes, prefixes up to 3
     - The rest of the string exactly where it starts with the prefix,
       in either case for the ``_nocase`` forms, and the empty prefix
       starts every string; a span equals a string of its length and
       bytes alone; nothing past a span's length is read
   * - ``string-glob``
     - ``name_glob_match()``
     - Patterns and names up to 5 bytes
     - A match exactly where the pattern spells the name, a byte for
       itself, ``?`` for any one byte and ``*`` for any run of them, and
       never ``.`` or ``..``; the pattern is read to its NUL and the name
       for its length, no further
   * - ``string-tokens``
     - ``token_next()``, ``for_each_token()``
     - Lengths 0 to 4, one or two delimiters, every cursor
     - A token lies inside the span, holds no delimiter and has one or
       the span's end on either side; the cursor ends past it and past
       one delimiter; a walk gives the bytes that are no delimiter in
       order, each once, and no empty token
   * - ``string-search``
     - ``span_until()``, ``span_find()``, ``str_contains()``,
       ``str_equals_nocase()``
     - Lengths 0 to 5, one or two bytes in the set, needles up to 2
       bytes, strings up to 3
     - The length of what comes before the first byte of the set; the
       first place the needle lies in the span, or ``NULL`` exactly
       where it lies nowhere; nothing past the span is read; a string
       holds a needle where it lies in it; two strings are equal in
       either case exactly with the same letters and length
   * - ``hex``
     - ``hex_encode()``, ``hex_alloc()``, ``hex_decode()``,
       ``hex_decode_max()``, ``hex_is_lower()``
     - Up to 4 bytes, strings up to 9 characters
     - Lowercase hex that decodes back to the input, in the caller's
       buffer or one ``hex_alloc()`` allocates; a decode takes
       exactly ``2 * n`` hex digits of either case and yields their
       value, and ``hex_decode_max()`` any even count up to ``2 * cap``,
       reading no further than the digit after them; ``hex_is_lower()``
       takes a run of ``n`` bytes exactly when each is a lowercase hex
       digit, and reads none past them
   * - ``hex-model``
     - ``hex_encode()``, ``hex_decode()``, ``hex_decode_max()``
     - Up to 8 bytes, strings up to 17 characters, counts and capacities
       up to 8 and past ``SIZE_MAX / 2``
     - The result and the bytes of the Lean model ``Shirudo.Hex``
   * - ``hex-digest``
     - ``sha256_digest_decode()``
     - Strings of 0, 6 to 8 and 70 to 72 bytes
     - Accepted exactly as ``sha256:`` and 64 hex digits of either case,
       into their value; a null pointer refused
   * - ``io-lines``
     - ``lines_len()``
     - Up to 8 bytes
     - Ends at a newline or is 0, with no newline behind it
   * - ``io-append``
     - ``append_line()``, ``last_line_end()``, ``write_complete()``
     - Files of 0 to 6 bytes, lines of up to 3; ``fstat()``,
       ``ftruncate()``, ``write()`` and ``fsync()`` stubs on the file,
       the first write failing, cut short or interrupted, ``pread()``
       never failing
     - A line holding a line break or a NUL refused, the file unchanged;
       else the file cut back to its last line break, then the line and
       one line break; a failed write or sync cut back to that line break;
       the exact call sequence and remaining bytes at each retry
   * - ``paths-bpffs-name``
     - ``upatch_bpffs_name()``, ``upatch_name_from_bpffs()``
     - Names up to 4 bytes, pin names up to 8
     - A name without ``~`` maps to a pin name without a dot and back to
       itself; a pin name without a dot that decodes is the encoding of
       what it decodes to
   * - ``paths-join``
     - ``path_join()``, ``format_key_path()``
     - Parts up to 2 bytes, every buffer size up to 7
     - The parts with one slash between them, terminated, exactly when
       they fit, else ``-ENAMETOOLONG``, with an empty string from
       ``path_join()``; no second slash after a key directory that ends
       in one, and ``-EINVAL`` without a buffer, a directory or a file
   * - ``paths-pin``
     - ``upatch_pin_path()``
     - A name and up to two parts of a byte each or none, buffers of 0,
       1 and 28 to 35 bytes
     - The pin directory, the pin name and each part after one slash,
       terminated, exactly when they fit, else ``-ENAMETOOLONG`` with an
       empty string
   * - ``paths-bpffs-name-model``
     - ``upatch_bpffs_name()``, ``upatch_name_from_bpffs()``
     - Up to 8 bytes, buffers up to 18
     - The result and the string of the Lean model ``Shirudo.PinName``

.. _cbmc-coverage-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-json>` :ref:`→ Lean 4 proof coverage <lean-coverage-json>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``json-string``
     - ``parse_string()`` of :src:`util/json.c`
     - Lengths 0 to 6, every room up to one byte more
     - Accepts exactly the ECMA-404 strings without ``\u0000``, a lone
       surrogate or bytes that are not UTF-8, decoded as a reference
       decoder does; ``-ENOSPC`` exactly when the value does not fit;
       nothing written past its room
   * - ``json-escape``
     - ``\u`` escapes and surrogate pairs
     - Every pair of code units
     - A pair is its 4-byte UTF-8, a code unit its own; ``\u0000`` and
       a lone surrogate refused
   * - ``json-field``
     - ``parse_value()`` into an integer, string or boolean field
     - Values of 0 to 6 bytes
     - An integer field takes exactly an ECMA-404 integer at its value; a
       string matches the reader model's result, bytes and ending cursor;
       a boolean takes ``true`` or ``false``;
       ``null`` gives no value
   * - ``json-string-model``
     - ``parse_string()``
     - Lengths 0 to 6, every buffer up to 7 bytes or none, a
       ``JSON_MAX_STRING_BYTES`` of 3
     - The result, end and bytes of the Lean model ``Shirudo.JsonString``
   * - ``json-escape-model``
     - ``parse_string()``
     - Every pair of ``\u`` escapes in either case, every buffer up to 8
       bytes or none
     - The result, end and bytes of the Lean model ``Shirudo.JsonString``,
       surrogate pairs, ``\u0000`` and lone surrogates included
   * - ``json-walk``
     - ``json_walk()``
     - Every document of up to 2 bytes, depth 2
     - Agrees with an independent ECMA-404 recognizer; containers in
       pairs, numbers whole with their integer flag
   * - ``json-limits``
     - The bounds of ``json_walk()`` and ``json_parse()``
     - Fixed documents at small bounds
     - Past the size or depth limit ``-E2BIG`` before any read; the
       walk stops at a callback's error and returns it; a declared key
       named twice, null or not, refused
   * - ``json-emit-string``
     - ``put_string_n()`` of the JSON writer, strict and lossy
     - Strings of 0 to 4 bytes
     - Refuses exactly a NUL or bytes that are not UTF-8; writes one
       ECMA-404 string that decodes back to the input, or with U+FFFD in
       place of each NUL and stray byte
   * - ``json-roundtrip``
     - The writer and ``parse_string()``
     - Strings of 0 to 4 bytes
     - Every string the strict writer takes reads back whole
   * - ``json-emit-string-model``
     - ``put_string_n()``, strict
     - Lengths 0 to 4
     - Refuses exactly where the Lean model ``Shirudo.JsonString`` does,
       and otherwise writes the same bytes
   * - ``json-emit-buffer``
     - ``put()``, ``grow()``
     - Texts of 0 to 4 bytes, every room and limit, allocations allowed
       to fail
     - Grows only up to its limit; fails exactly when the text does not
       fit, keeping the longest prefix that does, terminated
   * - ``json-emit-nest``
     - Every container and key writer, ``json_kv_u64()`` and
       ``json_u64_value()`` among them
     - Every sequence of up to 4 calls, every depth
     - Valid JSON by a byte-level recognizer; a comma only after a
       member; ``-E2BIG`` past the deepest level

.. _cbmc-coverage-packages:

Packages, archives and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-packages>` :ref:`→ Lean 4 proof coverage <lean-coverage-packages>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm-tar-octal``
     - ``bpm_tar_octal()``
     - Every field of 8 and 12 bytes
     - Accepted exactly as octal digits with blanks or NULs around them,
       at their value; nothing written on refusal
   * - ``bpm-tar-header``
     - ``bpm_tar_header_ok()``
     - Every header without an octal checksum; the checksum against
       headers with 64 free bytes at three places
     - Holds exactly when the field is the byte sum with its own bytes as
       blanks
   * - ``bpm-archive-path``
     - ``bpm_archive_rel_ok()``, ``package_member_name_ok()``
     - Names of 0 to 10 bytes
     - A name passes exactly when it cannot leave its directory; a member
       exactly when it is the path below the one top directory
   * - ``bpm-names``
     - ``bpm_name_ok()``, ``bpm_version_ok()``, ``bpm_package_name_ok()``
     - Up to 129 bytes, past the 128-byte limit
     - Exactly the character, length and first-character rules
   * - ``bpm-archive-path-model``
     - ``bpm_archive_rel_ok()``, ``package_member_name_ok()``
     - Names of lengths 0 to 10, members up to 3 bytes
     - The decision of the Lean model ``Shirudo.ArchivePath``
   * - ``bpm-semver-valid``
     - ``bpm_semver_valid()``
     - Up to 11 bytes
     - Valid exactly by the SemVer 2.0.0 grammar; the pre-release parsed
       is the text between the core and ``+``
   * - ``bpm-semver-order``
     - ``bpm_semver_compare()``
     - Every pair of strings up to 7 bytes
     - Antisymmetric; equal exactly up to build metadata; every version
       above every invalid string; the core by number; a pre-release
       below its release
   * - ``bpm-semver-transitive``
     - ``bpm_semver_compare()``
     - Every three strings up to 7 bytes
     - Transitive, valid versions or not
   * - ``bpm-semver-prerelease``
     - ``prerelease_compare()``
     - Identifiers up to 3 bytes, lists up to 5
     - Numeric by value and below alphanumeric, alphanumeric by bytes;
       the first difference decides, else the longer list
   * - ``bpm-semver-model``
     - ``bpm_semver_compare()``, ``semver_parse()``,
       ``prerelease_compare()``
     - Every pair of strings up to 9 bytes
     - The sign of the Lean model ``Shirudo.SemVer``
   * - ``bpm-upatch-member``
     - ``bpm_upatch_member()``, ``bpm_upatch_pair()``
     - Lengths 0 to 18
     - What install loads and uninstall unloads goes by the suffix alone;
       a pair refused exactly for a name that is neither and for a room
       short of what its kind needs, 8 bytes more than the name for a
       load and 6 fewer for an unload; else terminated, the other half,
       and pairing back to the name
   * - ``bpm-tar-writer``
     - ``tar_entry()``, ``tar_octal()``, ``tar_write()`` of
       :src:`tools/shirudo-build/bpm-build.c`, against
       ``bpm_tar_header_ok()`` and ``bpm_tar_octal()``
     - Names of 1, 99 and 100 bytes, every size and mode, after members
       of every total up to 256 MiB, a file or a directory without
       content; the checksum for names that end in 16 free bytes; every
       value into a field of 8 and 12 bytes; ``gzwrite()`` a stub that
       takes every write
     - Refused before a byte is written or counted from 100 bytes of name
       on, and with ``EFBIG`` when the member takes the archive past the
       256 MiB the extractor unpacks; else counted, and one 512-byte
       header the reader takes, with its checksum, the name terminated
       in its field, no prefix, and name, size and type read back, uid,
       gid and mtime 0, the content padded to where the reader looks for
       the next header; a value wider than its field is refused
   * - ``bpm-beefile-targets``
     - ``build_target_ok()``, ``build_add_target()``, against
       ``bpm_archive_rel_ok()``
     - Targets of 0 to 8 bytes; up to 4 bytes into a table that holds one
       target
     - Takes exactly the paths the archive reader takes that have no
       final slash; a target joins the table once, none above or below
       one that is in it, and a refused one is not counted
   * - ``bpm-beefile-members``
     - ``build_entry_name()``, against ``package_member_name_ok()`` and
       ``bpm_archive_rel_ok()``
     - Targets of 0 to 6 bytes below a directory of 2, every buffer size
     - Refused exactly when it does not fit, with nothing written; else
       the directory, a slash and the target, terminated; a target bpm
       build takes is the member the reader finds, and the directory's
       own entry a path it takes
   * - ``bpm-beefile-names``
     - ``build_name_ok()``, against ``bpm_package_name_ok()`` and
       ``bpm_name_ok()``
     - Up to 129 bytes, past the 128-byte limit
     - Takes exactly the names the target takes as a package's, each one
       the repository index takes
   * - ``bpm-beefile-version``
     - ``build_version_ok()``, against ``bpm_version_ok()`` and
       ``bpm_archive_rel_ok()``
     - Versions of 5 to 9 bytes, behind a name of 1
     - A version bpm build takes is one the target takes, and
       ``<name>-<version>`` one component to the archive reader
   * - ``bpm-beefile-string``
     - ``build_parse_string()``, ``build_parse_value()``
     - Values of 0 to 12 bytes, every buffer size up to one byte more
     - Takes exactly a quoted string between blanks that fits, decoded as
       a reference decoder does, with ``\n``, ``\r``, ``\t``, ``\\`` and
       ``\"`` in a ``"..."`` string alone; nothing written past its
       buffer; a value read past is a string or starts as an array
   * - ``bpm-beefile-array``
     - ``build_parse_string_array()``
     - Values up to 10 bytes, a limit of 1 or 2 strings
     - One string or more up to the limit, each terminated, between
       brackets; no row past the limit written; a refused array is not
       counted
   * - ``bpm-beefile-array-long``
     - ``build_parse_string_array()``
     - One element of 1023 to 1025 bytes with its quotes, around the
       1024 its copy holds
     - Refused, as too long for the copy or for its row, and not
       counted
   * - ``bpm-beefile-fixes``
     - ``build_parse_fixes()``, ``bpm_fix_id_ok()``,
       ``bpm_strings_sort()``
     - Arrays of three IDs of 0 to 2 bytes each, of any bytes but a
       quote, a backslash and NUL; ``qsort()`` modeled as an insertion
       sort
     - Taken exactly when each ID is a non-empty run of
       ``[A-Za-z0-9._:-]`` and no two are the same, then kept whole and
       in ascending order; a second ``fixes`` in one table refused
   * - ``bpm-beefile-lines``
     - ``build_strip_comment()``, ``build_trim()``, ``build_bare_key()``
     - Lines of 0 to 10 bytes; a string, a ``#`` and 2 bytes behind it
     - A line is cut at a ``#`` or not at all, at the first one in a line
       without a quote, and a string the reader takes stays whole before
       its comment; trimming drops the blanks at both ends alone; a name
       is bare parts apart by single dots
   * - ``bpm-beefile-tables``
     - ``build_parse_spec()``, ``build_add_target()``
     - One table header after every count of its kind up to the limit;
       ``[upatches.tree]``, ``[upatches.config]`` and the sub-tables
       without a upatch; two ``[upatches.config]`` of one upatch, and
       ``base``, ``map`` or ``key`` twice in one; four fixed targets
     - ``[[files]]``, ``[[upatches]]``, ``[[upatches.rodata]]`` and
       ``[[upatches.policy]]`` are counted below 128, 128, 16 and 64 and
       refused there; a table without its upatch is refused and counted
       nowhere; a second ``[upatches.config]`` is refused, and so is a
       second ``base``, ``map`` or ``key`` in one, which keeps the
       first; ``Beefile``, ``README.md``, ``cert.der`` and
       ``build-environment.json`` are no targets, nor is a path below
       one of them

.. _cbmc-coverage-registry:

Registry, index and package state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-registry>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm-oci-challenge``
     - ``parse_challenge()``
     - ``WWW-Authenticate`` values up to 17 bytes
     - The exact result and output bytes match an independent parser;
       outputs are terminated in their buffers; only the whole token
       ``Bearer`` is accepted as the scheme, with a realm; each value is
       quoted in the header.
   * - ``bpm-oci-challenge-default``
     - ``parse_challenge()``
     - A Bearer scheme followed by up to 17 bytes, with capacities of 4096,
       256 and 512 bytes and 18-byte modeled buffers
     - The exact result and output bytes match an independent parser.
       Concrete unknown-field inputs also check the C comma scans. The
       Rust field-step model returns a suffix after a comma; C resumes at
       the comma and has no corresponding field callback.
   * - ``bpm-oci-token``
     - ``token_from_body()``, ``token_from_reply()``
     - Answers up to 17 bytes, as text and as the bytes of a response,
       NULs included, and every outcome ``json_parse()`` may give
     - The whole answer parsed; nothing written on refusal; a token
       without controls, quotes or backslashes, the value of ``token``,
       else of ``access_token``, from an answer parsed whole; no token
       from a response without a body or with a NUL among its bytes.
   * - ``bpm-oci-header``
     - ``bpm_header()``
     - Header lines up to 26 bytes, NULs included, with the line's copy
       and the challenge's field set to 24 and 4 bytes for their 4096
       and 2048
     - A new HTTP response clears the previous challenge and location.
       Other lines too long for the copy or containing a NUL are ignored.
       Values are terminated and leading blanks skipped. A location has
       no CR or LF. A challenge must fit in full.
   * - ``bpm-oci-buffer``
     - ``bpm_buffer_append()``
     - A buffer of 0, 3, 8, 12 and 15 bytes holding any shorter body,
       every chunk of up to 8 bytes, allocations allowed to fail, with
       ``BPM_MAX_HTTP_BODY`` set to 16 for its 16 MiB
     - ``-E2BIG`` exactly when the body would reach the limit and
       ``-ENOMEM`` without memory, nothing changed then; else the chunk
       behind the body, which is kept, inside the buffer and terminated,
       a buffer with room kept.
   * - ``bpm-oci-descriptor``
     - ``on_descriptor()``, ``on_index_entry()``
     - Any descriptor or index entry, into an empty or a full table
     - Kept exactly when whole, with a ``sha256:`` digest of 64 digits,
       and with room; copied as read; a refusal not counted.
   * - ``bpm-oci-strings``
     - ``bpm_trim()``, ``bpm_copy_string()``, ``bpm_digest_matches()``
     - Strings up to 6 bytes, buffers up to 4
     - Terminated, what fits; a digest matches exactly ``sha256:`` and its
       hex in either case.
   * - ``bpm-source-config``
     - ``bpm_parse_source_line()``, ``bpm_parse_tree_line()``
     - Lines up to 22 bytes, settings of 4 bytes with their NUL
     - A setting written only for its exact key, holding the text after
       the first ``=``: a source one without the blanks before it, cut
       at CR or LF, a tree one without the blanks around it or its
       quotes; ``-E2BIG`` exactly when it does not fit, ``-EINVAL`` for
       an open quote.
   * - ``bpm-state-entry``
     - ``on_state_entry()`` of :src:`util/bpm_state.c`
     - Any entry with a name and version of up to 6 bytes, into an empty
       or a full table; a path buffer of 40 bytes, which some of those
       paths outgrow, in place of ``PATH_MAX``, which none does
     - Kept exactly when name, version and source are valid, the path is
       ``BPM_PACKAGES_DIR/<name>/<version>`` and the table has room; kept
       as read, with the next read into a cleared entry; a refusal not
       counted, ``-E2BIG`` from a full table.
   * - ``bpm-state-emit``
     - ``bpm_state_emit()`` with the writer of :src:`util/json.c`
     - None, one or both of two fixed entries, into buffers of 0 bytes
       and of each document's size with and without its NUL
     - 0 exactly when the document fits with its NUL, then the state
       document byte for byte and its length; nothing written past the
       buffer, nor to the length on ``-E2BIG``.
   * - ``bpm-index-writer``
     - ``push_index()`` of :src:`tools/shirudo-build/bpm-publish.c`,
       against ``bpm_index_parse()``
     - One package of fixed short strings into a namespace without an
       index, of sizes 1, 2\ :sup:`63` - 1, 0 and -1; registry, clock
       and signer stubs
     - The document handed to the signer is one the target reads, with
       the one package and each field as pushed, but for a size of 0 or
       less, which the target refuses; one document signed, one manifest
       put.
   * - ``bpm-index-append``
     - ``push_index()``, ``fetch_index()``, ``index_entry_compare()``,
       against ``bpm_index_parse()``
     - An index of one package as the registry serves it, and a push of
       another package, of the same version again, and of the same
       version with another digest; registry, signature check, clock and
       signer stubs
     - The index signed next is one the target reads, with the pushed
       package once and before the one listed, which is kept as it was;
       a version with other content is refused and nothing signed.

.. _cbmc-coverage-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-package-tree>` :ref:`→ Lean 4 proof coverage <lean-coverage-package-tree>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm-tree-selector``
     - ``tree_selector_kv_add()``, ``tree_selector_copy()``,
       ``tree_selector_free()``, ``tree_text()``
     - 0 or 1 pairs with up to 16 values each, every pair limit,
       allocations allowed to fail.
     - ``-E2BIG`` exactly at the limit with nothing changed; a copy owns
       its arrays, copies their bytes and leaves its source's as they were;
       a failed one has every array NULL and every count 0; text without
       controls.
   * - ``bpm-tree-reader``
     - ``tree_map_pair()``, ``tree_take_operation()``,
       ``tree_publication_check()``
     - Every pair and operation, into an empty or a full publication;
       every base and head with 0 or 1 operation at any seq, a
       parent, segment keys and snapshot digest modeled as absent,
       rejected, or accepted by their decoder, any snapshot operation
       count, and up to two accepted trees of one byte each or a count
       out of range.
     - A key taken once, with a value, below its limit. An operation
       taken exactly when whole and with room. A publication is accepted
       exactly when the parent is absent or its modeled decoder accepts
       it, the accepted tree IDs name distinct other trees and their
       count is in range, and operations run from the base to the head.
       A base of 0 requires absent segment keys. A later base requires
       an operation and acceptance by the modeled segment digest and
       history root decoders. An absent snapshot has a zero operation
       count. A present snapshot requires a later base, acceptance by
       the modeled digest decoder, and an operation count from 0 to
       ``TREE_MAX_LIVE_OPS``.
   * - ``bpm-tree-merge``
     - ``tree_merge_check()``, ``tree_merge_take_operation()``
     - Up to two sources, or a count out of range, with tree IDs of one
       byte, endpoints of one byte after ``oci://`` and any cursor, and
       0 to 3 operations, each an ``add`` or a ``delete``, with any
       ``from``; every operation the parser
       hands over, into a publication of one.
     - Keys accepted exactly with sources that are tree IDs of other
       trees, each once, with an ``oci://`` endpoint and a cursor that
       is 0 without a root and a manifest or above 0 with both, no copy
       in a tree without sources, and in a merged tree every operation
       the copy of one up to its source's cursor, or a ``delete`` that
       copies none; an operation kept exactly at
       the publication's ``seq``, its ``from`` whole or absent.
   * - ``bpm-tree-classes``
     - ``tree_classes_init()``, ``tree_classes_reach()``, against
       ``model_selector_matches()``
     - Two selectors that name 0 to 3 values in all, of the release,
       the machine and the build ID, two a list at most, a release
       prefix of up to three bytes and other text of one; a node of any
       release of up to four bytes, machine, build ID or none, kconfig
       option and up to two labels, or one ``uname()`` fails on; each
       allocation may fail.
     - A field for the release, the machine and the build ID, each
       value a selector names once in its field, a class for each
       choice of a value or none for each field, none twice, and one
       for the nodes ``uname()`` fails on; every node in the class of
       its values, and a selector reaches the class of each node it
       matches and no other; a refusal only for want of memory or work,
       leaving no classes. The table reaches its production limits in
       the ``tree_classes`` unit cases.
   * - ``bpm-tree-classes-keys``
     - The same
     - As ``bpm-tree-classes``, with 0 to 2 values of kconfig options and
       label keys in place of the lists: one option and one label key a
       selector at most, each a key of one byte with one value or more,
       as the parser takes it.
     - As ``bpm-tree-classes``, with a field for each kconfig option and
       label key: one for a key both selectors name, two for an option
       and a label of one name.
   * - ``bpm-tree-classes-limits``
     - ``class_name()``, ``class_choice()`` and ``class_key()``
     - Nine values in one field, 13 named fields and a choice
       product on either side of the class limit.
     - A fifth and a ninth value grow the field and keep the old
       indexes. At ``TREE_CLASS_FIELDS`` an existing key is still
       found and a new field is refused. A product of 4095 leaves
       room for the blind class at ``TREE_CLASSES_MAX``, and a
       product of 4096 is refused.
   * - ``bpm-tree-union``
     - ``union_classes_drop_idle()``, ``union_classes_parts()`` and
       ``union_classes_take()``, against ``dropB``, ``partsFromB``,
       ``heldB`` and ``unionBlocksB`` of ``Shirudo.TreeClass``
     - 1 to 4 operations of one upatch, each an ``add`` or a ``delete``
       of one of 255 payloads, that reach any set of four classes, and
       any cut of them into parts.
     - ``union_classes_drop_idle()`` keeps the operations ``dropB``
       keeps, with their classes; ``union_classes_parts()`` cuts the
       parts ``partsFromB`` cuts; ``union_classes_take()``, run on the
       parts in turn as ``unionBlocksB`` runs ``heldB``, takes a part
       that shares a class with no part taken, skips one that reaches
       the classes of the first part taken that shares one and leaves
       each the same, refuses any other, naming an operation of that
       part and one of the part refused that reach a class both, and
       never runs out of work. The classes, which ``bpm-tree-classes``
       proves, and ``union_by_classes()``, which joins the steps, the
       ``tree_merge`` unit cases and the ``tree-union`` fuzz target run.
   * - ``bpm-tree-manifest``
     - ``bpm_tree_manifest()``, ``tree_manifest_canonical()``,
       ``tree_manifest_named()``, ``tree_earlier_manifest_emit()``,
       ``bpm_tree_snapshot_manifest()`` and ``tree_snapshot_layer()``,
       against ``bpm_oci_parse_manifest()``
     - Payload and signature layers of fixed digests and sizes of 0 and
       0, 1 and 4096, and 2\ :sup:`63` - 1 and 1, a snapshot document
       of the first size of each; SHA-256 a stub.
     - The manifest bpm tree append writes reads back as its two
       layers, and a node takes it as their canonical form; the layers
       swapped, or two payloads in the publisher's own form, refused.
       It takes the same two layers in the earlier key order, by digest
       too, and refuses them swapped there.
       The manifest of the payload alone reads back as its one layer; a
       node takes it by digest and refuses it at a tag, takes the
       manifest of two layers by digest as well and refuses there the
       layers swapped and two payloads. The manifest of a snapshot
       reads back as its one layer and is taken under the digest it
       hashes to, refused under another, and a publication's manifest
       is refused as a snapshot's.
   * - ``bpm-tree-chain-signature``
     - ``bpm_tree_fetch_document()`` and
       ``bpm_tree_fetch_named_document()``, with
       ``tree_manifest_canonical()``, ``tree_manifest_named()`` and
       ``tree_layer_fetch()``; the registry, the manifest parser,
       SHA-256, the signature checks and the JSON writer stubs
     - A fetch at a tag, with a signer set or a certificate, or by a
       digest; up to three layers, each a document, a signature or
       another media type, of either of two digests and any size; a
       manifest and a blob that hash to either digest; every failure of
       the registry, the parser and the signature check, or none.
     - A publication at a tag is taken only after its signature check
       passed, and with a signer set only when the scope of the member
       that signed allows trees. One named by digest checks no
       signature, reads no
       signature layer, and is taken only under the digest that named
       it, its document the blob of a document layer held to that
       layer's digest. The canonical form of the manifest, which the
       JSON stubs leave empty, ``bpm-tree-manifest`` proves.
   * - ``bpm-tree-reserve``
     - ``tree_operations_reserve()``, the allocator a stub that may fail
     - Every count and capacity under every limit from 1 to
       ``TREE_MAX_LIVE_OPS``, the ``TREE_MAX_OPS`` of a publication
       among them.
     - Room kept as it is; a full array grown to 16 operations or twice
       its size, never past the limit, with one more slot free;
       ``-E2BIG`` at the limit and ``-ENOMEM`` without memory,
       nothing changed then.
   * - ``bpm-tree-follows``
     - ``tree_publication_follows()``, ``tree_publication_expected()``,
       ``tree_publication_accepts()``, ``tree_node_valid()``,
       ``tree_publication_names()``, ``tree_segment_precedes()``,
       ``tree_walk_within()``
     - Every sequence number and generation; strings up to 2 bytes;
       every TPM name of 34 bytes and every string up to one byte longer
       than its 68 hex digits.
     - Refuses exactly a publication of another tree, of an earlier
       generation unless the same manifest, naming another parent when
       the next generation, or with its head before the node's cursor;
       asks for a walk exactly when one it accepts starts past the
       cursor, or past 0 without a state. A subscription that names a
       tree accepts exactly a publication of it, and one that names
       none accepts any. A publication accepts nodes from exactly the
       trees it lists, of up to two. A node is named by exactly 68
       lowercase hex digits that start ``000b``, and a publication is
       for exactly the node whose TPM name it holds, one without a name
       for none. A step of the walk accepts
       exactly the segment the successor names, of its tree, ending at
       its base, starting before it and of a lower generation. The walk
       is allowed exactly
       ``TREE_MAX_JOIN_OPS`` operations back from 0 and
       ``TREE_MAX_WALK_OPS`` from any other cursor, and a negative number
       is ``-EINVAL``.
   * - ``bpm-tree-signers``
     - ``tree_source_open()``, ``tree_fetch_signed()``,
       ``tree_source_clear()``
     - Active or inactive image config; every signing-set count through
       capacity, every unvouched count through the set size, and parse,
       allocation, load, check and fetch failures.
     - An active image fetch receives the same set whose load and check
       succeeded, only when it is non-empty and fully vouched; pre-flight
       failures refuse the fetch and every allocated set is released.
   * - ``bpm-tree-sync-model``
     - ``cmd_bpm_tree_sync()``, ``tree_recover_pending()``,
       ``tree_publication_check()``, ``tree_publication_follows()``,
       the walk back and forward, the base and prefix checks,
       ``tree_history_at()``
     - The full command with 0 or 1 operation at any base, every pending
       state, selector answer, install answer and first failing I/O
       call, or no failure; a publication past the cursor asks for a walk
       the registry cannot serve. A node without a state gets
       publications that name no snapshot and no state records a join,
       so neither a join through a snapshot is covered nor a sync after
       one, whose prefix check alone holds a segment that starts below
       the join. A publication accepts nodes from up
       to two trees, or holds a count no publication may. It is for any
       node or for none, under a subscription bound to the node or not,
       and the TPM gives this node's name or fails. Names have one
       byte, and the previous root and the history roots the outcomes
       record holds at the cursor and at any other seq have 32 symbolic
       bytes each. The publication's history root also has 32 symbolic
       bytes.
     - Writes match the C restatement of the Lean model
       ``Shirudo.TreeSync`` in ``bpm-tree-sync-model.c`` in order, the
       cut of the outcomes record, each outcome line with its code and
       both roots, and the state written at acceptance with the
       publication's head and base included; a publication whose base
       or prefix is not the node's history makes no write after the cut;
       nothing is written after a failure or a refusal, every expected
       write happens when nothing fails, and sync refuses exactly what
       the model refuses, a publication of another tree than the
       subscription names, and one for another node or for none under
       ``node_bound``, included. It asks the TPM only about a publication
       that names a node. Sync checks a signature on its
       first fetch alone, of the tag, and fetches every later
       publication by a digest. The harness also checks that
       per-upatch status is updated before the cursor commits a matched
       operation. It checks
       the reason written for a skipped add and injects failures when
       sync opens or reads its cached artifact or checks for its base's
       status file.
   * - ``bpm-tree-sync-unpublished``
     - ``cmd_bpm_tree_sync()``
     - A registry with nothing at the tag, with every state and pending
       record of ``bpm-tree-sync-model`` and first failing I/O call, or
       no failure.
     - No write, and a refusal exactly where the node has a state.
   * - ``bpm-tree-sync-application``
     - ``cmd_bpm_tree_sync()``
     - Two operations with no pending record; every selector answer
       and first failing I/O call, or no failure. The previous root
       has 32 symbolic bytes.
     - The same ordered-write properties as ``bpm-tree-sync-model``.
   * - ``bpm-tree-sync-pending``
     - ``cmd_bpm_tree_sync()``, ``tree_recover_pending()``
     - Two operations with a pending record; every selector answer,
       measured state and first failing I/O call, or no failure. TPM
       replay equals the previous root, the next root, or neither;
       the previous root has 32 symbolic bytes.
     - The same ordered-write properties as ``bpm-tree-sync-model``.
   * - ``bpm-tree-sync-walk``
     - ``cmd_bpm_tree_sync()``, ``tree_walk_back()``,
       ``tree_walk_forward()``, ``tree_recover_pending()``
     - The publication the tag names and a sealed segment the registry
       serves by its digest, one operation each, at any bases and
       generations; every pending state, selector answer, walk limit,
       link between the two and first failing I/O call, or no failure.
       The harness stores each tree and operation name in two bytes,
       including the terminator.
     - The same ordered-write properties as ``bpm-tree-sync-model``,
       through a walk: the sealed segment is applied first, with
       recovery, then the tag's, each recorded before its operations;
       a walk past its limit, a segment the registry does not serve or
       one that is not the predecessor its successor names makes no
       write after the cut. The reachability check exercises a successful
       sync that processes a matched operation in each segment.
   * - ``bpm-tree-recovery-model``
     - ``tree_recover_pending()``
     - Publications with 0 to 2 operations, a pending record at, below
       or above the cursor that matches an operation or none, each TPM
       replay class, the measured flag,
       whether the upatch is loaded and every first failing I/O call.
       The previous root and the history root have all 32 symbolic
       bytes.
     - The return decision, a record at or below the cursor removed
       whatever the publication holds included, ordered writes, the
       outcome lines of the operations passed over and of the pending
       one, cursor, tree ID,
       manifest, recorded head and base, both projection roots and the
       history root match the independent recovery model.
   * - ``bpm-tree-leave-model``
     - ``tree_leave_run()``, with the scan of the sealed upatch
       archives, the unloads, the ``tree_leave`` measurement, the mark
       and the commit under it
     - Every state a recorded leave can stop in, with the tree's
       directory there or gone, a leftover of the rename or none and
       the state of the tree joined written or not, readable or not; a
       record that names the snapshot of its join or none; an
       archive directory there or not, listed with a held archive and
       up to two archives in either order, each recording the tree
       left, another tree or none, loaded with its payload, loaded
       otherwise or not loaded, what is loaded a config upatch or not,
       a read that does not fail, one whose record cannot be read and
       one that is no upatch; every first failing call or none, and a
       second run that nothing fails.
     - Takes away exactly the archives that record the tree left, the
       loaded configs first and each part in name order, each once, with
       the upatch loaded with their payload, before the leave is
       measured, and leaves every other archive and its upatch alone;
       fails with nothing taken away or measured while an archive's
       record cannot be read or an archive of the tree is no upatch;
       measures the leave once, and not
       again when it is this boot's last tree record; marks the tree as
       left only once the leave is measured, renames the directory away
       only once it is marked, writes the state of the tree joined, at
       the segment the record names, a cursor of 0 and the join through
       the snapshot the record names, not begun, or none, only once that
       directory is gone, and removes the record of the leave last,
       with that state there; makes no other call after a call that
       failed and returns the failure; a run that finds the state of the
       tree joined only removes the record; a second run ends with the
       left tree's directory and the record gone, the node on the tree
       joined, no archive of the left tree on the node and the leave
       measured as often as one run would have. A run whose eventlog
       append failed after its extend has no second run.
   * - ``bpm-tree-leave-point``
     - ``tree_leave_point()``
     - Every state, in a join through a snapshot that is not finished or
       not; a pending record at any ``seq``, none or one that cannot be
       read; a tree eventlog that replays to the state's root, to the
       root after the pending operation or to another root, or that is
       absent, malformed or cannot be read; either answer of this boot's
       eventlog, or one that is malformed or cannot be read. The state's
       root has 32 symbolic bytes.
     - The leave is at the state's generation, cursor and root unless a
       sync left an operation in flight past the cursor it moves,
       ``join_cursor`` during a join and ``last_seq`` otherwise, and the
       tree eventlog or this boot's eventlog holds it; the root is then
       the one after that operation and the cursor its ``seq``, which a
       leave during a join keeps at the state's; a tree eventlog at
       another root and a malformed eventlog refuse the leave with
       ``EKEYREJECTED``, and an eventlog that cannot be read stops it
       with the error of the read.
   * - ``bpm-tree-overlap-model``
     - ``tree_selectors_disjoint()``, ``selector_covers()`` and the list,
       prefix and pair checks under them
     - Every two selectors of up to 2 entries a list and a map and 2
       values a pair, strings up to 2 bytes. The harness uses three-byte
       string storage, including the terminator.
     - The decisions of the Lean model ``Shirudo.TreeOverlap``, which
       proves them sound for what a node matches.
   * - ``bpm-tree-overlap-live``
     - ``tree_add_live()``, ``tree_add_withdrawn()``
     - Publications of up to 3 operations, at every index; an ``op`` of
       up to 7 bytes, an id of up to 2, selectors of one architecture or
       none.
     - ``addLive`` of the Lean model ``Shirudo.TreeOverlap``: live until
       a later operation is a delete of the same upatch whose selector
       covers its own.
   * - ``bpm-tree-state-match``
     - ``tree_selector_matches()`` with ``read_config_stream()`` and the
       two readers that call it
     - Selectors of up to 2 release prefixes, build IDs and
       architectures against any release, machine and build ID, and of
       up to 2 labels against five fixed label lines or labels that
       cannot be read; strings up to 2 bytes. The node's files are
       stubs, and its label table holds 4 entries rather than 64,
       which the 3 labels never fill. Not a selector that names a
       kernel option.
     - 1 exactly where ``selectorMatches`` of the Lean model
       ``Shirudo.TreeOverlap`` holds, 0 where not, an error only for
       labels it could not read; the labels closed and their line
       released.
   * - ``bpm-tree-state-options``
     - ``selector_hash_build()``, ``selector_hash_find()``
     - Selectors of up to 2 kernel options, keys up to 2 bytes, a key
       twice among them.
     - A key is found at the first pair that has it, where the config's
       value for it is kept, and no other key.
   * - ``bpm-tree-state-pairs``
     - ``kv_add()``, ``kv_value()``, ``selector_values_match()``,
       ``hex32_valid()``
     - A key or a value of 0 to 2, 255 and 256 bytes into 0 to 2 pairs;
       up to 2 pairs and values of strings up to 2 bytes; digests up to
       65 bytes.
     - A pair is added only below its limit and when both strings fit,
       whole, and a refusal leaves the count of pairs as it was;
       ``kvValue`` and ``listHolds`` of the Lean model
       ``Shirudo.TreeOverlap``; exactly 64 hex digits.
   * - ``bpm-tree-state-pending``
     - ``tree_pending_parse()``, ``tree_pending_write()``
     - Any record ``json_parse()`` hands over and every operation
       ``tree_operation_validate()`` takes, ids up to 8 bytes; the
       emitter, the directory or the write failing. ``util/json.c`` is a
       stub that passes keys and values.
     - Takes exactly a whole record of schema 1 with a positive seq, a
       upatch name and a sha256 digest; writes schema 1 and the
       operation's seq, id and digest once, which reads back as the
       operation's.
   * - ``bpm-tree-state-leaving``
     - ``tree_leaving_parse()``, ``tree_leaving_write()``
     - Any record ``json_parse()`` hands over and every leave of a tree
       for another one with a generation and a cursor that are not
       negative, a root of 64 hex digits and the generation, head and
       manifest digest of the segment the join starts at, with the
       snapshot of that join or none, tree IDs up to 8 bytes; the
       emitter, the directory or the write failing. ``util/json.c`` is a
       stub that passes keys and values, and ``bpm_package_name_ok()``
       one that takes plain words.
     - Takes exactly a whole record of schema 1 that names two different
       trees, with a generation and a cursor that are not negative, a
       root of 64 hex digits and, of the tree joined, a generation and
       a head that are not negative, a ``sha256:`` digest of 64 hex
       digits and the snapshot of its join, a seq above 0 and at most
       that head with a root of 64 hex digits and a ``sha256:`` digest,
       or a seq of 0 with neither; writes schema 1, the leave's trees,
       generation, cursor and root and those six once, which read back
       as the leave's.
   * - ``bpm-tree-state-replay``
     - ``tree_event_replay()``
     - Tree eventlogs of 0 to 3 lines of any records; the read or the
       hash failing. The JSON of a line, ``util/hex.c`` and SHA-256 are
       stubs.
     - ``replayFrom`` of the Lean model ``Shirudo.TreeSync``: the root
       exactly when each line has its fields, a sequence number above
       the one before and the hash of the root before and its digest as
       its root; a refusal leaves the output root as it was and reads no
       further line.
   * - ``bpm-tree-state-replay-lines``
     - ``tree_event_replay()`` with ``lines_len()``
     - Tree eventlogs of 0 to 4 and 6 bytes, any bytes, whose lines hold
       records that replay but for one at most.
     - Each whole line read once and in order, nothing of a last line
       without its newline; a log with a NUL refused unread; the log
       released once.
   * - ``bpm-tree-writer``
     - ``tree_emit_publication()``, against ``tree_parse()`` and
       ``tree_publication_check()``
     - Seven fixed publications without operations: the first of a tree,
       one that accepts nodes from two trees, one for a node, the last
       generation and sequence number, one past each, and one without a
       tree ID.
     - Tree, generation, parent, accepted trees, node, base and head read
       back as written; the target reads up to generation and sequence
       number 2\ :sup:`63` - 2 and refuses the three ``bpm tree append``
       does not write. The first is what ``bpm tree create`` signs.

.. _cbmc-coverage-attestation:

Attestation, event logs and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-attestation>` :ref:`→ Lean 4 proof coverage <lean-coverage-attestation>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``attest-pcrs``
     - ``attest_parse_pcrs()``, ``attest_parse_pcr_value()``
     - Up to 6 bytes
     - A list is accepted exactly when it is decimal PCRs 0 to 23 apart
       by single commas, into the mask of those PCRs; a value exactly
       after a PCR to 23 and an equals sign
   * - ``attest-ek-name``
     - ``attest_parse_ek_name()``
     - Lengths 0, 66 to 70 and 98 to 102
     - Accepted exactly when the string is 68 or 100 hex digits, into
       the 34 or 50 bytes they spell
   * - ``attest-name-digest``
     - ``attest_parse_name_digest()``
     - Lengths 64 to 70
     - Accepted exactly when a name of 1 to 256 bytes runs to the first
       equals sign and 64 hex digits follow, into that name and their
       value
   * - ``attest-name-digest-long``
     - ``attest_parse_name_digest()``
     - Lengths 321 and 322: any 8 bytes, then letters to an equals sign
       and any 64 bytes
     - The rule of ``attest-name-digest`` at the name's limit of 256
       bytes
   * - ``vouch-payload``
     - ``keys_vouch_payload()``, ``keys_verify_vouch()`` and
       ``keys_verify_signature()`` of :src:`util/keys.c`, the signature
       check a stub that takes the signed bytes from their signer alone
     - Certificates of 0 to 2 bytes, a set of two members, every
       allocation allowed to fail
     - What ``shirudo-build keys vouch`` signs is the prefix, its NUL and
       the certificate; the vouch admits that certificate under the
       member that signed it, and no other certificate of its length or
       longer; without memory nothing is written
   * - ``attest-challenge``
     - ``attest_challenge_parse()``
     - Every length of document and every outcome of ``json_parse()``,
       each member any string that fits its room
     - A document past 16 KiB is refused unread; one is taken only as
       ``shirudo-credential`` with every member present and the
       endorsement key type ``rsa`` or ``ecc-p384``, as the result
       names it; the key's name is 34 bytes for the first and 50 for
       the second, the blob exactly 68 and 84, and the seed 1 to 256
   * - ``enroll-instance-id``
     - ``enroll_instance_id()``
     - Every DMI board asset tag of 0 to 21 bytes
     - Taken exactly when it is ``i-`` and 8 to 17 lowercase hex digits,
       with or without one newline behind; what is taken is that text,
       terminated
   * - ``enroll-replies``
     - ``enroll_challenge_parse()``, ``enroll_result_parse()``
     - Every length of reply and every outcome of ``json_parse()``, each
       member any string that fits its room; ``attest_challenge_parse()``
       and the emitter that hands it the challenge as any verdict
     - A reply past its limit is refused; a challenge is taken only with
       every member present and a session token of 1 to 1024 characters
       of ``[A-Za-z0-9_-]``; a result only as enrolled with its key and
       node named and no reason, or as refused with one of the four
       reasons; a node's name holds no control byte; a refusal leaves
       no member of the reply in the result
   * - ``tree-service-replies``
     - ``tree_assignment_parse()``
     - Every length of answer and every outcome of ``json_parse()``, each
       member any string that fits its room; ``bpm_package_name_ok()``
       as any verdict
     - An answer past its limit is refused; an assignment is taken only
       as unassigned with no tree named, or as assigned with a tree ID
       ``bpm_package_name_ok()`` takes, an endpoint of ``oci://`` and a
       host, and a reference, both of bytes a URL holds as they are
       without a query, a fragment or a ``..``, the reference without a
       slash; a refusal, and an unassigned answer, leave no member of
       the answer in the result
   * - ``tpm-reader``
     - The TPM reader primitives of :src:`util/tpm_wire.c`: ``get8()``
       to ``get64()``, ``get2b()``, ``get2b_fixed()``, ``get_name()``
     - Every reader state over an input of any size
     - Every read stays inside what is left, and what is left still ends
       at the input's end; a sized field lies inside the input and its
       bound; a fixed read accepts exactly its requested length, copies
       those bytes and leaves its destination unchanged on failure; a
       name is at most 34 bytes
   * - ``tpm-signature``
     - ``tpm_ecdsa_signature_parse()``
     - Every input
     - Accepts exactly ECDSA over SHA-384 with 48-byte r and s, in 104
       bytes, and returns those bytes
   * - ``tpm-attest``
     - ``tpm_attest_parse()``
     - Every input whose type is not a quote's; takes about 25 minutes
     - Starts with ``TPM_GENERATED``; names fit 34 bytes; extra data of
       at most 64 bytes inside the input; what is accepted is an NV
       certification that ends with its data, at most 2048 bytes; every
       field the bytes at its place: the type, the signer's and the
       index's names, the clock, the counts, the firmware and the
       offset certified
   * - ``tpm-attest-quote``
     - As ``tpm-attest``
     - Every input whose type is a quote's; takes about 23 minutes
     - As ``tpm-attest`` up to the firmware; what is accepted is a quote
       that spans the input with a 24-bit PCR mask; the PCRs it selects
       and the SHA-384 digest it signs are the bytes at their place
   * - ``tpm-signer``
     - ``tpm_attest_signer()``, ``tpm_attest_verify()``
     - Every signer of up to 34 bytes and key name; attestations of up
       to 16 bytes and signatures of up to 104; SHA-256 and SHA-384
       recording their input and ECDSA as any verdict
     - The signer is the key exactly when it is ``0x000b`` and the
       SHA-256 of the endorsement hierarchy's handle and the key's name;
       a signature passes only on the SHA-384 of the whole attestation,
       an unparseable one is ``-EBADMSG`` without an ECDSA check, a
       rejection ``-EKEYREJECTED``
   * - ``tpm-public``
     - ``tpm_public_parse()``, ``tpm_ecc_public_parse()``
     - Every input
     - Accepts only the three keys of evidence, each spanning exactly
       the input: with a SHA-384 name only P-384 with AES-256-CFB and no
       scheme, as an endorsement key is; with a SHA-256 name P-384 as an
       ECDSA key over SHA-384 without a symmetric algorithm, as an
       attestation key is, or RSA-2048 with a 256-byte modulus,
       AES-128-CFB and no scheme
   * - ``tpm-digest``
     - The policy, name and cpHash digests of :src:`util/tpm_wire.c`,
       ``tpm_ek_name()``, the register's policy,
       ``tpm_writer_auth_hash()``
     - Names of any length, every PCR mask, up to 24 PCR values, SHA-256
       and SHA-384 as any result
     - Each reads only whole inputs and writes only its output; an object
       name has a public area of 4 bytes or more; an endorsement key's
       name is 34 bytes of SHA-256 or 50 of SHA-384, as its public area
       says; a writer's authorization takes a nonce of 1 to 64 bytes and
       hashes its exact preimage; the PCR selection encodes its mask;
       register policy phases run in order and stop at the first error
   * - ``tpm-kdf``
     - ``tpm_kdfa()``, ``tpm_kdfe()``, ``tpm_credential_protect()``
     - Every hash and AES key size, labels up to 66 bytes, outputs up to
       64, any context, SHA-256, SHA-384, HMAC and AES as any result
     - Reads and writes only what it is given, a credential blob of the
       size its hash makes; an oversized context or party, a hash other
       than SHA-256 and SHA-384 and an AES key of other than 128 or 256
       bits are refused
   * - ``tpm-pcr-reply``
     - ``pcr_reply_selection()`` of :src:`util/tpm.c`
     - Every mask; every reply the tpm2-tss unmarshaler accepts, of up to
       16 selections of up to 4 bytes and 8 digests
     - Takes a reply exactly when it has at most one selection, the
       SHA-256 PCRs that selection names lie in the mask and it carries a
       32-byte digest for each, and returns those PCRs; a reply without a
       SHA-256 selection returns none; any other reply is ``-EPROTO`` and
       writes no PCR mask
   * - ``tpm-pcr-read``
     - ``tpm_pcr_read_mask()`` of :src:`util/tpm.c`, with a model of
       ``Esys_PCR_Read()``
     - No PCR, one past PCR 23, PCR 0, PCR 23, PCRs 0 and 1, and PCRs 9
       and 11; replies that select any PCRs of the request, of any count,
       bank and digest sizes, as ``tpm-pcr-reply`` refuses the others
     - Each command asks for one SHA-256 selection of 3 bytes, of at most
       eight PCRs of the mask that no earlier reply returned; the read
       ends; a bad mask sends no command; the result is 0, ``-EINVAL``,
       ``-EIO``, ``-ENOENT`` or ``-EPROTO``; a read that succeeds holds in
       each PCR of the mask the digest the TPM returned for it, at its
       place in the selection the reply names, and leaves every other
       entry alone
   * - ``tpm-pcr-read-wide``
     - As ``tpm-pcr-read``
     - 9 PCRs, the fewest that take two commands, the 14 of ``attest``'s
       default mask and all 24; replies that return every PCR asked for
     - As ``tpm-pcr-read``, so that no command asks for more than the
       eight PCRs a reply holds
   * - ``attest-fields``
     - ``record_word()``
     - Up to 16 characters
     - Passes exactly ``[a-z_]``
   * - ``attest-replay-model``
     - ``on_record()``
     - Eventlogs of 1 to 3 records: an init of any reset count, the load
       of a BPF upatch, the unload of a Java one, a tree operation, the
       leave of a tree or another type, each with or without a record
       word, a digest, fields that decode, and a valid name or tree ID;
       hex decoding and event digests as stubs, the record types and
       their tags as copies
     - Refuses exactly where ``step`` of ``Shirudo.AttestReplay`` does and
       keeps the records of the last init, their digests, which are
       derived, ``inits_epoch`` and the last init's reset count and digest
       as it does; a record without a digest is refused
   * - ``attest-pcr``
     - ``on_pcr()`` of the evidence parser
     - Every index and 64-byte value text
     - Stores only PCRs 0 to 23, the value its 64 hex digits spell under
       its index, and marks exactly that one; the other PCRs stay as they
       were; a refusal marks no PCR
   * - ``chain-events``
     - ``chain_upatch_tag()``, ``chain_upatch_event()``,
       ``chain_key_event()``, ``chain_tree_event()``,
       ``chain_tree_leave_event()``, ``chain_fold()``,
       ``chain_history_step()``, ``chain_init_event()`` of an empty set
     - Names and tree IDs of 0 to 8, 126 to 128 and 255 to 257 bytes;
       every payload, digest, sequence number, register and history root
     - SHA-256 is given exactly the bytes of the Lean model
       ``Shirudo.Events``: the tag and its NUL, then the fixed fields, the
       name cut at 256 bytes, the tree ID at 127 and the sequence number
       most significant byte first; the event, or the next history root,
       is the digest, or zeros with the error; a BPF or Java load or
       unload takes the model's tag
   * - ``measured-fold-model``
     - ``measured_event()``, ``measured_holds()``,
       ``measured_deferred()``
     - Every sequence of up to six init, load, unload and deferral records
       over two names and two payloads
     - The set holds a name with a payload exactly as the Lean model
       ``Shirudo.UpatchLoad`` folds the records, has it as deferred
       exactly while the last of its records is its deferral, and never
       either with the empty payload of a missing xattr
   * - ``eventlog-records``
     - ``log_records()``
     - Logs of 0 to 32 bytes
     - Refuses exactly a log with a NUL; keeps whole lines unchanged up
       to the last newline, cutting only a torn last line

.. _cbmc-coverage-config:

Config activation and system inputs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-config>` :ref:`→ Lean 4 proof coverage <lean-coverage-config>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``config-image``
     - ``config_image_read_header()``
     - Hash files of 0, 511, 512 and 4096 bytes
     - Accepts exactly the version 1 SHA-256 layout with 4096-byte blocks,
       a 32-byte salt and 1 to 2^28 data blocks; the hash tree's size
       by dm-verity's own formula; nothing changed on refusal
   * - ``config-auth``
     - ``set_owner_auth()``
     - Values of 0 to 16 bytes, any earlier value
     - A passphrase as it stands, ``hex:`` digits as the bytes they spell;
       a refusal keeps the value before
   * - ``config-auth-long``
     - ``set_owner_auth()``
     - Passphrases of 255 to 258 bytes, any 8 bytes and then letters,
       any earlier value
     - A passphrase of up to 256 bytes as it stands; a longer one
       refused, the value before kept
   * - ``config-hosts``
     - ``tls_classical_hosts_valid()``, ``dns_name_valid()``
     - Values and names of 0 to 7 bytes
     - A list exactly when empty or names apart by single commas; a name
       exactly when labels of 1 to 63 letters, digits and hyphens apart
       by single dots, none starting or ending with a hyphen, at most 253
       bytes in all, not every label a number, decimal or ``0x`` and hex
   * - ``config-update-follows``
     - ``event_follows()`` and ``same_event()`` of :src:`util/config_update.c`
     - Every record ``record_decode()`` accepts, and the zeroed one before
       the first line
     - ``event_follows()`` accepts exactly what ``Follows`` of
       ``Shirudo.ConfigActivation`` does and refuses with ``EUCLEAN``;
       ``same_event()`` is the equality of TPM boot, sequence, PCR,
       kind, initial value and root; a TPM boot is the endorsement key
       name and the reset count, a record that names no TPM agreeing
       with any name
   * - ``config-evidence-event``
     - ``on_event()``, ``append_event()`` of :src:`util/config_attest.c`
     - Every event the JSON parser can hand over, into a history of 0, 1,
       15, 16, 128, 4095 and 4096 events, allocations allowed to fail
     - Joins exactly when whole, with a positive sequence, a boot or
       update kind and a root of 64 hex digits, below 4096 events, as the
       values given; a refusal keeps the history as it was; room for
       more than 4096 events is never asked for
   * - ``config-evidence-parse``
     - ``config_evidence_parse()``, ``config_evidence_clear()``
     - Every value, or none, under each key of a config history of 0 to 2
       events, cut or malformed at any point; ``json_parse()`` a model of
       its contract, SHA-256 as any result
     - Takes exactly a history with every key, schema 1, a PCR from 0 to
       15 but 9 and 11 or the config NvPCR's index, 32-bit counts, 64 hex
       digits of initial value and one boot event then updates in
       sequence, as said, and names one out of order with
       ``EKEYREJECTED``; a refusal and evidence without a history return
       a view whose fields are all zero, with nothing left allocated
   * - ``config-evidence-roundtrip``
     - ``config_evidence_emit()``, ``emit_hash()`` into
       ``config_evidence_parse()``
     - Every view of 0 to 2 events; the JSON writer a model that records
       each member under its key, ``json_parse()`` one that hands them to
       the schema
     - The parser returns every field the writer was given, exactly for a
       view that replays; a sequence past a ``__s64`` is refused with
       ``EOVERFLOW``; a view without a history writes no ``config``
       object
   * - ``config-evidence-verify``
     - ``replay()``, ``config_evidence_verify()``,
       ``config_measure_event()``
     - Every view of 0 to 3 events, without events or past 4096 of them,
       every quote mask, TPM boot, PCR value, certified NvPCR value or
       none, and expectation; SHA-256 as any digest or failure
     - Passes exactly when the register is a PCR from 0 to 15 but 9 and 11
       that is quoted, or the config NvPCR, certified and with a history
       that starts at the digest of 64 zero bytes, and is the expected
       one, the reset count the quote's, the events one boot event then
       updates in sequence, the quoted or certified value the initial one
       extended by each event's digest in order, and the last root the
       expected one; a digest hashes the tag, the kind and the root; a
       root without its PCR is refused
   * - ``config-evidence-collect``
     - ``config_evidence_collect()``, ``collect_event()``
     - Every journal of 0 to 2 records and every active selection, each
       naming no TPM or one of two, the journal's reader a stub that may
       fail; SHA-256 as any result
     - Exports exactly the records of the selection's TPM boot, in order,
       when they are on its PCR from its initial value, one boot event
       then updates in sequence, and end at the selection; a refusal
       returns a view whose fields are all zero, with nothing left
       allocated
   * - ``image-bootstrap``
     - ``bootstrap_parse()`` with ``read_text_line()``
     - One settings line of 0 to 8 bytes, too short to hold a complete
       setting, failed reads and allocations, and an initially empty state
       with the root flag and runtime presence varied
     - A short line cannot add a certificate or set a PCR; the runtime
       and root presence flags stay unchanged
   * - ``image-bootstrap-certificates``
     - ``bootstrap_add_certificate()``
     - Every earlier key count through capacity, each of the runtime's
       ``key-A`` to ``key-Q`` there or not, and two fixed paths that
       escape the runtime: one outside it, one through ``..``
     - Only a distinct runtime path joins a non-full set; duplicates,
       those two paths and overflow leave the count unchanged; earlier
       paths keep their order
   * - ``image-path``
     - ``image_path_valid()``
     - Up to 8 bytes
     - An accepted path is absolute, not ``/``, with no ``..`` component
       and no empty one but the last; every absolute path of plain
       components is accepted
   * - ``dm-names``
     - ``dm_name_ok()``, ``dm_number()``, ``dm_device()``
     - Up to 7 bytes; names of 127 and 128 bytes, any 7 and then
       letters
     - A name exactly when 1 to 127 of ``[A-Za-z0-9._-]``, not ``.`` or
       ``..``; a device as decimal major and minor; a decimal number's
       exact value or ``-EINVAL`` with its output unchanged
   * - ``kernel-notes``
     - ``kernel_build_id_from_notes()``
     - Notes of 0 to 24, 28, 32, 36 and 40 bytes; of 80 and 84 bytes
       with any first note header and name and fixed bytes after them
     - Reads no byte past the notes; a build ID of 1 to 64 bytes, in 2
       to 128 lowercase hex digits, that is the first GNU build ID
       note's, or empty, none from a section whose one note is another,
       and none from a first GNU build ID of more than 64 bytes
   * - ``kernel-release``
     - ``kernel_release_prefix_matches()``
     - Releases and prefixes up to 8 bytes
     - Matches exactly where the prefix ends with the release or before a
       ``.`` or ``-``
   * - ``sysinfo-image``
     - ``os_release_unquote()``, ``os_release_value()``,
       ``cmdline_image_root()``
     - Values and texts of 0 to 6 bytes; values of 255, 256 and 257
       bytes; command lines of a word, ``usrhash=`` and ``roothash=``,
       each there or not, with hashes of any 63, 64 or 65 bytes but
       blanks
     - A value taken exactly when one or more printable bytes remain
       after one pair of quotes and the escapes of double quotes, at
       most 255 of them; of a key's lines the last; the root
       ``roothash=`` names, else ``usrhash=``, in lowercase when it is
       64 hex digits, else none
   * - ``xdp-attrs``
     - ``attr_find()``, ``attr_string()``, ``attr_number()``,
       ``xdp_device_parse()`` of :src:`util/xdp.c`
     - Netlink replies of 0 to 12, 16, 20, 24, 28, 32 and 40 bytes
     - An attribute exactly in a run of whole attributes that names its
       type at most once, found where it lies; a string NUL-terminated
       within its room; a number only of its exact size; a device with
       an index, a name, terminated strings, and the bus and device of a
       devlink port
   * - ``kconfig-line``
     - ``kconfig_line()`` of :src:`util/kconfig.c`
     - Lines of 0 to 2, 10 and 21 to 23 bytes of any value, which reach
       an option set, one not set and every refusal
     - Nothing read or written outside the line; a name that is
       ``CONFIG_`` and more, in the line; a value in the line, or the
       ``n`` of an option not set; a comment sets an option only as one
       that is not set

.. _cbmc-coverage-upatch:

upatch format, metadata and writers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-upatch>` :ref:`→ Lean 4 proof coverage <lean-coverage-upatch>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``upatch-header``
     - ``parse_header()``, ``validate_bounds()`` of the ``.upatch``
       reader
     - Every file: the header is read from a buffer of exactly its size
       for files of any size
     - Reads no byte past the header; an accepted header has its magic,
       version, zero reserved fields and a terminated name, a BPF or Java
       payload, a signature, every section inside the file and behind
       the header; a BPF payload has a loader of whole aligned
       instructions and a ``.rodata`` offset inside the data, a Java
       payload data and none of the loader's fields; ``-ENOEXEC`` refuses
       an unsigned BPF object and no other header
   * - ``upatch-signed-sections``
     - ``parse_signed_sections()``
     - Data of 15, 16, 40 and 64 bytes
     - A ``CONF`` or ``OBSV`` mark kept beside no unload digest, payload
       type or jar; sections kept only behind a valid trailer, the directory ending
       where the trailer begins, so that the signed trailer gives the
       length of the data, each section inside the data below the
       directory; none of a directory with a reserved word set or a tag
       unknown or repeated; no ``CONFIG`` binding without a map; no
       section kept on refusal, and a refused policy label version
       recorded only then
   * - ``upatch-config-binding``
     - ``upatch_config_parse()``, ``config_section_valid()`` and the
       ``UCFG`` rules of ``parse_signed_sections()``
     - A binding of up to 576 bytes; a valid binding with any map index
       for any header counts, beside a second section of 4 or 32 bytes
       of each other tag
     - A refused binding writes no output; an accepted one is 288 bytes with
       its magic and version, a terminated base of upatch name
       characters that is not empty and does not start with a dot, and a
       terminated map name a upatch pins; a valid binding makes a valid
       section exactly when its map index is below the map count and 64
       in a upatch without programs, and is kept only then and without
       policy labels, an unload digest, a payload type, a jar or a
       ``CONF`` or ``OBSV`` mark, and it is the section the directory
       names
   * - ``upatch-signed-name``
     - The ``NAME`` and ``DECODERS`` sections of
       ``parse_signed_sections()``
     - A one-section directory in 288 bytes
     - A kept name is terminated within 256 bytes; a refusal keeps
       neither
   * - ``upatch-decoders``
     - ``parse_decoders()``, ``upatch_decoder_view()``,
       ``upatch_has_decoders()``
     - Sections of every length declaring up to 2 decoders, and any
       count in a section too short for 3 entries
     - Names terminated, each source non-empty and inside the section
       behind the entries, every kind set, nothing kept on refusal,
       ``-ENOENT`` past the last decoder
   * - ``upatch-policy-labels``
     - ``parse_policy_labels()``
     - Sections of 0, 1 and 2 labels and the lengths around them
     - An accepted section fills its length exactly, with its magic and
       version, two distinct map indexes below the map count, one bit
       per label, a terminated name, and an absolute path of at most 255
       bytes that does not end in ``/`` and has no wildcard before its
       last component; a refusal writes neither map index
   * - ``upatch-policy-pattern``
     - ``policy_path_pattern()``
     - Paths up to 12 bytes that ``policy_path_valid()`` accepts
     - The path's last component exactly when it holds ``*`` or ``?``,
       and ``NULL`` for a path without a wildcard
   * - ``upatch-name``
     - ``upatch_name_valid()``, ``upatch_select()``,
       ``upatch_prog_name()``
     - Names up to 24 bytes; names of 250 bytes, any 8 and then
       letters; archive names up to 31
     - Valid exactly for ``[A-Za-z0-9._-]+`` not starting with a dot
       whose pin directory name, each dot two bytes, fits ``NAME_MAX``;
       an archive entry exactly for a name and ``.upatch``; a program
       name zero-padded, of the header's bytes or ``_`` in their place
   * - ``upatch-prog-specs``
     - ``prog_specs_parse()``, ``prog_specs_free()``
     - Tables of 3, 15, 16 and 176 bytes, as many programs as fit, every
       allocation allowed to fail
     - A refusal leaves no memory allocated and ``*out`` NULL; an
       accepted program has a known role and kind, a terminated target
       and map, uprobe fields only on a uprobe, kprobe names only on a
       kprobe multi program, device classes, set and within the known
       mask, only on XDP and tcx, and a BTF name and no offset on
       fentry, fexit, fmod_ret, lsm and tp_btf, with a module before the
       name on the first three alone, and none called ``vmlinux``
   * - ``upatch-prog-count``
     - The program count ``prog_specs_parse()`` takes from the header
     - Tables of 3, 16, 176 and 336 bytes, any count larger than they
       hold
     - Refused before the program table is allocated or an entry read,
       with nothing returned
   * - ``upatch-prog-uprobes``
     - What ``prog_specs_parse()`` makes of a uprobe target block
     - One program and one record in 218 and in 226 bytes, the table's
       program count and the record's lengths fixed: a path and a build
       ID of one byte, 1 or 2 offsets, of which the record of one ends
       with the table at 218 bytes and that of two at 226
     - A uprobe program accepted with its entry valid, one offset for a
       uprobe and a glob without ``,`` or ``|`` for a multi-uprobe, and
       the uprobe fields of the record; a refusal of the block, or a
       block that ends before or past the table, leaves no memory
       allocated
   * - ``upatch-uprobe-targets``
     - ``parse_uprobe_targets()``
     - The 50 bytes after one program in a 226-byte table, path and
       build ID up to 9 bytes, up to 2 offsets, the program's entry any
       uprobe one
     - Reads only the block and changes only the uprobe fields; an
       absolute path of its stated length without a NUL, one offset for a
       single uprobe, a build ID of 1 to 64 bytes, offsets non-empty and
       strictly rising, everything freed
   * - ``upatch-usdt-specs``
     - ``parse_usdt_specs()``
     - Arbitrary usdt blocks of 56 and 72 bytes after one usdt program
       whose ``UPUT`` record held one offset. Every allocation may fail.
       An accepted block can hold up to three specs and one site, with
       room for one argument.
     - Reads only the block and changes only the usdt fields; a machine
       it knows, at most 12 args per spec, each of a size of 1, 2, 4 or 8
       bytes with registers of that machine, a scaled index on x86-64
       alone, and a site whose spec is in the table. The decoded machine,
       counts, arguments, spec ID and semaphore offset equal the wire
       fields. Everything is freed.
   * - ``upatch-prog-kprobes``
     - The kprobe multi target records of ``prog_specs_parse()``
     - Arbitrary tables of 206 to 210 bytes, one program, 2 to 6 bytes
       of names, every allocation allowed to fail. Allocation requests
       dispatch to the original allocator at the same constant extent:
       one program, a buffer of 2 to 6 bytes or 1 to 3 symbol pointers;
       a request outside those bounds fails an assertion, as does an
       attempt to allocate a uprobe path, whose payload cannot fit
     - At least one name, each terminated inside the record's buffer,
       the names strictly rising, everything freed
   * - ``upatch-loader``
     - ``loader_lddw()``, ``sys_bpf_call()``, ``map_create_slot()``,
       ``map_update_slot()``, ``loader_store_source()`` with the
       ``loader_rel_store()`` it calls
     - Loaders of 4, 5, 25 and 49 instructions
     - Reads only the loader, and only instructions before the call it
       looks back from; reports exactly what it matched; every slot
       below the table's size
   * - ``upatch-rodata-btf``
     - ``loader_btf()``
     - Loaders of 4, 10 and 15 instructions and 24 bytes of data
     - The BTF it locates lies inside the data
   * - ``upatch-rodata``
     - ``find_rodata_data()``, ``map_name_rodata()``
     - Any loader of 6 or 8 instructions; at 24, the shape the loader
       generator emits with every other field free; 48 bytes of data
     - The value it locates lies inside the data, with the size and type
       its section declares
   * - ``upatch-btf``
     - ``btf_name_printable()``, ``btf_decl_printable()``,
       ``btf_unwrap()``
     - BTF of 4 types, names up to 6 bytes, libbpf modeled
     - A printed name is printable ASCII, an accepted declaration chain
       has no loop, an unwrapped type is 0 or has no qualifier
   * - ``upatch-btf-int``
     - ``btf_integer()``
     - Every encoding and every value of up to 8 bytes
     - The bits stay inside the integer's bytes; each bit of the value
       is the integer's bit at its place, least significant first, then
       zero- or sign-extended
   * - ``upatch-writer-header``
     - ``pack_header()`` of :src:`tools/shirudo-build/package.c`, read
       back by ``parse_header()``
     - Every value of every field and every name shorter than 256 bytes
     - The reader takes the header from a file of any size and reads back
       each value; the name is padded with zeros to its 256 bytes
   * - ``upatch-writer-sections``
     - ``compose_signed_data()``, read back by
       ``parse_signed_sections()``
     - Loader data of 0, 1, 7 and 8 bytes; a name with an unload digest,
       or with attach metadata of 1 to 8 bytes
     - The reader finds each section where the writer put it, at an
       8-byte boundary, with its bytes and length, the loader's data in
       front and zeros between; a count of 0 or above 8 and data past what
       a length field holds are refused, with nothing written
   * - ``upatch-writer-load``
     - The four sections of a load, through the same two functions
     - 1 byte of loader data, 3 of attach metadata, any 217 bytes as
       decoders and any 4188 as policy labels
     - Data of the length the format gives; the reader keeps the sections
       exactly when ``parse_decoders()`` and ``parse_policy_labels()``
       take those bytes, each at its offset behind its padding, with the
       maps the labels name
   * - ``upatch-writer-decoders``
     - ``parse_decoder_manifest()`` and ``build_decoder_blob()``, read
       back by ``parse_decoders()`` and ``upatch_decoder_view()``
     - 0 to 2 decoders with sources of 3 and 1 bytes; any manifest the
       writer takes for one decoder, names of 2 bytes for two
     - A section of the length the format gives, its reserved field zero;
       each view shows the manifest's values, its names padded with zeros
       and the source's bytes at its offset; no section without a decoder
       and none past what a length field holds
   * - ``upatch-writer-prog-specs``
     - ``build_prog_metadata()`` and the section parsers it calls, read
       back by ``prog_specs_parse()``; libbpf's object and the ELF
       resolver modeled, each binary read at the path its section names
     - 28 objects of 0 to 2 programs from a table: the sections attached
       by BTF name, the name at its limit and past it, one with the
       function's module, cgroup and
       netfilter, a test run, serializers of
       one and two maps, one with any 3 bytes behind its map's first,
       a map name at its limit, and the sections and programs the writer
       must refuse; any map count, any two map names and any output map,
       or none
     - A table of the length the format gives; the reader takes it and
       reads back each role, kind, target, offset and map; a refusal
       returns no metadata and leaves no memory allocated
   * - ``upatch-writer-kprobes``
     - The kprobe entries and the kprobe multi target block of
       ``build_prog_metadata()``
     - 23 objects from a table: a symbol of 1 to 127 bytes, alone or with
       a decimal or hexadecimal offset of up to 64 bits; a kprobe multi
       list of one name or two out of order, alone, beside another list
       or behind a uprobe; and the sections the writer must refuse, a
       symbol of 128 bytes, an offset behind ``kretprobe``, a glob, a name
       given twice and an empty name among them
     - The symbol and offset read back are the section's, and a list's
       names its own, sorted; a uprobe and a list in one object both read
       back; what the reader refuses, or would cut short, is refused.
       The mixed table's fixed structural fields are asserted and stored
       again as equal constants before the reader runs. The mixed table's
       growth request is asserted to match its exact base and final
       lengths before calling the original allocator with those extents.
       Its reader's allocation extents and two-byte, non-NUL path are
       asserted before equivalent fixed-size allocations and path copying
   * - ``upatch-writer-xdp``
     - The XDP entries of ``build_prog_metadata()``
     - ``xdp/`` with a first digit of 0 to 4, 8 or 9 and any 3 bytes
       behind it; one program, or two that start with 1 and 2 or both
       with 1
     - The device classes read back are the decimal mask of the section;
       a mask the reader refuses, and a class two programs select, are
       refused. The proof checks every byte the writer emits against the
       expected XDP table and gives that table to the reader. The target
       block parser loops are unreachable.
   * - ``upatch-writer-tcx``
     - The tcx entries of ``build_prog_metadata()``
     - ``tcx/ingress/`` and ``tcx/egress/`` with a first digit of 0, 1, 2,
       4, 8 or 9 and any 3 bytes behind it; one program, two of both
       directions that start with 1, one beside an ``xdp/2`` program, and
       ``tcx/egress``, ``tcx/egress/`` and ``tc``
     - The kind read back is the section's direction and the device
       classes its decimal mask; a mask the reader refuses and a section
       without one are refused, and two programs may share a class. The
       proof checks every byte the writer emits against the expected table
       and gives that table to the reader. The target block parser loops
       are unreachable.
   * - ``upatch-writer-uprobes``
     - The uprobe target block of ``build_prog_metadata()``
     - 22 objects from a table: each uprobe section form at the path
       ``/x``, alone, before and behind another program, with any build
       ID of 1, 2, 3, 20 or 64 bytes and any one offset, or two rising
       ones for a glob; sections the writer must refuse; a resolver that
       fails. The writer harnesses size the source stub's two buffers
       for the path ``/x`` and the message name it supplies.
     - The reader takes the block and reads back each record's path,
       build ID and offsets for the program it names, a function's offset
       below 4 GiB; a refusal returns no metadata and leaves no memory
       allocated
   * - ``upatch-writer-usdt``
     - The usdt entries, their uprobe target records and the usdt spec
       block of ``build_prog_metadata()``; the note reader modeled
     - 15 objects from a table: ``usdt`` and ``usdt.s`` at the path
       ``/x`` for a binary of each machine, two usdt programs, one behind
       a uprobe, with two sites each at rising offsets, any semaphore and
       any spec of up to two args the reader takes for the machine; the
       sections the writer must refuse, a probe without a provider or a
       name, a relative path, binaries of two machines, and a reader that
       fails
     - The metadata has the expected length and program entries. Its
       uprobe records carry the resolved paths, build IDs and offsets.
       Its usdt block encodes the machine and each distinct spec once,
       and gives each site the resolved semaphore and a reference to its
       spec. The harness checks the requested metadata allocation size
       and uses fixed backing storage. It checks record positions at
       every copy and uses a symbolic index to check each record's bytes
       and length. A refusal returns no metadata and leaves no memory
       allocated.
   * - ``serializer-chunk``
     - ``serial_chunk_validate()``
     - Every chunk
     - Accepted exactly as the chunk asked for, by index, count, page and
       cursors, of this invocation and format, naming no more bytes than
       a chunk carries; ``-EINVAL`` without a chunk or for invocation 0
   * - ``java-attach-reply``
     - ``java_attach_reply_parse()`` of :src:`util/java_attach_wire.c`
     - Answers of 0 to 8 and 16 bytes of any value, which reach a load
       that succeeded, one that failed, a refusal and an answer that is
       none
     - Nothing read outside the answer; one that does not open with a
       number is refused; the text of one that parses lies inside it; a
       load succeeded only with no code and failed only with one; a
       status of 0 is no refusal
   * - ``java-attach-property``
     - ``java_attach_property_parse()`` of :src:`util/java_attach_wire.c`
     - Answers of 0 to 8 and 16 bytes of any value, which reach a
       property found, one absent, one on a line cut short and a
       refusal
     - Nothing read outside the answer; one that does not open with a
       number is refused; a value found lies inside the answer, follows
       the key and its ``=`` at the start of a line and ends at a
       newline, so a value cut short is not taken
   * - ``java-attach-proc``
     - The line of ``/proc/<pid>/status`` that
       ``java_proc_status_parse()`` takes and
       ``java_maps_line_is_libjvm()``, of :src:`util/java_attach_wire.c`
     - Lines of 0 to 10 bytes of any value
     - Nothing read outside the line; a status line is taken or refused,
       and a refused one writes no field; a line that is no ``Uid``,
       ``Gid``, ``Tgid``, ``NSpid`` or ``SigCgt`` marks nothing seen; no line this
       short is a JVM's mapping

.. _cbmc-coverage-cli:

CLI, status, logging and telemetry
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-cli>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``keepalive-emit``
     - ``keepalive_emit()``
     - Three fixed bodies, without a tree, with a tree and no other field
       that may be null, and with every value, counters of 20, 2 and 1
       digits among them; the last of these with a last number of up to
       4 digits in a buffer that holds 0 to 3 of them; rooms of 0, 1 and
       240 bytes; a missing string, a bad hash and a byte that is not
       UTF-8
     - Each body one JSON object of 23 members by a byte-level
       recognizer, terminated in the buffer; another last number
       changes only its digits, without a leading zero, or is
       ``-ENOSPC`` exactly when it does not fit; ``-EINVAL`` and
       ``-EILSEQ`` for the bad inputs, and no body then
   * - ``keepalive-snapshot``
     - ``keepalive_snapshot()``, ``tree_state_same()``
     - Every answer of the state's reads, of any fields with strings of
       one byte, of pending.json's, of the record of a leave's and of
       ``collect()``, over all ``KEEPALIVE_SNAPSHOT_TRIES`` tries
     - Tries up to the first whose two reads agree, the state handed
       back the first read of the last try; ``PENDING`` exactly when
       that try saw pending.json, ``LEAVING`` exactly when it saw the
       record of a leave, ``UNSETTLED`` exactly when no try's reads
       agreed; ``collect()``'s error returned at once with no flag set
   * - ``keepalive-quote``
     - ``keepalive_quote_format()``, ``base64_encode()`` a stub that may
       fail
     - Every outcome of the three encodings, rooms of 1, 19, 20 and 21
       bytes
     - ``attest=``, ``sig=`` and ``ak=`` with the encodings of the
       attestation, its signature and the key, each in that order and
       into all its room, terminated; ``-E2BIG`` with nothing written
       when it does not fit; the first failed encoding's error
   * - ``otel-header-fields``
     - The OTLP header checks and ``percent_decode()``
     - Strings up to 32 bytes
     - Names exactly RFC 9110 tokens, values without controls but tab;
       each ``%XX`` decoded, a stray ``%`` and ``%00`` refused
   * - ``otel-retry-after``
     - ``otel_retry_after()``, ``response_header()``
     - Headers up to 32 bytes, dates modeled; lines of 139 to 142
       bytes whose value is 122 to 130 bytes once trimmed, around the
       128-byte buffer it is copied into
     - A delay is at most 30 seconds, the value itself when shorter; a
       header line read only within itself, its value copied only when
       it fits
   * - ``log-escape``
     - ``escape()`` of :src:`util/log.c`
     - Messages of 0 to 5 bytes, every buffer size
     - Terminated printable ASCII, every backslash a ``\\`` or three octal
       digits, decoding to the message or to a prefix cut between
       characters
   * - ``similar-distance``
     - ``edit_distance()``
     - Two strings of 0 to 3 bytes each, caps 1 to 3
     - The Levenshtein distance by its definition when it is within the
       cap, and more than the cap when it is not
   * - ``similar-suggest``
     - ``suggest()``
     - A word of 0 to 2 bytes, up to two commands of 0 to 2 bytes each,
       every combination of the three lengths, capacities 0 to 2, with
       ``strlen()`` given the lengths
     - Commands of the table within the cap, each with its distance,
       nearest first, never more than the capacity, none nearer left out
   * - ``similar-resolve``
     - ``resolve()``
     - A word and up to three commands of 0 to 2 bytes, capacities 0 to 2
     - The first command that is the word, else the commands the word
       begins, else those that begin it, in table order, as many as the
       capacity takes and none written past it
   * - ``options-next``
     - ``opt_next()``, ``opt_u64()``
     - One call from any state a run reaches, on up to three arguments
       of 0 to 6 bytes, against a table with an option of each kind
     - Each call takes an argument, so a run ends; an argument or a
       value lies in an argument; a flag has no value; a value is there
       and not empty unless the option allows it; no option comes back
       twice unless it repeats; a number lies in its bounds
   * - ``options-long``
     - ``opt_unknown()`` through ``opt_next()``
     - One unknown option of 64 to 66 bytes, around the 65 its copy
       holds
     - Refused, and a name suggested for it only when it fits the copy
   * - ``options-table``
     - ``specs_valid()``, ``opt_list()`` through ``opt_next()``
     - Every table of up to two options built from names ``--a``,
       ``--b``, ``--a=``, ``--``, ``-a`` and none, a short name or none,
       every flag, a metavar or none, a summary or none, and a table
       past ``OPT_MAX``; ``--list-opts``, ``--list-cmds`` and ``-h``
     - A malformed table refused before any argument is read, a sound
       one read; each listing printed and the run done
   * - ``conditions-verdict``
     - ``status_verdict()``, ``status_reason()``
     - Every input
     - The first verdict of its order that applies; ``tampered`` exactly
       when a cause holds on a host that answered, whatever the other
       fields say; the reason of the first cause in the order of the
       reasons
   * - ``conditions-rows``
     - ``conditions()``, ``keyring_condition()``, ``conditions_print()``
     - Every input ``status`` can build: status codes of 0 or a negated
       errno, a replay result only with a register, pins counted or not
       checked; room for 0 to 10 rows; ``vsnprintf()`` modeled to keep
       its arguments
     - As many rows as there is room for, in the report's order; with
       room for all, each the first state of its row that applies, the
       worst first but for ``KeyringSealed``, formatted from that
       state's numbers and names; an ``ALERT`` only under ``tampered``,
       that of ``LsmAttached`` also under ``lsm-off``
   * - ``conditions-detail``
     - ``set_detail()``
     - Every text of up to 193 bytes; texts of 832 to 1024 bytes that
       start with a fixed 832
     - The whole text up to 191 bytes, else its first 188 and ``...``;
       ``?`` for a text of 1024 bytes
   * - ``keepalive-pack``
     - ``keepalive_mask()``, ``keepalive_cond()``
     - Masks of 0 to 9, 512 and 513 codes, every code and buffer size;
       0 to 9 conditions of every known type, ``TreeApplied`` among
       them, one unknown, and every status. OpenSSL's encoder is a stub
       that keeps its input
     - A window past 512 or a code past two bits is ``-EINVAL``, a
       buffer too small ``-E2BIG``; else each code in its two bits, the
       first highest, the last byte padded with zeros. Each condition's
       pair at the place of its type name, from the first of that type,
       ``00`` for a missing one or an unknown status, none past seven
       and none for ``TreeApplied``

.. _lean-proof-coverage:

Lean 4 proofs
-------------

Each proof holds for every input of the model; the last column says how
the model follows the C.

.. _lean-coverage-strings:

Strings, hex, paths and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-strings>` :ref:`→ CBMC proof coverage <cbmc-coverage-strings>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.Number``, ``parse_base()`` of :src:`util/string.c`
     - ``parse_exact``: for digit strings of every length, the value they
       spell, or ``-ERANGE`` exactly when it passes ``max``
     - ``max`` fits a ``__u64``
     - CBMC, ``string-number-model``, up to 4 bytes
   * - ``Shirudo.PinName``, ``upatch_bpffs_name()`` and
       ``upatch_name_from_bpffs()`` of :src:`util/paths.h`
     - ``decode_encode``: a name without ``~`` decodes back from its
       encoding; ``dot_not_mem_encode``: an encoding holds no dot;
       ``encode_injective``: no two names without ``~`` share a pin;
       ``encode_decode``, ``tilde_not_mem_decode``: a pin name without a
       dot that decodes is the encoding of a name without ``~``;
       ``bpffsName_ok``, ``nameFromBpffs_ok``, ``pin_round_trip``: the
       same through the buffers, ``-ENAMETOOLONG`` exactly where the C
       refuses
     - A C string is shorter than 2^63 bytes
     - CBMC, ``paths-bpffs-name-model``, up to 8 bytes
   * - ``Shirudo.Hex``, :src:`util/hex.c`
     - ``decode_encode``, ``length_encode``, ``encode_lower``: an encoding
       is lowercase hex twice its length that decodes back;
       ``decode_spec``: ``hex_decode()`` takes exactly ``2 * n`` hex
       digits of either case, and its bytes encode back to them in
       lowercase; ``decodeMax_spec``: ``hex_decode_max()`` takes exactly
       the even runs of at most ``2 * cap``; ``encode_injective``
     - A string is shorter than ``SIZE_MAX``
     - CBMC, ``hex-model``, up to 8 bytes and 17 digits

.. _lean-coverage-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-json>` :ref:`→ CBMC proof coverage <cbmc-coverage-json>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.JsonString``, the strict ``put_string_n()`` that
       ``json_str()`` calls and ``parse_string()`` of :src:`util/json.c`
     - ``read_write``: the reader returns exactly every string the writer
       takes and stops at its closing quote; ``write_isSome``: the writer
       takes exactly well-formed UTF-8 without NUL; ``write_string``: it
       writes one ECMA-404 string in well-formed UTF-8, with no control
       byte and no ``"`` or ``\`` outside an escape; ``readString_wf``:
       whatever the reader returns, from any input, is well-formed UTF-8
       without NUL
     - The emitter has room; for ``read_write``, the string fits
       ``JSON_MAX_STRING_BYTES`` and the buffer; well-formed UTF-8 is
       Table 3-7, which ``string-utf8`` proves ``utf8_width()`` computes
     - CBMC, ``json-emit-string-model`` up to 4 bytes,
       ``json-string-model`` lengths 0 to 6, ``json-escape-model`` every
       pair of ``\u`` escapes

.. _lean-coverage-packages:

Packages, archives and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-packages>` :ref:`→ CBMC proof coverage <cbmc-coverage-packages>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.SemVer``, ``bpm_semver_compare()`` of
       :src:`util/bpm_package.c`
     - ``compareStrings_refl``, ``compareStrings_swap``,
       ``compareStrings_trans``: a total order on strings of every
       length; ``compareStrings_eq_iff``, ``compareStrings_invalid``,
       ``compareStrings_valid``: equal exactly for the same version up to
       build metadata, and for strings that are not SemVer for the same
       bytes; ``numCmp_value`` and the other rules of SemVer 2.0.0
       precedence
     - None; numeric identifiers compare by value only without a leading
       zero, which ``semverParse_wellFormed`` shows the parser ensures
     - CBMC, ``bpm-semver-model``, up to 9 bytes
   * - ``Shirudo.ArchivePath``, ``bpm_archive_rel_ok()``,
       ``package_member_name_ok()`` and the member checks of
       ``bpm_pkg_extract()`` of :src:`util/bpm_package.c`
     - ``relOk_iff``, ``relOk_plain``: the check takes exactly the relative
       paths of plain components, with or without a final ``/``;
       ``relOk_contained``: every name it takes, resolved below any
       directory, leads strictly below it, as does each directory on the
       way; ``memberNameOk_iff``: a member matches only as one plain
       component, ``/`` and the member; ``extract_contained``: every
       member extracted is a regular file or a directory strictly below
       ``dest``, or ``dest`` itself
     - Resolution as the kernel walks a path, ``.`` staying, ``..`` going
       up and an empty component refused; the extraction's limits on
       count, size and path length are left out
     - CBMC, ``bpm-archive-path-model``, names of lengths 0 to 10; review
       for ``bpm_pkg_extract()``

.. _lean-coverage-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-package-tree>` :ref:`→ CBMC proof coverage <cbmc-coverage-package-tree>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.TreeSync``, ``cmd_bpm_tree_sync()`` and
       ``tree_recover_pending()`` of :src:`builtin-bpm.c`
     - ``generation_mono``, ``lastSeq_mono``, ``log_grows``: between any two
       points of any history of syncs of signed publications, stops after
       any write and reboots, the generation, the cursor and the tree
       eventlog never go back; ``manifest_fixed``: at an equal generation
       only the recorded manifest; ``older_refused``,
       ``accepted_older_refused``: a publication older than one accepted
       makes no write; ``log_increasing``, ``measured_increasing``: each
       operation applied at most once, in increasing order, in the tree
       eventlog and in this boot's records; ``recover_pending``,
       ``measured_kept``, ``recover_settles``: after a stop between
       ``pending.json`` and the commit, recovery appends the operation once,
       exactly when it was measured or appended, and otherwise leaves the
       cursor below it; nothing measured is lost; ``state_is_fold``,
       ``replay_not_bad``: the state is the fold of the tree eventlog but
       between an append and its commit; ``applied_signed``,
       ``applied_consistent``: an applied operation is one of a signed
       publication of the tree, and that of every one when the signer never
       gives a number two operations; ``outcomes_cover``,
       ``outcomes_fixed``, ``lastSeq_le_head``: the outcomes record has a
       line for every operation from 1 to the cursor, in order, no line
       at or below the cursor ever changes, and the cursor never passes
       the head of the recorded publication; ``recover_progress``,
       ``sync_progress``: given a checked publication that follows a
       reachable node and holds its pending operation when that is
       above the cursor, recovery does not refuse and the sync runs to
       its end, recording the publication's head as the cursor. They
       cover a publication of any base, and a sync that walks only as a
       sync of each segment in turn; ``walk_same_ops``: the segments of a
       walk, each recorded before
       its operations, apply the operations of the tree taken as one
       publication, in its order, with the same ``pending.json``,
       register, tree eventlog and outcomes writes, and end at the same
       cursor and projection root; ``walk_within``: a walk whose every
       step passes ``tree_segment_precedes()`` fetches no more segments
       than there are seqs from the cursor to the base it starts from,
       and ``walk_unbounded_at_any_base``: without the base comparison,
       checked publications of no operation make a walk of every length
       from one seq past the cursor; ``history_reach``,
       ``history_inv``: a node that left any number of trees is a node
       its syncs since the last leave reach from before a first sync, so
       each of the above holds between two leaves
     - A sync that walks is taken as one sync per segment, which it is
       but for the state each segment but the last writes at its end, a
       pending record an earlier segment passed, which stays to the next
       sync rather than the next segment, and the cut a sync makes before
       a walk back that refuses; the base and prefix checks are left out
       of the model, because they only refuse more. A manifest digest names
       one publication; the hash is injective on every (root, digest)
       pair, an idealized hash, which no hash onto 32 bytes is, and
       never 64 zeros; only sync writes the tree files,
       each write whole, one sync at a time; the unlink of ``pending.json``
       succeeds; an extend and its eventlog record are one write. An
       outcome line holds whether the selector matched, not which of 1
       and 3, and no history root; the check that the record covers the
       cursor is a theorem, not a branch of the model. A leave drops the
       five files at once and bounds this boot's ``tree_op`` records,
       with no sync between its measurement and its rename; the refusals
       of a publication of another tree than the subscription names, of
       one for another node and of one from before a leave are left out,
       because they only refuse more. A join through a snapshot is left
       out, with the syncs of a node after one, whose history in the
       outcomes record starts at the snapshot's seq, and with the state
       a leave writes for such a join
     - CBMC, all run in CI: ``bpm-tree-follows`` for
       ``tree_publication_follows()`` and for ``tree_segment_precedes()``
       against ``Precedes``; ``bpm-tree-sync-model`` and its
       two-operation variants and ``bpm-tree-sync-walk`` check
       ``cmd_bpm_tree_sync()``, its loop, recovery and a walk over one
       sealed segment against the C restatement of ``run``, ``recover``
       and ``loop``, writes and refusals alike;
       ``bpm-tree-recovery-model`` for pending recovery,
       ``bpm-tree-state-replay`` for ``tree_event_replay()``,
       ``bpm-tree-leave-model`` for the order of a leave's steps,
       ``bpm-tree-leave-point`` for the cursor and root it leaves at. The
       restatement, ``tree_parse()``, the walk as one sync per
       segment, ``Walk`` as the loop of ``tree_walk_back()`` and the
       leave as one step by review
   * - ``Shirudo.TreeOverlap``, :src:`util/bpm_tree_overlap.c` against
       ``tree_selector_matches()`` of :src:`util/bpm_tree_state.c`
     - ``disjoint_sound``: no node matches two selectors that
       ``tree_selectors_disjoint()`` calls disjoint; ``covers_sound``: a
       selector that ``selector_covers()`` says covers another matches
       every node the other matches; ``addLive_false``: an add that
       ``tree_add_live()`` says is no longer live is followed by a delete
       of the same upatch that matches every node the add matches;
       ``prefixes_meet_iff``: two release prefixes take a common release
       exactly when one takes the other read as a release;
       ``disjoint_comm``, ``covers_refl``: the order of two selectors
       does not matter, and a selector covers itself
     - One node for both selectors: its release, machine, build ID,
       config values and labels are the same for the two matches, and
       ``/proc/config.gz`` and ``/boot/config-<release>`` give an option
       the same value; a match that returns an error is no answer
     - CBMC, ``bpm-tree-overlap-model`` and ``bpm-tree-overlap-live`` for
       the publisher's checks, ``bpm-tree-state-match``,
       ``bpm-tree-state-pairs`` and ``bpm-tree-state-options`` for the
       node's match, each on short selectors; the match of a kernel
       option against the config by review
   * - ``Shirudo.TreeUnion``, ``run_mark()`` and
       ``run_keeps_add_before()`` of
       :src:`tools/shirudo-build/tree-snapshot.c`, and
       ``union_drop_idle()``, ``union_parts()``,
       ``union_by_selectors()`` and ``union_of_sources()`` of
       :src:`tools/shirudo-build/tree-merge.c`
     - ``min_equiv``: a node loads from the operations a snapshot keeps
       the payload of each upatch that it loads from all of them;
       ``min_idem``: a snapshot of those operations keeps each of them;
       ``min_noIdle``: it keeps no delete of a upatch whose selector
       excludes that of every add it keeps of the upatch before it;
       ``union_defined_iff``: any number of trees have a union exactly
       when, of each upatch name, any two parts they keep are the same
       or met by no node together, a part being the operations of a
       tree between two cuts no node meets an operation on both sides
       of, without a delete that no add before it meets on a node;
       ``units_snoc_idle``, ``holds_dropIdle``: such a delete is no
       part of a tree and leaves what each node holds unchanged;
       ``union_on``, ``union_agree``: a node holds of a union the
       payloads its sources give it, and two sources that give it a
       upatch give it the same payload; ``union_perm``, ``union_comm``,
       ``union_idem``, ``union_one``: the order of the sources and a
       source named twice change neither whether the union is made nor
       what it loads on a node, and the union of one tree loads what
       the tree loads; ``union_congr``, ``union_min``: a source replaced
       by a tree that loads the same on every node, or every source by
       its snapshot, leaves what the union loads; ``parts_union``,
       ``union_flat_defined``, ``union_flat``, ``union_assoc``: the
       parts of a union are the parts of its sources, so a union named
       as a source is refused or made, and loads, as its own sources
       in its place; ``union_shared_part``, ``union_part_whole``: a
       tree that holds one of two parts of another has a union with
       it, and one that holds an add without the delete that takes it
       from some nodes has none; ``refusal_needed``: two trees the
       union refuses load another payload on a node when their order
       changes; ``union_replaced``,
       ``union_replaced_needs_dropIdle``: a tree that replaced a build
       on some nodes and kept another for others has a union with a
       tree that holds the new build, which the delete of the old one,
       in a block that is no snapshot, would refuse
     - A node as ``Shirudo.TreeOverlap`` takes one; an operation as its
       ``op``, upatch name, ``payload_sha256`` and selector, and two
       operations whose digest of those four ``union_key()`` finds
       equal are equal; any number of trees, where the C takes up to
       16; the names in the order the trees first hold them, where the
       C sorts them, and no theorem reads that order; every name taken
       by its selectors, where the C takes by its classes a name whose
       selectors tell at most ``TREE_CLASSES_MAX`` classes apart, as
       ``Shirudo.TreeClass`` does; no limit on the comparisons of
       selectors, past which the C refuses a union that the model
       makes
     - Review of ``minFrom`` against ``run_mark()``, whose test of an
       add CBMC compares in ``bpm-tree-overlap-live`` and whose test of
       a delete calls ``tree_selectors_disjoint()``, which
       ``bpm-tree-overlap-model`` compares; the
       ``tree_snapshot`` unit case that goes through every run of up to
       four operations checks the same property of the C. Review of
       ``dropIdle`` against ``union_drop_idle()``, of
       ``partsFrom`` against ``union_parts()``, of ``held`` and
       ``unionBlocks`` against ``union_by_selectors()`` and of
       ``unionNames`` against ``union_of_sources()``, which the
       ``tree_merge`` unit cases run on two sources
   * - ``Shirudo.TreeMerge``, the deletes ``union_steps_of_name()`` of
       :src:`tools/shirudo-build/tree-merge.c` makes,
       ``tree_merge_apply()`` and ``tree_merge_unload_artifact()`` of
       :src:`tools/shirudo-build/bpm-publish.c`, and a node's sync
       through ``tree_apply_operations()`` of :src:`builtin-bpm.c` with
       ``upatch_install()`` and ``upatch_remove()`` of
       :src:`builtin-upatch.c`
     - ``run_holds``, ``steps_holds``: a node that follows a merged tree
       and then a run that takes each name whole holds of a upatch the
       payload the union gives it;
       ``run_go``, ``steps_go``: a node that followed the merged tree
       without stopping never stops at the run's steps when a node that
       holds no payload of the upatch would not stop at the union's
       block, as the run deletes the adds the tree held from the newest
       to the oldest and the first delete to reach a node unloads what
       it holds;
       ``newest_first_goes``, ``oldest_first_stops``: a node of
       architecture 1 that holds build 2 over build 1 for every node
       goes to the union's build through the run's steps, and stops at
       the first delete when they start from the oldest add
     - A node as ``Shirudo.TreeOverlap`` takes one and the operations of
       one upatch name as ``Shirudo.TreeUnion`` reads them. An add of
       another payload than the one held and a delete whose directive
       unloads another payload stop the sync, as ``already_loaded`` and
       ``payload_mismatch`` do, and an operation fails for no other
       reason; the directive of a delete the run makes unloads the
       payload of its add, as ``tree_merge_unload_artifact()`` holds the
       tag to it; a generation takes the steps of one name whole, which
       it does unless the name has more than a segment holds. ``steps``
       takes a name whole, which the C does of a union of one part
       alone: ``Shirudo.TreeParts`` follows the run the C makes
     - Review of ``unloads`` against the deletes of
       ``union_steps_of_name()``, which the ``tree_merge`` unit cases
       run, and of ``take`` against ``upatch_load()`` and
       ``cmd_upatch_unload()``. ``steps`` follows no C;
       ``steps_eq_partStepsBy`` of ``Shirudo.TreeParts`` gives it as a
       run by parts. ``t7015`` follows a run's operations on the nodes
       of two sites, and ``t3104`` refuses a directive of another
       payload on a target
   * - ``Shirudo.TreeParts``, ``union_claim()``, ``union_mark_held()``,
       ``union_keep_in_place()`` and ``union_steps_of_name()`` of
       :src:`tools/shirudo-build/tree-merge.c`
     - ``partRun_holds``, ``partStepsBy_holds``: a node that follows a
       merged tree and then a run that takes each name part by part
       holds of a upatch the payload a source gives it, whichever of
       the parts in place the run leaves; ``partRun_go``,
       ``partStepsBy_go``: a node that followed the merged tree without
       stopping never stops at that run when a node that holds no
       payload of the upatch would not stop at the union's block;
       ``unionPartsBy_apart``: no node is reached by two parts of a
       union, taken by its classes or by its selectors;
       ``partSteps_no_loose``, ``partSteps_held``: a tree whose
       operations of a name are each claimed by a part gets no delete,
       and one that holds every part whole gets no step, whatever the
       order it holds their operations in;
       ``steps_eq_partStepsBy``, ``steps_leaves_inPlace``: the run of
       ``Shirudo.TreeMerge`` is the run of a union taken as one part
       and left only where the tree holds a start of it, where that
       part is in place; ``east_leaves``, ``east_leaves_whole``,
       ``east_left``: of two builds for two architectures, the run that
       takes one source's out is one delete, where ``steps`` deletes
       both adds and takes the other again, and the next run from the
       tree's snapshot appends no operation; ``both_extend``,
       ``both_extended``: two sources that each extend their part get
       the two adds, and the next run appends no operation to a tree
       that holds the parts' operations in turn;
       ``loose_delete_resets``, ``loose_delete_needs_inPlace``: a part
       that shares a node with a delete no part claims is deleted and
       taken again, and a run that left it would end a node without the
       build the union gives it
     - A node as ``Shirudo.TreeOverlap`` takes one, operations as
       ``Shirudo.TreeUnion`` reads them, the sync of
       ``Shirudo.TreeMerge`` and the parts of ``Shirudo.TreeClass``.
       The run leaves only parts in place, the hypothesis ``hok``:
       ``union_keep_in_place()`` leaves a part once
       ``union_disjoint()`` told every unclaimed operation from every
       one the part claimed, and past the limit on comparisons
       ``union_disjoint()`` tells none apart. An operation is its
       value, where the C marks each one the tree holds by its place:
       the two differ only for a selector that
       ``tree_selectors_disjoint()`` tells from itself or that matches
       no node. Not proved: that the run after a run appends no
       operation, beyond the two examples
     - Review of ``claim`` against ``union_claim()``, of ``claims``
       against ``union_mark_held()``, of ``inPlace`` against
       ``union_keep_in_place()`` and of ``partStepsBy`` against
       ``union_steps_of_name()``. The ``tree_merge`` unit cases run
       them on two sources: the exhaustive ones follow a node of each
       site through the plan, and one plans again from the snapshot of
       each run. The ``tree-union`` fuzz target follows the nodes
       through the plan of three sources, ``t7015`` checks the
       operations of a run and the empty run after it, and ``t9123``
       the two nodes of a part that changed and a part in place
   * - ``Shirudo.TreeSpec``, the union ``tree_union_plan()`` of
       :src:`tools/shirudo-build/tree-merge.c` takes, against a union
       stated from what each source loads on a node, and the classes
       ``tree_classes_init()`` of
       :src:`tools/shirudo-build/tree-classes.c` makes
     - ``definedB_iff``, ``realizesB_iff``: whether no node gets two
       payloads of one upatch from the sources, and whether a tree loads
       on every node the payload a source gives it, are decided on one
       node of each class the selectors of the trees cut the nodes into;
       ``proj_matches``: each of those selectors matches a node and the
       node of its class alike; ``coveredB_iff``: whether several
       selectors together match every node one selector matches is
       decided the same way, and ``covers_coveredBy`` gives it for one
       that ``covers`` accepts; ``defined_perm``, ``defined_dup``,
       ``defined_congr``, ``defined_flat``, ``specOn_flat``: the order
       of the sources, a source named twice, a source replaced by a tree
       that loads the same and a union named in place of its sources
       change neither whether the union is defined nor what it loads;
       ``union_realizes``: a tree ``Tree.union`` makes loads that union;
       ``union_incomplete``, ``union_canary``, ``union_readd``:
       ``Tree.union`` refuses a build on every node with the same build
       on one architecture, a canary taken back with a tree that never
       ran it, and a build added again after a delete with the build
       added once, though one tree of each pair is their union;
       ``cover_by_two``, ``cover_by_two_labels``, ``label_not_every``:
       the selectors of two architectures, or of two values of a label,
       cover the selector of both, which neither covers alone, and no
       label selector covers every node; ``fresh_needed``: the classes
       need a machine no selector names
     - A node as ``Shirudo.TreeOverlap`` takes one, whose values are any
       strings, and trees as ``Shirudo.TreeUnion`` reads them. Not
       proved: that every defined union has a tree that loads it and
       that a node replays without stopping
     - The union is the model of ``Shirudo.TreeUnion``, which follows
       the C by review. ``bpm-tree-classes`` and
       ``bpm-tree-classes-keys`` hold ``tree_classes_init()`` and
       ``tree_classes_reach()``, within their bound, to what ``reps``
       and ``proj_matches`` state: a class for each choice of a value or
       none for each field, and a selector that reaches the class of a
       node exactly when it matches the node. Review of the rest of
       ``reps`` and ``proj`` against them; the ``tree_classes`` unit
       cases run both on each field. The union stated from what the
       sources load follows no C
   * - ``Shirudo.TreeClass``, ``union_by_classes()``,
       ``union_classes_drop_idle()``, ``union_classes_parts()``,
       ``union_classes_take()`` and ``union_of_name()`` of
       :src:`tools/shirudo-build/tree-merge.c`
     - ``apartB_iff``, ``sameB_iff``: whether no node is reached by an
       operation of one part and an operation of another part, and
       whether two parts reach the same nodes and leave each the same,
       are decided on one node of each class the selectors of a name
       tell apart;
       ``holds_dropB``: a delete that finds no payload to unload on any
       class it reaches leaves what each node holds unchanged;
       ``holds_unionOfNameB``: a node holds of the union of a name
       decided on its classes what a source gives it;
       ``unionOfNameB_defined``: that union is refused exactly when two
       parts share a node and differ on one; ``unionBy_on``,
       ``unionBy_realizes``: with each name taken by its classes or by
       its selectors, a node holds of a union what its sources give it,
       and the union realizes the union stated from what they load;
       ``unionBy_selectors``: with every name taken by its selectors it
       is ``Tree.union``; ``unionBy_canary``, ``unionBy_readd``: the
       canary taken back and the build added again that ``Tree.union``
       refuses are taken; ``unionBy_incomplete``, ``unionBy_split``: a
       build on every node with the same build on one architecture, and
       an add for two architectures with an add for each, are still
       refused, though one tree of each pair is their union
     - A node as ``Shirudo.TreeOverlap`` takes one, trees as
       ``Shirudo.TreeUnion`` reads them, and the classes of
       ``Shirudo.TreeSpec``. Lean visits sources in the supplied order
       and names in first occurrence order. The C orders sources by
       tree ID and names by byte order. Use that order when comparing
       the chosen operations and conflict witnesses. Whether a name
       is taken by its classes is
       any choice, where the C takes by its classes a name whose
       selectors tell at most ``TREE_CLASSES_MAX`` classes apart; no
       limit on the work, past which the C refuses a union that the
       model makes
     - ``bpm-tree-union`` compares ``union_classes_drop_idle()`` with
       ``dropB``, ``union_classes_parts()`` with ``partsFromB`` and
       ``union_classes_take()``, run on the parts in turn, with
       ``heldB`` as ``unionBlocksB`` runs it, on up to four operations
       and four classes. Review of ``unionOfNameB`` and
       ``unionOfNameBy`` against ``union_by_classes()`` and
       ``union_of_name()``, which the ``tree_merge`` unit cases run on
       two sources and the ``tree-union`` fuzz target on three

.. _lean-coverage-attestation:

Attestation, event logs and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-attestation>` :ref:`→ CBMC proof coverage <cbmc-coverage-attestation>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.Chain``, the register of :src:`util/chain.c`
     - ``register_injective``, ``register_tagged_injective``: for an
       idealized hash, equal registers come from the same events, tagged
       the same, in the same order; ``register_injective_on``: the same
       with the hash injective only on the pairs the two sequences fold,
       which SHA-256 can be; ``register_eq_foldl``: the
       register folds the events in the order they came;
       ``history_ignores_outcomes``: a upatch tree's history root is the
       same on two nodes that processed operations of the same digests,
       whatever outcome each had; ``processAll_history``,
       ``historyRoot_append_one``: it takes one step per operation
     - The hash never yields the initial value and is injective on the
       (register, event) pairs: on every pair for ``register_injective``
       and ``register_tagged_injective``, which no hash onto 32 bytes
       is, so the two hold of an idealized hash only; on those folded for
       ``register_injective_on``. ``register_tagged_injective`` also
       takes the tagged encoding as injective, which ``Shirudo.Events``
       proves; none for the history root
     - Review; the bytes of the history root's step are
       ``historyBytes`` of ``Shirudo.Events``, which CBMC,
       ``chain-events``, checks
   * - ``Shirudo.Events``, the event encodings of :src:`util/chain.c`
       and the history root's step of :src:`util/chain_history.c`
     - ``bytes_injective``: two admitted events hash the same bytes only
       when they are the same event, a Java load or unload never a BPF
       one; ``listing_injective``: the init event's listing spells one set,
       with each member whether it is a Java upatch and whether boot
       restore deferred it, while no name holds a newline;
       ``sorts_unique``: ``qsort()`` leaves a set of distinct names in one
       order; ``replay_injective_on``, ``replay_collision``: equal
       registers come from the same typed events in the same order, or
       the strings hashed hold a SHA-256 collision or a string that
       hashes to zero; ``verify_sound``: whatever extended the register
       the TPM certified, the values it folded in were the digests of
       the events ``attest verify`` expects, in order, or the strings the
       two folds hash hold such a collision; ``verify_events``,
       ``verify_history``: those digests name the events; ``upatch_cut``,
       ``listing_newline``, ``sorts_tie``: where the domain ends
     - SHA-256 maps no two different strings the histories hash to one
       digest and none to 32 zero bytes, for ``verify_sound`` only the
       64-byte strings of the folds; names ``upatch_name_valid()``
       accepts, and for a load or an unload ``attest predict`` expects
       any name of 1 to 256 bytes; tree IDs of at most 127 bytes;
       sequence numbers of a ``__s64``
     - CBMC, ``chain-events``, names and tree IDs of up to 8, of 126 to
       128 and of 255 to 257 bytes;
       the listing of a non-empty set and the NV extend by review
   * - ``Shirudo.Measured``, ``measured_event()`` of :src:`util/measured.c`
     - ``holds_iff``: ``measured_holds()`` finds a name and payload exactly
       when the last init, load, deferral or unload bearing on the name is
       its load with that payload; ``deferred_iff``:
       ``measured_deferred()`` finds it exactly when that last event is its
       deferral, so ``deferred_not_held``: never one the set holds;
       ``measuredSet_nodup``: each name once;
       ``measuredSet_init``: an init record starts the set over;
       ``holds_last_load``, ``not_holds_after_unload``
     - None
     - Review
   * - ``Shirudo.EventlogRecord``, ``walk_lines()`` and
       ``upatches_line()`` of :src:`util/eventlog.c` on the records
       :src:`builtin-upatch.c`, :src:`builtin-init.c`,
       :src:`builtin-keys.c` and :src:`builtin-bpm.c` write
     - ``read_upatch``, ``read_init``, ``read_key``, ``read_tree``,
       ``read_leave``: every
       record the writers give reads back as exactly the events
       ``Shirudo.Measured`` folds, whatever its other fields hold;
       ``load_from_fields``, ``deferred_from_fields``,
       ``unload_from_fields``, ``init_from_type``:
       from any line, a load or an unload comes only from that line's
       ``type`` and ``upatch`` member, or a load from an entry of an init
       record's ``set`` that names both its fields, a deferral only from
       such an entry of its ``deferred``, each with a name and
       a payload ``upatch_member_valid()`` accepts, and an init event only
       from a ``type`` of ``init``
     - ``json_parse()`` hands over the members as the line holds them,
       its strings as ``Shirudo.JsonString`` proves them read; names
       ``upatch_name_valid()`` accepts and 64 hex digits from the
       writers; the limits on a key's, a string's and a line's length,
       on depth and on the number of keys, which only refuse more, are
       left out
     - Review; the ``eventlog`` unit suite reads a line whose set entry
       names no upatch
   * - ``Shirudo.AttestReplay``, ``on_record()``, ``verify_epoch()``,
       ``verify_replay()``, ``verify_derived()`` and the init check of
       ``verify_state()`` of :src:`util/attest.c`
     - ``select_sound``: when every check passes, the certified register
       value is the fold of the last init record and the records after
       it, that init carries the expected digest and the certified reset
       count, and every record after it names an event whose digest is
       its own; ``verify_history``: whatever extended the register, it
       was extended by the expected init event and then by exactly the
       events those records name, in order, or SHA-256 collides on the
       strings of the two folds; ``passes_witness``: the checks can pass
     - The register value and its certification as
       ``verify_register()`` checks them; the expected init event, which
       ``attest verify`` computes when given ``--cert``; SHA-256 as
       ``Shirudo.Events`` takes it for ``verify_history``
     - CBMC, ``attest-replay-model``, for ``on_record()`` up to three
       records; the checks after it by review

.. _lean-coverage-config:

Config activation and system inputs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-config>` :ref:`→ CBMC proof coverage <cbmc-coverage-config>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.ConfigActivation``, the config activation of
       :src:`util/config_update.c` as ``image update``, ``image stage``,
       ``status`` and ``init`` drive it
     - ``consistent_or_refusing``, ``refusal_persists``: the PCR replays
       from the record with its config mounted, or every command but
       ``status`` and ``image status`` refuses, a pending or drifted state
       until the TPM boot changes; ``pending_until_reboot``,
       ``resume_keeps_pending``: on any TPM a pending activation stays
       pending through every resume and restart, until the reset count
       changes; ``extends_once``,
       ``extension_follows_pending``, ``interrupted_never_extends``: one
       extension per activation and TPM boot, after the pending record,
       none after an interruption; ``extension_follows_save``: on root's
       TPM, an extension only for the record its command saved, durable
       as pending; ``reboot_stale``, ``reboot_recovers``,
       ``boot_completion``: after a reboot commands refuse until ``init``
       records a boot event, which an uninterrupted ``init`` does for the
       root ``boot_target()`` takes, and from any journal ``init``
       completes only with the PCR holding exactly the selected config's
       boot event; ``staged_taken``, ``stage_then_reboot``: ``init`` takes
       a staged root only when the stage copies the completed record it
       starts from and is of an earlier TPM boot, and it does take one;
       ``mounted_selected``, ``consistent_mounted``: a command runs only
       with the config the record selects; ``configInUse_vouched``
       restates ``configInUse``, which follows ``current_config()`` and
       ``status_config()`` by review; ``journal_wellformed``,
       ``pcr_replay``, ``completion_by_complete``
     - Commands one at a time; atomic renames of ``state`` and
       ``next-boot``; a crash leaves a prefix of a line; only shirudo
       writes the config mount during a boot; only shirudo writes the
       journal, between boots too, which :ref:`R14 <tm-r14>` says root
       can, for all but ``boot_completion`` and
       ``completion_by_complete``, which hold from any journal; PCRs
       reset only at a reboot, a TPM reset or a TPM Restart; PCRs
       compared as their lists of extensions, which ``pcr_value_eq_iff``
       justifies for the idealized hash of ``register_injective`` and
       SHA-256 meets unless it collides among the values compared. The
       TPM boot is the endorsement key name and the reset count; the
       restart count, which only refuses more, is left out. All but
       ``journal_wellformed``, ``mounted_selected``, ``boot_completion``,
       ``completion_by_complete``, ``extension_follows_save`` and
       ``pending_until_reboot`` also take a calm TPM, whose boot changes
       only between commands and never to one it had, by a new reset
       count or onto another TPM, and
       which restarts without a reboot only by a resume between commands,
       which root breaks with a suspend, a TPM restart or ``TPM2_Clear``
       (:ref:`R4 <tm-r4>` of :doc:`/security/threat-model`)
     - Review; CBMC, ``config-update-follows``, for ``event_follows()`` and
       ``same_event()``

.. _lean-coverage-upatch:

upatch format, metadata and writers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-upatch>` :ref:`→ CBMC proof coverage <cbmc-coverage-upatch>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the C
   * - ``Shirudo.UpatchLoad``, the load, unload and purge of
       :src:`builtin-upatch.c`, the gate of :src:`util/image_runtime.c` and
       the boot restore of :src:`builtin-init.c`
     - ``undo_pass_sound``: once a command's undo pass is done, every pin
       directory holds one link, of the payload its xattr names and this
       boot's records hold, and every archive file shirudo wrote is on
       record; ``loaded_once``: no name holds two links;
       ``recorded_runs``: every name the records hold is pinned with one
       link of that payload; ``commands_need_init``: with enforcement
       active, every command runs in a boot whose init record is on the
       log; ``init_restores_exactly``: an ``init`` whose every restore
       succeeds loads exactly the labeled archive files, of those the
       boot left, whose last record is a load of that
       payload, and the new boot's records hold exactly those;
       ``log_sublist_register``, ``register_length``,
       ``register_eq_log_iff``, ``replay_differs``: this boot's upatch
       records are a sublist of the register's upatch events, equal once
       the lock is free unless an append was lost, and a difference shows
       in the replay; dropping the lock, the undo pass, its refusal,
       the gate, the undo of a failed payload xattr, the lock across the
       purge or the restore's filter breaks the matching theorem
     - The lock excludes and a kill releases it; a kill keeps pins and
       files; pin directory removals, archive renames and appends are
       whole; a reboot clears pins and register and ``init`` runs as one
       step; no TPM Restart without a reboot, because hibernation is
       refused (:ref:`A9 <tm-a9>` of :doc:`/security/threat-model`);
       root changes only unlabeled archive files and brings files back;
       an archive file a boot removes without a record, for a revoked
       key before the restore, for a uprobe target that is missing or
       another build during it, for a config upatch whose base it left
       out, or because the upatch only observes and is left for its tree's
       sync, goes in a separate step, at any time; a config upatch's slot
       is one of its pins, and its refusals come before any write, but for
       the slot's refusal of its map, which is undone as a failed attach
       is. For ``replay_differs`` the idealized hash of
       ``register_injective``; for the undo pass, which reads the set
       only when this boot's records fold to the register's value, those
       records taken as the register's events. Left out: the boot in
       which enforcement never came up, where ``image_enter()`` admits
       commands without an init record; a restore that fails, which is
       ``rebootFail``; key revocations and tree operations, which extend
       the same register
     - CBMC, ``measured-fold-model``, for ``measured_event()`` and
       ``measured_holds()`` up to six records; review for the rest

Files without a proof
---------------------

A harness reads a source file by including it. Every file of
:src:`util/` and :src:`tools/shirudo-build/` that the repository tracks,
every ``builtin-*.c`` and :src:`shirudo.c` is read by a harness or
listed here with the reason,
and ``.github/scripts/check-docs.sh`` fails when a file is neither or
when a harness reads a file this list still names. A file a harness
reads is not proved whole: the tables above say which of its functions
a proof covers.

.. list-table::
   :header-rows: 1
   :widths: 46 54

   * - Files
     - Why no proof reads them
   * - :src:`util/bpm_cleanup.c`, :src:`util/bpm_install.c`,
       :src:`util/harden.c`, :src:`util/identity.c`,
       :src:`util/image_cache.c`, :src:`util/image_config.c`,
       :src:`util/image_guards.c`, :src:`util/image_keys.c`,
       :src:`util/image_runtime.c`, :src:`util/initrd.c`,
       :src:`util/integrity.c`, :src:`util/java_agent.c`,
       :src:`util/java_attach.c`, :src:`util/kallsyms.c`,
       :src:`util/kernel_btf.c`,
       :src:`util/kernel_prereq.c`, :src:`util/keyring.c`,
       :src:`util/preflight.c`, :src:`util/runtime_entry.c`,
       :src:`util/seal.c`,
       :src:`util/tamper.c`, :src:`util/tcx.c`, :src:`util/upatch_files.c`,
       :src:`util/upatch_maps.c`,
       :src:`util/upatch_pins.c`, :src:`util/upatch_resolve.c`,
       :src:`util/upatch_verify.c`,
       :src:`tools/shirudo-build/uprobe-source.c`
     - Mostly calls into the kernel, which CBMC has no body for: files,
       extended attributes, mounts, the device mapper, keyrings,
       ``bpf()``, netlink, ``/proc``, signals, sockets and the process's
       own limits
   * - :src:`util/certgen.c`,
       :src:`util/crypto_openssl.c`, :src:`util/curl.c`,
       :src:`util/elf_target.c`, :src:`util/http.c`,
       :src:`util/kernel_abi.c`,
       :src:`util/hpke.c`,
       :src:`util/nv_writer.c`, :src:`util/sign.c`,
       :src:`util/tls_openssl.c`, :src:`util/upatch_decode.c`
     - Mostly calls into a library a harness would have to model whole:
       OpenSSL, libcurl, libelf, the BTF reader of libbpf and LuaJIT
   * - :src:`tools/shirudo-build/observer.c`
     - The builder's check of a upatch that says it only observes: lists
       of helpers and kfuncs, and the constant each path of a program
       returns, over the programs libbpf linked. The ``observer`` unit
       cases run it on each kind of path. The mark it lets through is
       the signer's word either way. No harness is written for it yet
   * - :src:`util/format.c`, :src:`util/help.c`, :src:`util/report.c`,
       :src:`util/timefmt.c`, :src:`util/upatch_table.c`
     - Output for people: sizes, durations, help, the load report and
       the table of loaded upatches. ``proof.h`` models neither floating
       point conversions nor ``strftime()``, and the JSON they emit goes
       through the emitters the proofs cover
   * - :src:`util/loader.c`
     - Data only: the embedded BPF objects
   * - :src:`util/records.c`
     - The place of the records chain in its state file and in the TPM,
       which ``t4011`` drives through stops, resets, restores and clones
       on the libtpms simulator. No harness is written for it yet
   * - :src:`util/sealed_map.c`
     - Joins the decoder, the JSON emitter and the envelope, and checks
       the records key of the signed config image; ``sealed_map`` opens
       what it seals. No harness is written for it yet
   * - :src:`util/tenant.c`
     - Reads the tenant token from the signed config image, or from a
       file only its owner can read, and checks it a character at a
       time against the token68 alphabet; the ``tenant`` unit cases
       run that check on each bound and each character class. No
       harness is written for it yet
   * - :src:`util/jar.c`
     - The builder's check of a jar the operator hands it, which reads
       the zip directory and has zlib inflate the manifest. The ``jar``
       unit cases run it on every truncation and every byte flip of a
       jar, and the ``jar`` fuzz target covers it; no proof harness is
       written for it yet
   * - :src:`util/upatch_usdt.c`
     - The layout of libbpf's usdt spec map value and the target's
       ``struct pt_regs`` offsets: data and copies that the kernel and
       libbpf define, which a harness could only restate
   * - :src:`util/usdt.c`
     - The builder's reader of the USDT notes of a binary the operator
       names, which libelf walks. The ``usdt`` unit cases run its
       argument parser on each operand form of each architecture and
       its note walk on a binary they write; no harness is written for
       it yet
   * - :src:`tools/shirudo-build/tree-snapshot.c`
     - The publisher's choice of the operations a tree's snapshot
       keeps, with the rule of ``tree_add_live()`` and
       ``tree_add_withdrawn()`` that ``bpm-tree-overlap-live`` proves.
       The ``tree_snapshot`` unit cases run it over full and partial
       deletes, segments out of order and the limits on its operations
       and its document, and ``t7009`` recomputes each published
       snapshot; no proof harness is written for it yet
   * - :src:`builtin-attest.c`, :src:`builtin-build.c`,
       :src:`builtin-config.c`, :src:`builtin-genkey.c`,
       :src:`builtin-image.c`, :src:`builtin-init.c`,
       :src:`builtin-keys.c`, :src:`builtin-status.c`,
       :src:`builtin-upatch.c`, :src:`builtin-version.c`,
       :src:`shirudo.c`, :src:`tools/shirudo-build/bpm-import.c`,
       :src:`tools/shirudo-build/bpm-show.c`,
       :src:`tools/shirudo-build/compile.c`,
       :src:`tools/shirudo-build/image.c`,
       :src:`tools/shirudo-build/shirudo-build.c`,
       :src:`tools/shirudo-build/sign-command.c`,
       :src:`tools/shirudo-build/vmlinux.c`,
       :src:`tools/shirudo-build/vouch.c`
     - Commands: options, the order of calls into :src:`util/` and
       output. ``Shirudo.UpatchLoad`` models the protocols of ``init``,
       ``upatch load`` and ``upatch unload``, by review, and the tree
       sync harnesses read ``builtin-bpm.c``; no proof reads the other
       commands. ``bpm-import.c`` reads the archive, the index, the
       manifest and the upatches through the parsers the proofs cover.
       ``vouch.c`` has OpenSSL sign the bytes
       ``keys_vouch_payload()`` gives it, which ``vouch-payload`` covers

Not covered yet
---------------

These parts of the parsers have fuzz targets in :doc:`test-coverage` but
no proof: how ``json_parse()`` dispatches objects, arrays and maps to their
schemas, and the members and elements of a JSON document longer than
the two bytes ``json-walk`` takes, the OTLP headers a configuration adds
and the collector's reply to an export, the walk over a package's tar
members, the registry references and URLs and the registry credentials
file, the lines a tree selector cuts a kernel configuration into and
the labels it reads,
the tree's ``state.json`` and its outcomes record, the evidence document
beyond its PCRs and its config
history, the config update record, the site configuration file, the
config image's settings and tree, and the fields of a
``shirudo-quote-check`` row. Of the eventlog's lines, the Lean model
``Shirudo.EventlogRecord`` covers what the reader takes from the fields
``json_parse()`` returns, by review; the parse of a line itself, as the
replay and the walk of a boot read it, has the ``eventlog`` fuzz target
alone.
The ``.upatch`` reader, the TPM structures and the package, index and
tree readers are covered part by part, as the table shows; what joins
those parts has no proof. Of a tree's snapshot, ``bpm-tree-reserve``
covers the limit on its operations; what ``tree_snapshot_verify()``
checks of them has the ``bpm_tree`` unit cases and the ``tree`` fuzz
target. The join through a snapshot, ``tree_join()``, has no proof and
no model, nor has a sync after one that holds a segment starting below
the join by its prefix check alone; ``t7108`` tests both, and
``t9111``, ``t9122`` and ``t9125`` the join through the snapshot of a
segment found by a walk back from the head.
So it is with the package state:
``bpm_state_parse()`` hands ``on_state_entry()`` to ``json_parse()``,
and neither that nor reading back what ``bpm_state_emit()`` writes has a
proof, as a string of any contents moves all that follows it in the
document, which costs CBMC more memory than it has. The ``bpm_state``
unit cases check both on fixed entries. Nor has the parse of a token
server's answer: ``bpm-oci-token`` takes every outcome of
``json_parse()`` its contract allows, as parsing 17 bytes of any value
outgrew 6 GB, and the ``bpm_oci`` unit cases and the ``oci-http`` fuzz
target read real answers. The zip directory walk of
``jar_premain_class()`` in :src:`util/jar.c` has the ``jar`` fuzz target
and no proof; its unit cases cut and flip a jar byte by byte.

Of :src:`util/io.c` the proofs cover ``lines_len()``,
``read_text_line()`` and the append of a record. ``pread()`` never fails
in them, so the retry of ``last_line_end()`` after ``EINTR`` and its
refusal of a short read have no proof, nor have the readers of whole
files, which go to the kernel.

Of :src:`util/paths.c` and :src:`util/serializer.c` the proofs cover the
functions the table names. ``key_paths()``, which calls
``format_key_path()`` twice, ``keys_dir_resolve()`` and
``path_exists()``, and the serializer's lock and invocation number, which
go to the environment or the kernel, have none, and neither has the loop
of :src:`util/upatch_maps.c` that puts a page together from the chunks
``serial_chunk_validate()`` accepted. ``edit_distance()`` of
:src:`util/similar.c` is proved on strings of up to 3 bytes: at its
limit of 64 CBMC ends a run on the code as it is and none on the code
broken, so no proof of the limit is kept. ``options-next`` takes
``parse_u64()`` by the contract ``string-number`` proves and leaves out
the text of the usage messages, which only ``pr_err()`` reads, and
``opt_choice()``, a comparison of the value with a fixed table, to the
unit cases. Of :src:`util/sysinfo.c` the
proofs cover the image identity's parsers; reading the files they parse,
and the readers of ``/proc`` and the root file system, go to the kernel
and have none. Of :src:`util/attest.c` the proofs cover the functions
the table names, and ``Shirudo.AttestReplay`` models how
``attest_verify()`` selects and replays the eventlog's records. The
other steps of ``verify_document()``, ``evidence_parse()`` to
``verify_register()``, ``verify_anchor()`` and
``verify_expected_pcrs()``, ``check_signed()`` and
``pcr_values_digest()``, which the target checks its quote with too,
have none; the ``attest`` fuzz target runs them. Neither has
``quote_covers()``, with which the target checks its own quote,
``read_file_base64()`` and ``attest_challenge_read()``, which read the
challenge's file on the target, or ``attest_challenge_make()`` and
``cert_describes()``, which read a target's evidence to make one.
The config NvPCR certification check, ``verify_config_nvpcr()``, has no
proof.

Of :src:`util/enroll.c` the proofs cover ``enroll_instance_id()`` and the
two parsers of a service's replies. ``enroll_request_emit()`` and
``enroll_answer_emit()`` write through the emitter the ``json-`` proofs
cover and have none, and neither have ``enroll_marker_emit()`` and
``enroll_marker_parse()``, which write and read a file of the target's
own sealed state; the ``enroll`` unit cases read what all four write.

Of :src:`util/tree_service.c` the proof covers the parser of a service's
answer. ``tree_service_url()`` formats a URL from an endpoint of the
signed config and ``tree_query_emit()`` writes through the emitter the
``json-`` proofs cover; the ``tree_service`` unit cases and the
``tree-service`` fuzz target cover both.

Of the other files the proofs read in part, these functions have no
proof: ``dns_name_valid()`` of :src:`util/string.c` at its limits of a
63-byte label and a 253-byte name, because names that long take CBMC past
8 GB; ``tpm_public_marshal()`` and ``tpm_writer_public()`` of
:src:`util/tpm_wire.c`, the first of which the ``tpm-wire`` fuzz target
round-trips; ``upatch_rodata_symbol_range()`` of
:src:`util/upatch_rodata.c`, the range of ``.rodata`` the builder
rewrites; ``chain_init_event()`` of :src:`util/chain.c` on a set that is
not empty; ``upatch_name_signed()``, ``upatch_member_valid()`` and
``prog_specs_xdp_classes()`` of :src:`util/upatch.c`; the reading of
the eventlog behind boot restore in :src:`util/measured.c`,
``init_of_live()``, ``record_event()`` and the walk of
``verified_upatches()``, and that ``upatches_line()`` of
:src:`util/eventlog.c` hands init the names and payloads whose events
``record_event()`` hashes, because no fuzz target reaches them and a proof
over one record of the two readers, ``json_parse()`` modeled, runs out
of 8 GB; ``check_table()`` of
:src:`util/dm_verity.c`, which takes or refuses the kernel's table of a
config image's mapping, because CBMC 5.95 keeps the parameters of the
4096-byte reply symbolic even where a harness writes them and runs out
of 8 GB on a whole table, and no fuzz target reaches it either; the
refusal of
``measured_event()`` at the set's capacity of ``MEASURED_MAX``, 4096
entries, whose proof runs past 40 minutes, and ``measured_room()``,
which reads that capacity and a unit case checks at it; and of
:src:`util/xdp.c` the loop of
``nl_exchange()`` over a reply's messages, the requests ``attr_put()``
builds and the device class and selection that ``xdp_device_class()``,
``veth_peer()`` and ``xdp_device_selected()`` decide.
Of :src:`util/tpm.c` the proofs cover ``tpm_pcr_read_mask()`` and what
it calls, against a model of ``Esys_PCR_Read()``, on the masks the table
names rather than on every mask. The rest of the file
calls into tpm2-tss, which a harness would have to model whole, and has
no proof, ``rc_is()``, ``public_from_tss()`` and ``marshal_signature()``
included, which sit between those calls and could be proved.
Nor have the loaders of a trusted set in :src:`util/keys.c`,
``load_set()`` and ``load_set_at()`` with ``scan_trusted()``,
``scan_trusted_at()``, ``admit_vouched()``, ``select_der()``,
``set_holds()`` and ``set_add()``, which decide the certificates a
target trusts, nor ``keys_set_digest()`` and ``keys_anchor_digest()``:
the proofs of that file cover the vouch alone. ``read_root()`` of
:src:`util/config_image.c`, which takes the root of a config image from
the 64 lowercase hex digits of its root file, has none either.
Logic of the files without a proof that sits between their calls and
could be proved, because neither a proof nor a fuzz target reads it:
``split_describe()`` and the match of ``keyring_holds_exactly()`` in
:src:`util/keyring.c`; ``guard_map_check()`` of :src:`util/identity.c`
and the guard link and program checks of :src:`util/image_guards.c`; the
host match of
``tls_classical_host_allowed()`` in :src:`util/tls_openssl.c`;
``pin_index()`` and the pin set of :src:`util/upatch_pins.c`; the slot
arithmetic of ``shirudo.page_slots()`` and
``shirudo.fixed_records()`` and the decoders' memory cap in
:src:`util/upatch_decode.c`; and the label comparisons of
:src:`util/seal.c`.

Within the operator's package builder and publisher, the proofs cover the
tar header, the member names, the Beefile's values, lines, names, fixes
and table limits, and the index and the tree publication on fixed
documents.
The Beefile's keys, defaults and the checks behind its last line,
``build_validate()``, the rodata commands, ``build_archive()`` and what
it puts into ``build-environment.json``, a publication with operations,
the manifests but the tree publication's, and the generation and
sequence numbers ``bpm tree append`` counts up have no proof. A value of any length in a JSON
document moves every byte behind it, and a tree operation takes 13 KiB
in each of its copies: a proof over either runs for minutes. Of
:src:`tools/shirudo-build/bpm-publish.c` the proofs read
``push_index()`` and what it calls; ``cmd_bpm_tree_append()`` and
``cmd_bpm_tree_create()`` and the steps they run, ``tree_append_parse()``
to ``tree_append_free()`` and ``tree_create_parse()`` to
``tree_create_run()``, have none.

Within the ``.upatch`` reader, the proofs cover its parts but not their
composition: ``upatch_parse()`` and ``upatch_open_memory()`` join the
header, the signed sections, the decoders and the policy labels the
proofs cover one by one, and a proof of the whole file runs out of
memory. A program table of two or more programs, and with it the rule
that two XDP programs select disjoint device classes, which the
``upatch`` unit cases check, ``find_rodata_data()``
on loaders of other shapes, ``btf_dump_cost()``, the ``.rodata`` printers
and the libbpf calls behind ``btf_rodata_btf()`` have no proof.

Within the ``.upatch`` writer, the proofs cover the functions that lay
out bytes, each with the reader of its part, but not what joins them:
``finalize_object()`` and ``package_resign_symbols()`` compute the
header's offsets around the loader libbpf generates and the signature
OpenSSL makes, ``build_package_load()`` writes the header of the policy
labels between its libbpf calls, and ``collect_decoder_manifests()``
picks the manifests out of ``.rodata``. The attach metadata is proved
for the sections of a table, not for every section name: a kprobe or
uprobe target of any bytes makes the proof of the reader too large, and
no proof reaches a uprobe path at its 4095-byte limit.
