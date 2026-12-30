..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: All readers

shirudo upatch info
===================

Describe a ``.upatch`` file offline: header, signature, payload digest,
signed sections and decoders.

Runs on: any host, and on a target with the runtime binary. Requires: read
access to the file. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch info [--json] <file>

Description
-----------

``info`` parses the file and prints what it carries. It reads no kernel
state and checks no signature. The target checks the signature when it
loads the artifact. For a loaded upatch as the kernel holds it, use
:doc:`upatch-get`.

The human output has these parts:

- the path, name, type (``load`` or ``unload``), payload type, format
  version, payload digest and file size
- the loader, which a Java upatch has none of: offset and length of its
  instructions, the log buffer size, and offset and length of its data
- the signature: offset and length
- the signed sections: the name, the length of the attach metadata, for
  a Java load the length of its agent jar, for a directive the expected
  payload digest and, for a config upatch, its base, the base's outer
  map and the key of its slot
- the decoders: target upatch and map, language and API version, input
  format, export signal (``log`` or ``metric``) and source

As no signature is checked, the file, the names and the decoder fields
are printed with each control character, and each byte that starts no
UTF-8 character, shown as ``?``. ``--json`` writes them as JSON
strings, with such a byte as U+FFFD.

:doc:`/reference/formats/upatch-format` describes each field.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 14 12 12 62

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print one JSON document: ``schema``, ``path``, ``name``,
       ``type``, ``payload_type``, ``format_version``,
       ``payload_sha256``, ``file_size``, ``loader_insns_off``,
       ``loader_insns_len``, ``log_buffer_size``, ``data_off``,
       ``data_len``, ``signature_off``, ``signature_len``,
       ``signed_name``, ``attach_metadata_len``, ``jar_len`` (0 but for
       a Java load), ``unload_payload_sha256``, ``config_base``,
       ``config_map`` and ``config_key`` (``null`` but for a config
       upatch), ``confidential`` (whether it is signed as one whose maps
       are shown sealed), ``observes_only`` (whether it is signed as one
       whose programs only observe) and ``decoders``, each with ``language``,
       ``api_version``, ``input_format``, ``export_signal``, ``upatch``
       (``null`` when the manifest names none), ``map``,
       ``source_file``, ``entrypoint`` and ``source_len``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The file was described.
   * - 1
     - The file cannot be opened, is not a valid ``.upatch`` or is an
       unsigned BPF object from ``shirudo build --bpf``.
   * - 2
     - A usage error: no file, a second file, an unknown option or
       ``--json`` given twice.

Examples
--------

Describe an artifact:

.. code-block:: console

   operator$ shirudo upatch info basic.upatch
   Path:                  basic.upatch
   Name:                  basic
   Type:                  load
   Payload type:          bpf
   Format version:        1
   Payload sha256:        17dee882d6dd809cc2565226b0ca2a423f80b4560f8bcb17d7aaa6a9624a6ca0
   File size:             8589 bytes

   Loader:
     Instructions offset:   360
     Instructions length:   992 bytes
     Log buffer size:       1048576 bytes
     Data offset:           6205
     Data length:           2384 bytes

   Signature:
     Offset:                1352
     Length:                4853 bytes

   Signed sections:
     Name:                  basic
     Attach metadata:       176 bytes
     Java agent jar:        none
     Unload payload:        none

   Decoders (0):
     none

Read the payload digest for ``build --unload --payload-sha256``:

.. code-block:: console

   operator$ shirudo upatch info --json basic.upatch | jq -r .payload_sha256
   17dee882d6dd809cc2565226b0ca2a423f80b4560f8bcb17d7aaa6a9624a6ca0

The JSON form of the same artifact:

.. code-block:: console

   operator$ shirudo upatch info --json basic.upatch
   {"schema":1,"path":"basic.upatch","name":"basic","type":"load","payload_type":"bpf","format_version":1,"payload_sha256":"17dee882d6dd809cc2565226b0ca2a423f80b4560f8bcb17d7aaa6a9624a6ca0","file_size":8589,"loader_insns_off":360,"loader_insns_len":992,"log_buffer_size":1048576,"data_off":6205,"data_len":2384,"signature_off":1352,"signature_len":4853,"signed_name":"basic","attach_metadata_len":176,"jar_len":0,"unload_payload_sha256":null,"config_base":null,"config_map":null,"config_key":null,"confidential":false,"observes_only":false,"decoders":[]}

Related
-------

- :doc:`build`
- :doc:`upatch-get`
- :doc:`/reference/formats/upatch-format`
- :doc:`/reference/json-output`
