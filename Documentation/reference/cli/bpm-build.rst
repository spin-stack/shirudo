..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

shirudo bpm build and push
==========================

Build and sign a package from a Beefile, and publish it to an OCI
registry with its entry in the signed index.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
the signing key and certificate, which ``push`` needs only to sign the
index. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm build [<context>] --version <version> [--file <file.bee>]
                     [--keys-dir <dir>] [--key-fd <n>] [--vmlinux <vmlinux.h>]
                     [--rust-sysroot <dir>] [--experimental-rust-core]
                     [--rodata-input <name>=<path>]...
                     [--sysroot <dir>] [--uprobe-file <path>=<file>]...
   shirudo bpm push <file.bee> oci://<registry>/<repository>
                    [--keys-dir <dir> | --index-cert <cert.der> --index-key <signing_key.pem>]
                    [--new-index]

Description
-----------

build
~~~~~

``build`` builds and signs a package from a Beefile
(:doc:`/reference/formats/beefile`):

- The Beefile is ``--file``, else ``<context>/Beefile``, with
  ``<context>`` defaulting to the current directory.
- The keys directory is ``--keys-dir`` (a leading ``~`` is expanded), else
  ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``.
- ``--key-fd <n>`` reads the signing key in PEM from the inherited
  descriptor ``<n>``, as :doc:`build` describes, and the keys directory
  then gives the certificate alone, so a signer that holds its key in
  memory writes no key file.
- ``vmlinux.h`` is ``--vmlinux``, else ``./vmlinux.h`` or
  ``./vendor/linux/vmlinux.h`` in the current directory, else the search
  of :doc:`build` in the Beefile's directory. C sources use this header
  now. For a Rust-only Beefile, ``bpm build`` checks that the path
  resolves and prints a note that Rust members have yet to use the
  header. A missing path fails the build. Rust sources will use the
  header when the build supports Rust CO-RE. For a Beefile with neither
  C nor Rust source, ``bpm build`` also checks the path and notes that no
  member uses the header.
- Rust sources use the compiler and sysroot lookup of :doc:`build`.
  ``--rust-sysroot <dir>`` overrides the sysroot and requires a
  ``.bpf.rs`` source.
- ``--rodata-input <name>=<path>`` replaces a ``.rodata`` input file of
  the Beefile. ``<name>`` is the file's base name up to the first dot
  (``watch`` for ``watch.list``). It is repeatable, once per name.
- ``--sysroot <dir>`` and ``--uprobe-file <path>=<file>`` choose the
  file the builder reads for the binary of each uprobe section, as
  :doc:`build` describes under "Reading the binary of a uprobe". The
  build refuses a ``--uprobe-file`` that no upatch of the package
  reads, and writes no package then.
- ``--version`` is a SemVer 2.0.0 version, such as ``1.2.0`` or
  ``1.2.0-rc.1``.
- Every upatch is compiled in the Beefile's directory and signed.
- The output is ``<name>-<version>.bee`` in the current directory, and
  ``build`` prints its path.

Options take the value as the next argument or after ``=``. The value
starts after the first ``=``, so ``--rodata-input=<name>=<path>`` works
too.

push
~~~~

``push`` publishes a ``.bee`` file to ``oci://<registry>/<repository>``
(no tag) and prints ``oci://<registry>/<repository>:<version>
sha256:<digest>``, the digest of the manifest it pushed. With
``--keys-dir``, or ``--index-cert`` and ``--index-key`` together, it also
adds the package to the registry's signed index
``<namespace>/bpm-index:stable``, signed with that key. The namespace is
derived from the package repository path. Without signing options only the
package is published. ``push`` does not read ``SHIRUDO_KEYS_DIR``. Its
options take the value as the next argument or after ``=``.

``push`` refuses a namespace without an index unless ``--new-index`` is
given, and refuses ``--new-index`` where an index exists. The operator
keeps no state, so a registry that answers that it has no index cannot
be told from one that never had any, and the index signed then would
leave out every package listed before. Pass ``--new-index`` for the first
package of a namespace alone.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many. ``--rust-sysroot`` requires a Rust source.
   * - 127
     - A helper subcommand cannot execute ``shirudo-build``.

Files and environment
---------------------

- ``build``: the Beefile, ``vmlinux.h``, and ``signing_key.pem`` and
  ``cert.der`` of the keys directory; it writes ``<name>-<version>.bee``
  in the current directory
- ``push``: the ``.bee`` file, and ``cert.der`` and ``signing_key.pem``
  of ``--keys-dir``, or ``--index-cert`` and ``--index-key``
- ``SHIRUDO_KEYS_DIR``: the default keys directory of ``build``, which
  ``push`` does not read
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Examples
--------

On the operator host, build a package and publish it with its index
entry:

.. code-block:: console

   operator$ shirudo bpm build ./example-shield --version 1.0.0 --keys-dir ~/shirudo-keys
   operator$ shirudo bpm push ./example-shield-1.0.0.bee oci://quay.io/example/example-shield --keys-dir ~/shirudo-keys

Related
-------

- :doc:`bpm`
- :doc:`build`
- :doc:`bpm-tree-append`
- :doc:`/upatches/publish/publishing`
- :doc:`/reference/formats/beefile`
- :doc:`/reference/formats/bpm-formats`
