..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

shirudo build
=============

Write a ``.upatch`` containing a SignedBPF loader, a signed Java agent
``.jar``, an unsigned BPF object, or a signed unload directive.

Runs on: operator host, without the image gate. Requires: the
``shirudo-build`` helper, a key and certificate for signing, and clang
23 and a ``vmlinux.h`` for a ``.bpf.c`` input. Rust input requires rustc,
a matching BPF sysroot and LLVM 23. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo build <input.bpf.c|.bpf.rs|.bpf.o|.jar> [-o <path>] [--name <upatch-name>]
                 [--keys-dir <dir>] [--key <signing_key.pem> | --key-fd <n>]
                 [--cert <cert.der>]
                 [--vmlinux <vmlinux.h>] [--extra-cflags '<flags>']
                 [--sysroot <dir>] [--uprobe-file <path>=<file>]...
                 [--rust-sysroot <dir>] [--experimental-rust-core]
                 [--emit-artifacts] [--bpf]
                 [--config-base <upatch-name> --config-map <map>
                  --config-key <n>] [--confidential]
   shirudo build --unload <upatch-name> [-o <path>]
                 [--payload-sha256 <hex> [--java]]
                 [--keys-dir <dir>] [--key <signing_key.pem> | --key-fd <n>]
                 [--cert <cert.der>]
   shirudo build --help
   shirudo-build --help

An option takes its value as the next argument or after ``=``, as in
``--keys-dir=<dir>``. ``-o`` and ``--output`` are the same option.
Options and the input may come in any order.

``shirudo build`` executes the ``shirudo-build`` helper with the same
arguments (see :doc:`shirudo` for how it finds the helper), ``--help``
included, which prints the helper's options. Where shirudo finds no
helper, ``shirudo build --help`` prints the usage and the places it
looked.

Description
-----------

Building a upatch
~~~~~~~~~~~~~~~~~

#. For signed artifacts, the helper resolves the signing key and the
   certificate: ``--key`` or ``--key-fd``, and ``--cert``, else
   ``signing_key.pem`` and ``cert.der`` in the keys directory, which is
   ``--keys-dir``, else ``$SHIRUDO_KEYS_DIR``, else
   ``/var/lib/shirudo/keys``. A key file must be a regular file with mode
   0600 and the certificate readable. A key on a descriptor never touches
   a file system. With ``SHIRUDO_SIGN_COMMAND`` set, the helper reads no
   private key at all (see "Signing through a command" below).
#. It selects the output: ``-o``, else the input path with a trailing
   ``.c``, ``.rs``, ``.o`` or ``.jar`` replaced by ``.upatch``, beside the input.
   For example, ``foo.bpf.c`` and ``foo.bpf.rs`` each produce
   ``foo.bpf.upatch``, and ``agent.jar`` produces ``agent.upatch``.
   A plain ``foo.rs`` input is refused.
#. For a ``.bpf.c`` input, it finds ``vmlinux.h``: ``--vmlinux``, else
   ``./vmlinux.h``, else ``./vendor/linux/vmlinux.h``, else the installed
   ``vmlinux.h`` (``/usr/share/shirudo/vmlinux.h`` in the operator
   package, ``/usr/local/share/shirudo/vmlinux.h`` after ``make
   install``). It then runs ``/usr/bin/clang -target bpf -mcpu=v4
   -fno-jump-tables -O2 -g -Wall -Wextra -Wshadow -Wtype-limits
   -Wno-missing-declarations -Wno-unused-parameter`` with the
   ``vmlinux.h`` directory, the libbpf headers and the shirudo BPF
   headers on the include path, then ``-idirafter
   /usr/include/<machine>-linux-gnu`` where the host that built the helper
   has that multiarch directory, as Debian does, for the
   ``<asm/errno.h>`` that libbpf's ``usdt.bpf.h`` reaches, plus
   ``--extra-cflags``. It takes the libbpf and shirudo headers from the
   shirudo checkout that holds the input, or else the current directory:
   the nearest directory up with ``vendor/libbpf/`` and ``bpf/lib/``.
   Outside a checkout it takes them from the installed
   ``/usr/share/shirudo/bpf/include``, and without either it fails
   rather than let clang find another libbpf in
   ``/usr/include``. ``-mcpu=v4``
   selects BPF instruction set v4, the newest clang knows and one every
   target kernel runs. ``-fno-jump-tables`` keeps a ``switch`` in
   branches, where clang would otherwise read its results from a table in
   ``.rodata`` at an offset the verifier cannot bound. The clang path is fixed when the helper is built,
   ``/usr/lib/llvm-23/bin/clang`` in the Debian package, and ``PATH`` is
   not searched. The object goes to a temporary file in
   ``/tmp``, or with ``--emit-artifacts`` beside the output.
#. For a Rust crate root ending in ``.bpf.rs``, rustc compiles the source as a
   2024-edition library for ``bpfel-unknown-none``. The helper asks for
   optimized LLVM bitcode with debug information, BPF v4, abort on panic
   and jump tables disabled. It runs LLVM 23's ``llc`` to emit the BPF
   object. At build time the helper selects ``/usr/bin/llc-23`` if present,
   otherwise ``llc`` beside the configured clang. Set ``SHIRUDO_LLC_PATH``
   to override that choice when building the helper. The selected ``llc``
   must support the LLVM major version reported by ``rustc -vV``. The
   helper reads ``llc --version`` before compiling and refuses a rustc
   that uses a newer LLVM major version.

   The operator package uses the pinned stable rustup toolchain under
   ``$RUSTUP_HOME/toolchains/``. When building the helper from source,
   set ``SHIRUDO_RUSTC_PATH`` to select an absolute compiler path.
   ``RUSTUP_HOME`` defaults
   to ``$HOME/.rustup``. If the toolchain is missing, the error gives the
   ``rustup toolchain install`` command. The helper uses neither a
   rustup command nor a search of ``PATH``.

   The helper looks for the BPF sysroot in this order.

   #. The directory given by ``--rust-sysroot``. If it contains
      ``rustc-vV.txt``, its commit hash must match the compiler's.
   #. rustc's own sysroot, if it has ``lib/rustlib/bpfel-unknown-none/lib/``.
      Debian's ``libstd-rust-dev-bpf`` installs there.
   #. The Shirudo sysroot under ``<sharedir>/shirudo/rust-bpf/<version>-v4/``,
      where ``<version>`` is the Rust version pinned by Shirudo. If this
      sysroot is selected, it must contain ``rustc-vV.txt`` with the
      compiler's commit hash.

   See :doc:`/operate/plan/system-requirements` for sysroot setup.

   The source can include sibling modules with ``mod``.
   Use a ``#![no_std]`` crate with a BPF hook section and a license
   section. For Cargo dependencies, build scripts or a linked C accessor,
   build the object separately and pass it to this command.
#. A ``.bpf.o`` or ``.o`` input is packaged as it is. A ``.jar`` input is
   a Java agent, see `Building a Java upatch`_. Any other input is
   refused.
#. It names the upatch: ``--name``, else the input file name without
   ``.bpf.c``, ``.bpf.rs``, ``.bpf.o``, ``.o`` or ``.jar``.
#. For SignedBPF, it generates the loader for the object, signs it with
   the key and writes the artifact. The detached CMS signature covers the loader
   instructions and the loader's data, which hold the payload and the
   signed sections: the name, the attach metadata and any decoders (see
   :doc:`/reference/formats/upatch-format`).
#. With ``--config-base``, it builds a config upatch: the object has no
   programs and a ``.rodata``, and the signed ``UCFG`` section binds that
   ``.rodata`` map to the slot ``--config-key`` of the base's pinned
   outer map ``--config-map``. See `Building a config upatch`_.
#. With ``--confidential``, it signs a mark into the upatch that what its
   maps hold is confidential, the ``CONF`` section. A target then shows
   the maps only sealed to the key of its config image
   (:doc:`/reference/formats/sealed-records`). A target whose shirudo
   does not know the mark refuses the load.
#. If the object declares that its programs only observe, it refuses one
   it can tell does more, and signs the mark, the ``OBSV`` section. See
   :ref:`only-observes`.

The helper prints ``build: wrote <output>, upatch <name>, <n> programs,
<n> maps, <n> decoders, <n> loader instructions``, with ``unload
directive of <name>`` for an unload directive. ``bpm build`` prints no
such line for the artifacts it stages, and names the package it wrote.

With ``--bpf``, the helper writes the ELF object directly into the
container after its header. For example, to wrap a precompiled object:

.. code-block:: sh

   shirudo build --bpf basic.bpf.o -o basic.upatch

Building a config upatch
~~~~~~~~~~~~~~~~~~~~~~~~

A config upatch carries only values for another upatch, its base. The
base declares an outer map, a ``BPF_MAP_TYPE_ARRAY_OF_MAPS`` with
``__u32`` keys whose inner map is an array of one element with the value of the config's ``.rodata`` and the
flags ``BPF_F_RDONLY_PROG | BPF_F_MMAPABLE``. The config is a ``.bpf.c``
with ``const volatile`` globals and no programs:

.. code-block:: c

   const volatile struct policy_config config = { .mode = 7 };

.. code-block:: console

   operator$ shirudo build policy.bpf.c --keys-dir <keys-dir> --config-base <base-upatch> --config-map <outer-map> --config-key 0

The helper refuses an object with a program or without ``.rodata``, a
base named as the config itself, a ``--config-map`` that is no map name
the base can pin, and a ``.rodata`` map past the 64th. The target loads
the config only into a free slot of a loaded base that the same key
signed (:doc:`/reference/cli/upatch-load`).

Reading the binary of a uprobe
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A ``uprobe`` or ``uprobe.multi`` section names the binary it probes by
its path on the target. The helper reads a binary for that path, finds
the function or the glob in it and signs the file offsets with the
binary's GNU build ID (:doc:`/upatches/write/attach-kinds`). For each
path, it reads the first of these that applies:

#. the ``<file>`` of a ``--uprobe-file <path>=<file>`` whose ``<path>``
   is the path as the section spells it;
#. else, with ``--sysroot <dir>``, the path inside ``<dir>``, a copy of
   the target's root. A symbolic link there resolves inside ``<dir>``,
   an absolute one too, and ``..`` does not lead out of it;
#. else the path on the host the helper runs on.

From a ``--uprobe-file`` or the sysroot, it prints ``uprobe target
<path>: reading <file>`` for each section. The upatch keeps ``<path>``,
which the target opens at the load. A target whose binary there has
another build ID refuses the load with ``binary_mismatch``, so a build
for a library the build host does not run needs one of the two options
and a copy of that library. The helper refuses a ``--uprobe-file`` that
no section of the upatch reads, before it writes the artifact.

Building a Java upatch
~~~~~~~~~~~~~~~~~~~~~~

A ``.jar`` input is signed as it is, with no compiler. The helper refuses
a file that is no zip archive, and a jar whose manifest names no
``Premain-Class``: a JVM given such a jar as ``-javaagent`` does not
start. It refuses a jar whose manifest does not say
``Shirudo-Agent-Version: 1``, the version of what shirudo and an agent
expect of each other that this ``build`` signs
(:ref:`java-agents-property`). It also refuses a zip64 archive and a
manifest that is neither stored nor deflated. The jar and its signature must fit the 16 MiB a
``.upatch`` may have. The
artifact carries no loader: its data holds the signed name, the payload
type and the jar, and the detached CMS signature covers that data alone
(see the Java payloads of :doc:`/reference/formats/upatch-format`).
The helper prints ``wrote <output> (java sig=<n> data=<n> name=<name>)``.
:doc:`/upatches/write/java-agents` describes what a target does with it.

Signing an unload directive
~~~~~~~~~~~~~~~~~~~~~~~~~~~

With ``--unload <name>``, the helper takes no input. It signs the
prebuilt unload program together with ``<name>`` and the expected payload
digest:

#. The expected digest is ``--payload-sha256``, 64 hexadecimal
   characters. Read it from the artifact with ``upatch info --json`` (key
   ``payload_sha256``).
#. Without ``--payload-sha256``, the helper reads the digest from
   ``/var/lib/shirudo/upatches/<name>.upatch`` on the host it runs on,
   and refuses with exit status 2 when that file is absent. It signs a
   Java directive when that upatch is a Java one.
#. With ``--payload-sha256``, ``--java`` signs the directive of a Java
   upatch: no unload program, the name, the payload type and the digest
   in the signed data.
#. The output is ``-o``, else ``<name>.unload.upatch`` in the current
   directory.

A target applies a directive only to a upatch whose loaded payload
digest equals the signed one (:doc:`upatch-unload`); a directive with
any other digest is refused with ``payload_mismatch``.

Signing through a command
~~~~~~~~~~~~~~~~~~~~~~~~~

A key whose private half never leaves a KMS or a hardware module signs
through the command ``SHIRUDO_SIGN_COMMAND`` names. With it set to a
nonempty value, every command of the helper that signs, ``build``,
``keys vouch``, ``image sign-root``, ``upatch rewrite-rodata`` and
``bpm build``, ``import``, ``push`` and ``tree append``, reads no
private key and refuses ``--key-fd``. It still reads the certificate,
which :doc:`keys` ``cert`` writes for such a key. For each signature:

#. The helper builds the CMS signer as it does with a key file on
   OpenSSL 3.x: SHA-512 digest, the signed attributes ``contentType``
   and ``messageDigest`` and no others, the signer named by its subject
   key identifier, no certificate in the envelope. On every OpenSSL
   version the signature covers these attributes, never the content
   itself, so the command signs a few hundred bytes whatever the size of
   the upatch.
#. It runs ``/bin/sh -c "$SHIRUDO_SIGN_COMMAND"`` with the DER of the
   signed attributes on standard input, from a file the command may read
   or ignore, and standard error passed through.
#. The command writes the raw ML-DSA-87 signature, 4627 bytes, on
   standard output and exits 0. A command that exits with another
   status, is killed or writes another length fails the signing.
#. The helper checks the signature under the certificate and refuses
   one that does not verify, so a command that signs with another key
   writes nothing.

A command for a local key, which the tests use:

.. code-block:: sh

   #!/bin/sh
   cat >/tmp/tbs && exec openssl pkeyutl -sign -rawin -inkey private.pem -in /tmp/tbs

``openssl pkeyutl -rawin`` needs a file it can size, hence the copy. A
command for AWS KMS calls ``Sign`` with ``MessageType=RAW`` and
``SigningAlgorithm=ML_DSA_SHAKE_256``, which takes a message of up to
4096 bytes.

Other helper commands
~~~~~~~~~~~~~~~~~~~~~

The helper also serves ``keys vouch``, ``keys cert``, ``image build``,
``image verify`` and the operator ``bpm`` commands, and two commands
that only scripts and tooling call:

.. code-block:: none

   shirudo-build keys check <cert.der>...
   shirudo-build image sign-root <root-hash-file> -o <signature>
                 [--keys-dir <dir>] [--key <signing_key.pem> | --key-fd <n>]
                 [--cert <cert.der>]

``keys check`` exits 0 when every DER certificate named holds an
ML-DSA-87 key and 1 otherwise, after a line for each that does not or
cannot be read. ``shirudo-gen-image`` and ``shirudo-gen-runtime`` call
it for the certificates of an image. ``image sign-root`` signs the 64
lowercase hexadecimal characters of a dm-verity root hash.
``shirudo-gen-verity`` calls it.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 22 18 25 35

   * - Option
     - Argument
     - Default
     - Description
   * - ``-o``, ``--output``
     - ``<output>``
     - see above
     - Where to write the artifact or directive.
   * - ``--name``
     - ``<name>``
     - input file name
     - Name of the upatch. Ignored with ``--unload``.
   * - ``--keys-dir``
     - ``<dir>``, next argument or after ``=``
     - ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``
     - Directory holding ``signing_key.pem`` and ``cert.der``.
   * - ``--key``
     - ``<signing-key>``
     - from the keys directory
     - Private key, PEM, mode 0600. Overrides ``--keys-dir``.
   * - ``--key-fd``
     - ``<n>``
     - none
     - Private key, PEM, read once from the inherited descriptor ``<n>``,
       a file or a pipe, which the helper then closes. Overrides
       ``--keys-dir``; ``--key`` with it is a usage error. A descriptor
       that is not open, not readable or holds no private key fails
       with status 1 before anything is written.
   * - ``--cert``
     - ``<certificate>``
     - from the keys directory
     - Certificate, DER. Overrides ``--keys-dir``.
   * - ``--vmlinux``
     - ``<vmlinux-h>``
     - see above
     - ``vmlinux.h`` of the kernel the upatch is for. Refused for Rust input.
   * - ``--rust-sysroot``
     - ``<dir>``
     - see above
     - Root containing ``lib/rustlib/bpfel-unknown-none/lib/`` with
       ``core`` and ``compiler_builtins`` for that compiler.
   * - ``--experimental-rust-core``
     - flag
     - off
     - Use the experimental Rust CO-RE driver. Requires a ``.bpf.rs`` input.
   * - ``--extra-cflags``
     - ``<flags>``, one argument
     - none
     - Further clang flags. They come after the built-in ones, so a
       ``-mcpu`` among them replaces ``-mcpu=v4``. Refused for Rust input.
   * - ``--sysroot``
     - ``<dir>``
     - the host's root
     - A copy of the target's root, where the helper reads the binary of
       each uprobe section. Only with a ``.bpf.c`` or ``.bpf.o`` input.
   * - ``--uprobe-file``
     - ``<path>=<file>``, repeatable, once per ``<path>``
     - none
     - The file to read for the uprobe binary ``<path>``, over
       ``--sysroot``. ``<path>`` is absolute and ends at the first ``=``.
       At most 64. Only with a ``.bpf.c`` or ``.bpf.o`` input.
   * - ``--emit-artifacts``
     - none
     - off
     - Keep the compiled object as ``<output without .upatch>.o`` and
       print the emitted paths on standard output.
   * - ``--bpf``
     - none
     - off
     - Embed the compiled ``.bpf.c`` or the supplied ``.bpf.o`` as an
       unsigned ELF object in a ``.upatch``. This mode writes no
       signature and takes none of ``--keys-dir``, ``--key``,
       ``--cert``, ``--sysroot`` and ``--uprobe-file``. See
       :doc:`/reference/formats/upatch-format`.
   * - ``--config-base``
     - ``<upatch-name>``
     - none
     - Build a config upatch for the base upatch ``<upatch-name>``. Takes
       ``--config-map`` and ``--config-key`` with it, and a BPF input
       without ``--bpf``.
   * - ``--config-map``
     - ``<map>``, at most 15 characters
     - none
     - The base's outer map that takes the config's ``.rodata``.
   * - ``--config-key``
     - ``<n>``, 0 to 4294967295
     - none
     - The key of the slot in that map.
   * - ``--confidential``
     - none
     - off
     - Mark the upatch confidential. Takes a BPF input, without ``--bpf``
       or ``--config-base``.
   * - ``--unload``
     - ``<name>``
     - none
     - Sign an unload directive for the upatch ``<name>``.
   * - ``--payload-sha256``
     - ``<digest>``, 64 hex characters
     - see above
     - Payload digest the directive expects. Only with ``--unload``.
   * - ``--java``
     - none
     - off
     - Sign the directive of a Java upatch. Only with ``--unload`` and
       ``--payload-sha256``.
   * - ``-h``, ``--help``
     - none
     -
     - Print the helper's option list on standard output.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The artifact or directive was written.
   * - 1
     - The key or certificate is unusable, ``vmlinux.h`` or clang is
       missing, compilation failed, a ``.jar`` input is no zip archive,
       the ``--sysroot`` is no directory, a ``--uprobe-file`` names no
       regular file or a path no uprobe section probes, the binary of a
       uprobe cannot be read, the ``--bpf`` input does not produce a
       relocatable BPF ELF object, a config upatch's object has a
       program, no ``.rodata`` or a base or map it cannot name, or
       packaging or signing failed. Rust input also fails if rustc or llc
       is missing or fails.
   * - 2
     - A usage error: an unknown option or one given twice, a value
       missing or empty, a second input, an input that is not
       ``.bpf.c``, ``.bpf.rs``, ``.bpf.o``, ``.o`` or ``.jar``, no input, an input
       together with ``--unload``, ``--java`` without ``--unload`` and
       ``--payload-sha256``, a ``--payload-sha256`` that is not 64
       hexadecimal characters, a ``--uprobe-file`` that is not
       ``<path>=<file>`` with an absolute ``<path>``, or names a
       ``<path>`` twice or a 65th one, or ``--sysroot`` or
       ``--uprobe-file`` with ``--unload`` or a ``.jar`` input. The
       ``--bpf`` option refuses ``.jar`` input, ``--unload``,
       ``--keys-dir``, ``--key``, ``--cert``, ``--sysroot`` and
       ``--uprobe-file``. ``--config-base``, ``--config-map`` and
       ``--config-key`` are refused one without the others, with
       ``--bpf``, ``--unload`` or a ``.jar`` input, and ``--config-key``
       past 4294967295. ``--confidential`` is refused with ``--bpf``,
       ``--config-base``, ``--unload`` or a ``.jar`` input. Also a usage
       error of ``image sign-root``.
       ``--rust-sysroot`` requires a ``.bpf.rs`` input, and ``--vmlinux``
       and ``--extra-cflags`` cannot be used with Rust input.
   * - 127
     - ``shirudo`` cannot execute the helper.

Files and environment
---------------------

- Reads the key and certificate for signing, ``vmlinux.h``, the binary
  of each uprobe section (see `Reading the binary of a uprobe`_), and for
  ``--unload`` without a digest
  ``/var/lib/shirudo/upatches/<name>.upatch``
- Writes the output, and ``/tmp/shirudo-build-*.bpf.o`` while it compiles
- For Rust input, rustc writes bitcode to ``/tmp/shirudo-build-*.bc``.
  The helper removes it after compilation succeeds or fails, including
  when ``--emit-artifacts`` keeps the object.
- ``SHIRUDO_KEYS_DIR``: the default keys directory
- ``SHIRUDO_SIGN_COMMAND``: the command that signs in place of a key
  file (see `Signing through a command`_)
- ``SHIRUDO_BUILD``: the helper ``shirudo`` executes

Examples
--------

Build and sign a upatch for the kernel whose ``vmlinux.h`` you name:

.. code-block:: console

   operator$ shirudo build basic.bpf.c --keys-dir <keys-dir> --vmlinux <vmlinux-h> -o basic.upatch
   build: wrote basic.upatch, upatch basic, 1 program, 0 maps, 0 decoders, 124 loader instructions

Sign the directive that unloads it, bound to its payload digest:

.. code-block:: console

   operator$ shirudo build --unload basic --payload-sha256 <payload-sha256> --keys-dir <keys-dir> -o basic.unload.upatch
   build: wrote basic.unload.upatch, unload directive of basic, 1 program, 1 map, 0 decoders, 165 loader instructions

``<keys-dir>`` holds the key pair, ``<vmlinux-h>`` is the target kernel's
``vmlinux.h`` and ``<payload-sha256>`` is the ``payload_sha256`` that
``shirudo upatch info --json basic.upatch`` prints.

Related
-------

- :doc:`upatch-info`
- :doc:`upatch-load`
- :doc:`upatch-unload`
- :doc:`/upatches/learn/kernel-fix-tutorial`
- :doc:`/reference/formats/upatch-format`
