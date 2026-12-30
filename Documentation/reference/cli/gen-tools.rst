..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Image and initrd generators
===========================

Four Bash scripts build the signed images and the initrd a target boots
with: ``shirudo-gen-image``, ``shirudo-gen-runtime`` and
``shirudo-gen-verity`` on the operator host, ``shirudo-gen-initrd`` on the
target.

.. list-table::
   :header-rows: 1
   :widths: 24 30 46

   * - Script
     - Installed by, to
     - Purpose
   * - ``shirudo-gen-image``
     - operator package, ``$(libexecdir)/shirudo/gen-image/``
     - Build a signed image from a directory.
   * - ``shirudo-gen-runtime``
     - operator package, ``$(libexecdir)/shirudo/gen-image/``
     - Build the signed runtime image and its ``shirudo.service`` drop-in.
   * - ``shirudo-gen-verity``
     - operator package, ``$(libexecdir)/shirudo/gen-image/``
     - Sign an existing ext4 image. ``shirudo image build`` runs it.
   * - ``shirudo-gen-initrd``
     - target package, ``$(bindir)``
     - Build and check the initrd with the dracut module ``90shirudo``.

``$(libexecdir)`` is ``/usr/libexec`` in the distribution packages and
``/usr/local/libexec`` after ``make install``. Every option of the scripts
takes its value as the next argument. None accepts ``--option=<value>``.
A script that fails prints ``<script>: <reason>`` and exits with 1, or
with the status of the tool that failed. ``-h`` and ``--help`` print the
usage on standard output.

Runs on: as listed above. Requires: listed per script. Changes measured
state: no. A target measures the images when it activates them.

shirudo-gen-image
-----------------

.. code-block:: none

   shirudo-gen-image --source <directory> --output <prefix> --keys-dir <dir>
                     [--kind config|runtime] [--size <mib>] [--key-fd <n>]
                     [--builder <helper>]

Builds an ext4 file system of ``--size`` MiB from ``<directory>`` (owner
root, no journal, 4096-byte blocks) and signs it with
``shirudo-gen-verity``. It writes ``<prefix>.img``, ``.verity``,
``.roothash`` and ``.p7s`` and replaces no existing file.

The same source gives the same image and the same root hash, so whoever
keeps the root hash alone builds the image again instead of storing its
bytes. Three things would otherwise differ between two runs, and none of
them reaches the image: every timestamp in it, the superblock's and each
file's, is the epoch; every file in it is root's, whoever ran the
script; and the file system UUID and the directory hash seed come from a
digest of the file system built under a fixed pair, so each image keeps
a UUID of its own that tells two mounted images apart.
``SOURCE_DATE_EPOCH`` in the environment is ignored: the script sets it
for ``mkfs.ext4`` and ``debugfs``, which take every time they write from
it, and refuses an e2fsprogs older than 1.47.1, the first to honor it,
with ``e2fsprogs <version> writes the time of the build into an image;
1.47.1 or newer is required``.

It refuses a source that contains a file named ``signing_key.pem``, a
special file, a source that contains the keys directory, a name that
carries a quote, a backslash or a control character, which the script
cannot hand ``debugfs``, and for ``--kind config`` any symbolic link.
It also refuses a source with a
certificate a target will not trust, one whose key is not ML-DSA-87:
for ``--kind config`` a ``keys/trusted/*.der`` or a file of
``etc/shirudo/bpm/keys/``, for ``--kind runtime`` ``keys/cert.der`` or
an ``etc/shirudo/config-cert*.der``. A certificate under
``keys/revoked/`` may hold any key. The message names the file:
``keys: <file> is RSA; shirudo accepts only ML-DSA-87``. Files that do
not fit ``--size`` make it fail with ``<n> KiB of files do not fit an
image of <size> MiB; raise --size``. Requires ``mkfs.ext4`` and
``debugfs`` of e2fsprogs 1.47.1 or newer, ``veritysetup`` and
``sha256sum``.

.. list-table::
   :header-rows: 1
   :widths: 20 30 50

   * - Option
     - Default
     - Description
   * - ``--source``
     - required
     - Directory that becomes the root of the image.
   * - ``--output``
     - required
     - Output prefix.
   * - ``--keys-dir``
     - required
     - Operator keys directory, outside ``--source``.
   * - ``--key-fd``
     - none
     - The signing key on the inherited descriptor ``<n>``, which
       ``shirudo-build image sign-root`` reads (:doc:`build`). The keys
       directory then needs only ``cert.der``.
   * - ``--kind``
     - ``config``
     - ``config`` or ``runtime``.
   * - ``--size``
     - 1
     - File system size in MiB, 1 to 1048576.
   * - ``--builder``
     - ``$SHIRUDO_BUILD``, else ``shirudo-build``
     - The helper that checks the certificates and signs the root hash.

shirudo-gen-runtime
-------------------

.. code-block:: none

   shirudo-gen-runtime --binary <shirudo-runtime>
                       --bootstrap-binary <shirudo> --bootstrap-conf <file>
                       --cert <certificate> --config-cert <certificate>
                       --output <prefix> --keys-dir <dir>
                       [--key-fd <n>] [--size <mib>] [--builder
                       <helper>] [--unit-output <file>]
                       [--closure-output <file>] [--extra-binary
                       <file>]...
                       [--config-cert <additional-certificate>]...

Builds the runtime image, the image whose root hash the bootstrap
settings pin. It holds these files:

- ``usr/bin/shirudo``: ``--binary``, the runtime entry. When
  ``--bootstrap-binary`` is static, the image holds it without its
  symbols and debug sections, as ``llvm-strip`` writes it; otherwise it
  holds the file unchanged
- ``etc/shirudo/shirudo.conf``: ``--bootstrap-conf``, with its
  ``config.verification_key`` entries replaced by those of the
  ``--config-cert`` certificates
- ``keys/cert.der``: ``--cert``, the initial BPF signing certificate
- ``etc/shirudo/config-cert.der``: the first ``--config-cert``;
  additional certificates are ``config-cert-2.der``, ``config-cert-3.der``
  and on. Any of them may sign a config image
- for a dynamically linked ``--bootstrap-binary``, its ELF interpreter
  and the libraries ``ldd`` lists for it, under their own paths
- each ``--extra-binary`` under ``usr/bin/``

It refuses a ``--cert`` or a ``--config-cert`` whose key is not
ML-DSA-87, as ``shirudo-gen-image`` does, before it stages a file. It
also refuses a ``--binary`` that does not match ``--bootstrap-binary``.
When the bootstrap binary is static, the runtime entry must be static
too, as the target package's two binaries are. When it is dynamically
linked, the runtime entry must name the image's copy of its ELF
interpreter under ``/run/shirudo/runtime``, carry a ``DT_RPATH`` of
exactly the image's library directories, no ``DT_RUNPATH`` and
``DF_1_NODEFLIB``, and need no library outside the bootstrap binary's
set. A dynamically linked ``--extra-binary`` is held to the same rules.

It prints the runtime invocation on standard error,
``/run/shirudo/runtime/usr/bin/shirudo init``. With
``--unit-output`` it writes a systemd drop-in, for ``shirudo.service``
and ``shirudo-handover.service`` alike, that clears ``EnvironmentFile=``
and ``ExecStart=`` and runs the runtime binary with ``init``. No drop-in
is written for the other units.

``ldd`` runs the dynamic loader of ``--bootstrap-binary`` on the
operator host: pass only a trusted binary. Requires Python 3,
``readelf`` and ``llvm-strip``, and ``ldd`` when ``--bootstrap-binary``
is dynamically linked.

.. list-table::
   :header-rows: 1
   :widths: 20 30 50

   * - Option
     - Default
     - Description
   * - ``--binary``
     - required
     - The runtime entry: ``/usr/libexec/shirudo/shirudo-runtime`` of the
       target package, or the ``shirudo-runtime`` that ``make runtime``
       links.
   * - ``--bootstrap-binary``
     - required
     - The target binary that the initrd runs: ``shirudo`` of the target
       package.
   * - ``--bootstrap-conf``
     - required
     - The bootstrap ``shirudo.conf``
       (:doc:`/reference/configuration`).
   * - ``--cert``
     - required
     - The initial BPF signing certificate.
   * - ``--config-cert``
     - required
     - The config image verification certificate. Repeatable, at most 16.
       The generator drops the bootstrap's ``config.verification_key``
       entries and writes one entry for each certificate, with its path
       in the image, for one certificate too.
   * - ``--output``
     - required
     - Output prefix.
   * - ``--keys-dir``
     - required
     - Operator keys directory that signs the image.
   * - ``--key-fd``
     - none
     - The signing key on the inherited descriptor ``<n>``, as for
       ``shirudo-gen-image``.
   * - ``--size``
     - 128
     - File system size in MiB, 1 to 1048576. The default holds the
       stripped static target binary and its certificates. A dynamic
       binary with its libraries or an ``--extra-binary`` may need more.
   * - ``--builder``
     - ``$SHIRUDO_BUILD``, else ``shirudo-build``
     - The signing helper.
   * - ``--unit-output``
     - none
     - Write the ``shirudo.service`` drop-in to this new file.
   * - ``--closure-output``
     - none
     - Write the list of the files the image holds, with the SHA-256,
       size and mode of each, as JSON to this new file.
   * - ``--extra-binary``
     - none
     - A further trusted executable for the image. Repeatable.

shirudo-gen-verity
------------------

.. code-block:: none

   shirudo-gen-verity <filesystem.img> -o <prefix> [--kind config|runtime]
                      [--keys-dir <dir>]
                      [--key <signing_key.pem> | --key-fd <n>]
                      [--cert <cert.der>] [--salt <hex>] [--builder <path>]

Formats the dm-verity hash tree of an existing ext4 image with
``veritysetup``, signs the root hash, verifies the result and prints the
root hash. :doc:`image` describes it as ``shirudo image build``, which
passes ``--builder`` itself.

The salt and the hash tree's UUID come from a digest of the file system,
so the same file system gives the same hash tree and the same root hash.
Both are as public as the image: the hash tree's superblock carries
them, and the digest covers only bytes the image itself holds.
``--salt`` overrides the derived salt. Requires ``sha256sum`` besides
``veritysetup``.

.. list-table::
   :header-rows: 1
   :widths: 20 30 50

   * - Option
     - Default
     - Description
   * - ``-o``, ``--output``
     - required
     - Output prefix.
   * - ``--kind``
     - ``config``
     - ``config`` or ``runtime``. Validated, no other effect.
   * - ``--keys-dir``
     - ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``
     - Directory of the signing key and certificate.
   * - ``--key``, ``--cert``
     - from ``--keys-dir``
     - Signing key and certificate.
   * - ``--key-fd``
     - none
     - The signing key on the inherited descriptor ``<n>``, passed on to
       ``image sign-root``. Not with ``--key``.
   * - ``--salt``
     - derived from the file system
     - 64 hexadecimal characters.
   * - ``--builder``
     - ``$SHIRUDO_BUILD``, else ``shirudo-build``
     - The signing helper.

shirudo-gen-initrd
------------------

.. code-block:: none

   shirudo-gen-initrd [--kver <release>] [--output <file>]
                      [--cert <certificate>] [--trusted-dir <dir>]
                      [--binary <file> --binary-path <path>]
                      [--unit <file>] [--bootstrap-conf <file>]
                      [--kmoddir <dir>] [--no-kernel] [--module-dir <dir>]
                      [-- <dracut-arguments>]
   shirudo-gen-initrd --check [<file>] [--kver <release>] [--output <file>]
   shirudo-gen-initrd --print-cmdline

Runs ``dracut --force --add shirudo`` for a kernel release, then checks
the result. It requires ``dracut``, and root unless ``--output`` names
where to write: without it the initrd replaces the one the host boots.
Run as another user, dracut writes every member of the archive as owned
by root. The initrd holds the
binary at its root file system path, the primary certificate as
``/etc/shirudo/keys/cert.der``, the trusted certificates and their vouches
under ``/etc/shirudo/keys/trusted/``, the bootstrap
``/etc/shirudo/shirudo.conf`` and ``shirudo-initrd.service``, enabled.

When ``--module-dir`` or the script's own directory holds
``module-setup.sh``, dracut runs on a private copy of its base directory
whose ``modules.d/90shirudo`` is that module, and the host's
``/usr/lib/dracut`` is left as it is. Otherwise the module comes from
``/usr/lib/dracut/modules.d/90shirudo``. Paths given on the command line reach the module through a
generated ``dracut.conf`` that also leaves out the host's drop-ins.

The check lists the archive with ``lsinitrd`` and fails unless it holds
the shirudo binary, ``etc/shirudo/keys/cert.der``,
``etc/shirudo/shirudo.conf``, ``shirudo-initrd.service`` and its
enablement, ``systemd-pcrphase-initrd.service``,
``etc/initrd-release``, and the libraries ``systemd-pcrextend`` loads to
measure the boot phases: ``libtss2-esys``, ``libtss2-mu``,
``libtss2-rc``, ``libtss2-tcti-device`` and ``libcrypto``. Without
them the phase unit measures nothing and still succeeds. After a
build, the script warns when the running kernel's command line lacks
``bpf.keyring_unsealed=1`` or ``dm_verity.keyring_unsealed=1``.

.. list-table::
   :header-rows: 1
   :widths: 22 33 45

   * - Option
     - Default
     - Description
   * - ``--kver``
     - ``uname -r``
     - Kernel release.
   * - ``--output``
     - ``/boot/initrd.img-<release>`` on Debian without
       ``/boot/loader/entries`` or ``/etc/kernel/cmdline``,
       ``/boot/initramfs-<release>.img`` elsewhere
     - Initrd to write, or to check.
   * - ``--check``
     - the ``--output`` path
     - Only check an initrd.
   * - ``--print-cmdline``
     - off
     - Print the kernel parameters the initrd needs and exit.
   * - ``--cert``
     - ``/var/lib/shirudo/keys/cert.der``
     - Primary certificate to embed.
   * - ``--trusted-dir``
     - ``trusted/`` beside the certificate
     - Further certificates and their vouches.
   * - ``--binary``
     - the installed ``shirudo``
     - Binary to embed. Needs ``--binary-path``.
   * - ``--binary-path``
     - the binary's path
     - Where the binary lives on the root file system.
   * - ``--unit``
     - the installed ``shirudo-initrd.service``
     - Unit to embed.
   * - ``--bootstrap-conf``
     - ``/etc/shirudo/shirudo.conf``
     - Bootstrap settings to embed. The module fails without a readable
       file.
   * - ``--kmoddir``
     - dracut's
     - Take kernel modules from ``<dir>/<release>``.
   * - ``--no-kernel``
     - off
     - Embed no kernel modules.
   * - ``--module-dir``
     - the script's directory
     - The dracut module to build with.
   * - ``--``
     -
     - Pass the remaining arguments to ``dracut``.

Examples
--------

Build a config image from a directory:

.. code-block:: console

   operator$ /usr/libexec/shirudo/gen-image/shirudo-gen-image --source ./config-root --output ./config --keys-dir ~/shirudo-keys --kind config

Build the runtime image and its drop-in:

.. code-block:: console

   operator$ /usr/libexec/shirudo/gen-image/shirudo-gen-runtime --binary <runtime-binary> --bootstrap-binary <target-binary> --bootstrap-conf bootstrap.conf --cert cert.der --config-cert config-cert.der --output ./runtime --keys-dir ~/shirudo-keys --unit-output ./runtime.conf

``<runtime-binary>`` is ``/usr/libexec/shirudo/shirudo-runtime`` of the
target package and ``<target-binary>`` its static ``shirudo``.

Build the initrd for the running kernel and print the kernel parameters it
needs:

.. code-block:: console

   target# shirudo-gen-initrd --bootstrap-conf <bootstrap-conf>
   target# shirudo-gen-initrd --print-cmdline
   bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1

``<bootstrap-conf>`` is the bootstrap ``shirudo.conf`` that names the
runtime image (:doc:`/reference/configuration`).

Related
-------

- :doc:`image`
- :doc:`/operate/deploy/boot-integration`
- :doc:`/internals/boot-flow`
- :doc:`/internals/config-images`
- :doc:`/reference/configuration`
