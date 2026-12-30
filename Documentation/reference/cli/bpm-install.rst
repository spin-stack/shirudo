..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo bpm install
===================

Refresh the signed indexes of the registered sources, and install,
upgrade, remove and list the packages of a target.

Runs on: target, as root with the runtime binary. ``repo update``,
``install``, ``upgrade`` and ``uninstall`` take the BPM lock. Requires:
active enforcement for ``install``, ``upgrade`` and ``uninstall``.
Changes measured state: ``install``, ``upgrade`` and ``uninstall`` yes,
``repo update`` and ``list`` no.

Usage
-----

.. code-block:: none

   shirudo bpm repo update [<source>]
   shirudo bpm install <source>/<name>[@<version>]
   shirudo bpm install oci://<registry>/<repository>:<tag>
   shirudo bpm upgrade
   shirudo bpm list [--json]
   shirudo bpm uninstall <name>

``<source>`` is the name of a registered repository.

Description
-----------

repo update
~~~~~~~~~~~

``repo update`` fetches each source's configured signed index, or the
index for ``<source>`` alone, verifies it with the source's key file and
caches it in ``/var/lib/shirudo/bpm/repos/<source>/index.json``. A source
that fails does not stop the others, and the exit status is then 1.

install, upgrade, uninstall and list
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``install``, ``upgrade`` and ``uninstall`` run only where enforcement is
active. On a host that ran no ``shirudo init``, or whose ``init``
failed, each prints ``bpm <action>: enforcement is not active; run
`shirudo init` first`` and exits with status 1 without installing,
upgrading or removing a package.

``install <source>/<name>[@<version>]`` takes the package from the index
cached by ``repo update``: the given version, else the greatest.
``install oci://<registry>/<repository>:<tag>`` takes the package
directly, with the tag as its version and the source ``direct``. The
manifest is then fetched by tag and not checked against a digest. When a
package of that name is installed, whatever its version, ``install``
leaves it as it is and says so.

Each change ends with one line to standard error and the journal:
``bpm install: <name> <version> installed from <source>``, ``bpm
upgrade: <name> upgraded from <old> to <new>`` for each package
upgraded, and ``bpm uninstall: <name> <version> removed``.

For each package ``install`` and ``upgrade``:

#. Check the manifest digest and the package's digest and size against
   the index.
#. Extract the package to
   ``/var/lib/shirudo/bpm/packages/<name>/<version>``.
#. Require the package's ``cert.der`` to hold the same public key as
   ``/var/lib/shirudo/keys/cert.der``.
#. Load each ``upatches/*.upatch`` in name order, config upatches after
   the others, as ``upatch load`` does without its pre-flight, each load
   measured.
#. Record the package in ``/var/lib/shirudo/bpm/state.json``.

Both open the package's directory and ``/var/lib/shirudo/bpm/staging``
once, below the state directory whose device and inode init recorded,
and reach the downloaded archive, the extracted version, its
``cert.der`` and its members from those directories. The package digest
is computed from the descriptor the download was written through, and
the extraction reads that same descriptor. A mount below the state root
stops the install with ``Invalid cross-device link``, a bind on the same
file system and one file bound over another included. A symbolic link or
an entry without the seal label stops it too.

``install``, ``upgrade`` and ``uninstall`` finish a pending package
change under the BPM lock before starting another. A stop during
download or extraction discards the incomplete version on retry, and so
does a refused install, along with the package's directory when no other
version is in it. Before changing the loaded set, BPM records which
version it is about to unload or load. The next command resumes that
phase with the files already on disk. If applying an install or upgrade
fails, BPM records the rollback first and finishes it on retry if
interrupted. A pending package change also pauses ``bpm tree sync``
until a package command completes recovery. Tree previews can still run.

``upgrade`` takes no argument. For every package not installed ``direct``
it installs the greatest version in the cached index when that version is
greater than the installed one: it unloads the old version with its
directives, loads the new one and restores the old one when that fails.
It writes each completed upgrade to ``state.json`` before starting the
next package. Interrupting a later download preserves the recorded
versions of those already upgraded.
``upgrade`` fetches no index itself. ``shirudo-bpm-repo-update.timer`` runs
``repo update`` and then ``upgrade`` at boot and 60 to 75 seconds after
each run, so a new version in a registered index reaches every target that
runs the timer.

``uninstall <name>`` applies the package's shipped unload directives in
reverse name order, those of config upatches first. BPM opens the
directives from the installed version and reads each from the descriptor
it checked. A load member without its directive stops uninstall. Cleanup
removes load members before their directives, so an interrupted
uninstall can finish on a retry. Successful uninstall removes the whole
package directory, including archives and older versions left by
upgrades. Uninstall refuses to cross mounts below the state root, as
install and upgrade do. A directive of a package never unloads a upatch
a tree loaded, which only that tree's delete does (``tree_bound``, see
:doc:`bpm-tree-sync`), and stops uninstall and upgrade there.

``list`` prints the installed packages under the heading ``Installed
packages (<n>):`` as a table with the columns ``NAME``, ``VERSION`` and
``SOURCE``, or ``none``. When a package change is pending, it prints
``Pending package`` after the table. With ``--json`` it prints one
object with ``schema``, ``packages``, a list of ``name``, ``version``
and ``source``, and ``pending``, which is ``null`` unless an operation
is pending and then holds ``name``, ``version`` and ``operation``. The
operation reads ``install`` for an install or an upgrade and
``uninstall`` for a removal.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success, an already installed package included.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.

Files and environment
---------------------

- ``/etc/shirudo/bpm/registries.d/``, ``/etc/shirudo/bpm/keys/``, or
  the same paths in the config image
- ``/var/lib/shirudo/bpm/``: ``repos/``, ``packages/``, ``staging/`` and
  ``state.json``, and ``/var/lib/shirudo/locks/bpm.lock``
- ``/var/lib/shirudo/keys/cert.der``
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. The timer services read them from
  ``/etc/shirudo/bpm/environment``. See :doc:`/reference/environment`.

Examples
--------

On a target, refresh the indexes and install a pinned version:

.. code-block:: console

   target# shirudo bpm repo update
   target# shirudo bpm install example/example-shield@1.0.0

List the packages of a target without any:

.. code-block:: console

   target# shirudo bpm list
   Installed packages (0):
     none

Related
-------

- :doc:`bpm`
- :doc:`bpm-config`
- :doc:`bpm-key`
- :doc:`upatch-load`
- :doc:`/operate/run/deliver-packages`
- :doc:`/reference/formats/bpm-formats`
- :doc:`/reference/systemd-units`
