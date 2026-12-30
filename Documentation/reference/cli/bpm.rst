..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm
===========

Install, upgrade and remove signed packages of upatches on a target, and
build and publish them to an OCI registry from the operator host.

Runs on: per subcommand, see the table. Target subcommands run as root
with the runtime binary. Requires: per subcommand. Changes measured state:
``install``, ``upgrade``, ``uninstall`` and ``tree sync`` yes, the others
no.

Usage
-----

.. code-block:: none

   shirudo bpm <subcommand> [<args>...]
   shirudo bpm --list-cmds

.. list-table::
   :header-rows: 1
   :widths: 26 34 14 26

   * - Subcommand
     - Runs on
     - Lock
     - Measured
   * - :doc:`config register add <bpm-config>`, :doc:`remove <bpm-config>`
     - host without a config image, refused on targets with one
     - no
     - no
   * - :doc:`config register list <bpm-config>`
     - target
     - no
     - no
   * - :doc:`config update <bpm-config>`
     - operator host, helper
     - no
     - no
   * - :doc:`repo update <bpm-install>`
     - target
     - yes
     - no
   * - :doc:`tree sync <bpm-tree-sync>`
     - target
     - yes
     - yes
   * - :doc:`tree create <bpm-tree-create>`, :doc:`tree append
       <bpm-tree-append>`, :doc:`tree merge <bpm-tree-merge>`,
       :doc:`tree show <bpm-tree-show>`
     - operator host, helper
     - no
     - no
   * - :doc:`key add <bpm-key>`
     - host without a config image, refused on targets with one
     - no
     - no
   * - :doc:`key fingerprint <bpm-key>`, :doc:`key list <bpm-key>`
     - any host
     - no
     - no
   * - :doc:`pull <bpm-pull>`, :doc:`info <bpm-pull>`
     - any host
     - no
     - no
   * - :doc:`push <bpm-build>`, :doc:`build <bpm-build>`,
       :doc:`import <bpm-import>`, :doc:`index list <bpm-import>`
     - operator host, helper
     - no
     - no
   * - :doc:`install <bpm-install>`, :doc:`upgrade <bpm-install>`,
       :doc:`uninstall <bpm-install>`
     - target
     - yes
     - yes
   * - :doc:`list <bpm-install>`
     - target
     - no
     - no

On an enforcing target the lock is an exclusive flock on the state
directory whose device and inode init recorded at boot. Before
enforcement BPM uses ``/var/lib/shirudo/locks/bpm.lock``. A locked
subcommand waits for it.

The helper subcommands execute ``shirudo-build`` (see
:doc:`shirudo`). The help and ``--list-cmds`` of ``bpm``, ``bpm config``
and ``bpm tree`` show them only where the helper resolves. Every host
takes their names, and without the helper they fail with 127.

Subcommand names may be abbreviated at every level, from ``bpm`` to
``bpm config register`` (see :doc:`shirudo`), but for the word after
``index``.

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
       one too many.

Files and environment
---------------------

- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. The timer services read them from
  ``/etc/shirudo/bpm/environment``. See :doc:`/reference/environment`.

Related
-------

- :doc:`bpm-config`
- :doc:`bpm-install`
- :doc:`bpm-build`
- :doc:`bpm-import`
- :doc:`bpm-pull`
- :doc:`bpm-key`
- :doc:`bpm-tree-sync`
- :doc:`bpm-tree-create`
- :doc:`bpm-tree-append`
- :doc:`bpm-tree-merge`
- :doc:`bpm-tree-show`
- :doc:`/operate/run/deliver-packages`
- :doc:`/upatches/publish/publishing`
- :doc:`/reference/formats/beefile`
- :doc:`/reference/formats/bpm-formats`
- :doc:`/reference/systemd-units`
