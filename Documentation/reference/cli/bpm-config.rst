..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo bpm config
==================

Register the OCI repositories a host installs packages from, and build
the next version of a package with new ``.rodata`` inputs.

Runs on: ``config register add`` and ``remove`` on a host without a
config image, refused on targets with one; ``config register list`` on a
target; ``config update`` on the operator host, through the
``shirudo-build`` helper. Requires: the signing key and certificate for
``config update``. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm config register add <source> oci://<registry> --cert <cert.der>
                                   [--index-repository <repository>]
   shirudo bpm config register list [--json]
   shirudo bpm config register (remove | rm) <source>
   shirudo bpm config update --base-package <package> --version <version>
                             [--base-digest sha256:<hex>]
                             [--file <file.bee>]
                             [--rodata-input <name>=<path>]... [--keys-dir <dir>]

``<package>`` is a local ``.bee`` file or an ``oci://`` reference.
``<source>`` is the name of a registered repository.

Description
-----------

config register
~~~~~~~~~~~~~~~

Repositories are registered per host in
``/etc/shirudo/bpm/registries.d/<source>.conf``. On a target with a config
image, the image's ``etc/shirudo/bpm/registries.d/`` is used instead, and
``add`` and ``remove`` are refused with:

.. code-block:: none

   bpm config register add: in image mode the sources come from the signed config image; change them there, then run `shirudo image update`

- ``add`` checks that the endpoint is ``oci://<host>[:<port>]`` without
  a path, checks ``--index-repository`` and that it can read the file
  ``--cert`` names, and refuses any other option. ``--cert`` takes a DER
  certificate, as ``shirudo genkey`` writes it. ``add`` refuses a file
  in any other encoding, a PEM certificate included, with ``keys: <file>
  is not a DER certificate``, and a certificate whose key is not
  ML-DSA-87, under which no index verifies, with ``keys: <certificate>
  is <algorithm>; shirudo accepts only ML-DSA-87``. Either way it exits
  with status 1 and writes neither the certificate nor the source file.
  It copies an accepted certificate to
  ``/etc/shirudo/bpm/keys/<source>.der`` and writes the source file.
- ``list`` prints the registered sources, sorted by name, under the
  heading ``Registered sources (<n>):`` as a table with the columns
  ``NAME``, ``REGISTRY`` and ``INDEX``, or ``none``. A source whose file
  does not read shows ``?`` in the two columns. With ``--json`` it
  prints one object with ``schema`` and ``sources``, a list of objects
  with ``name``, ``registry``, ``index_repository`` and
  ``certificate``, the last three ``null`` for a source whose file does
  not read.
- ``remove`` and ``rm`` delete the source file and its certificate. A
  source that is not registered is refused with ``bpm config register
  remove: <source> is not a registered source`` and exit status 1.

The key file verifies the signed index of the repository
(:doc:`/reference/formats/bpm-formats`).

``config register add`` logs ``bpm config register add: source <source>
registered, <endpoint> <index repository>, certificate <path>`` and
``remove`` ``bpm config register remove: source <source> removed``.

config update
~~~~~~~~~~~~~

``config update`` builds the next version of a package without compiling
it. For each upatch of the base package that declares ``.rodata``
inputs, it checks that the operator's key signed it, runs the Beefile's
``update`` command for each input to produce the new ``.rodata``
(``--rodata-input`` replaces an input file), signs the upatch again and
signs a new unload directive for it. The base package must be signed by
the same key and declare ``.rodata`` inputs, and ``--version`` must be a
SemVer 2.0.0 version greater than its version. Without ``--file``, the
Beefile and the commands it names come from the base package and run on
the operator host: take base packages only from sources you trust. An
``oci://`` base package needs ``--base-digest``, the manifest digest
``bpm push`` printed when you published it, and the command refuses
another manifest. The registry can point a tag at any package your key
signed, an older one included, and the command would take that package's
loaders and Beefile. The command refuses ``--base-digest`` with a local
base package. The output is ``<name>-<version>.bee`` in the current
directory. Options take their value as the next argument or after ``=``.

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
     - Failure, printed as ``bpm <action>: <error>``. Also ``config
       register add`` or ``remove`` on a target with a config image,
       ``config register add`` for a certificate it refuses, and
       ``config register remove`` for a source that is not registered.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.
   * - 127
     - A helper subcommand cannot execute ``shirudo-build``.

Files and environment
---------------------

- ``/etc/shirudo/bpm/registries.d/``, ``/etc/shirudo/bpm/keys/``, or
  the same paths in the config image
- ``config update``: the base package, its Beefile or ``--file``, and
  ``signing_key.pem`` and ``cert.der`` of the keys directory; it writes
  ``<name>-<version>.bee`` in the current directory
- ``SHIRUDO_KEYS_DIR``: the keys directory of ``config update`` without
  ``--keys-dir``, else ``/var/lib/shirudo/keys``
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Related
-------

- :doc:`bpm`
- :doc:`bpm-install`
- :doc:`bpm-build`
- :doc:`/operate/run/deliver-packages`
- :doc:`/reference/formats/bpm-formats`
- :doc:`/reference/formats/beefile`
