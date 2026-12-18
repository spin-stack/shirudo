..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: All readers

Operator and target
===================

Every shirudo deployment has two roles. The operator decides which BPF
code a target may run, and the target enforces that decision. One binary serves both, and
what is on a machine decides its role: a machine with the private signing
key acts as an operator, and a machine whose kernel enrolled shirudo's
certificates and attached its enforcement acts as a target. ``shirudo
status`` prints the roles it detects. A development host can hold both.

Why the roles are separate
--------------------------

The main adversary on a target is root without the signing key: a
compromised administrator account, a container escape, an implant. Root can
read any file, so any key stored on a target is root's key. If the target
held the signing key, root could sign its own BPF, and the kernel's
signature check would admit it. We therefore keep the key on a separate
operator host and give targets only public certificates.

The obvious way to connect the two is a management service that pushes
signed code to every target. That service needs a listener on each target,
credentials to reach it, and an inventory of the fleet, and each of those is
something to attack and something to trust. The design has no such
service. The operator publishes to an OCI registry, and each target pulls
and verifies on its own.

Operator
--------

The operator host holds the private signing key, ``signing_key.pem``, and
its certificate, ``cert.der``. ``shirudo genkey`` creates both, with an
ML-DSA-87 key, in the keys directory: ``--keys-dir``, else
``SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``. The operator signs
upatches and unload directives, package indexes and tree publications,
config image roots and vouches for further keys, all with ML-DSA-87.

The operator also verifies. ``shirudo attest verify``, ``shirudo attest
predict`` and ``shirudo attest challenge`` work offline on the operator
host, from files. The operator never opens a TPM and never touches a
kernel keyring. :doc:`/operate/maintain/keys` covers the custody of the key.

shirudo-build helper
~~~~~~~~~~~~~~~~~~~~

The code that signs artifacts is not in the core ``shirudo`` binary.
Every operator command except ``genkey`` and the offline ``attest``
commands executes a separate helper, ``shirudo-build``: ``build``, ``bpm
build``, ``bpm push``, ``bpm import``, ``bpm index list``, ``bpm tree
create``, ``bpm tree append``, ``bpm tree show``, ``bpm config update``,
``image build``, ``image verify`` and ``keys vouch``. The helper links the
signer, runs clang to compile BPF and runs ``veritysetup`` to build and
check images. The core binary finds it through ``SHIRUDO_BUILD``, then
the installed path under ``libexec``, then ``PATH``.

The operator package installs the helper and the target package does not.
On a target the operator commands fail with exit status 127, and neither a
signer nor a compiler driver is code that root could reach there.

Stateless operator
~~~~~~~~~~~~~~~~~~

The operator writes only the key pair and the files the caller names:
artifacts, packages, images, challenges and reports. It keeps no cache, no
inventory of targets and no record of what it published.

Everything a check needs comes from the caller. To verify a target, the
operator names the certificates, the artifacts that should be installed
and, when events happened after boot, the expected register value, which
``shirudo attest predict`` computes from the same inputs. The registry
holds what was published, and each target's TPM holds what was installed.
An operator host can therefore be rebuilt from the key and the artifacts,
and every expectation a verification applies is on its command line rather
than in a local file.

Target
------

A target is a Linux machine with a TPM 2.0 that runs the core binary from
an authenticated image, enforces signatures in its kernel and keeps a
measurement of its BPF state. It never holds the private signing key.
Table 1 lists what it does hold.

.. list-table:: Table 1. State on a target
   :header-rows: 1
   :widths: 40 30 30

   * - What
     - Where
     - Protected by
   * - The ``shirudo`` executable, the initial BPF certificate, the config
       verification certificate and the bootstrap settings
     - Runtime image, mounted at ``/run/shirudo/runtime``
     - dm-verity, with the root hash taken from the initrd in the UKI
   * - Repositories and their certificates, the tree subscription, node
       labels, vouched and revoked certificates, export settings
     - Config image, mounted at ``/run/shirudo/config``
     - dm-verity, with a signed root hash
   * - The trusted certificates
     - The kernel's ``.bpf`` keyring
     - Sealed by ``init``, and ``lsm/key_permission``
   * - Enforcement links, the identity map, the tamper and integrity
       counters, upatch links and maps
     - The private bpffs at ``/run/shirudo/bpffs``
     - BPF LSM hooks on unlink, rename, mount and descriptor access
   * - Archived upatches, the eventlog, package and tree state, cached
       images, the config activation journal
     - ``/var/lib/shirudo``
     - Seal labels
   * - The measurement register
     - An NV index in the TPM
     - The index's write policy and ``lsm/tpm_command``

Runtime and config images
~~~~~~~~~~~~~~~~~~~~~~~~~

Two dm-verity images carry what root must not be able to change. The
kernel checks every block it reads from them against a root hash, so a
changed byte fails the read (:doc:`/concepts/background/dm-verity`).

The runtime image holds the executable and what it must trust before
anything else: the initial BPF certificate, the certificate that verifies
config images, and the bootstrap settings that name the config image and
its measurement PCR. The UKI's initrd carries the runtime image's root
hash, so the measured boot covers it.

The config image holds what an operator changes during operation. Its
root hash is signed. shirudo verifies the signature against the runtime
image's config certificates before it maps the image. The kernel then
checks it again against its trusted keys and the ``.dm-verity`` keyring,
into which ``init`` enrolls those certificates before sealing it. A key
that only the kernel trusts, in its built-in, secondary or platform
keyring, fails shirudo's check. ``shirudo image update`` activates a new
config image without a reboot and measures it into a separate PCR.

Neither image replaces the host's root file system. Both are read-only,
and the config image is mounted ``noexec``. :doc:`/internals/config-images`
describes their layout, activation and measurement.

Runtime authority and task marks
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Root can run any program, so the enforcement programs cannot recognize
shirudo by its path, its name or its user. We tie authority to provenance
instead. A task gains the task mark only through a successful exec of a
file on the authenticated runtime image: ``bprm_check_security`` stages
the decision and ``bprm_committed_creds`` commits it once the exec has
succeeded. A forked child inherits its parent's mark, a successful exec of
any other file clears it, and a failed exec leaves it unchanged. The exec
of a runtime file is refused when the task is being traced, shares its
file system context with another process or runs under seccomp, so
neither a debugger, that other process nor a filter installed beforehand
controls the new process.

Runtime authority is what the mark grants. The BPF LSM programs require
it for the ``bpf()`` commands that create, update or freeze maps, run
programs, attach links and pin objects, and for every map or link
descriptor, whether taken by pin, by ID or by opening a pin in the private
bpffs. They require it to change pins, to write, rename or relabel sealed
state under ``/var/lib/shirudo``, to change the keys in the ``.bpf`` and
``.dm-verity`` keyrings, and to extend shirudo's register in the TPM.
Other tasks cannot trace a marked task or open a perf event on it.

A program load from userspace needs a verified signature in addition,
whatever the caller's mark. Runtime authority lets shirudo create, attach
and pin what a signed loader produced. It never lets any process load code
the operator did not sign.

The mark authorizes a process, not a person. Root can still run the
runtime binary, and that process acts with authority within what its
commands do: ``shirudo upatch map`` run by root reads upatch maps, and
an export without ``--peek`` drains a serializer-backed map. Every executable on
the runtime image gets the same authority, so the image must hold only
what is meant to have it, and no shells, interpreters or debuggers.
:doc:`/internals/seal` explains the marks and labels in detail.

Agentless target
~~~~~~~~~~~~~~~~

A target runs no daemon and listens on no socket. Every operation is a
one-shot command that exits when it finishes. Two systemd service units
run ``shirudo init`` during boot: ``shirudo-initrd.service`` in the
initrd, then ``shirudo.service`` from the verified runtime after the
switch to the root file system. The systemd timers run package and tree
updates, status keepalives, and map exports about once a minute.
:doc:`/reference/systemd-units` lists the units and timers.

What must outlive a command is pinned in the private bpffs, and what must
outlive the boot is archived under ``/var/lib/shirudo`` and restored by
``init``. We accept the cost of this design, which is latency: a target
learns of a new package at its next timer run, and besides a new network
device starting ``upatch reconcile``, nothing on it reacts between runs.
In return there is no long-running process for root to
attack, no socket for the network to reach, and less code in the target's
trusted computing base.

Hosts and services of a deployment
----------------------------------

A production deployment has more parties than the operator host and its
targets. An OCI registry holds what the operator publishes. A tree
service tells each target which upatch tree it follows, an enrollment
service enrolls each target's attestation key, and a backend receives
the targets' telemetry (:doc:`/operate/run/services`,
:doc:`/operate/backend/index`). The target package holds the client of
each connection to them, the commands of Table 2. You provide the
registry, both services and the backend; the source tree holds an
example backend in ``tools/backend/``. The tools you manage your
machines with as root, which this page calls your automation, run
``shirudo image update`` and ``shirudo attest`` on each target and
reboot it into a new UKI, because no timer on the target does these
steps. They also copy the evidence document that ``shirudo attest``
writes to the operator host, where ``shirudo attest verify`` checks it.

Figure 1 shows these parties. Each arrow points away from the party that
opens the connection: the operator host pushes to the registry, and a
target opens every connection that shirudo makes from it. Nothing
connects to shirudo on a target.

.. figure:: /images/concepts-fleet-topology.svg
   :alt: The operator host, with the BPF, config and index signing keys
         and a registry credential, pushes to the OCI registry. Your
         automation reaches each target as root, runs image update there
         and carries evidence to the operator host. Each target opens a
         connection to the registry with its registry credential, to a
         config image server with no credential, to the tree service and
         the enrollment service with its tenant token, and to the
         backend's collector with its tenant token, each checked against
         a CA the target takes from its config image, from
         BPM_OCI_CA_FILE or from the system. The enrollment service
         records bindings in the backend with enroll-put. A target holds
         the BPF signing certificates in .bpf, the config verification
         certificates in .dm-verity, the CAs, the tenant token and
         map-export.env in its config image, the registry credential in
         the host file bpm/environment, and the EK and AK in its TPM.

   Figure 1. The hosts and services of a deployment. Each label gives
   the credential the client sends and the certificate authority (CA)
   it checks the server against.

Table 2 gives the commands behind each connection. Over TLS, each one
takes TLS 1.3 with a hybrid ML-KEM key exchange, except with a host that
``tls.classical_hosts`` lists. ``BPM_OCI_SCHEME=http`` turns TLS off for
a registry, and ``map_export.otel_insecure`` for a collector, though an
export with a tenant token then fails rather than send the token
(:doc:`/reference/environment`, :doc:`/reference/configuration`).

.. list-table:: Table 2. Connections of a deployment
   :header-rows: 1
   :widths: 20 24 30 26

   * - Connection
     - Commands
     - Credential the client sends
     - Authority of the server's certificate
   * - Operator host to registry
     - ``bpm push`` and the ``bpm tree`` commands
     - The registry credential of the operator's environment or auth
       file.
     - The system's authorities and the one ``BPM_OCI_CA_FILE`` names.
   * - Target to registry
     - ``bpm repo update``, ``bpm upgrade``, ``bpm install`` and ``bpm
       tree sync``
     - The registry credential that ``/etc/shirudo/bpm/environment``
       holds or names in an auth file.
     - The same, from the same file.
   * - Target to config image server
     - ``image update`` with an ``https://`` prefix
     - None. ``image update`` has no credential setting.
     - The system's authorities.
   * - Target to tree service
     - ``bpm tree sync``
     - The tenant token and the name of the attestation key.
     - The system's authorities and the one ``ca_file`` of
       ``upatch-tree.conf`` names.
   * - Target to enrollment service
     - ``attest enroll``
     - The tenant token, the name of the attestation key, and the
       endorsement key with its certificate or the EC2 instance ID.
     - The system's authorities and the one ``enroll.ca_file`` names.
   * - Target to collector
     - ``status --otel`` and ``upatch map --all``
     - The tenant token as ``Authorization: Bearer``, and the headers
       and the client certificate that ``map-export.env`` gives.
     - The CA file ``OTEL_EXPORTER_OTLP_CERTIFICATE`` names in
       ``map-export.env``.

The authorities decide which server a target talks to, not what it
runs. A target verifies each package index against the repository
certificate of its config image and each tree publication against the
BPF signer set of its config, and the kernel verifies the loader of each
upatch against the ``.bpf`` keyring, wherever the bytes came from. A
config image verifies against the config verification certificates of
the runtime image. A registry or a server of config images, and anyone
who impersonates one, can withhold and replay signed content but cannot
change it (:ref:`R8 <tm-r8>` in :doc:`/security/threat-model`). The
answers of the tree service and the enrollment service are not signed,
and :ref:`R26 <tm-r26>` and :ref:`R28 <tm-r28>` say what each of them
decides.

The authorities of the tree service and the enrollment service, the
tenant token and ``map-export.env`` come from the signed config image,
so root on a target can read them but not change them.
``OTEL_EXPORTER_OTLP_CERTIFICATE`` names a path on the target, a file of
the config image only when the path lies under ``/run/shirudo/config``.
The registry credential and ``BPM_OCI_CA_FILE`` come from
``/etc/shirudo/bpm/environment``, a host file that root can change
(:ref:`U3 <tm-u3>`). :doc:`/operate/maintain/keys` lists every key and
credential of a deployment and who holds it.

Changes reach targets in two ways. A new version of an installed package
and a tree operation reach the targets that install the package or
follow the tree through their timers, about a minute after you publish
them. A config image reaches a target only when something runs
``shirudo image update`` there, and a runtime image, an initrd or a
kernel only with a reboot into a new UKI. shirudo has no channel for
either and keeps no list of targets, so your automation takes these steps
on each target. :ref:`fleet-rollout` lists them, their order and what
to check afterwards.

Limits
------

The separation protects the key only while the operator host is
trustworthy. An adversary who holds the signing key can sign BPF that
every target accepts, and the design treats that adversary as the
operator.

A registry cannot forge what the operator signed, but it can withhold new
publications or serve older signed ones. A target accepts any upatch whose
signature verifies against its trusted set, including an old one.

Signers are added only at boot. A live config activation can revoke a
key, but a new signer enters the ``.bpf`` keyring only when ``init``
enrolls the trusted set. :doc:`/operate/maintain/keys` describes what can change
when.

Related
-------

- :doc:`/start/how-it-works` for the path of one upatch between the roles
- :doc:`/internals/architecture` for the components and their code
- :doc:`/operate/run/services` for the tree and enrollment services
- :doc:`/operate/deploy/deployment-checklist` to set up a target and
  roll changes out to a fleet
- :doc:`/security/security-model` for the trust boundaries
- :doc:`/reference/cli/index` for the commands of each role
