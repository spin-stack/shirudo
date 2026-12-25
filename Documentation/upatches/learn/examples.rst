..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

Example packages
================

The tree ships packages under :src:`upatches/`: ``kernel-obs``, a
complete observability package with arena tables, serializers, decoders
and generated ``.rodata``, in ``kernel-cve`` three small CVE
detectors exported from a mitigation campaign and one CVE mitigation,
each a separate package, ``app-sandbox``, which enforces with
policy labels and takes its rules from a config upatch of generated
``.rodata``, ``tls-pqc-kex``, which
changes what a function of a userspace library answers in the tasks
its policy labels select, ``java-pqc-tls``, a Java agent, and
``java-watch``, which keeps a table of state rather than of events in
its arena.

Beyond the packages in this tree, third-party projects publish
registries of upatches, which the `community page
<https://shirudo.dev/community.html>`__ lists. The shirudo-dev community
has not reviewed or vouched for them: review each package before you
sign and publish it with your own key.

kernel-obs
----------

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Item
     - Content
   * - Package
     - ``kernel-obs``, from :src:`upatches/kernel-obs/Beefile`
   * - upatch
     - ``kernel-obs``, built from ``kernel-obs.bpf.c``, which includes
       ``obs_exec.bpf.c``, ``obs_net.bpf.c``, ``obs_dns.bpf.c``,
       ``obs_priv.bpf.c`` and ``obs_file.bpf.c``
   * - Attach kinds
     - ``lsm`` and ``lsm.s`` hooks for processes, files, sockets,
       credentials, mounts, modules and ``bpf()``; ``cgroup_skb/ingress``
       and ``cgroup_skb/egress`` for packets and DNS
   * - Tables
     - ``exec``, ``net``, ``socket``, ``listen``, ``watch``, ``dns``,
       ``priv`` and ``file``: one ``obs_table.h`` instance each, all in the
       arena ``obs_i_arena``, each with a serializer and a log decoder
   * - Counters
     - ``watch_stat`` in ``kernel-obs`` and ``userns_unshare`` in
       ``userns-unshare-counter``: per-CPU maps with metric decoders
   * - Test-run program
     - ``shirudo_test__kernel_obs`` allocates every table in the arena at
       load
   * - Generated ``.rodata``
     - ``obs_watch_v4`` and ``obs_watch_v6``, generated from
       ``watch.list`` by ``gen_watch_rodata.py``
   * - Enforces
     - no rule; every hook observes and refuses no operation

``kernel-obs`` is the reference for the conventions in
:doc:`/upatches/write/maps-arenas-serializers` and
:doc:`/upatches/write/decoders`: the double-buffered
tables, the one-entry maps that name the tables, the arena association,
the page header and the timestamp conversion in the decoders.

Its ``README.md`` is what ``shirudo bpm info`` prints for the package.
It follows here as it ships. Where it tells a target to add a key with
``bpm key add``, note that a production target takes its keys and
repositories from its signed config image and refuses local key changes.
:doc:`/operate/run/deliver-packages` describes that setup.

.. include:: ../../../upatches/kernel-obs/README.md
   :parser: myst_parser.sphinx_

kernel-cve
----------

:src:`upatches/kernel-cve/` holds three detectors, each in
``sources/<slug>/observability/``, a ``vmlinux.h``, ``manifest.json``
with one record per detector, and one Beefile per detector,
``<detector>.bee``. The manifest names the kernel the detectors were
loaded on, ``7.2.0-shirudo-7.2``.

Each Beefile builds a package named after its detector with one upatch
and one ``[upatches.tree]`` entry of the same name. The entry's
``fixes`` names the detector's CVE, and its selector the kernel of the
manifest: release prefix ``7.2``, its build ID, ``x86_64`` and the
Kconfig option of the driver or protocol the detector watches. They are
the shields :src:`tools/put-shields` publishes, as
:doc:`/upatches/publish/publishing` shows.

.. list-table::
   :header-rows: 1
   :widths: 34 26 40

   * - Source
     - Hook
     - ``hits`` counts calls where
   * - ``cve-2025-71093-e1000-tbi-detector.bpf.c``
     - ``kprobe/e1000_tbi_should_accept``
     - the frame length is 0
   * - ``cve-2026-31675-netem-detector.bpf.c``
     - ``kprobe/netem_enqueue``
     - the packet's linear head is empty
   * - ``cve-2026-63984-rpl-detector.bpf.c``
     - ``kprobe/ipv6_rpl_srh_decompress``
     - ``n + 1`` exceeds 127, the bound the fix introduces

Each detector counts every call in a per-CPU ``activity`` counter and the
calls that match its predicate in ``hits``. None of them refuses
anything. They are ``kprobe`` programs and define
``__TARGET_ARCH_x86``, so they need a target with ``CONFIG_KPROBES`` and
``CONFIG_KPROBE_EVENTS`` on x86-64. ``manifest.json`` marks every
predicate as ``source_derived_unvalidated``: derived from the fix, not
checked against an exploit.

:doc:`/upatches/learn/kernel-fix-tutorial` takes the third detector from its fix
to a package, as an ``fentry`` program.

The directory also holds a mitigation, which the manifest does not
list: ``cve-2026-31431-af-alg-block.bee`` builds
``sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.c``
into a package of the same shape, with ``fixes`` naming CVE-2026-31431.
Its one program, at ``lsm/socket_create``, refuses every ``AF_ALG``
socket with ``EPERM``. That keeps the ``algif_aead`` code the CVE is in
out of reach, and with it every other use of the kernel's crypto
algorithms through sockets, so a target that needs those cannot take
it. The program reads only the hook's arguments, keeps no state and
loads on every architecture; its selector is the Kconfig option
``CONFIG_CRYPTO_USER_API_AEAD`` alone. :src:`tools/put-shields`
publishes it with the detectors. Beside the source a reproducer,
``reproducer/cve-2026-31431-repro.py``, splices a file's page cache
through a pipe into an ``AF_ALG`` aead socket and reports whether the
bug corrupted it; ``t3115-af-alg-block`` drives it to check the
mitigation refuses the socket.

app-sandbox
-----------

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Item
     - Content
   * - Packages
     - ``app-sandbox``, from :src:`upatches/app-sandbox/Beefile`, and
       ``app-sandbox-policy``, from
       :src:`upatches/app-sandbox/policy/Beefile`
   * - upatches
     - ``app-sandbox``, built from ``app-sandbox.bpf.c``: twelve ``lsm``
       programs and the outer map ``sandbox_slots`` of eight slots, and
       no other state; ``app-sandbox-policy``, a config
       upatch for slot 0 built from ``app-sandbox-policy.bpf.c``
   * - Policy labels
     - one ``[[upatches.policy]]`` table per sandbox in the Beefile of
       ``app-sandbox``, ``apache`` and ``php-fpm``, each a bit and the
       executables that put a task in the sandbox, those of PHP-FPM by
       the pattern ``/usr/sbin/php-fpm*``
   * - Generated data
     - ``sandbox_policy`` of ``app-sandbox-policy``, which
       ``gen_policy.py`` writes from ``sandbox.toml``; ``sandbox.h``
       declares its layout for both upatches
   * - Tree entries
     - ``app-sandbox`` and ``app-sandbox-policy``, without a selector;
       the second has ``fixes`` naming the PHP2Shell advisories,
       CVE-2026-109618 and CVE-2026-109619, which its two sandboxes
       contain rather than close

A task that executed a file of a sandbox carries its policy bit in
``shirudo_task_policy``, and so do its children. The programs read that
bit and the rules of ``sandbox_policy`` in the slot of the bit, slot k
for bits 8k to 8k + 7, and refuse with
``EACCES`` what the rules of any slot refuse for one of the task's
sandboxes; a sandbox that no slot's rules name is refused nothing:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Hook
     - Refuses, for a task in a sandbox
   * - ``lsm.s/bprm_check_security``
     - executing a file that carries neither the sandbox's bit nor one
       its ``exec`` rule names, in the policy slot of the package's
       signer, which ``shirudo_file_policy()`` reads
   * - ``lsm/socket_connect``, ``lsm/socket_sendmsg``
     - an IPv4 or IPv6 peer outside the networks of its ``network`` rule
   * - ``lsm/socket_create``
     - a raw or packet socket, when it has a ``network`` rule
   * - ``lsm/inode_create``, ``lsm/inode_mkdir``, ``lsm/inode_mknod``,
       ``lsm/inode_symlink``, ``lsm/inode_link``
     - a new name that matches a ``deny.create`` pattern
   * - ``lsm/inode_rename``
     - a rename from or to a name that matches a ``deny.rename`` pattern
   * - ``lsm/file_open``, ``lsm/inode_setattr``
     - opening for writing, or truncating, a name that matches a
       ``deny.write`` pattern

``sandbox.toml`` names the bit of each sandbox under ``[policies]``,
and ``gen_policy.py`` fails the build for rules without a bit there, or
with a bit the Beefile of ``app-sandbox`` does not give that policy.
The rules change without the programs: a new version of
``app-sandbox-policy`` replaces the old one in the slot
(:doc:`/upatches/write/config-upatches`). The ``README.md`` of each
package describes its keys, and that of ``app-sandbox`` what the
sandboxes do not cover. ``t9114-app-sandbox`` takes both packages from
their sources to a node and back, and replaces the rules there
(:ref:`testing-sandbox`), and :src:`tools/put-shields` publishes them
with the shields of ``kernel-cve``.

tls-pqc-kex
-----------

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Item
     - Content
   * - Package
     - ``tls-pqc-kex``, from :src:`upatches/tls-pqc-kex/Beefile`
   * - upatch
     - ``tls-pqc-kex``, built from ``tls-pqc-kex.bpf.c``: two ``uprobe``
       programs
   * - Attach kinds
     - ``uprobe/<path>:0x<offset>`` at the entry of two static functions
       of OpenSSL's ``libssl.so.3``, ``ssl_security_default_callback()``
       and ``ossl_statem_fatal()``
   * - Policy labels
     - one ``[[upatches.policy]]`` table per server, ``apache`` and
       ``nginx``, each a bit and the path of the server's binary
   * - Counters
     - ``kex``, a per-CPU hash map with a metric decoder: the TLS
       handshakes that passed and the ones the upatch blocked, by server
       and key exchange
   * - Task storage
     - ``handshakes``: what OpenSSL was answered for the ClientHello a
       task is working on
   * - Enforces
     - in the tasks that carry the bit of a server, a TLS handshake
       completes only in TLS 1.3 and with a group that has ML-KEM
   * - Tree entry
     - none: the package is for one build of libssl on x86-64

OpenSSL asks its security callback before it uses a protocol version or
a group. The first program runs at the entry of the default callback
and refuses by writing registers (:doc:`/upatches/write/attach-kinds`):
for a version other than TLS 1.3 and for a group without ML-KEM it sets
the result register to 0 and the instruction pointer to the function's
own ``ret``, so OpenSSL gets a refusal from a callback that never ran.
The second program runs where OpenSSL ends a handshake and counts the
ones that ended on such a refusal.

Every program that loads the library runs the probes, so the programs
return for a task whose policy bits in ``shirudo_task_policy`` hold no
server's bit. A task carries the bit once it executed the server's
binary, which the load labels, and so do the tasks it starts. The
counters take the server from the same bits.

Both functions are static, so the sections name file offsets, and the
source keeps them with two more constants of that build of libssl in
one place. The builder signs the build ID of the library into the
upatch, and a target with another build refuses the load with
``binary_mismatch``. The package's ``README.md`` says how to read the
constants of another build, what the counters count, what the upatch
costs and what it does not cover: it removes key exchanges and adds
none, leaves certificates as they are, needs a restart of the servers
after its first load, and no longer applies to a server restarted onto
a binary or a libssl that a package upgrade replaced.
``t9115-tls-pqc-kex`` builds the package against a node's ``libssl``
with a Beefile that adds a tree entry, and takes it through a tree to
the node and back (:ref:`testing-tls`).
:doc:`/start/guides/post-quantum-tls` takes it through the same steps by
hand on the test VM, with nginx.

java-pqc-tls
------------

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Item
     - Content
   * - Package
     - ``java-pqc-tls``, from :src:`upatches/java-pqc-tls/Beefile`
   * - upatch
     - ``java-pqc-tls``, a Java upatch (``type = "java"``) built from
       ``java-pqc-tls.jar`` by :src:`upatches/java-pqc-tls/build.sh`
   * - Reaches
     - the JVMs that start with its ``-javaagent`` option, see
       :doc:`/upatches/write/java-agents`
   * - Enforces
     - the JVM's TLS takes hybrid ML-KEM groups on TLS 1.3 alone, and
       refuses a peer without them; in ``prefer`` mode, the hybrid
       ``X25519MLKEM768`` first and classical groups after it
   * - Tree entry
     - none: the build fetches its libraries from Maven Central

JDK 21.0.13.1 offers classical groups alone in TLS, and JDK 25.0.5.1
also offers ``X25519MLKEM768``. On a JDK without it, the agent registers
BouncyCastle's JSSE provider in the first place, which then builds the
default ``SSLContext`` as well, and rewrites the two
``SSLContext.getInstance`` overloads that take a provider so that code
pinning ``SunJSSE`` gets it too. BouncyCastle loads at the JVM's first
TLS use, so a JVM that never uses TLS does not pay for it. BouncyCastle
and ASM load through a separate class loader, so they cannot clash
with the application's copies.

The agent decides the key exchange. It leaves certificates and the
algorithms an application uses outside TLS as they are, and it does not
reach a library with its own TLS, such as Netty on tcnative. A
connection that is open at the load keeps its keys, so the JVM restarts
to take the policy fully. The package's ``README.md`` gives the modes,
the limits and the build, and ``test/run-tests.sh`` runs the agent
against OpenSSL on one or several JDKs and reads the negotiated group
from OpenSSL's side.
``t9113-shield-rollout`` takes it through a tree to a node and back,
against the peers ``t9115`` checks ``tls-pqc-kex`` with
(:ref:`testing-shield`), and :doc:`/start/guides/post-quantum-java`
takes it through the same steps by hand on the test VM.

java-watch
----------

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Item
     - Content
   * - Package
     - ``java-watch``, from :src:`upatches/java-watch/Beefile`
   * - upatch
     - ``java-watch``, built from ``java-watch.bpf.c``
   * - Attach kinds
     - ``lsm/mmap_file`` for a JVM mapping ``libjvm.so``,
       ``lsm.s/file_open`` for its opens of sealed agent jars,
       ``lsm/bprm_committed_creds`` and ``tp_btf/sched_process_exit``
       for its end
   * - Table
     - ``jvms``: 512 slots in the arena ``obs_i_arena``, one per running
       JVM, with a serializer and a log decoder
   * - Test-run program
     - ``shirudo_test__java_watch`` allocates the table at load and
       lists the JVMs already running, with their agents unknown
   * - Enforces
     - no rule; every hook observes and refuses no operation

``kernel-obs`` tables hold one export interval of events, and an export
drains them. ``java-watch`` holds the JVMs that run now: a slot is taken
when a JVM maps ``libjvm.so`` and freed when its process exits or
executes another program, so every read returns the whole list and frees
no slot. A slot's sequence word carries its state and a generation, and
the serializer reads it as a seqlock reader. ``t3121-java-watch`` loads
it with real JVMs (:doc:`/contribute/testing/test-coverage`).
:doc:`java-upatches` says how its list and a Java upatch's agents fit
together.

.. include:: ../../../upatches/java-watch/README.md
   :parser: myst_parser.sphinx_

Related
-------

- :doc:`/upatches/learn/kernel-fix-tutorial` to write a detector
- :doc:`/reference/formats/beefile` for the keys both Beefiles use
