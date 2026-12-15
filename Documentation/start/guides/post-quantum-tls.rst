..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Hold nginx to post-quantum TLS
==============================

In this tutorial you make nginx refuse every TLS handshake whose key
exchange has no ML-KEM, without changing its configuration. A session
whose key exchange rests on an elliptic curve alone can be recorded
today and decrypted once a quantum computer breaks that curve; a group
with ML-KEM closes that for the session keys. The ``tls-pqc-kex``
upatch of :src:`upatches/tls-pqc-kex/` probes two functions inside the
target's ``libssl.so.3``. The ``ssl_security_default_callback()`` probe, which
OpenSSL calls before it uses a protocol version or a group, is where
the upatch refuses TLS 1.2 and any TLS 1.3 group without ML-KEM. The
``ossl_statem_fatal()`` probe, where OpenSSL ends a failed handshake, is
where the upatch counts what was blocked. It counts each handshake it
passes or blocks.

A uprobe is written for one build of a library: the upatch names its
functions by file offset. So you build the package against a copy of
the target's own ``libssl.so.3``, publish it, deliver it through the
upatch tree to the targets of that architecture, and take it back.

Before you begin
----------------

- A shell that may lock memory, which ``shirudo`` does as it starts:

  .. code-block:: console

     operator$ sudo prlimit --pid $$ --memlock=unlimited:unlimited

  ``ulimit -l`` then prints ``unlimited``. Under a lower limit
  ``shirudo`` stops with ``hardening: cannot lock process memory``, and
  ``make vm`` with ``cannot fingerprint the bundle's own certificate``
  or ``cannot read the version_id of the bundle's shirudo``. The limit
  belongs to the shell: set it in each terminal you run the commands of
  this guide in.
- The local stack and the test VM, started from the root of your
  checkout, the settings of the stack in your operator shell and the
  target enrolled in the backend:

  .. code-block:: console

     operator$ make stack-up && make vm VM_NAME=quickstart
     operator$ . build/test-vm/stack/env
     operator$ make vm-enroll VM_NAME=quickstart

  The :doc:`set up the backend <backend>` guide explains the lines
  above, including the local Docker registry at ``127.0.0.1:15444``. To
  load the stack settings in any new operator shell, run
  ``. build/test-vm/stack/env`` again.
- An x86-64 operator host. The upatch writes registers of x86-64, and
  the test VM has the architecture of its host.
- A root shell on the target, in which ``shirudo`` runs the runtime
  binary:

  .. code-block:: console

     operator$ make vm-ssh VM_NAME=quickstart

- Network access from the target, to install nginx from Ubuntu's
  archive.

Install the web server
----------------------

1. Install nginx and a self-signed certificate on the target, without
   upgrading the packages the VM has:

   .. code-block:: console

      target# apt-get update
      target# apt-get install -y --no-upgrade nginx ssl-cert
      target# dpkg-query -W libssl3t64 nginx
      libssl3t64:amd64	3.5.5-1ubuntu3.8
      nginx	1.28.3-2ubuntu1.14

   ``--no-upgrade`` keeps ``libssl3t64`` at the version the VM image
   has, the build the upatch is written for. ``ssl-cert`` makes the
   certificate the ``snakeoil`` snippet of nginx names.

2. Serve TLS on port 443 and reload nginx:

   .. code-block:: console

      target# cat >/etc/nginx/sites-enabled/tls <<'EOF'
      server {
      	listen 443 ssl;
      	include snippets/snakeoil.conf;
      	root /var/www/html;
      }
      EOF
      target# systemctl reload nginx

   The site names no protocol and no group, so nginx takes the defaults
   of OpenSSL 3.5: TLS 1.2 and 1.3, and a list of groups that starts
   with ``X25519MLKEM768``.

3. Open a handshake as a current client does, one on X25519 alone and
   one in TLS 1.2:

   .. code-block:: console

      target# curl -vsk -o /dev/null https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
      target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
      target# curl -vsk -o /dev/null --tls-max 1.2 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 / x25519 / RSASSA-PSS

   The default handshake of ``curl`` takes ML-KEM, and nginx completes
   the two without it.

Build the package for the target's libssl
-----------------------------------------

1. Check the build ID of the target's library and copy the library to
   the operator host:

   .. code-block:: console

      target# readelf -n /usr/lib/x86_64-linux-gnu/libssl.so.3 | grep 'Build ID'
          Build ID: 4c487b8b84eb5ad27969aa0c9a49bf58b9730e84
      target# cp /usr/lib/x86_64-linux-gnu/libssl.so.3 /mnt/shirudo-out/

   The offsets defined at the beginning of
   :src:`upatches/tls-pqc-kex/tls-pqc-kex.bpf.c` match the
   ``libssl3t64`` 3.5.5-1ubuntu3.8 build. A target running a different
   build needs those offsets re-read from its binary before we sign
   anything, as :src:`upatches/tls-pqc-kex/README.md` describes. The
   builder signs the build ID into the package, but cannot verify the
   offsets are right. The guest sees
   ``build/test-vm/vms/quickstart/result/`` of your checkout as
   ``/mnt/shirudo-out``.

   .. note::

      Without the library copy step, the load on the target machine
      fails with ``binary_mismatch`` in phase ``target_verify``.

2. Copy the package, link the checkout's vendored headers into the copy
   and give it a tree entry for x86-64:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ cp -R upatches/tls-pqc-kex build/tutorial/
      operator$ ln -s "$PWD/vendor" build/tutorial/tls-pqc-kex/vendor
      operator$ cat >>build/tutorial/tls-pqc-kex/Beefile <<'EOF'

      [upatches.tree]
      id = "tls-pqc-kex"

      [upatches.tree.selector]
      architecture = ["x86_64"]
      EOF

   The helper compiles in the package directory and looks for the libbpf
   headers under :src:`vendor/` there. Without the link the build stops
   with ``'bpf/bpf_endian.h' file not found``. An installed operator
   package uses its own copies under ``/usr/share/shirudo`` and needs no
   link.

   :src:`upatches/tls-pqc-kex/Beefile` ships without a tree entry, so
   that no tool publishes it to a tree built against whatever
   ``libssl.so.3`` its own host has. Its ``[[upatches.policy]]`` tables
   name ``/usr/sbin/nginx`` with bit ``0x4`` and ``/usr/sbin/apache2``
   with bit ``0x1``. The selector sends the package to x86-64 targets
   only; the build ID, which the selector cannot express, is checked by
   each target at the load.

3. Build the package against the copy, from the root of your checkout,
   where the helper finds ``vmlinux.h`` and shirudo's own BPF headers:

   .. code-block:: console

      operator$ shirudo bpm build build/tutorial/tls-pqc-kex --version 1.0.0 --keys-dir "$KEYS" --uprobe-file /usr/lib/x86_64-linux-gnu/libssl.so.3=build/test-vm/vms/quickstart/result/libssl.so.3
      uprobe target /usr/lib/x86_64-linux-gnu/libssl.so.3: reading /home/user/shirudo/build/test-vm/vms/quickstart/result/libssl.so.3
      uprobe target /usr/lib/x86_64-linux-gnu/libssl.so.3: reading /home/user/shirudo/build/test-vm/vms/quickstart/result/libssl.so.3
      wrote /tmp/shirudo-bpm-build.zwzotr/0.upatch (insns=2352 sig=4853 data=22408 sections=4 maps=5 progs=2 decoders=1 name=tls-pqc-kex)
      wrote /tmp/shirudo-bpm-build.zwzotr/0.unload.upatch (insns=1320 sig=4853 data=2840 sections=2 maps=1 progs=1 decoders=0 name=tls-pqc-kex UNLOAD)
      /home/user/shirudo/tls-pqc-kex-1.0.0.bee

   ``--uprobe-file`` has the builder read the copy wherever a section
   names ``/usr/lib/x86_64-linux-gnu/libssl.so.3``, once for each of the
   two probes. The builder signs the copy's build ID into the upatch and
   checks the offsets against the file; the upatch still records the
   path on the target. Without the option the builder reads the
   operator host's own ``libssl.so.3``, and a target refuses the load
   with ``binary_mismatch`` unless it has that same build.
   :doc:`/reference/cli/build` describes the option and ``--sysroot``,
   which reads every probed binary inside a copy of the target's root.

Publish and deliver the policy
------------------------------

1. Push the package to a namespace of the registry, and keep the digest
   it prints:

   .. code-block:: console

      operator$ shirudo bpm push tls-pqc-kex-1.0.0.bee oci://127.0.0.1:15444/pqc/tls-pqc-kex --keys-dir "$KEYS" --new-index
      oci://127.0.0.1:15444/pqc/tls-pqc-kex:1.0.0 sha256:a6d831164145ed5397dc8a5f53ef5301699770169d788d710fae06b6f0621ad4
      operator$ PQC_DIGEST=sha256:a6d831164145ed5397dc8a5f53ef5301699770169d788d710fae06b6f0621ad4

   Your digest differs.

2. Append the package to the tree:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/tls-pqc-kex:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:2843aebe22da23616a677589ab1b344b8f434ac93d6b592497f862aa714533fb

3. Wait for the target's next sync, at most 10 seconds on the test VM,
   and list its upatches:

   .. code-block:: console

      target# shirudo upatch list
      Archived upatches (/var/lib/shirudo/upatches):
        NAME                      LOADED  TYPE    KIND  PAYLOAD
        tls-pqc-kex               yes     load    bpf   cc661dfabd397f85..

   The target loaded the upatch because its ``libssl.so.3`` has the
   build ID the package signs.

4. Read the label the load put on the server's binary:

   .. code-block:: console

      target# python3 -c 'import os; print(os.getxattr("/usr/sbin/nginx", "security.bpf.shirudo.policy").hex())'
      0400000000000000

   A task that executes a labeled file carries its bits, ``0x4`` for
   ``nginx``, and so do the tasks it starts. The programs act only in
   tasks with a server's bit, so every other program that loads the same
   ``libssl.so.3``, ``curl`` included, keeps its behavior.
   :doc:`/internals/seal` describes the labels.

Restart the server under the policy
-----------------------------------

1. Try X25519 against the nginx that was already running:

   .. code-block:: console

      target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS

   nginx executed its binary before the label was there, so it carries
   no bit and the handshake completes. A reload does not change that,
   as nginx starts its new workers without executing the binary again.

2. Restart nginx and open the three handshakes again:

   .. code-block:: console

      target# systemctl restart nginx
      target# curl -vsk -o /dev/null https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
      target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1/
      curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
      target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1/
      curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version

   The handshake with ML-KEM completes. nginx answers the client that
   offers X25519 alone with the alert ``handshake_failure`` and the one
   that offers TLS 1.2 at most with ``protocol_version``, as a server
   configured with ``ssl_protocols TLSv1.3`` and ``ssl_ecdh_curve
   X25519MLKEM768`` does. Its configuration did not change.

3. Read the counters of the upatch:

   .. code-block:: console

      target# shirudo upatch map tls-pqc-kex kex --json | jq -r '.[0].sum.dataPoints[] | [.attributes[].value.stringValue, .asInt] | join(" | ")'
      nginx | x25519 | blocked | 1
      nginx | X25519MLKEM768 | passed | 1
      nginx | TLS 1.2 or older | blocked | 1

   Each line is a server, a key exchange, a verdict and a count: the
   three handshakes since the restart. The handshake before it ran in a
   task without the bit and is not counted. The map export sends the
   same metric, ``tls_pqc_kex.handshakes``, to an OpenTelemetry
   collector (:doc:`/reference/cli/upatch-map`).

4. Load the tree into the backend and read the target's checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree generation 1 (operations: 1, fixes: 0)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 1 s ago
      3 reported: FAIL, verdict ok, cond 0x5555, flags 0, tamper +16, build 63e9e230
      4 chain: pass, root b9350ae3
      5 head: pass, seq 1 of 1, generation 1
      6 set: pass, 1 loaded
      7 peers: no peers, 1 in group

   Checks 4 to 6 say that the target is at the head of the tree and runs
   the one upatch it leaves loaded. Check 3 fails here because the
   target's tamper counters rose after its first record;
   :doc:`/operate/backend/status` says how each check reads a record.

Release the server
------------------

1. Append a delete for the package:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/tls-pqc-kex:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:1defd2225000e45aa13c0ca163776f2bd745fb382acea6a751f97af2cc268cb5

2. After the next sync, open the handshakes without ML-KEM again:

   .. code-block:: console

      target# shirudo upatch list
      Archived upatches (/var/lib/shirudo/upatches):
        none
      target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
      target# curl -vsk -o /dev/null --tls-max 1.2 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
      * SSL connection using TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 / x25519 / RSASSA-PSS

   The policy went with the upatch, and the running nginx completes both
   without a restart. The label stays on ``/usr/sbin/nginx``, so the
   next load applies to the running server at once.

3. Remove nginx from the target:

   .. code-block:: console

      target# apt-get purge -y nginx nginx-common

Tear down
---------

The guides share the stack, the VM and the tree: skip this section to
go on to another one.

1. Remove the VM, the stack and the files of this guide:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down
      operator$ rm -r build/tutorial/tls-pqc-kex tls-pqc-kex-1.0.0.bee

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the copy of its ``libssl.so.3``, the registry with the tree in it,
   the backend's tables and the CA are gone. The first lines of this
   guide start again from nothing.

Next steps
----------

- :src:`upatches/tls-pqc-kex/README.md` describes how the upatch
  refuses a key exchange, what the servers need, its counters, its
  limits and its cost, and how to read the offsets of another build of
  ``libssl``.
- :doc:`/upatches/write/attach-kinds` describes uprobes and how a
  upatch records the binary it probes.
- :doc:`/upatches/publish/publishing` describes the tree, its selectors
  and its segments.
- :doc:`live-patching`, :doc:`system-hardening` and
  :doc:`runtime-observability` use the same tree for shields, a sandbox
  and observability.
