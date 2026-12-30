..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

systemd units and timers
========================

The units the target package installs, from ``systemd/*.in`` and
``systemd/*.timer``. Every service runs one command to its end and none
is a daemon. All are ``Type=oneshot`` but ``shirudo-enroll.service``,
which is ``Type=exec`` so that its retries do not hold up the boot. Every service sets ``SyslogIdentifier=shirudo``, so what it writes
to standard output and standard error reaches the journal under the same
identifier as the messages it sends to syslog, whatever the name of the
process that runs the binary. A message is in the journal once: under a
unit shirudo sends it to syslog and not to standard error as well.

Units
-----

.. list-table::
   :header-rows: 1
   :widths: 30 38 32

   * - Unit
     - Runs
     - Started by
   * - ``shirudo-initrd.service``
     - ``@bindir@/shirudo init`` in the initrd
     - ``initrd.target``, once per boot
   * - ``shirudo.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
     - ``sysinit.target``, on a boot whose initrd ``init`` did not
       complete
   * - ``shirudo-handover.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
     - ``multi-user.target``, on a boot whose initrd ``init`` completed
   * - ``shirudo-keepalive.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo status --otel``
     - ``shirudo-keepalive.timer``
   * - ``shirudo-xdp-reconcile.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch reconcile``
     - ``shirudo-xdp-reconcile.timer`` and the udev rule below
   * - ``shirudo-map-export.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch map --all``
     - ``shirudo-map-export.timer``
   * - ``shirudo-bpm-repo-update.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm repo update``, then
       ``/run/shirudo/runtime/usr/bin/shirudo bpm upgrade``
     - ``shirudo-bpm-repo-update.timer``
   * - ``shirudo-bpm-tree-sync.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm tree sync``
     - ``shirudo-bpm-tree-sync.timer``
   * - ``shirudo-enroll.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo attest enroll``
     - ``multi-user.target``, once per boot, and itself after a failure

``@bindir@`` in ``shirudo-initrd.service`` is replaced at build time.
It is ``/usr/bin`` in the packages that ``make -C packaging`` builds
and ``$(prefix)/bin`` otherwise, ``/usr/local/bin`` with the default
prefix. Every other service starts the mounted runtime image's binary,
``/run/shirudo/runtime/usr/bin/shirudo``, directly and requires
``ConditionPathIsMountPoint=/run/shirudo/runtime``.

shirudo-initrd.service
----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStartPre``
     - ``-mount -o remount,rw /sysroot`` (a failure is ignored)
   * - ``ExecStart``
     - ``@bindir@/shirudo init``: the binary the dracut module copies
       into the initrd at its path on the root file system
   * - ``Type``
     - ``oneshot``, ``RemainAfterExit=yes``
   * - ``ConditionPathExists``
     - ``/etc/initrd-release`` and ``/etc/shirudo/keys/cert.der`` (the
       unit is skipped, not failed, when either is missing)
   * - ``After``
     - ``initrd-root-fs.target``, ``tpm2.target``,
       ``systemd-pcrphase-initrd.service``,
       ``systemd-tpm2-setup-early.service``
   * - ``Before``
     - ``initrd.target``, ``initrd-switch-root.target``,
       ``shutdown.target``
   * - ``Conflicts``
     - ``shutdown.target``
   * - ``RequiresMountsFor``
     - ``/sysroot/var/lib/shirudo``
   * - ``DefaultDependencies``
     - ``no``
   * - ``KeyringMode``
     - ``inherit``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``initrd.target``

The dracut module ``90shirudo`` installs this unit into the initrd and
enables it there. It never runs in the root file system. No
``OnFailure=`` or failure action is set: when the unit fails, the boot
continues.

shirudo.service
---------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
   * - ``Type``
     - ``oneshot``, ``RemainAfterExit=yes``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``: the unit is skipped when the initrd did
       not mount the runtime image
   * - ``ConditionPathExists``
     - ``!/run/shirudo/initrd-complete``: the unit is skipped when the
       initrd's ``init`` completed, and ``shirudo-handover.service``
       runs instead
   * - ``After``
     - ``local-fs.target``, ``systemd-tpm2-setup-early.service``,
       ``systemd-pcrnvdone.service``
   * - ``Before``
     - ``sysinit.target``, ``shutdown.target``
   * - ``Conflicts``
     - ``shutdown.target``
   * - ``RequiresMountsFor``
     - ``/var/lib/shirudo``
   * - ``DefaultDependencies``
     - ``no``
   * - ``KeyringMode``
     - ``inherit``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``sysinit.target``

This unit finishes what an initrd ``init`` that stopped before its
config selection was pending left undone, the config boot event, the
restore and the binding, before the boot's services start.
:doc:`/internals/boot-flow` says when that happens.

shirudo-handover.service
------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
   * - ``Type``
     - ``oneshot``, ``RemainAfterExit=yes``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/initrd-complete``: the unit runs only when the
       initrd's ``init`` completed
   * - ``RequiresMountsFor``
     - ``/var/lib/shirudo``
   * - ``Wants``
     - ``shirudo-xdp-reconcile.service``, which skips while the eventlog
       record this unit adopts is pending and runs after it
   * - ``DefaultDependencies``
     - yes: after ``sysinit.target`` and ``basic.target``, before
       ``shutdown.target``
   * - ``KeyringMode``
     - ``inherit``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``multi-user.target``

When the initrd's ``init`` completed, the ``init`` this unit runs
enforces nothing new: it checks what the initrd left and adopts its
eventlog record. Its result stops no unit, so it runs with the boot's
services and not before ``sysinit.target``.

Runtime drop-in
~~~~~~~~~~~~~~~

``shirudo-gen-runtime --unit-output <file>`` writes a drop-in for
``shirudo.service`` to ``<file>`` when it builds the runtime image;
install the same file for ``shirudo-handover.service``. It
clears ``EnvironmentFile=`` and ``ExecStart=`` and runs ``init`` from the
runtime image:

.. code-block:: ini

   [Service]
   EnvironmentFile=
   ExecStart=
   ExecStart=/run/shirudo/runtime/usr/bin/shirudo init

The shipped ``shirudo.service`` and ``shirudo-handover.service`` already
start that command, and the drop-in's ``EnvironmentFile=`` reset clears a
file that an earlier drop-in names. No other service needs a drop-in:
each starts the runtime image's binary itself. See
:doc:`/operate/deploy/boot-integration`.

shirudo-enroll.service
----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``Type``
     - ``exec``, with ``RemainAfterExit=yes``
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo attest enroll``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``Wants``
     - ``network-online.target``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``
   * - ``RequiresMountsFor``
     - ``/var/lib/shirudo``
   * - ``Restart``
     - ``on-failure``, after ``RestartSec=10s`` growing over
       ``RestartSteps=3`` to ``RestartMaxDelaySec=1min``
   * - ``RestartPreventExitStatus``
     - ``3``
   * - ``StartLimitIntervalSec``
     - ``0``
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``multi-user.target``

The unit enrolls the target's attestation key with the enrollment
service of ``enroll.url`` (:doc:`/reference/cli/attest-enroll`). It is
the one unit that retries itself, where the others run from a timer:

- With ``enroll.url`` unset, or with ``/var/lib/shirudo/enrolled``
  naming this key and service, the command exits 0 at once and the unit
  stays ``active (exited)`` for the rest of the boot.
- When the command fails because the TPM is not ready or the service
  cannot be reached, systemd starts it again after 10 seconds, then
  after longer delays up to one minute, with no limit on how often.
- When the service refuses, the exchange breaks (``enroll_refused``,
  ``enroll_protocol``), the ``enroll.*`` or ``tenant.*`` settings are
  invalid or the token file holds no token, the command exits 3 and the
  unit stays ``failed``: a retry would get the same answer. Once the
  service or the config changed, ``systemctl restart
  shirudo-enroll.service`` tries again.
- ``Type=exec`` ends the start job as soon as the command runs, so a
  service that cannot be reached delays neither ``multi-user.target``
  nor a unit ordered after this one.

``systemctl status shirudo-enroll.service`` shows the outcome, and the
journal the message of each failed attempt.

shirudo-keepalive.service
-------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo status --otel``
   * - ``EnvironmentFile``
     - ``-/run/shirudo/config/etc/shirudo/map-export.env`` (optional)
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``After``
     - ``shirudo.service``
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The keepalive is sent only when ``map_export.otel_endpoint``,
``OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`` or ``OTEL_EXPORTER_OTLP_ENDPOINT``
names an endpoint, and only with its TPM quote: a run whose TPM does not
answer or does not quote fails and sends no keepalive. See
:doc:`/reference/formats/keepalive`.

A keepalive and a ``bpm tree sync`` do not run at once. Every target
command holds the config operation lock for its whole run, and a sync
holds it until its last operation is applied. A keepalive that starts
during a sync waits up to 30 seconds for the lock; when the sync is
still running then, that run fails without sending a keepalive, and the
next run of the timer tries again. A sync that fetches and applies for
minutes therefore leaves a gap of about that length in the node's
keepalives, which a backend's threshold for a stale node must allow for.

shirudo-xdp-reconcile.service
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch reconcile``
   * - ``After``
     - ``shirudo.service`` and the initrd handover's unit, whose
       adoption of the initrd's eventlog record a reconcile waits for.
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``, and not
       ``/run/shirudo/eventlog.pending``: a start while the initrd's
       record is pending is skipped, and the handover starts a pass once
       it has adopted it
   * - ``StartLimitIntervalSec``
     - ``0``, because a burst of new veths would otherwise disable it
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The rule ``90-shirudo-xdp-reconcile.rules`` in
``/usr/lib/udev/rules.d`` starts it through ``SYSTEMD_WANTS`` when a
network device other than ``lo`` appears. It is not ``RUN+=``, because a
child of ``systemd-udevd`` inherits its seccomp filter and would get no
task mark. A veth peer moving namespace gives the initial namespace no
such event, so the timer is what catches it, within a minute. The timer
runs a pass 60 seconds after the previous one ends rather than more
often because a device that keeps refusing costs a full retry on every
pass. The unit and the rule are not in the initrd. See :doc:`/reference/cli/upatch-reconcile`.

shirudo-map-export.service
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch map --all``
   * - ``EnvironmentFile``
     - ``-/run/shirudo/config/etc/shirudo/map-export.env`` (optional)
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``
   * - ``After``
     - ``shirudo.service``
   * - ``TimeoutStartSec``
     - ``5min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The destinations come from the ``map_export.*`` settings, see
:doc:`/reference/configuration`.

shirudo-bpm-repo-update.service
-------------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``-/run/shirudo/runtime/usr/bin/shirudo bpm repo update`` (a failure is ignored), then
       ``/run/shirudo/runtime/usr/bin/shirudo bpm upgrade``
   * - ``EnvironmentFile``
     - ``-/etc/shirudo/bpm/environment`` (optional)
   * - ``Wants``
     - ``network-online.target``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``RequiresMountsFor``
     - ``/etc/shirudo/bpm``, ``/var/lib/shirudo``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``TimeoutStartSec``
     - ``30min``
   * - ``LimitMEMLOCK``
     - ``infinity``

``bpm repo update`` refreshes the index of every repository in
``registries.d``. ``bpm upgrade`` then installs, for every package
installed from a repository, the highest version in its cached index
when that version is newer than the installed one. A package pulled
directly is left alone. See
:doc:`/operate/run/deliver-packages`.

shirudo-bpm-tree-sync.service
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm tree sync``
   * - ``EnvironmentFile``
     - ``-/etc/shirudo/bpm/environment`` (optional)
   * - ``Wants``
     - ``network-online.target``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``RequiresMountsFor``
     - ``/etc/shirudo/bpm``, ``/var/lib/shirudo``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``TimeoutStartSec``
     - ``30min``
   * - ``LimitMEMLOCK``
     - ``infinity``

``bpm tree sync`` exits 0 without contacting a registry when no
``upatch-tree.conf`` is configured. When the file names a tree service,
each run asks the service first which tree the target follows.

Timers
------

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Timer
     - Schedule
   * - ``shirudo-keepalive.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``,
       ``RandomizedDelaySec=15s``
   * - ``shirudo-xdp-reconcile.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``
   * - ``shirudo-map-export.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``,
       ``RandomizedDelaySec=15s``
   * - ``shirudo-bpm-repo-update.timer``
     - ``OnBootSec=0s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``,
       ``RandomizedDelaySec=15s``
   * - ``shirudo-bpm-tree-sync.timer``
     - ``OnBootSec=60s``, ``OnUnitActiveSec=60s``, ``Persistent=true``,
       ``AccuracySec=1s``, ``RandomizedDelaySec=15s``

Each timer starts the service of the same name and is
``WantedBy=timers.target``. ``OnUnitInactiveSec=`` counts from the end of
the previous run, ``OnUnitActiveSec=`` from its start.
``RandomizedDelaySec=`` adds a delay of 0 to 15 seconds that systemd
draws again for each run, the first after boot included, so targets that
boot together do not reach the registry, the tree service or the OTLP
endpoint together. ``shirudo-xdp-reconcile.timer`` reaches no server and
has no delay.

``shirudo-bpm-tree-sync.timer`` starts the next sync 60 to 75 seconds
after the start of the last one, whether that one failed or not. A sync that fails
because the tree service gives no answer applies no operation and leaves
the target on its tree with what that tree loaded, and the next one asks
again (``t9121``).

Memory lock
-----------

Every ``shirudo`` and ``shirudo-build`` process calls ``mlockall()``
before it dispatches a command and exits with status 1 when that fails
(``hardening: cannot lock process memory``). Every service sets
``LimitMEMLOCK=infinity`` for that reason.

Enablement
----------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Installer
     - What it enables
   * - Target ``.deb`` and ``.rpm``
     - On install, the ``.rpm`` on its first installation only and the
       ``.deb`` on every installation and upgrade: ``systemctl enable``
       of ``shirudo.service``, ``shirudo-enroll.service`` and the five
       timers, for the next boot, and ``udevadm control --reload``.
       Nothing is started, and a masked unit stays masked. On removal:
       ``disable --now`` of the five timers and
       ``shirudo-enroll.service``, and ``disable`` of ``shirudo.service``.
   * - Target tarball (``install.sh``)
     - ``systemctl daemon-reload`` only.
   * - dracut module ``90shirudo``
     - ``shirudo-initrd.service``, inside the initrd it builds.

The operator package installs no units.

Related
-------

- :doc:`/reference/environment` for the variables the
  ``EnvironmentFile=`` files set
- :doc:`/reference/configuration` for the settings the services
  read
- :doc:`/reference/cli/init`, :doc:`/reference/cli/status`,
  :doc:`/reference/cli/upatch-map`, :doc:`/reference/cli/bpm-install`
  and :doc:`/reference/cli/bpm-tree-sync` for the commands the services
  run
- :doc:`/operate/deploy/boot-integration` for installing the units with the
  runtime image
