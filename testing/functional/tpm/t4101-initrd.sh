#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4101 -- the production configuration: init ran from the initrd,
# the root file system's run adopted its record, and the register was
# bound while PCR 11 still held the enter-initrd phase.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

STATUS=$(mktemp)
trap 'rm -f "$STATUS"' EXIT
"$SHIRUDO_BIN" status --json >"$STATUS" 2>/dev/null || test_skip_all "status failed"
# A field, or one of an object as <object>.<field>.
status_field() {
	python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for k in sys.argv[2].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print(d if d is not None else "")
' "$STATUS" "$1"
}
[ "$(status_field tpm.bound_in)" = initrd ] ||
	test_skip_all "init did not run from the initrd (bound_in=$(status_field tpm.bound_in))"

# systemd measures the initrd phases into PCR 11 only for a measured
# UKI boot; a kernel booted directly, as in the test VM, leaves PCR 11
# at its boot value and the binding has only the PCR 9 anchor.
PHASE_BEFORE=$(status_field tpm.phase_before)
PHASE_MEASURED=1
[ "$PHASE_BEFORE" != "$(printf '%064d' 0)" ] || PHASE_MEASURED=0

test_expect_success 'status reports an attached LSM and a BPF keyring' '
	[ -z "$(status_field mode)" ] &&
	[ "$(status_field lsm_attached)" = True ] &&
	[ "$(status_field bpf_keyring.serial_matches)" = True ]
'

test_expect_success 'the initrd unit ran and completed init' '
	journalctl -b -u shirudo-initrd.service --no-pager 2>/dev/null |
		grep -q "init: complete"
'

test_expect_success 'the journal holds a message of the initrd run once' '
	n=$(journalctl -b -u shirudo-initrd.service --no-pager 2>/dev/null |
		grep -c "init: complete") &&
	[ "$n" = 1 ]
'

test_expect_success 'the root adopted the initrd record into the eventlog' '
	test ! -e /run/shirudo/eventlog.pending &&
	grep -q "\"bound_in\":\"initrd\"" /var/lib/shirudo/eventlog
'

test_expect_success 'PCR 11 moved on after the binding, when a phase was measured' '
	now=$(tr "A-F" "a-f" </sys/class/tpm/tpm0/pcr-sha256/11) &&
	[ -n "$PHASE_BEFORE" ] && [ -n "$now" ] &&
	if [ "$PHASE_MEASURED" = 1 ]; then
		[ "$PHASE_BEFORE" != "$now" ]
	else
		echo "# no initrd phase in PCR 11: not a measured boot" &&
		[ "$PHASE_BEFORE" = "$now" ]
	fi
'

test_expect_success 'the pins and the identity live under /run and survived the switch' '
	test -e /run/shirudo/bpffs/lsm_link &&
	test -e /run/shirudo/bpffs/identity &&
	grep -q " /run/shirudo/bpffs bpf " /proc/self/mounts
'

test_expect_success 'the runtime command can check initialization after switch-root' '
	"$SHIRUDO_BIN" init >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" status --json >"$STATUS" 2>/dev/null &&
	[ "$(status_field tpm.bound_in)" = initrd ]
'

MARK=/run/shirudo/initrd-complete

test_expect_success 'the completed initrd run left its mark, which root cannot remove' '
	test -f "$MARK" &&
	! rm -f "$MARK" 2>/dev/null &&
	test -f "$MARK"
'

# The conditions of a unit as systemd-analyze condition takes them, with
# the mark's path replaced by one that does not exist.
conditions_without_mark()
{
	systemctl cat "$1" | sed -n "/^Condition/{s|$MARK|/run/t4101-no-mark|;p}"
}

test_expect_success 'with the mark, shirudo.service is skipped and the handover unit runs init' '
	systemctl start shirudo.service &&
	[ "$(systemctl show -P ConditionResult shirudo.service)" = no ] &&
	systemctl start shirudo-handover.service &&
	[ "$(systemctl show -P Result shirudo-handover.service)" = success ] &&
	journalctl -b -u shirudo-handover.service --no-pager -o cat |
		grep -q "^init: complete"
'

test_expect_success 'without the mark, shirudo.service runs init before sysinit.target' '
	systemctl show -P Before shirudo.service | grep -qw sysinit.target &&
	systemd-analyze condition $(conditions_without_mark shirudo.service) &&
	! systemd-analyze condition $(conditions_without_mark shirudo-handover.service)
'

test_expect_success 'the handover unit runs after sysinit.target, wanted by multi-user.target' '
	! systemctl show -P Before shirudo-handover.service | grep -qw sysinit.target &&
	systemctl show -P After shirudo-handover.service | grep -qw sysinit.target &&
	systemctl cat shirudo-handover.service | grep -qx "WantedBy=multi-user.target"
'

# Any caller may ask for the shared state the guard keeps, and none but
# PID 1 in the initrd for another. A change the guard let through is
# undone before the case fails.
check_propagation_requests()
{
	python3 - <<'PY'
import ctypes as c
import errno

libc = c.CDLL(None, use_errno=True)
target = b"/run/shirudo/bpffs"
private = 1 << 18
shared = 1 << 20

def legacy(kind):
    return libc.mount(None, target, None, c.c_ulong(kind), None)

c.set_errno(0)
result = legacy(shared)
assert result == 0, (result, c.get_errno())
c.set_errno(0)
result = legacy(private)
err = c.get_errno()
if result == 0:
    legacy(shared)
assert result == -1 and err == errno.EPERM, (result, err)
PY
}

# ip netns add shares /run/netns before that is a mount. The request has
# to reach the kernel, which refuses a path that is no mount root.
share_plain_directory()
{
	python3 - "$1" <<'PY'
import ctypes as c
import errno
import os
import sys

libc = c.CDLL(None, use_errno=True)
# MS_SHARED | MS_REC
result = libc.mount(None, os.fsencode(sys.argv[1]), None, c.c_ulong(1 << 20 | 1 << 14), None)
assert result == -1 and c.get_errno() == errno.EINVAL, (result, c.get_errno())
PY
}

bpffs_mount_refusals()
{
	"$SHIRUDO_BIN" status --json 2>/dev/null | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["BpffsMount"])'
}

# PID 1 completed the switch to the root file system above, which the
# skip holds to the initrd boot. Whether it got there by a native
# pivot_root or by systemd's move-mount fallback is no longer visible:
# both leave the propagation below shared with no refusal, and the only
# signal that told them apart, the sys_exit_pivot_root tracepoint in the
# trace buffer, is a read shirudo now refuses once its policy is loaded
# (LOCKDOWN_TRACEFS; t6163). The checks below read status and findmnt,
# never the trace buffer.
test_expect_success 'systemd restored shared propagation with no mount refusal' '
	[ "$(status_field tamper_attempts.counters.BpffsMount)" = 0 ] &&
	[ "$(status_field tamper_attempts.counters.BpffsUmountAbove)" = 0 ] &&
	for path in / /run /run/shirudo /run/shirudo/bpffs; do
		findmnt -n -o PROPAGATION -T "$path" | grep -qw shared || return 1
	done
'

test_expect_success 'a non-init caller can share the bpffs again and nothing else through mount(2)' '
	before=$(bpffs_mount_refusals) &&
	check_propagation_requests &&
	[ "$(bpffs_mount_refusals)" -gt "$before" ] &&
	findmnt -n -o PROPAGATION -T /run/shirudo/bpffs | grep -qw shared
'

test_expect_success 'sharing a plain directory under /run reaches the kernel with no refusal counted' '
	before=$(bpffs_mount_refusals) &&
	mkdir /run/t4101-plain &&
	share_plain_directory /run/t4101-plain &&
	rmdir /run/t4101-plain &&
	[ "$(bpffs_mount_refusals)" = "$before" ]
'

test_done
