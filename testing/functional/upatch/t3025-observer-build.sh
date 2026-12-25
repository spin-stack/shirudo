#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3025 -- the signed mark of a upatch that declares that it only
# observes, from shirudo build and bpm build, and the objects with the
# declaration that the build refuses as it can tell that they do more.
# Needs clang, shirudo-build and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(pwd)/../shirudo
SHB=$(pwd)/../tools/shirudo-build/shirudo-build
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
export SHIRUDO_BUILD="$SHB"
"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

build() {
	(cd .. && "$SHB" "$@" --vmlinux vendor/linux/vmlinux.h \
		--keys-dir "$WORK/keys") >"$WORK/log" 2>&1
}

# info <upatch> <key>
info() {
	"$S" upatch info --json "$1" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"
}

# source <name>: a upatch that declares it only observes, and the lines
# of standard input.
source_of() {
	{
		printf '#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n'
		printf '#include <bpf/bpf_tracing.h>\n#include "observer.h"\n'
		printf 'char _license[] SEC("license") = "Dual BSD/GPL";\n'
		printf 'UPATCH_ONLY_OBSERVES;\n'
		cat
	} >"$WORK/$1.bpf.c"
}

# refused <name> <words>: the build of that source fails and says why.
refused() {
	! build "$WORK/$1.bpf.c" -o "$WORK/refused.upatch" &&
	[ ! -e "$WORK/refused.upatch" ] &&
	grep -qF "$2" "$WORK/log"
}

test_expect_success 'a build signs the mark of an object that declares it' '
	build testing/fixtures/observer.bpf.c -o "$WORK/observer.upatch" \
		--emit-artifacts &&
	[ "$(info "$WORK/observer.upatch" observes_only)" = True ] &&
	"$S" upatch info "$WORK/observer.upatch" |
		grep -qx "  Observes only: *yes"
'

test_expect_success 'an object that declares nothing has no mark' '
	build testing/fixtures/basic.bpf.c -o "$WORK/basic.upatch" &&
	[ "$(info "$WORK/basic.upatch" observes_only)" = False ] &&
	! "$S" upatch info "$WORK/basic.upatch" | grep -q Observes &&
	! grep -q OBSV "$WORK/basic.upatch"
'

test_expect_success 'bpm build signs it as well' '
	mkdir "$WORK/pkg" "$WORK/out" &&
	cp "$WORK/observer.o" "$WORK/pkg/observer.o" &&
	printf "[package]\nname = \"pkg\"\n\n[[upatches]]\nsource = \"observer.o\"\n" \
		>"$WORK/pkg/Beefile" &&
	(cd "$WORK" && "$S" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys") >"$WORK/log" 2>&1 &&
	tar -xzf "$WORK/pkg-1.0.0.bee" -C "$WORK/out" &&
	[ "$(info "$(find "$WORK/out" -name observer.upatch)" observes_only)" = True ]
'

test_expect_success 'a hook that may refuse is refused the mark' '
	source_of denies <<-\EOF &&
	SEC("lsm/file_open")
	int BPF_PROG(denies, struct file *file, int ret)
	{
		return bpf_get_prandom_u32() & 1 ? -1 : 0;
	}
	EOF
	refused denies "denies returns" &&
	source_of drops <<-\EOF &&
	SEC("cgroup_skb/ingress")
	int drops(struct __sk_buff *skb)
	{
		return 0;
	}
	EOF
	refused drops "drops returns another value"
'

test_expect_success 'a program that is there to change something is refused it' '
	source_of overrides <<-\EOF &&
	SEC("fmod_ret/security_file_open")
	int BPF_PROG(overrides, struct file *file, int ret)
	{
		return 0;
	}
	EOF
	refused overrides "is a fmod_ret/security_file_open program" &&
	source_of filters <<-\EOF &&
	SEC("xdp/27")
	int filters(struct xdp_md *ctx)
	{
		return XDP_PASS;
	}
	EOF
	refused filters "is a xdp/27 program"
'

test_expect_success 'a helper, a kfunc or a context that acts is refused it' '
	source_of kills <<-\EOF &&
	SEC("fentry/do_nanosleep")
	int BPF_PROG(kills)
	{
		bpf_send_signal(9);
		return 0;
	}
	EOF
	refused kills "calls helper 109" &&
	source_of labels <<-\EOF &&
	extern int bpf_set_dentry_xattr(struct dentry *, const char *,
		const struct bpf_dynptr *, int) __ksym;
	SEC("lsm.s/file_open")
	int BPF_PROG(labels, struct file *file, int ret)
	{
		bpf_set_dentry_xattr(file->f_path.dentry, "security.bpf.x",
				     (void *)0, 0);
		return 0;
	}
	EOF
	refused labels "calls the kfunc bpf_set_dentry_xattr" &&
	source_of steers <<-\EOF &&
	SEC("cgroup_skb/egress")
	int steers(struct __sk_buff *skb)
	{
		skb->mark = 7;
		return 1;
	}
	EOF
	refused steers "writes to its context"
'

test_expect_success 'a base of config upatches is refused it' '
	source_of base <<-\EOF &&
	struct slot {
		__uint(type, BPF_MAP_TYPE_ARRAY);
		__uint(max_entries, 1);
		__type(key, __u32);
		__type(value, __u64);
	};
	struct {
		__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
		__uint(max_entries, 1);
		__type(key, __u32);
		__array(values, struct slot);
	} slots SEC(".maps");
	SEC("fentry/do_nanosleep")
	int BPF_PROG(base)
	{
		__u32 key = 0;

		bpf_map_lookup_elem(&slots, &key);
		return 0;
	}
	EOF
	refused base "slots has slots for config upatches"
'

test_done
