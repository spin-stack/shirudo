#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7017 -- bpm import: a package publisher A built and listed in an index
# A signed is imported with key B. The upatches keep A's payload sha256
# and carry B's signature, cert.der and build-environment.json name B,
# and the report lists each upatch with its members, attach points,
# serializers, test-run program, whether it binds shirudo's policy maps
# and the helpers and kfuncs its programs call. A refusal exits 1, and a
# failure to run, a registry out of reach or a namespace without an
# index, exits 3. An index signed by another
# key, a version the index does not list, a manifest other than the
# pinned one, a cert.der other than --signer-cert, one upatch signed by
# another key, a header name other than the signed one, a upatch
# without a signed name, one whose signed policy labels are of format 1,
# two upatches of one signed name, a upatch that
# calls a helper bpf.h does not name and one that calls a kfunc its
# loader looks up by no name are refused, and nothing is written for
# them; so is a --report
# that is the file -o names, and so is a package the index pins whose
# archive holds two members on one path, a symbolic link, a member out
# of its directory, its directory named without its '/' or more members
# than a package holds. An --index-cert that cannot be read exits 3.
# bpm index list prints the entries of A's
# index once it verifies against A's certificate, and nothing for another
# certificate or an index without a signature. Where systemd runs, an
# import as a service with RestrictSUIDSGID=yes, whose seccomp filter
# answers openat2() with ENOSYS, writes the same members. t7135 loads the
# import on a target.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
S="$REPO/shirudo"
export SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build"

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

for k in publisher install other; do
	"$S" genkey --keys-dir "$WORK/$k" >/dev/null 2>&1 ||
		test_skip_all "genkey failed"
	openssl x509 -inform DER -in "$WORK/$k/cert.der" \
		-out "$WORK/$k.pem" 2>/dev/null
done

# The package directory doubles as shirudo-build's working directory, so
# the vendored headers and vmlinux.h are reached through symlinks.
mkdir -p "$WORK/pkg"
ln -s "$REPO/vendor" "$WORK/pkg/vendor"
ln -s "$REPO/bpf" "$WORK/pkg/bpf"
# t7017-a signs a policy label, so its load binds shirudo's policy maps.
cat >"$WORK/pkg/t7017-a.bpf.c" <<'BPF'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("kprobe/do_nanosleep")
int BPF_KPROBE(t7017_fn)
{
	return 0;
}

SEC("fentry/do_nanosleep")
int BPF_PROG(t7017_entry)
{
	return 0;
}
BPF
# t7017-b runs two programs that attach nowhere: a serializer of
# t7017_count and a test-run program, which its load runs once. Its
# programs call three helpers, one of them twice, and two kfuncs twice
# each, so that its loader looks each kfunc up once and copies it to the
# second call.
cat >"$WORK/pkg/t7017-b.bpf.c" <<'BPF'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "serializer.h"

char _license[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} t7017_count SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct serial_chunk);
} shirudo_ser SEC(".maps");

SEC("kprobe/do_nanosleep")
int BPF_KPROBE(t7017_fn)
{
	__u32 key = 0;

	bpf_rcu_read_lock();
	bpf_map_lookup_elem(&t7017_count, &key);
	bpf_rcu_read_unlock();
	bpf_rcu_read_lock();
	bpf_map_lookup_elem(&t7017_count, &key);
	bpf_rcu_read_unlock();
	return bpf_override_return(ctx, 0);
}

SEC("syscall")
int shirudo_serialize__t7017_count(struct serialize_ctx *ctx)
{
	return 0;
}

SEC("syscall")
int shirudo_test__t7017(void *ctx)
{
	return bpf_ktime_get_ns() ? 0 : 1;
}
BPF
cat >"$WORK/pkg/Beefile" <<'TOML'
[package]
name = "t7017"

[[upatches]]
source = "t7017-a.bpf.c"

[[upatches.policy]]
id = "t7017"
bit = 0x1
paths = ["/nonexistent/t7017"]

[[upatches]]
source = "t7017-b.bpf.c"
TOML

# $1 the keys, $2 the directory the package lands in, $3 the package
# source, $WORK/pkg unless given.
build_with() {
	mkdir -p "$2" &&
	( cd "$2" && "$S" bpm build "${3:-$WORK/pkg}" --version 1.0.0 \
		--keys-dir "$WORK/$1" --vmlinux "$REPO/vendor/linux/vmlinux.h" )
}

# $1 the package source to write, of one upatch t7017-c that runs the
# body on standard input on a kprobe.
one_upatch() {
	mkdir "$1" &&
	ln -s "$REPO/vendor" "$1/vendor" &&
	ln -s "$REPO/bpf" "$1/bpf" &&
	printf '[package]\nname = "t7017"\n\n[[upatches]]\nsource = "t7017-c.bpf.c"\n' \
		>"$1/Beefile" &&
	{
		cat <<-\BPF
		// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
		#include "vmlinux.h"
		#include <bpf/bpf_helpers.h>
		#include <bpf/bpf_tracing.h>

		char _license[] SEC("license") = "Dual BSD/GPL";

		SEC("kprobe/do_nanosleep")
		int BPF_KPROBE(t7017_fn)
		{
		BPF
		cat
		printf '}\n'
	} >"$1/t7017-c.bpf.c"
}

# Helper 9999 is past the last that bpf.h names. A kfunc call written as
# a raw instruction carries no relocation, so its loader never looks it
# up by name.
printf '\treturn ((long (*)(void))9999)();\n' |
	one_upatch "$WORK/pkg-helper" &&
printf '\tasm volatile(".byte 0x85, 0x20, 0, 0, 0, 0, 0, 0" ::: "r0");\n\treturn 0;\n' |
	one_upatch "$WORK/pkg-kfunc" ||
	test_skip_all "cannot write the package sources"

build_with publisher "$WORK/a" >&2 && build_with other "$WORK/c" >&2 &&
	build_with publisher "$WORK/helper" "$WORK/pkg-helper" >&2 &&
	build_with publisher "$WORK/kfunc" "$WORK/pkg-kfunc" >&2 ||
	test_skip_all "bpm build failed"
PKG=t7017-1.0.0

export BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
REGISTRY="127.0.0.1:$PORT"
# A port nothing listens on once the probe that took it is gone.
UNREACHABLE=127.0.0.1:$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')

# $1 the package, $2 the namespace, $3 the keys of its index. Prints the
# manifest digest.
push() {
	"$S" bpm push "$1" "oci://$REGISTRY/$2/t7017" --keys-dir "$WORK/$3" \
		--new-index | cut -d' ' -f2
}

# $1 publisher A's package, $2 the package to write, $3 how A's
# t7017-b.upatch, or for "labels" t7017-a.upatch, changes in it, $4 the
# package of the other key for "foreign", $5 A's keys. A registry that
# holds A's index key could serve any of them.
repack() {
	python3 - "$@" <<'PY'
import hashlib, io, struct, subprocess, sys, tarfile
src_path, out_path, mode = sys.argv[1:4]
src = tarfile.open(src_path)
b_load = "t7017-1.0.0/upatches/t7017-b.upatch"
a_load = "t7017-1.0.0/upatches/t7017-a.upatch"

# Publisher A signs the labels of its upatch as format 1.
def earlier_labels(body):
    header = bytearray(body[:360])
    ioff, ilen = struct.unpack_from("<2I", body, 304)
    doff, dlen = struct.unpack_from("<2I", body, 328)
    labels = struct.pack("<2I", 0x4c504853, 2)
    data = body[doff:doff + dlen]
    assert data.count(labels) == 1
    content = body[ioff:ioff + ilen] + \
        data.replace(labels, struct.pack("<2I", 0x4c504853, 1))
    keys = sys.argv[5]
    sig = subprocess.run(
        ["openssl", "cms", "-sign", "-binary", "-outform", "DER", "-keyid",
         "-nocerts", "-nosmimecap", "-md", "sha512", "-signer", keys + ".pem",
         "-inkey", keys + "/signing_key.pem"],
        input=content, stdout=subprocess.PIPE, check=True).stdout
    header[272:304] = hashlib.sha256(content).digest()
    struct.pack_into("<4I", header, 304, 360, ilen, 360 + len(content),
                     len(sig))
    struct.pack_into("<2I", header, 328, 360 + ilen, dlen)
    return bytes(header) + content + sig

def changed(body):
    if mode == "foreign":
        return tarfile.open(sys.argv[4]).extractfile(b_load).read()
    if mode == "twin":
        return src.extractfile(a_load).read()
    header = bytearray(body[:360])
    if mode == "header-name":
        header[16:16 + 256] = b"t7017-x".ljust(256, b"\0")
        return bytes(header) + body[360:]
    # The header is not signed: giving the loader's last instruction to
    # the data keeps the signed bytes and their digest, and loses the
    # signed sections, the name among them.
    ioff, ilen, soff, slen = struct.unpack_from("<4I", body, 304)
    doff, dlen = struct.unpack_from("<2I", body, 328)
    content = body[ioff:ioff + ilen] + body[doff:doff + dlen]
    loader, data = content[:ilen - 8], content[ilen - 8:]
    struct.pack_into("<4I", header, 304, 360, len(loader),
                     360 + len(content), slen)
    struct.pack_into("<2I", header, 328, 360 + len(loader), len(data))
    return bytes(header) + loader + data + body[soff:soff + slen]

with tarfile.open(out_path, "w:gz", format=tarfile.USTAR_FORMAT) as out:
    for m in src.getmembers():
        data = src.extractfile(m).read() if m.isfile() else None
        if data is None:
            out.addfile(m)
            continue
        if mode == "labels":
            if m.name == a_load:
                data = earlier_labels(data)
        elif m.name == b_load:
            data = changed(data)
        m.size = len(data)
        out.addfile(m, io.BytesIO(data))
PY
}

for mode in foreign header-name split twin labels; do
	repack "$WORK/a/$PKG.bee" "$WORK/$mode.bee" "$mode" \
		"$WORK/c/$PKG.bee" "$WORK/publisher" ||
		test_skip_all "cannot repack the package ($mode)"
done

# $1 publisher A's package, $2 the package to write, $3 what its archive
# holds that A's does not. bpm push reads only build-environment.json and
# cert.der, so it publishes each.
malform() {
	python3 - "$@" <<'PY'
import gzip, io, sys, tarfile
src_path, out_path, mode = sys.argv[1:4]
src = tarfile.open(src_path)
root = "t7017-1.0.0"
members = [m for m in src.getmembers() if m.name.rstrip("/") != root]
buf = io.BytesIO()

def add(out, name, body=b"", kind=tarfile.REGTYPE, link=""):
    t = tarfile.TarInfo(name)
    t.type, t.linkname, t.size = kind, link, len(body)
    out.addfile(t, io.BytesIO(body) if kind == tarfile.REGTYPE else None)

with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as out:
    add(out, root, kind=tarfile.DIRTYPE)
    for m in members:
        data = src.extractfile(m).read() if m.isfile() else None
        out.addfile(m, io.BytesIO(data) if data is not None else None)
        if mode == "twice" and m.name == root + "/Beefile":
            out.addfile(m, io.BytesIO(data))
    if mode == "below":
        add(out, root + "/Beefile/x", b"x")
    if mode == "symlink":
        add(out, root + "/link", kind=tarfile.SYMTYPE, link="/etc/passwd")
    if mode == "dotdot":
        add(out, root + "/upatches/../../escape", b"x")
    if mode == "many":
        for i in range(4096 - len(members)):
            add(out, "%s/f%04d" % (root, i))
raw = bytearray(buf.getvalue())
if mode == "bare-root":
    # tarfile ends a directory's name with "/"; the header is set back.
    raw[:100] = root.encode().ljust(100, b"\0")
    raw[148:156] = b" " * 8
    raw[148:156] = b"%06o\0 " % sum(raw[:512])
with gzip.open(out_path, "wb") as f:
    f.write(raw)
PY
}

for mode in twice below symlink dotdot bare-root many; do
	malform "$WORK/a/$PKG.bee" "$WORK/$mode.bee" "$mode" ||
		test_skip_all "cannot write the package ($mode)"
done

DIGEST=$(push "$WORK/a/$PKG.bee" ns publisher)
DIGEST_OTHER_INDEX=$(push "$WORK/a/$PKG.bee" ns-other-index other)
DIGEST_OTHER_CERT=$(push "$WORK/c/$PKG.bee" ns-other-cert publisher)
DIGEST_MIXED=$(push "$WORK/foreign.bee" ns-mixed publisher)
DIGEST_HEADER_NAME=$(push "$WORK/header-name.bee" ns-header-name publisher)
DIGEST_SPLIT=$(push "$WORK/split.bee" ns-split publisher)
DIGEST_TWIN=$(push "$WORK/twin.bee" ns-twin publisher)
DIGEST_LABELS=$(push "$WORK/labels.bee" ns-labels publisher)
DIGEST_HELPER=$(push "$WORK/helper/$PKG.bee" ns-helper publisher)
DIGEST_KFUNC=$(push "$WORK/kfunc/$PKG.bee" ns-kfunc publisher)
[ -n "$DIGEST" ] && [ -n "$DIGEST_OTHER_INDEX" ] &&
	[ -n "$DIGEST_OTHER_CERT" ] && [ -n "$DIGEST_MIXED" ] &&
	[ -n "$DIGEST_HEADER_NAME" ] && [ -n "$DIGEST_SPLIT" ] &&
	[ -n "$DIGEST_TWIN" ] && [ -n "$DIGEST_LABELS" ] &&
	[ -n "$DIGEST_HELPER" ] && [ -n "$DIGEST_KFUNC" ] || test_skip_all "bpm push failed"
for mode in twice below symlink dotdot bare-root many; do
	d=$(push "$WORK/$mode.bee" "ns-$mode" publisher)
	[ -n "$d" ] || test_skip_all "bpm push failed ($mode)"
	echo "$d" >"$WORK/$mode.digest"
done

# ns-unsigned holds the index of ns without its signature layer.
cp -R "$REG/ns" "$REG/ns-unsigned" &&
	python3 - "$REG/ns-unsigned/bpm-index/manifests/stable" <<'PY' ||
import json, sys
m = json.load(open(sys.argv[1]))
m["layers"] = [l for l in m["layers"] if "signature" not in l["mediaType"]]
open(sys.argv[1], "w").write(json.dumps(m))
PY
	test_skip_all "cannot strip the signature of the index"

# $1 the namespace, $2 the digest, $3 the output stem; the rest goes on.
# A case sets VERSION, INDEX_CERT or REGISTRY to import from elsewhere.
VERSION=1.0.0
INDEX_CERT="$WORK/publisher/cert.der"
import() {
	ns=$1 digest=$2 out=$3
	shift 3
	"$S" bpm import "oci://$REGISTRY/$ns/t7017:$VERSION" \
		--package-digest "$digest" \
		--index-cert "$INDEX_CERT" \
		--signer-cert "$WORK/publisher/cert.der" \
		--keys-dir "$WORK/install" -o "$WORK/$out.bee" \
		--report "$WORK/$out.json" "$@"
}

# Runs "$@" as a systemd service with RestrictSUIDSGID=yes, a service of
# the system manager for root and of the user's own manager for anyone else.
restricted() {
	manager=
	[ "$(id -u)" -eq 0 ] || manager=--user
	systemd-run ${manager:+"$manager"} --quiet --wait --pipe --collect \
		-p RestrictSUIDSGID=yes -p LimitMEMLOCK=infinity \
		--setenv=PATH="$PATH" --setenv=LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" \
		--setenv=TMPDIR="${TMPDIR:-/tmp}" --setenv=SHIRUDO_BUILD="$SHIRUDO_BUILD" \
		--setenv=BPM_OCI_SCHEME="$BPM_OCI_SCHEME" \
		--setenv=REGISTRY_AUTH_FILE="$REGISTRY_AUTH_FILE" \
		--setenv=NO_PROXY="$NO_PROXY" --setenv=no_proxy="$no_proxy" -- "$@"
}

# The payload and the signature of a upatch, where its header puts them:
# the offsets start at byte 304, past the magic, version, flags, name and
# payload sha256.
split_upatch() {
	python3 - "$1" "$2" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read()
loader_off, loader_len, sig_off, sig_len, data_off, data_len = \
    struct.unpack_from("<IIII8xII", b, 304)
payload = b[loader_off:loader_off + loader_len] + b[data_off:data_off + data_len]
open(sys.argv[2] + ".payload", "wb").write(payload)
open(sys.argv[2] + ".sig", "wb").write(b[sig_off:sig_off + sig_len])
PY
}

cms_verify() {
	openssl cms -verify -binary -inform DER -in "$1.sig" \
		-content "$1.payload" -certfile "$2" -CAfile "$2" \
		-purpose any -out /dev/null 2>/dev/null
}

# $1 the exit status; the rest goes to import. An import that fails
# writes neither the package nor the report.
import_fails() {
	want=$1
	shift
	import "$@" >/dev/null 2>"$WORK/$3.err"
	status=$?
	cat "$WORK/$3.err" >&2
	[ "$status" -eq "$want" ] &&
	grep -q "nothing was imported" "$WORK/$3.err" &&
	test ! -e "$WORK/$3.bee" && test ! -e "$WORK/$3.json" &&
	! ls "$WORK/$3".bee.* "$WORK/$3".json.* 2>/dev/null
}

refused() {
	import_fails 1 "$@"
}

test_expect_success 'bpm import signs the package of another publisher again' '
	import ns "$DIGEST" imported >&2 &&
	test -s "$WORK/imported.bee" && test -s "$WORK/imported.json" &&
	mkdir "$WORK/out" "$WORK/in" &&
	tar -xzf "$WORK/imported.bee" -C "$WORK/out" &&
	tar -xzf "$WORK/a/$PKG.bee" -C "$WORK/in" &&
	cmp "$WORK/out/$PKG/cert.der" "$WORK/install/cert.der" &&
	cmp "$WORK/out/$PKG/Beefile" "$WORK/in/$PKG/Beefile" &&
	"$S" bpm key fingerprint "$WORK/install/cert.der" >"$WORK/install.fp" &&
	grep -q "\"spki_sha256_fingerprint\":\"$(cat "$WORK/install.fp")\"" \
		"$WORK/out/$PKG/build-environment.json"
'

# Without systemd, or where its manager cannot run shirudo, the case does
# not run.
if command -v systemd-run >/dev/null 2>&1 &&
	restricted "$S" version >/dev/null 2>&1; then
	test_expect_success 'bpm import signs the package under RestrictSUIDSGID=yes' '
		restricted "$S" bpm import "oci://$REGISTRY/ns/t7017:1.0.0" \
			--package-digest "$DIGEST" \
			--index-cert "$WORK/publisher/cert.der" \
			--signer-cert "$WORK/publisher/cert.der" \
			--keys-dir "$WORK/install" -o "$WORK/restricted.bee" \
			--report "$WORK/restricted.json" >&2 &&
		test -s "$WORK/restricted.json" &&
		tar -tzf "$WORK/imported.bee" | sort >"$WORK/imported.list" &&
		tar -tzf "$WORK/restricted.bee" | sort >"$WORK/restricted.list" &&
		cmp "$WORK/imported.list" "$WORK/restricted.list"
	'
fi

test_expect_success 'each upatch keeps its payload and carries the import signature' '
	for f in t7017-a.upatch t7017-b.upatch t7017-a.unload.upatch \
		 t7017-b.unload.upatch; do
		split_upatch "$WORK/out/$PKG/upatches/$f" "$WORK/out-$f" &&
		cms_verify "$WORK/out-$f" "$WORK/install.pem" &&
		! cms_verify "$WORK/out-$f" "$WORK/publisher.pem" || exit 1
	done &&
	for f in t7017-a.upatch t7017-b.upatch; do
		split_upatch "$WORK/in/$PKG/upatches/$f" "$WORK/in-$f" &&
		cmp "$WORK/in-$f.payload" "$WORK/out-$f.payload" || exit 1
	done
'

test_expect_success 'the unload directives name the payloads imported' '
	for u in t7017-a t7017-b; do
		"$S" upatch info "$WORK/out/$PKG/upatches/$u.upatch" --json \
			>"$WORK/$u.load.json" &&
		"$S" upatch info "$WORK/out/$PKG/upatches/$u.unload.upatch" \
			--json >"$WORK/$u.unload.json" &&
		python3 - "$WORK/$u.load.json" "$WORK/$u.unload.json" <<-\PY || exit 1
		import json, sys
		load, unload = (json.load(open(p)) for p in sys.argv[1:])
		assert unload["unload_payload_sha256"] == load["payload_sha256"], (load, unload)
		assert unload["signed_name"] == load["signed_name"], (load, unload)
		PY
	done
'

test_expect_success 'the report lists each upatch with its payload and attach points' '
	"$S" bpm key fingerprint "$WORK/publisher/cert.der" >"$WORK/publisher.fp" &&
	python3 - "$WORK/imported.json" "$DIGEST" "$(cat "$WORK/publisher.fp")" \
		"$(cat "$WORK/install.fp")" "$WORK/in/$PKG/upatches" "$S" <<-\PY
	import json, subprocess, sys
	r = json.load(open(sys.argv[1]))
	digest, publisher, install, upatches, shirudo = sys.argv[2:]
	assert r["schema"] == 1, r
	assert (r["name"], r["version"]) == ("t7017", "1.0.0"), r
	assert r["manifest_digest"] == digest, r
	assert r["publisher_fingerprint"] == publisher, r
	assert r["fingerprint"] == install, r
	assert [u["name"] for u in r["upatches"]] == ["t7017-a", "t7017-b"], r
	kprobe = {"kind": "kprobe", "target": "do_nanosleep", "path": None,
	          "offset": 0, "symbols": [], "device_classes": 0}
	attach = {"t7017-a": [kprobe, dict(kprobe, kind="fentry")],
	          "t7017-b": [kprobe]}
	for u in r["upatches"]:
	    info = json.loads(subprocess.run(
	        [shirudo, "upatch", "info", upatches + "/" + u["name"] + ".upatch",
	         "--json"], check=True, capture_output=True).stdout)
	    assert u["payload_sha256"] == info["payload_sha256"], (u, info)
	    assert u["payload_type"] == "bpf", u
	    assert u["publisher_fingerprint"] == publisher, u
	    assert u["attach"] == attach[u["name"]], u
	PY
'

test_expect_success 'the report names the members, serializers and test run of each upatch' '
	python3 - "$WORK/imported.json" "$WORK/out/$PKG" "$S" <<-\PY
	import json, subprocess, sys
	r = json.load(open(sys.argv[1]))
	package, shirudo = sys.argv[2:]
	want = {"t7017-a": (False, []),
	        "t7017-b": (True, [{"map": "t7017_count"}])}
	for u in r["upatches"]:
	    test_run, serializers = want[u["name"]]
	    assert u["test_run"] is test_run, u
	    assert u["serializers"] == serializers, u
	    members = {"load": u["load_artifact"], "unload": u["unload_artifact"]}
	    assert members == {
	        "load": "upatches/%s.upatch" % u["name"],
	        "unload": "upatches/%s.unload.upatch" % u["name"]}, u
	    for kind, member in members.items():
	        info = json.loads(subprocess.run(
	            [shirudo, "upatch", "info", package + "/" + member, "--json"],
	            check=True, capture_output=True).stdout)
	        assert (info["type"], info["signed_name"]) == (kind, u["name"]), \
	            (u, info)
	PY
'

test_expect_success 'the report says which upatch binds the policy maps' '
	python3 - "$WORK/imported.json" <<-\PY
	import json, sys
	r = json.load(open(sys.argv[1]))
	want = {"t7017-a": True, "t7017-b": False}
	for u in r["upatches"]:
	    assert u["policy_maps"] is want[u["name"]], u
	PY
'

test_expect_success 'the report names the helpers and kfuncs each upatch calls' '
	python3 - "$WORK/imported.json" <<-\PY
	import json, sys
	r = json.load(open(sys.argv[1]))
	want = {"t7017-a": ([], []),
	        "t7017-b": (["bpf_ktime_get_ns", "bpf_map_lookup_elem",
	                     "bpf_override_return"],
	                    ["bpf_rcu_read_lock", "bpf_rcu_read_unlock"])}
	for u in r["upatches"]:
	    assert (u["helpers"], u["kfuncs"]) == want[u["name"]], u
	PY
'

test_expect_success 'bpm import refuses an index another key signed' '
	refused ns-other-index "$DIGEST_OTHER_INDEX" other-index &&
	grep -q "index is not signed by" "$WORK/other-index.err"
'

test_expect_success 'bpm import refuses a version the index does not list' '
	VERSION=9.9.9 &&
	refused ns "$DIGEST" unlisted &&
	grep -q "the repository index lists no ns/t7017 at version 9.9.9" \
		"$WORK/unlisted.err"
'

test_expect_success 'bpm import refuses a manifest the index does not pin' '
	refused ns "sha256:$(printf "%064d" 0)" other-manifest &&
	grep -q "lists manifest $DIGEST" "$WORK/other-manifest.err"
'

test_expect_success 'bpm import refuses a package whose cert.der is not --signer-cert' '
	refused ns-other-cert "$DIGEST_OTHER_CERT" other-cert &&
	grep -q "cert.der of the package has fingerprint" "$WORK/other-cert.err"
'

test_expect_success 'bpm import refuses a package with one upatch another key signed' '
	refused ns-mixed "$DIGEST_MIXED" mixed-import &&
	grep -q "upatches/t7017-b.upatch is not a upatch signed by --signer-cert" \
		"$WORK/mixed-import.err"
'

test_expect_success 'bpm import refuses a upatch whose header names another than its signed name' '
	refused ns-header-name "$DIGEST_HEADER_NAME" header-name-import &&
	grep -q "the header of upatches/t7017-b.upatch names another upatch than its signed name" \
		"$WORK/header-name-import.err"
'

test_expect_success 'bpm import refuses a upatch without a signed name' '
	refused ns-split "$DIGEST_SPLIT" split-import &&
	grep -q "upatches/t7017-b.upatch carries no signed name" \
		"$WORK/split-import.err"
'

test_expect_success 'bpm import names the policy label format it does not take' '
	refused ns-labels "$DIGEST_LABELS" labels-import &&
	grep -q "upatches/t7017-a.upatch carries policy labels of format 1, and this shirudo-build takes 2" \
		"$WORK/labels-import.err" &&
	! grep -q "signed name" "$WORK/labels-import.err"
'

test_expect_success 'bpm import refuses two upatches of one signed name' '
	refused ns-twin "$DIGEST_TWIN" twin-import &&
	grep -q "upatches/t7017-a.upatch and upatches/t7017-b.upatch both carry the signed name t7017-a" \
		"$WORK/twin-import.err"
'

test_expect_success 'bpm import refuses a upatch that calls a helper bpf.h does not name' '
	refused ns-helper "$DIGEST_HELPER" helper-import &&
	grep -q "upatches/t7017-c.upatch calls BPF helper 9999, which this shirudo-build does not name" \
		"$WORK/helper-import.err"
'

test_expect_success 'bpm import refuses a upatch that calls a kfunc its loader looks up by no name' '
	refused ns-kfunc "$DIGEST_KFUNC" kfunc-import &&
	grep -q "upatches/t7017-c.upatch calls a kfunc that its loader looks up by no name" \
		"$WORK/kfunc-import.err"
'

test_expect_success 'bpm import refuses a --report that is the file -o names' '
	! "$S" bpm import "oci://$REGISTRY/ns/t7017:1.0.0" \
		--package-digest "$DIGEST" \
		--index-cert "$WORK/publisher/cert.der" \
		--signer-cert "$WORK/publisher/cert.der" \
		--keys-dir "$WORK/install" -o "$WORK/same.bee" \
		--report "$WORK/../$(basename "$WORK")/same.bee" \
		>/dev/null 2>"$WORK/same.err" &&
	cat "$WORK/same.err" >&2 &&
	grep -q "is the file -o .*same.bee names" "$WORK/same.err" &&
	test ! -e "$WORK/same.bee" && ! ls "$WORK"/same.bee.* 2>/dev/null
'

# $1 what the archive holds; the rest are what bpm says of it.
archive_refused() {
	mode=$1
	shift
	refused "ns-$mode" "$(cat "$WORK/$mode.digest")" "$mode-import" &&
	for said in "$@"; do
		grep -qF "$said" "$WORK/$mode-import.err" || return 1
	done
}

test_expect_success 'bpm import refuses a package with two members on one path' '
	archive_refused twice \
		"the package members Beefile and Beefile extract to one path" &&
	archive_refused below \
		"the package members Beefile and Beefile/x extract to one path"
'

test_expect_success 'bpm import refuses a package with a symbolic link' '
	archive_refused symlink \
		"holds a member bpm does not extract: Operation not permitted"
'

test_expect_success 'bpm import refuses a package with a member out of its directory' '
	archive_refused dotdot \
		"holds a member bpm does not extract: Invalid argument"
'

test_expect_success 'bpm import refuses a package whose directory is named without its /' '
	archive_refused bare-root \
		"the package is not one bpm extracts: Invalid argument"
'

test_expect_success 'bpm import refuses a package of more members than a package holds' '
	archive_refused many "the package is not one bpm extracts: File too large"
'

test_expect_success 'bpm import fails with 3 where the registry does not answer' '
	REGISTRY=$UNREACHABLE &&
	import_fails 3 ns "$DIGEST" unreachable
'

test_expect_success 'bpm import fails with 3 for an --index-cert it cannot read' '
	INDEX_CERT="$WORK/absent.der" &&
	import_fails 3 ns "$DIGEST" absent-index-cert &&
	grep -q "cannot read the certificate $WORK/absent.der" \
		"$WORK/absent-index-cert.err"
'

test_expect_success 'bpm import signs with the key on a descriptor' '
	mkdir "$WORK/certonly" &&
	cp "$WORK/install/cert.der" "$WORK/certonly/cert.der" &&
	"$S" bpm import "oci://$REGISTRY/ns/t7017:1.0.0" \
		--package-digest "$DIGEST" \
		--index-cert "$WORK/publisher/cert.der" \
		--signer-cert "$WORK/publisher/cert.der" \
		--keys-dir "$WORK/certonly" --key-fd 3 -o "$WORK/fd.bee" \
		3<"$WORK/install/signing_key.pem" >&2 &&
	mkdir "$WORK/out-fd" &&
	tar -xzf "$WORK/fd.bee" -C "$WORK/out-fd" &&
	split_upatch "$WORK/out-fd/$PKG/upatches/t7017-a.upatch" "$WORK/fd-a" &&
	cms_verify "$WORK/fd-a" "$WORK/install.pem"
'

# $1 the namespace, $2 the certificate; the rest goes on.
index_list() {
	ns=$1 cert=$2
	shift 2
	"$S" bpm index list "oci://$REGISTRY/$ns" --index-cert "$cert" "$@"
}

# $1 the exit status, $2 the namespace, $3 the certificate, $4 what the
# message says. A listing that fails prints nothing on standard output.
index_fails() {
	index_list "$2" "$3" >"$WORK/list.out" 2>"$WORK/list.err"
	status=$?
	cat "$WORK/list.err" >&2
	[ "$status" -eq "$1" ] && test ! -s "$WORK/list.out" &&
	grep -q "$4" "$WORK/list.err"
}

test_expect_success 'bpm index list prints the entries of the index the certificate signed' '
	index_list ns "$WORK/publisher/cert.der" >"$WORK/index.json" &&
	python3 - "$WORK/index.json" "$REG/ns/bpm-index" "$WORK/a/$PKG.bee" \
		"$DIGEST" "$("$S" bpm key fingerprint "$WORK/publisher/cert.der")" <<-\PY
	import hashlib, json, sys
	listing, index, package, digest, publisher = sys.argv[1:]
	r = json.load(open(listing))
	manifest = json.load(open(index + "/manifests/stable"))
	layer, = [l for l in manifest["layers"]
	          if l["mediaType"] == "application/vnd.shirudo.bpm.index.v1+json"]
	signed = json.load(open(index + "/blobs/" + layer["digest"]))
	body = open(package, "rb").read()
	assert r["schema"] == 1, r
	assert r["index_fingerprint"] == publisher, r
	assert r["generated_at"] == signed["generated_at"], (r, signed)
	assert r["packages"] == signed["packages"], (r, signed)
	assert r["packages"] == [{
	    "name": "t7017", "version": "1.0.0", "repository": "ns/t7017",
	    "manifest_digest": digest,
	    "package_digest": "sha256:" + hashlib.sha256(body).hexdigest(),
	    "package_size": len(body), "signer_fingerprint": publisher}], r
	PY
'

test_expect_success 'bpm index list refuses an index another certificate is given for' '
	index_fails 1 ns "$WORK/other/cert.der" "index is not signed by"
'

test_expect_success 'bpm index list refuses an index without a signature' '
	index_fails 1 ns-unsigned "$WORK/publisher/cert.der" \
		"does not hold one index document and one signature"
'

test_expect_success 'bpm index list fails with 3 on a namespace without an index' '
	index_fails 3 absent "$WORK/publisher/cert.der" \
		"absent/bpm-index:stable does not exist"
'

test_expect_success 'bpm index list fails with 3 where the registry does not answer' '
	REGISTRY=$UNREACHABLE &&
	index_fails 3 ns "$WORK/publisher/cert.der" "bpm index list: "
'

test_expect_success 'bpm index list takes a namespace and --index-cert' '
	"$S" bpm --list-cmds | grep -qx index &&
	test "$("$S" bpm index --list-cmds)" = list &&
	{ "$S" bpm index list "oci://$REGISTRY/ns" 2>"$WORK/usage.err"
	  test $? -eq 2; } &&
	grep -q "bpm index list: takes oci://<host>/<namespace> and --index-cert" \
		"$WORK/usage.err" &&
	{ "$S" bpm index show 2>/dev/null; test $? -eq 2; }
'

test_done
