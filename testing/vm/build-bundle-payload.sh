#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/vm/build-bundle-payload.sh [--from-copy <files>] <bundle> <fixture-work>
# -- build and sign what the test VM bundle carries into a guest: the target
# binary and the test helpers, the upatch fixtures with keys made for them,
# and the runtime and config images. build-bundle.sh runs it in the build
# container with --from-copy, which builds from a copy of the files that
# list-source.sh listed, or with BUILD_CONTAINER=0 in the checkout itself.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=testing/vm/arch.sh
. "${REPO_ROOT}/testing/vm/arch.sh"
PACKAGE_CERT="${TEST_VM_PACKAGE_CERT:-}"
# The container is given TEST_VM_COVERAGE alone, so that only the target
# is instrumented there; a build in the checkout follows the host's.
COVERAGE="${TEST_VM_COVERAGE:-${COVERAGE:-0}}"

log()
{
	printf '[test-vm-bundle] %s\n' "$*" >&2
}

die()
{
	log "error: $*"
	exit 1
}

# require_command COMMAND DEB-PACKAGE [RPM-PACKAGE]
require_command()
{
	local command_name="$1" deb_package="$2" rpm_package="${3:-$2}"
	command -v "$command_name" >/dev/null 2>&1 ||
		die "missing build command: $command_name (install with: $(test_vm_install_cmd "$(test_vm_pkg "$deb_package" "$rpm_package")"))"
}

if [[ "${1:-}" == --from-copy ]]; then
	[[ $# -ge 2 && -s "$2" ]] || die "--from-copy takes the list of files to copy"
	files="$2"
	shift 2
	require_command rsync rsync
	src="$(mktemp -d "${TMPDIR:-/tmp}/shirudo-bundle-src.XXXXXX")"
	rsync -a --from0 --files-from="$files" --ignore-missing-args \
		"$REPO_ROOT"/ "$src"/
	exec "$src/testing/vm/build-bundle-payload.sh" "$@"
fi
[[ $# -eq 2 && -d "$1" && -d "$2" ]] ||
	die "usage: $0 [--from-copy <files>] <bundle> <fixture-work>"
TMP_DIR="$1"
FIXTURE_WORK="$2"

# Each entry is command:Debian package:RPM package.
for dependency in \
	"make:make:make" "cc:gcc:gcc" "python3:python3:python3" \
	"openssl:openssl:openssl" "veritysetup:cryptsetup-bin:cryptsetup" \
	"mkfs.ext4:e2fsprogs:e2fsprogs" \
	"javac:openjdk-25-jdk-headless:java-25-openjdk-devel" \
	"jar:openjdk-25-jdk-headless:java-25-openjdk-devel"; do
	IFS=: read -r command_name deb_package rpm_package <<<"$dependency"
	require_command "$command_name" "$deb_package" "$rpm_package"
done

# Without libtpms the make rule skips tpmsim-cmd, which the bundle carries.
require_command pkg-config pkg-config pkgconf-pkg-config
pkg-config --exists libtpms ||
	die "libtpms is required for testing/helper/tpmsim-cmd; install it with: $(test_vm_install_cmd "$(test_vm_pkg libtpms-dev libtpms-devel)")"

jobs=$(nproc)
log "building the shirudo payload and test helpers"
make -C "$REPO_ROOT" -j"$jobs" all
make -C "$REPO_ROOT" -j"$jobs" shirudo-build
make -C "$REPO_ROOT" -j"$jobs" quote-check
make -C "$REPO_ROOT/testing" -j"$jobs" test-helpers

# t7108 reaches the tree walk limits: the guest runs a target that walks
# 4 operations back from a cursor past 0 and 6 from 0. t7110 reaches past
# the keepalive window, which the target lowers to the last 7 operations.
# t7123 fills the target, which holds 96 upatches in place of 4096: more
# than any other family loads, and few enough to load in minutes.
upatch_limit=96
tree_limits="-DTREE_MAX_WALK_OPS=4 -DTREE_MAX_JOIN_OPS=6 -DKEEPALIVE_WINDOW_OPS=7"
tree_limits="$tree_limits -DMEASURED_MAX=$upatch_limit"
make -C "$REPO_ROOT" -j"$jobs" TREE_LIMIT_CFLAGS="$tree_limits" \
	COVERAGE="$COVERAGE" DESTDIR="$TMP_DIR/root" install-target
# shirudo-image-fault links the objects of the target as they are: other
# options would compile some again, and under gcov a guest would then have
# two builds of one object write over each other's counters.
make -C "$REPO_ROOT" -j"$jobs" -f Makefile.shirudo \
	TREE_LIMIT_CFLAGS="$tree_limits" COVERAGE="$COVERAGE" \
	PROFILE=target CONFIG_MK=config-target.mk verity-test-helpers
if [[ "$COVERAGE" == 1 ]]; then
	# A guest's counters name the objects by the path they were built
	# at, and gcov reads them beside the notes of that build.
	install -d "$TMP_DIR/coverage"
	(cd "$REPO_ROOT" && find build/target build/verity-tests \
		-name '*.gcno' -print0 |
		tar --null --files-from=- -cf "$TMP_DIR/coverage/gcno.tar")
	printf '%s\n' "$REPO_ROOT" >"$TMP_DIR/coverage/srcdir"
fi

install -d "$TMP_DIR/test-helpers/testing/helper" \
	"$TMP_DIR/test-helpers/testing/fixtures" \
	"$TMP_DIR/test-helpers/testing/end2end"
while IFS= read -r helper; do
	install -m 0755 "$REPO_ROOT/$helper" "$TMP_DIR/test-helpers/$helper"
done <<'EOF'
testing/helper/test-register
testing/helper/test-register-cli
testing/helper/test-config-attest
testing/helper/test-config-update
testing/helper/tpmsim-cmd
testing/helper/test-tpm-wire
testing/helper/test-nv-cphash
testing/helper/test-nv-writer
testing/helper/test-records
testing/helper/records_check.py
testing/helper/test-keyring-seal
testing/helper/test-tpm-preopened
testing/helper/test-config
testing/helper/test-bpf-load
testing/helper/test-bpf-cmd
testing/helper/test-exec-fail
testing/helper/test-exec-shared
testing/helper/test-xfs-attrmulti
testing/helper/test-perf-attach
testing/helper/test-otel-map
testing/helper/test-upatch-map-types
testing/helper/test-upatch-prog-metadata
testing/helper/test-upatch-decode
testing/helper/test-upatch-serializer-pages
testing/helper/test-signed-load
testing/helper/test-upatch-link-lockdown
testing/helper/test-xdp
testing/helper/test-tcx
testing/helper/test-exec-churn
testing/end2end/exec-paths
testing/end2end/policy-exec
testing/helper/otel-mock.py
testing/helper/test-oci-registry.py
testing/helper/enroll-mock.py
testing/helper/tree-mock.py
EOF
# The backend's quote checker, a static PIE, checks the quotes of t4104.
install -m 0755 "$REPO_ROOT/tools/quote-check/shirudo-quote-check" \
	"$TMP_DIR/test-helpers/testing/helper/shirudo-quote-check"

# A second TPM for t6125: the host's emulator and every library it links
# but glibc's, which the guest's loader must supply. The guest image
# need not carry the rest; Ubuntu's cloud image does not carry json-glib.
if swtpm="$(command -v swtpm)"; then
	install -d "$TMP_DIR/test-helpers/swtpm"
	install -m 0755 "$swtpm" "$TMP_DIR/test-helpers/swtpm/"
	if ldd "$swtpm" | grep -q 'not found'; then
		die "swtpm links a library this host does not have"
	fi
	ldd "$swtpm" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' |
		grep -Ev '/(ld-linux[^/]*|lib(c|m|dl|pthread|rt|resolv)\.so\.[0-9]+)$' \
			>"$TMP_DIR/swtpm-libs"
	while IFS= read -r lib; do
		install -m 0644 "$lib" "$TMP_DIR/test-helpers/swtpm/"
	done <"$TMP_DIR/swtpm-libs"
	rm -f "$TMP_DIR/swtpm-libs"
fi

wait_fixture_jobs()
{
	local failed=0
	local pid

	for pid in "${pids[@]}"; do
		wait "$pid" || failed=1
	done
	((failed == 0)) || die "building fixtures failed"
	pids=()
}

queue_fixture()
{
	"$@" &
	pids+=("$!")
	if ((${#pids[@]} == jobs)); then
		wait_fixture_jobs
	fi
}

# build_fixture <source> <name> <keys> [<cflags> [<option>...]]
build_fixture()
{
	local source="$1"
	local name="$2"
	local keys_dir="$3"
	local cflags="${4:-}"

	shift $(($# < 4 ? $# : 4))
	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$REPO_ROOT/testing/fixtures/$source" \
			-o "$TMP_DIR/fixtures/$name.upatch" \
			--name "$name" --vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf${cflags:+ $cflags}" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der" "$@"
	)
}

# An unsigned BPF object of `shirudo build --bpf`, which a target refuses.
build_plain_bpf_fixture()
{
	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" --bpf \
			"$REPO_ROOT/testing/fixtures/basic.bpf.c" \
			-o "$TMP_DIR/fixtures/shirudo-test-plain-bpf.upatch" \
			--name shirudo-test-plain-bpf \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf"
	)
}

build_rust_fixture()
{
	local name=$1 dest="$TMP_DIR/fixtures/rust" digest
	local helper="$REPO_ROOT/tools/shirudo-build/shirudo-build"

	cd "$FIXTURE_WORK/rust-objects"
	"$helper" "$name.bpf.o" --name "$name" --keys-dir "$FIXTURE_WORK/trusted" \
		-o "$dest/$name.upatch"
	digest=$("$REPO_ROOT/shirudo" upatch info --json "$dest/$name.upatch" |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
	"$helper" --unload "$name" --payload-sha256 "$digest" --keys-dir "$FIXTURE_WORK/trusted" \
		-o "$dest/$name.unload.upatch"
}

build_many_fixture()
{
	local name="shirudo-test-many-$1"
	local payload
	cd "$REPO_ROOT"
	"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
		"$REPO_ROOT/testing/fixtures/status-many.bpf.c" \
		-o "$TMP_DIR/fixtures/many/$name.upatch" \
		--name "$name" --vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
		--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der" >/dev/null
	payload="$($REPO_ROOT/shirudo upatch info \
		"$TMP_DIR/fixtures/many/$name.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$REPO_ROOT/tools/shirudo-build/shirudo-build" --unload \
		"$name" --payload-sha256 "$payload" \
		-o "$TMP_DIR/fixtures/many/$name.unload.upatch" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der" >/dev/null
}

# A config upatch for slot $2 of the base, or of base $4, signed with the
# key in $3.
build_config_fixture()
{
	local name="$1" key="$2" keys_dir="$3"
	local base="${4:-shirudo-test-config-base}"

	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$REPO_ROOT/testing/fixtures/config.bpf.c" \
			-o "$TMP_DIR/fixtures/$name.upatch" \
			--name "$name" --vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--config-base "$base" \
			--config-map config_slots --config-key "$key" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der" >/dev/null
	)
}

# The base, a config for each of its first two slots, a second config for
# slot 0, one with another enrolled signer, one for a key past the end of
# the base's map and one whose base is a config, and their directives. Then
# a base whose uprobe target the bpm family's VM lacks, with a config,
# for the tree.
build_config_fixtures()
{
	local name payload

	build_fixture config-base.bpf.c shirudo-test-config-base \
		"$FIXTURE_WORK/trusted" >/dev/null
	build_fixture config-base.bpf.c shirudo-test-config-absent \
		"$FIXTURE_WORK/trusted" -DCONFIG_BASE_UPROBE >/dev/null
	build_config_fixture shirudo-test-config-absent-a 0 \
		"$FIXTURE_WORK/trusted" shirudo-test-config-absent
	build_config_fixture shirudo-test-config-a 0 "$FIXTURE_WORK/trusted"
	build_config_fixture shirudo-test-config-b 0 "$FIXTURE_WORK/trusted"
	build_config_fixture shirudo-test-config-c 1 "$FIXTURE_WORK/trusted"
	build_config_fixture shirudo-test-config-own 2 "$FIXTURE_WORK/own"
	build_config_fixture shirudo-test-config-far 4 "$FIXTURE_WORK/trusted"
	build_config_fixture shirudo-test-config-nested 0 \
		"$FIXTURE_WORK/trusted" shirudo-test-config-a
	for name in shirudo-test-config-base shirudo-test-config-a \
		    shirudo-test-config-b shirudo-test-config-c \
		    shirudo-test-config-absent shirudo-test-config-absent-a; do
		payload="$($REPO_ROOT/shirudo upatch info \
			"$TMP_DIR/fixtures/$name.upatch" --json |
			python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" --unload \
			"$name" --payload-sha256 "$payload" \
			-o "$TMP_DIR/fixtures/$name.unload.upatch" \
			--key "$FIXTURE_WORK/trusted/signing_key.pem" \
			--cert "$FIXTURE_WORK/trusted/cert.der" >/dev/null
	done
}

build_tree_test_registry()
{
	local registry_dir="$TMP_DIR/fixtures/tree-oci"
	local payloads="$FIXTURE_WORK/tree-payload"
	local reference

	# One append-only tree that t7101 to t7107, t7109 and t7112 walk in order:
	# the tree state a target writes is sealed, so no test can start
	# over, and each generation extends the one before it.
	python3 - "$registry_dir" \
		"$TMP_DIR/fixtures/shirudo-test-tree-match.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-tree-skip.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-tree-match.unload.upatch" \
		"$payloads" "$tree_match_payload" "$tree_skip_payload" \
		"$tree_match_unload_payload" "$TEST_VM_ARCH" \
		"$TMP_DIR/fixtures/shirudo-test-tree-skip.unload.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-uprobe-multi.upatch" \
		"$tree_skip_unload_payload" "$uprobe_payload" \
		"$TMP_DIR/fixtures/shirudo-test-java.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-java.unload.upatch" \
		"$java_payload" "$java_unload_payload" \
		"$TMP_DIR/fixtures/shirudo-test-config-absent.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-config-absent-a.upatch" \
		"$config_absent_payload" "$config_absent_a_payload" <<'PY'
import hashlib
import json
import pathlib
import sys

registry, match_path, skip_path, match_unload_path, payloads = \
    map(pathlib.Path, sys.argv[1:6])
match_payload, skip_payload, match_unload_payload, node_arch = sys.argv[6:10]
skip_unload_path, absent_path = map(pathlib.Path, sys.argv[10:12])
skip_unload_payload, absent_payload = sys.argv[12:14]
java_path, java_unload_path = map(pathlib.Path, sys.argv[14:16])
java_payload, java_unload_payload = sys.argv[16:18]
config_absent_path, config_absent_a_path = map(pathlib.Path, sys.argv[18:20])
config_absent_payload, config_absent_a_payload = sys.argv[20:22]

def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()

def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)

# payload_sha256 is the upatch header's digest of loader_insns || data,
# which the target compares against the fetched artifact's header; an
# unload directive carries its own, not its load's. The layer digest
# covers the whole file and is a different value again.
def artifact(repository, path, title, payload_sha256):
    body = path.read_bytes()
    layer_digest = digest(body)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [{
            "mediaType": "application/vnd.shirudo.upatch.v1",
            "digest": layer_digest,
            "size": len(body),
            "annotations": {"org.opencontainers.image.title": title},
        }],
    }
    manifest_body = json.dumps(manifest, separators=(",", ":")).encode()
    manifest_digest = digest(manifest_body)
    repo_root = registry.joinpath(*repository.split("/"))
    write(repo_root / "manifests" / manifest_digest, manifest_body)
    write(repo_root / "blobs" / layer_digest, body)
    return {
        "repository": "oci://127.0.0.1:5443/" + repository,
        "manifest_digest": manifest_digest,
        "layer_digest": layer_digest,
        "payload_sha256": "sha256:" + payload_sha256,
    }

# The digest is of the RFC 8785 form, keys sorted; fixes, when given, goes
# where a publisher writes it: after seq, outside the digest.
def operation(seq, name, selector, artifact_info, op="add", fixes=None):
    unsigned = {
        "artifact": artifact_info,
        "id": name,
        "op": op,
        "selector": selector,
        "seq": seq,
    }
    operation_digest = digest(json.dumps(unsigned, sort_keys=True,
                                         separators=(",", ":"),
                                         ensure_ascii=False).encode())
    published = dict(unsigned)
    if fixes is not None:
        published["fixes"] = fixes
    return dict(published, operation_digest=operation_digest)

match_artifact = artifact("shirudo/tree-match", match_path,
                         "shirudo-test-tree-match.upatch", match_payload)
skip_artifact = artifact("shirudo/tree-skip", skip_path,
                        "shirudo-test-tree-skip.upatch", skip_payload)
match_unload_artifact = artifact("shirudo/tree-match-unload",
                                 match_unload_path,
                                 "shirudo-test-tree-match.unload.upatch",
                                 match_unload_payload)
skip_unload_artifact = artifact("shirudo/tree-skip-unload", skip_unload_path,
                                "shirudo-test-tree-skip.unload.upatch",
                                skip_unload_payload)
# Its uprobe target is a file the bpm family's VM does not have.
absent_artifact = artifact("shirudo/tree-absent", absent_path,
                           "shirudo-test-uprobe-multi.upatch", absent_payload)
java_artifact = artifact("shirudo/tree-java", java_path,
                         "shirudo-test-java.upatch", java_payload)
java_unload_artifact = artifact("shirudo/tree-java-unload", java_unload_path,
                                "shirudo-test-java.unload.upatch",
                                java_unload_payload)
# A base whose uprobe target the VM lacks, and a config of it.
config_absent_artifact = artifact("shirudo/tree-config-absent",
                                  config_absent_path,
                                  "shirudo-test-config-absent.upatch",
                                  config_absent_payload)
config_absent_a_artifact = artifact("shirudo/tree-config-absent-a",
                                    config_absent_a_path,
                                    "shirudo-test-config-absent-a.upatch",
                                    config_absent_a_payload)

this_node = {"architecture": [node_arch], "labels": {"env": ["tree-test"]}}
other_node = {"architecture": [node_arch],
              "labels": {"env": ["not-this-node"]}}
# Selected by the kernel config alone, which t7104 takes away and gives.
kconfig_node = {"architecture": [node_arch], "kconfig": {"CONFIG_BPF": ["y"]}}
operations = [
    operation(1, "shirudo-test-tree-match", {}, match_artifact),
    operation(2, "shirudo-test-tree-skip", other_node, skip_artifact),
    operation(3, "shirudo-test-tree-skip", this_node, skip_artifact),
    operation(4, "shirudo-test-tree-match", this_node,
              match_unload_artifact, op="delete"),
    operation(5, "shirudo-test-tree-match", this_node, match_artifact),
    operation(6, "shirudo-test-tree-match", kconfig_node,
              match_unload_artifact, op="delete"),
    # t7105 loads this upatch by hand first.
    operation(7, "shirudo-test-tree-match", this_node, match_artifact),
    # t7106: an outcome of each kind, an operation after one without a
    # match for the sync it stops, and an artifact no test fetched yet.
    # Its delete takes out what t7105 left loaded, which only the tree
    # that took it over unloads.
    operation(8, "shirudo-test-tree-match", this_node,
              match_unload_artifact, op="delete"),
    operation(9, "shirudo-test-tree-skip", other_node, skip_artifact),
    operation(10, "shirudo-test-uprobe-multi", this_node, absent_artifact),
    operation(11, "shirudo-test-tree-match", other_node, match_artifact),
    operation(12, "shirudo-test-tree-skip", this_node, skip_artifact),
    operation(13, "shirudo-test-tree-skip", this_node, skip_unload_artifact,
              op="delete"),
    # t7107: fixes as a publisher writes it, then fixes no publisher
    # writes, on a delete and on an operation without a match.
    operation(14, "shirudo-test-tree-skip", this_node, skip_artifact,
              fixes=["EXAMPLE-0101"]),
    operation(15, "shirudo-test-tree-skip", this_node, skip_unload_artifact,
              op="delete",
              fixes={"not": ["an", "array"], "n": [1, None, "\u0007"]}),
    operation(16, "shirudo-test-tree-match", other_node, match_artifact,
              fixes=["", "B", "A", "A", "x y\n"] +
                    ["ID-%d" % i for i in range(17)]),
    # t7109: an add, a delete and an add this node takes, then three it
    # passes over, the masks of node A and node B of the release example.
    operation(17, "shirudo-test-tree-match", this_node, match_artifact),
    operation(18, "shirudo-test-tree-match", this_node,
              match_unload_artifact, op="delete"),
    operation(19, "shirudo-test-tree-match", this_node, match_artifact),
    operation(20, "shirudo-test-tree-skip", other_node, skip_artifact),
    operation(21, "shirudo-test-tree-skip", other_node,
              skip_unload_artifact, op="delete"),
    operation(22, "shirudo-test-tree-skip", other_node, skip_artifact),
    # t7112: a Java upatch added and deleted.
    operation(23, "shirudo-test-java", this_node, java_artifact),
    operation(24, "shirudo-test-java", this_node, java_unload_artifact,
              op="delete"),
    # t7127: a base the node skips for its uprobe target, then its config.
    operation(25, "shirudo-test-config-absent", this_node,
              config_absent_artifact),
    operation(26, "shirudo-test-config-absent-a", this_node,
              config_absent_a_artifact),
]
heads = {"stable": 2, "updated": 3, "deleted": 4, "restored": 5,
         "kconfig": 6, "reloaded": 7, "outcomes": 10, "stopped": 12,
         "fetched": 13, "fixes": 16, "keepalive": 19, "unmatched": 22,
         "java-added": 23, "java-deleted": 24, "config-skipped": 26}
for generation, (reference, head) in enumerate(heads.items(), start=1):
    publication = {
        "schema": 1,
        "tree_id": "shirudo-test-tree",
        "generation": generation,
        "base": {"seq": 0},
        "operations": operations[:head],
        "head": {"seq": head},
    }
    payloads.with_name(payloads.name + "-" + reference + ".json") \
        .write_bytes(json.dumps(publication, separators=(",", ":"))
                     .encode())

# A second tree, which t7118 has a node leave the first one for: its one
# operation loads what the first tree loads at seq 3 and nothing else.
moved = {
    "schema": 1,
    "tree_id": "shirudo-test-move",
    "generation": 1,
    "base": {"seq": 0},
    "operations": [operation(1, "shirudo-test-tree-skip", this_node,
                             skip_artifact)],
    "head": {"seq": 1},
}
payloads.with_name(payloads.name + "-move-stable.json") \
    .write_bytes(json.dumps(moved, separators=(",", ":")).encode())

# Its next generation accepts the nodes of the first tree, so t7119 has a
# tree service move a node to it.
accepting = {
    "schema": 1,
    "tree_id": "shirudo-test-move",
    "generation": 2,
    "accepts": ["shirudo-test-tree"],
    "base": {"seq": 0},
    "operations": moved["operations"],
    "head": {"seq": 1},
}
payloads.with_name(payloads.name + "-move-accepting.json") \
    .write_bytes(json.dumps(accepting, separators=(",", ":")).encode())
PY

	for reference in stable updated deleted restored kconfig reloaded \
			 outcomes stopped fetched fixes keepalive unmatched \
			 java-added java-deleted config-skipped move-stable \
			 move-accepting; do
		openssl cms -sign -binary -md sha512 \
			-in "$payloads-$reference.json" \
			-signer "$FIXTURE_WORK/trusted/cert.der" \
			-inkey "$FIXTURE_WORK/trusted/signing_key.pem" \
			-outform DER -out "$payloads-$reference.sig" \
			-nosmimecap -nocerts -keyid
	done
	# t7128: the stable publication signed by the boot signer, which the
	# scope of config-tree-scoped allows no tree publications.
	cp "$payloads-stable.json" "$payloads-scoped.json"
	openssl cms -sign -binary -md sha512 \
		-in "$payloads-scoped.json" \
		-signer "$FIXTURE_WORK/own/cert.der" \
		-inkey "$FIXTURE_WORK/own/signing_key.pem" \
		-outform DER -out "$payloads-scoped.sig" \
		-nosmimecap -nocerts -keyid

	python3 - "$registry_dir" "$payloads" <<'PY'
import hashlib
import json
import pathlib
import sys

registry, payloads = map(pathlib.Path, sys.argv[1:3])

def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()

def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)

# The manifest in the form bpm tree append writes, which a target takes
# and no other: the same keys in the same order, with the empty config.
empty_config = b"{}"
for reference in ("stable", "updated", "deleted", "restored", "kconfig",
                  "reloaded", "outcomes", "stopped", "fetched", "fixes",
                  "keepalive", "unmatched", "java-added", "java-deleted",
                  "config-skipped", "move-stable", "move-accepting",
                  "scoped"):
    # The second tree has a repository of its own.
    repo = registry / "shirudo" / "upatch-tree"
    tag = reference
    if reference.startswith("move-"):
        repo = registry / "shirudo" / "upatch-tree-move"
        tag = reference[len("move-"):]
    write(repo / "blobs" / digest(empty_config), empty_config)
    stem = payloads.name + "-" + reference
    payload = payloads.with_name(stem + ".json").read_bytes()
    signature = payloads.with_name(stem + ".sig").read_bytes()
    payload_digest = digest(payload)
    signature_digest = digest(signature)
    write(repo / "blobs" / payload_digest, payload)
    write(repo / "blobs" / signature_digest, signature)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.shirudo.upatch.tree.v1",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json",
                   "digest": digest(empty_config),
                   "size": len(empty_config)},
        "layers": [
            {"mediaType": "application/vnd.shirudo.upatch.tree.v1+json",
             "digest": payload_digest, "size": len(payload)},
            {"mediaType": "application/vnd.shirudo.upatch.tree.signature.v1",
             "digest": signature_digest, "size": len(signature)},
        ],
    }
    write(repo / "manifests" / tag,
          json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
PY
}
# keep_publication <repo> <k>: what the reference stable of the test
# registry's repository <repo> names, a head, as g<k>, and the segment that
# head names, or the publication itself where it holds its operations, as
# s<k>.
keep_publication()
{
	local segment

	cp "$1/manifests/stable" "$1/manifests/g$2" &&
	segment=$(python3 "$REPO_ROOT/testing/helper/tree_head.py" "$1") &&
	cp "$segment" "$1/manifests/s$2"
}

# build_tree_limit <work> <port> <builder> <bpm tree command...>: one
# operation more than the target of the bundle holds upatches, and the
# unload directive of the first upatch, which the test unloads by hand.
# The appends that fill the target are tagged g01 and up and the one past
# it comes last; appends says how many there are and cap what the target
# holds.
build_tree_limit()
{
	local work="$1/limit" port="$2" builder="$3"
	local repo="$TMP_DIR/fixtures/segments-oci/shirudo/limit"
	local n=0 pkg=0 name payload k size tag
	shift 3

	mkdir -p "$work"
	"$builder" "$REPO_ROOT/testing/fixtures/status-many.bpf.c" \
		-o "$work/one.upatch" --name one --emit-artifacts \
		--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
		--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
		--keys-dir "$FIXTURE_WORK/trusted" >/dev/null || return 1
	while [ "$n" -le "$upatch_limit" ]; do
		pkg=$((pkg + 1))
		tag=$(printf '%02d' "$pkg")
		size=$((upatch_limit - n))
		[ "$size" -le 128 ] || size=128
		[ "$size" -gt 0 ] || size=1
		mkdir "$work/limit-$tag"
		cat >"$work/limit-$tag/Beefile" <<-EOF
		[package]
		name = "limit-$tag"
		description = "The upatches of the tree that t7123 follows past the limit of loaded upatches"
		license = "GPL-2.0 OR BSD-2-Clause"
		authors = ["Authors of shirudo"]
		EOF
		for k in $(seq "$size"); do
			n=$((n + 1))
			name=$(printf 'shirudo-test-limit-%04d' "$n")
			cp "$work/one.o" "$work/limit-$tag/$name.bpf.o"
			cat >>"$work/limit-$tag/Beefile" <<-EOF

			[[upatches]]
			source = "$name.bpf.o"

			[upatches.tree]
			id = "$name"
			EOF
		done
		(
			cd "$work"
			SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm build \
				"$work/limit-$tag" --version 1.0.0 \
				--keys-dir "$FIXTURE_WORK/trusted" >/dev/null
		) || return 1
		"$@" append "$work/limit-$tag-1.0.0.bee" \
			"oci://127.0.0.1:$port/shirudo/limit" \
			--keys-dir "$FIXTURE_WORK/trusted" \
			--tree-id shirudo-test-limit --op add >/dev/null || return 1
		keep_publication "$repo" "$tag"
	done
	echo "$pkg" >"$repo/appends"
	echo "$upatch_limit" >"$repo/cap"
	# A payload covers its upatch's name, so the directive takes the
	# digest of a build under the name the package gave the first one.
	"$builder" "$work/one.o" -o "$work/first.upatch" \
		--name shirudo-test-limit-0001 \
		--keys-dir "$FIXTURE_WORK/trusted" >/dev/null || return 1
	payload=$("$REPO_ROOT/shirudo" upatch info "$work/first.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])') ||
		return 1
	"$builder" --unload shirudo-test-limit-0001 --payload-sha256 "$payload" \
		-o "$TMP_DIR/fixtures/shirudo-test-limit-0001.unload.upatch" \
		--keys-dir "$FIXTURE_WORK/trusted" >/dev/null
}

# The trees t7117 holds a upatch's unload to: the node's own, which adds
# shirudo-test-tree-match, then an operation of its own and its delete;
# another tree that adds and deletes the same payload; and a source the
# node's tree was forked from at seq 1, under the same tree ID, which
# deletes it at seq 2. Each publication is a manifest named for it. t7134
# takes held-1, which adds shirudo-test-uprobe-root, then held-2, which
# deletes it, in a VM of its own. t7132 has the node leave its own tree
# for next, a third tree that adds shirudo-test-tree-skip alone, and t7133
# takes next-2, which deletes it, then next-3, which adds it again.
build_tree_bound_registry()
{
	local registry="$TMP_DIR/fixtures/bound-oci"
	local payloads="$FIXTURE_WORK/bound-payload"
	local name

	python3 - "$registry" "$payloads" \
		"$TMP_DIR/fixtures/shirudo-test-tree-match.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-tree-match.unload.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-tree-skip.upatch" \
		"$tree_match_payload" "$tree_match_unload_payload" \
		"$tree_skip_payload" \
		"$TMP_DIR/fixtures/shirudo-test-uprobe-root.upatch" \
		"$TMP_DIR/fixtures/shirudo-test-uprobe-root.unload.upatch" \
		"$uprobe_root_payload" "$uprobe_root_unload_payload" \
		"$TMP_DIR/fixtures/shirudo-test-tree-skip.unload.upatch" \
		"$tree_skip_unload_payload" <<'PY'
import hashlib
import json
import pathlib
import sys

registry, payloads, match, match_unload, skip = map(pathlib.Path,
                                                    sys.argv[1:6])
match_payload, match_unload_payload, skip_payload = sys.argv[6:9]
probe, probe_unload = map(pathlib.Path, sys.argv[9:11])
probe_payload, probe_unload_payload = sys.argv[11:13]
skip_unload, skip_unload_payload = pathlib.Path(sys.argv[13]), sys.argv[14]

def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()

def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)

def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()

def artifact(repository, path, payload_sha256):
    body = path.read_bytes()
    layer = {"mediaType": "application/vnd.shirudo.upatch.v1",
             "digest": digest(body), "size": len(body),
             "annotations": {"org.opencontainers.image.title": path.name}}
    manifest = compact({"schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "layers": [layer]})
    root = registry.joinpath(*repository.split("/"))
    write(root / "manifests" / digest(manifest), manifest)
    write(root / "blobs" / layer["digest"], body)
    return {"repository": "oci://127.0.0.1:5443/" + repository,
            "manifest_digest": digest(manifest),
            "layer_digest": layer["digest"],
            "payload_sha256": "sha256:" + payload_sha256}

def operation(seq, op, name, artifact_info):
    unsigned = {"seq": seq, "op": op, "id": name, "selector": {},
                "artifact": artifact_info}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"))
    return dict(unsigned, operation_digest=digest(canonical.encode()))

add = artifact("shirudo/tree-match", match, match_payload)
delete = artifact("shirudo/tree-match-unload", match_unload,
                  match_unload_payload)
other = artifact("shirudo/tree-skip", skip, skip_payload)
MATCH, SKIP = "shirudo-test-tree-match", "shirudo-test-tree-skip"
own = [operation(1, "add", MATCH, add), operation(2, "add", SKIP, other),
       operation(3, "delete", MATCH, delete)]
deleted = [operation(1, "add", MATCH, add),
           operation(2, "delete", MATCH, delete)]
PROBE = "shirudo-test-uprobe-root"
held = [operation(1, "add", PROBE,
                  artifact("shirudo/uprobe-root", probe, probe_payload)),
        operation(2, "delete", PROBE,
                  artifact("shirudo/uprobe-root-unload", probe_unload,
                           probe_unload_payload))]
next_ops = [operation(1, "add", SKIP, other),
            operation(2, "delete", SKIP,
                      artifact("shirudo/tree-skip-unload", skip_unload,
                               skip_unload_payload)),
            operation(3, "add", SKIP, other)]
publications = {
    "own-1": ("shirudo-test-bound", 1, own[:1]),
    "own-2": ("shirudo-test-bound", 2, own[:2]),
    "own-3": ("shirudo-test-bound", 3, own),
    "other": ("shirudo-test-bound-other", 2, deleted),
    "source": ("shirudo-test-bound", 9, deleted),
    "held-1": ("shirudo-test-bound", 1, held[:1]),
    "held-2": ("shirudo-test-bound", 2, held),
    "next": ("shirudo-test-bound-next", 1, next_ops[:1]),
    "next-2": ("shirudo-test-bound-next", 2, next_ops[:2]),
    "next-3": ("shirudo-test-bound-next", 3, next_ops),
}
for name, (tree_id, generation, operations) in publications.items():
    write(payloads.with_name(payloads.name + "-" + name + ".json"),
          compact({"schema": 1, "tree_id": tree_id,
                   "generation": generation, "base": {"seq": 0},
                   "operations": operations,
                   "head": {"seq": operations[-1]["seq"]}}))
PY

	for name in own-1 own-2 own-3 other source held-1 held-2 next next-2 \
		next-3; do
		openssl cms -sign -binary -md sha512 \
			-in "$payloads-$name.json" \
			-signer "$FIXTURE_WORK/trusted/cert.der" \
			-inkey "$FIXTURE_WORK/trusted/signing_key.pem" \
			-outform DER -out "$payloads-$name.sig" \
			-nosmimecap -nocerts -keyid
	done

	python3 - "$registry" "$payloads" <<'PY'
import hashlib
import json
import pathlib
import sys

registry, payloads = map(pathlib.Path, sys.argv[1:3])
repo = registry / "shirudo" / "upatch-tree"

def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()

def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)

# The manifest in the form bpm tree append writes, the one a target takes:
# its keys sorted.
empty_config = b"{}"
write(repo / "blobs" / digest(empty_config), empty_config)
for name in ("own-1", "own-2", "own-3", "other", "source", "held-1",
             "held-2", "next", "next-2", "next-3"):
    stem = payloads.name + "-" + name
    document = payloads.with_name(stem + ".json").read_bytes()
    signature = payloads.with_name(stem + ".sig").read_bytes()
    write(repo / "blobs" / digest(document), document)
    write(repo / "blobs" / digest(signature), signature)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.shirudo.upatch.tree.v1",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json",
                   "digest": digest(empty_config),
                   "size": len(empty_config)},
        "layers": [
            {"mediaType": "application/vnd.shirudo.upatch.tree.v1+json",
             "digest": digest(document), "size": len(document)},
            {"mediaType": "application/vnd.shirudo.upatch.tree.signature.v1",
             "digest": digest(signature), "size": len(signature)},
        ],
    }
    write(repo / "manifests" / name,
          json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
PY
}

# The publication t7137 takes, defer-1 beside those of
# build_tree_bound_registry(): own-2, whose two upatches are not marked as
# only observing, with one more add, of a upatch that is.
build_tree_deferred_publication()
{
	python3 - "$TMP_DIR/fixtures/bound-oci/shirudo" \
		"$TMP_DIR/fixtures/shirudo-test-observer.upatch" \
		"$FIXTURE_WORK/trusted" \
		"$("$REPO_ROOT/shirudo" upatch info --json \
			"$TMP_DIR/fixtures/shirudo-test-observer.upatch")" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

root, upatch, keys = map(pathlib.Path, sys.argv[1:4])
payload = json.loads(sys.argv[4])["payload_sha256"]
tree = root / "upatch-tree"

def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()

def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

def layer(repository, body, **fields):
    path = repository / "blobs" / digest(body)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return dict(fields, digest=digest(body), size=len(body))

manifest = json.loads((tree / "manifests" / "own-2").read_bytes())
document = json.loads(
    (tree / "blobs" / manifest["layers"][0]["digest"]).read_bytes())

body = layer(root / "observer", upatch.read_bytes(),
             mediaType="application/vnd.shirudo.upatch.v1",
             annotations={"org.opencontainers.image.title": upatch.name})
artifact = compact({"schemaVersion": 2, "mediaType": manifest["mediaType"],
                    "layers": [body]})
(root / "observer" / "manifests").mkdir()
(root / "observer" / "manifests" / digest(artifact)).write_bytes(artifact)

add = {"seq": 3, "op": "add", "id": "shirudo-test-observer", "selector": {},
       "artifact": {"repository": "oci://127.0.0.1:5443/shirudo/observer",
                    "manifest_digest": digest(artifact),
                    "layer_digest": body["digest"],
                    "payload_sha256": "sha256:" + payload}}
document["operations"].append(dict(add, operation_digest=digest(compact(add))))
document["head"]["seq"] = 3
signed = compact(document)
signature = subprocess.run(
    ["openssl", "cms", "-sign", "-binary", "-md", "sha512", "-signer",
     keys / "cert.der", "-inkey", keys / "signing_key.pem", "-outform",
     "DER", "-nosmimecap", "-nocerts", "-keyid"],
    input=signed, capture_output=True, check=True).stdout
manifest["layers"] = [layer(tree, body, mediaType=old["mediaType"])
                      for old, body in zip(manifest["layers"],
                                           (signed, signature))]
(tree / "manifests" / "defer-1").write_bytes(compact(manifest))
PY
}

# The tree t7108 walks: one operation per append with --segment-ops 2, so
# segments of two, published by bpm tree append to a registry on the
# loopback. The head each append leaves stays as g<k> and the segment it
# names as s<k>, and the test moves the reference the target follows from
# one head to the next. Its artifacts name the registry's port, so the
# guest serves the copy on the same one.
build_tree_segments_registry()
{
	local work="$FIXTURE_WORK/segments"
	local registry="$TMP_DIR/fixtures/segments-oci"
	local repo="$registry/shirudo/segments"
	local builder="$REPO_ROOT/tools/shirudo-build/shirudo-build"
	local empty="$registry/shirudo/empty"
	local pid port pkg op k into tag
	local -a tree

	mkdir -p "$work"
	for pkg in match other; do
		mkdir "$work/seg-$pkg"
		cp "$REPO_ROOT/testing/fixtures/segments/seg-$pkg/"* "$work/seg-$pkg/"
		ln -s "$REPO_ROOT/vendor" "$work/seg-$pkg/vendor"
		ln -s "$REPO_ROOT/bpf" "$work/seg-$pkg/bpf"
		(
			cd "$work"
			SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm build \
				"$work/seg-$pkg" --version 1.0.0 \
				--keys-dir "$FIXTURE_WORK/trusted" \
				--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" >/dev/null
		)
	done
	port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
	python3 "$REPO_ROOT/testing/helper/test-oci-registry.py" \
		--root "$registry" --port "$port" --writable \
		--ready-file "$work/ready" &
	pid=$!
	for k in $(seq 50); do
		[ -e "$work/ready" ] && break
		sleep 0.1
	done
	[ -e "$work/ready" ] || die "the segment registry did not start"
	# k = 1, 2, 0 mod 3: add the upatch this node takes, add one it does
	# not, delete the first.
	for k in $(seq 28); do
		case $((k % 3)) in
		1) pkg=match op=add ;;
		2) pkg=other op=add ;;
		*) pkg=match op=delete ;;
		esac
		env -u BPM_OCI_CA_FILE -u BPM_OCI_USERNAME -u BPM_OCI_PASSWORD \
			BPM_OCI_SCHEME=http REGISTRY_AUTH_FILE="$work/absent-auth.json" \
			NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
			SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm tree append \
			"$work/seg-$pkg-1.0.0.bee" \
			"oci://127.0.0.1:$port/shirudo/segments" \
			--keys-dir "$FIXTURE_WORK/trusted" --tree-id shirudo-test-segments \
			--segment-ops 2 --op "$op" >/dev/null ||
			{ kill "$pid"; die "bpm tree append $k of the segment tree failed"; }
		keep_publication "$repo" "$k"
	done
	# The tree t7120 follows, in a repository of its own: bpm tree create
	# publishes it without operations, and two appends add and delete
	# the upatch this node takes. What create and each append leave stays
	# as g1 to g3, and the segment each names as s1 to s3. Two appends
	# more add it again and, with --segment-ops 3, delete it after a seal:
	# s5 starts at seq 3 and names the snapshot there, which holds the
	# add, as a publisher without heads left a tree, for t7126.
	tree=(env -u BPM_OCI_CA_FILE -u BPM_OCI_USERNAME -u BPM_OCI_PASSWORD
	      BPM_OCI_SCHEME=http REGISTRY_AUTH_FILE="$work/absent-auth.json"
	      NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 SHIRUDO_BUILD="$builder"
	      "$REPO_ROOT/shirudo" bpm tree)
	"${tree[@]}" create "oci://127.0.0.1:$port/shirudo/empty" \
		--keys-dir "$FIXTURE_WORK/trusted" \
		--tree-id shirudo-test-empty >/dev/null ||
		{ kill "$pid"; die "bpm tree create of the empty tree failed"; }
	keep_publication "$empty" 1
	k=1
	for op in add delete; do
		k=$((k + 1))
		"${tree[@]}" append "$work/seg-match-1.0.0.bee" \
			"oci://127.0.0.1:$port/shirudo/empty" \
			--keys-dir "$FIXTURE_WORK/trusted" \
			--tree-id shirudo-test-empty --op "$op" >/dev/null ||
			{ kill "$pid"; die "bpm tree append $op to the empty tree failed"; }
		keep_publication "$empty" "$k"
	done
	for op in add delete; do
		k=$((k + 1))
		"${tree[@]}" append "$work/seg-match-1.0.0.bee" \
			"oci://127.0.0.1:$port/shirudo/empty" \
			--keys-dir "$FIXTURE_WORK/trusted" \
			--tree-id shirudo-test-empty --op "$op" --segment-ops 3 \
			>/dev/null ||
			{ kill "$pid"; die "bpm tree append $op to the empty tree failed"; }
		keep_publication "$empty" "$k"
	done
	# The tree t7123 follows, in a repository of its own: one upatch
	# more than the target of this bundle holds, each an add every node
	# selects. The one program is compiled once and packaged under up
	# to 128 names at a time.
	build_tree_limit "$work" "$port" "$builder" "${tree[@]}" ||
		{ kill "$pid"; die "the tree past the limit of loaded upatches was not built"; }
	# The guest has no shirudo-build: t7108 checks what bpm tree show
	# --walk printed of the whole tree here against the copy it serves.
	env -u BPM_OCI_CA_FILE -u BPM_OCI_USERNAME -u BPM_OCI_PASSWORD \
		BPM_OCI_SCHEME=http REGISTRY_AUTH_FILE="$work/absent-auth.json" \
		NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
		SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm tree show \
		"oci://127.0.0.1:$port/shirudo/segments" \
		--cert "$FIXTURE_WORK/trusted/cert.der" --walk \
		>"$TMP_DIR/fixtures/segments-show-walk.json" ||
		{ kill "$pid"; die "bpm tree show --walk of the segment tree failed"; }
	kill "$pid"
	wait "$pid" 2>/dev/null || :
	printf '%s\n' "$port" >"$registry/port"

	# What the publisher refuses to write, re-signed as a registry that
	# holds the operator's key could: t7108's forks and a broken link.
	python3 - "$repo" "$work" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
DOC = "application/vnd.shirudo.upatch.tree.v1+json"


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def manifest(ref):
    return (repo / "manifests" / ref).read_bytes()


def document(ref):
    layers = json.loads(manifest(ref))["layers"]
    blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
    return json.loads((repo / "blobs" / blob["digest"]).read_bytes())


def with_digest(op):
    canonical = {k: v for k, v in op.items()
                 if k not in ("operation_digest", "fixes")}
    body = json.dumps(canonical, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()
    return dict(canonical, operation_digest=digest(body))


# s<k> is the segment the head g<k> names, of generation 2k - 1: the
# documents below stand in such a segment at the reference, as a node
# takes one, each of the generation of the segment it replaces.
s20, s22, s24 = document("s20"), document("s22"), document("s24")
pred = {"schema": 1, "tree_id": s20["tree_id"], "generation": 43,
        "parent_manifest_digest": digest(manifest("g21")),
        "base": {"seq": 20,
                 "segment_manifest_digest": digest(manifest("s20")),
                 "history_root": "ab" * 32},
        "operations": s22["operations"], "head": {"seq": 22}}
forked = dict(s20["operations"][0], selector={"labels": {"env": ["forked"]}})
docs = {
    # A predecessor that starts from another history than the node's.
    "fork-pred": pred,
    # The segment the node is in, its first operation not the one nodes
    # took, the direct successor of the head g20.
    "fork-prefix": {"schema": 1, "tree_id": s20["tree_id"], "generation": 41,
                    "parent_manifest_digest": digest(manifest("g20")),
                    "base": s20["base"],
                    "operations": [with_digest(forked), s20["operations"][1],
                                   s22["operations"][0]],
                    "head": {"seq": 21}},
    # A segment that names a sealed one ending a step before its base.
    "head-gap": {"schema": 1, "tree_id": s20["tree_id"], "generation": 47,
                 "parent_manifest_digest": digest(manifest("g23")),
                 "base": {"seq": 23,
                          "segment_manifest_digest": digest(manifest("s22")),
                          "history_root": "cd" * 32},
                 "operations": [s24["operations"][1]], "head": {"seq": 24}},
}
for name, doc in docs.items():
    (work / (name + ".json")).write_bytes(
        json.dumps(doc, separators=(",", ":")).encode())
PY
	# legacy-g<k>: the tree as a publisher that wrote no snapshot and no
	# head left it, segment s<k> at the reference with the generation of
	# the head g<k>, each naming the one before, for a join by a walk, and
	# legacy-g5 naming legacy-g4 as its parent, one generation on, for a
	# node whose state names that one.
	# named-g5, named-g6 and named-g8: the heads g5, g6 and g8 naming the
	# snapshot at their seq, as a publisher that gave every head one left
	# them, for a join through the snapshot the reference names. The
	# snapshot at an even seq k is the one s<k+1> names, whose segment
	# starts there; the one at seq 5 is written here. named-g5 takes
	# generation 9, one below g5: s6, of generation 11, names g5 as its
	# parent, which a node that joined through named-g5 at generation 10
	# would hold s6 to as its direct successor.
	# miscount-g5: named-g5 saying of its snapshot that it holds one
	# operation more than it does. legacy-g3 of the empty tree: its
	# segment s3, which holds both of its operations from seq 0, with the
	# generation of the head g3, for a node that left the tree at that
	# head to come back to by a walk. old-s2: the segment s2 signed, as a
	# publisher that signed every segment left it at the reference. old-s5
	# and old-g5 of the empty tree: its segment s5 signed the same way,
	# and the head g5 naming that copy.
	for name in fork-pred fork-prefix head-gap fork-base \
		legacy-g4 legacy-g5 legacy-g6 legacy-g8 legacy-g9 \
		named-g5 named-g6 named-g8 miscount-g5 empty-legacy-g3 old-s2 empty-old-s5 empty-old-g5; do
		into=$repo tag=$name
		case $name in
		old-*|empty-old-*)
			[ "$name" = "${name#empty-}" ] || into=$empty
			tag=${name#empty-}
			python3 - "$into" "$work" "$name" "$tag" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
name, tag = sys.argv[3:5]
DOC = "application/vnd.shirudo.upatch.tree.v1+json"


def document(ref):
    layers = json.loads((repo / "manifests" / ref).read_bytes())["layers"]
    blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
    return json.loads((repo / "blobs" / blob["digest"]).read_bytes())


doc = document(tag[len("old-"):])
if tag == "old-g5":
    copy = (repo / "manifests" / "old-s5").read_bytes()
    copy = "sha256:" + hashlib.sha256(copy).hexdigest()
    doc["parent_manifest_digest"] = copy
    doc["base"]["segment_manifest_digest"] = copy
(work / (name + ".json")).write_bytes(
    json.dumps(doc, separators=(",", ":")).encode())
PY
			;;
		empty-legacy-g3)
			into=$empty tag=legacy-g3
			python3 - "$empty" "$work" <<'PY'
import json
import pathlib
import sys

empty, work = map(pathlib.Path, sys.argv[1:3])
DOC = "application/vnd.shirudo.upatch.tree.v1+json"


def document(ref):
    layers = json.loads((empty / "manifests" / ref).read_bytes())["layers"]
    blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
    return json.loads((empty / "blobs" / blob["digest"]).read_bytes())


doc = document("s3")
doc["generation"] = document("g3")["generation"]
(work / "empty-legacy-g3.json").write_bytes(
    json.dumps(doc, separators=(",", ":")).encode())
PY
			;;
		named-g*)
			python3 - "$repo" "$work" "${name#named-g}" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
k = int(sys.argv[3])
DOC = "application/vnd.shirudo.upatch.tree.v1+json"
SNAP = "application/vnd.shirudo.upatch.tree.snapshot.v1"


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def document(ref, media=DOC):
    layers = json.loads((repo / "manifests" / ref).read_bytes())["layers"]
    blob = [layer for layer in layers if layer["mediaType"] == media][0]
    return json.loads((repo / "blobs" / blob["digest"]).read_bytes())


def snapshot(ref):
    return document(document(ref)["base"]["snapshot"]["manifest_digest"],
                    SNAP + "+json")


def advance(snap, ops, root):
    """What is in effect after ops: a delete drops the adds of its id."""
    kept = list(snap["operations"])
    for op in ops:
        if op["op"] == "add":
            kept.append(op)
        else:
            kept = [o for o in kept if o["id"] != op["id"]]
    return dict(snap, seq=ops[-1]["seq"], history_root=root,
                operations=kept)


def put(body, media):
    config = b"{}"
    for blob in (body, config):
        (repo / "blobs" / digest(blob)).write_bytes(blob)
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": SNAP,
        "config": {"mediaType": "application/vnd.oci.empty.v1+json",
                   "digest": digest(config), "size": len(config)},
        "layers": [{"mediaType": media, "digest": digest(body),
                    "size": len(body)}],
    }, sort_keys=True, separators=(",", ":")).encode()
    name = digest(manifest)
    (repo / "manifests" / name).write_bytes(manifest)
    (repo / "manifests" / ("snapshot-" + name[7:])).write_bytes(manifest)
    return name, len(manifest)


head = document("g%d" % k)
if k % 2 == 0:
    named = document("s%d" % (k + 1))["base"]["snapshot"]
else:
    # Segments of 2 start at even seqs: seq 4 to 6 is one segment, whose
    # snapshot at seq 4 s5 names and at seq 6 s7 names. The rule that
    # makes seq 5 from seq 4 has to make seq 6 as the publisher did.
    at4, at6, ops = snapshot("s5"), snapshot("s7"), document("s6")["operations"]
    made = advance(at4, ops, at6["history_root"])
    assert made == at6, ("snapshot rule", made, at6)
    at5 = advance(at4, ops[:1], head["base"]["history_root"])
    name, _ = put(json.dumps(at5, separators=(",", ":")).encode(),
                  SNAP + "+json")
    named = {"manifest_digest": name, "operations": len(at5["operations"])}
assert head["base"]["seq"] == head["head"]["seq"] == k, head
head["base"]["snapshot"] = named
if k == 5:
    head["generation"] -= 1
(work / ("named-g%d.json" % k)).write_bytes(
    json.dumps(head, separators=(",", ":")).encode())
PY
			;;
		miscount-g5)
			python3 - "$work" <<'PY'
import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
doc = json.loads((work / "named-g5.json").read_bytes())
doc["base"]["snapshot"]["operations"] += 1
(work / "miscount-g5.json").write_bytes(
    json.dumps(doc, separators=(",", ":")).encode())
PY
			;;
		legacy-*)
			python3 - "$repo" "$work" "${name#legacy-g}" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
k = int(sys.argv[3])
DOC = "application/vnd.shirudo.upatch.tree.v1+json"


def manifest(ref):
    return (repo / "manifests" / ref).read_bytes()


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


layers = json.loads(manifest("s%d" % k))["layers"]
blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
doc = json.loads((repo / "blobs" / blob["digest"]).read_bytes())
del doc["base"]["snapshot"]
doc["generation"] = 2 * k
# s2 starts at seq 0 and names no snapshot as it is.
before = {4: "s2", 5: "legacy-g4", 6: "legacy-g4", 8: "legacy-g6",
          9: "legacy-g8"}[k]
doc["base"]["segment_manifest_digest"] = digest(manifest(before))
if k == 5:
    doc["parent_manifest_digest"] = digest(manifest("legacy-g4"))
    before_doc = json.loads((work / "legacy-g4.json").read_bytes())
    doc["generation"] = before_doc["generation"] + 1
(work / ("legacy-g%d.json" % k)).write_bytes(
    json.dumps(doc, separators=(",", ":")).encode())
PY
			;;
		esac
		if [ "$name" = fork-base ]; then
			python3 - "$repo" "$work" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
pred_manifest = (repo / "manifests" / "fork-pred").read_bytes()
pred = json.loads((work / "fork-pred.json").read_bytes())
for layer in json.loads((repo / "manifests" / "s24").read_bytes())["layers"]:
    if layer["mediaType"] == "application/vnd.shirudo.upatch.tree.v1+json":
        s24 = json.loads((repo / "blobs" / layer["digest"]).read_bytes())
root = bytes.fromhex(pred["base"]["history_root"])
for op in pred["operations"]:
    root = hashlib.sha256(b"shirudo-tree-history\0" + root +
                          bytes.fromhex(op["operation_digest"][7:])).digest()
pred_digest = "sha256:" + hashlib.sha256(pred_manifest).hexdigest()
# The segment after the forked predecessor, consistent with it.
doc = {"schema": 1, "tree_id": pred["tree_id"], "generation": 47,
       "parent_manifest_digest": pred_digest,
       "base": {"seq": 22, "segment_manifest_digest": pred_digest,
                "history_root": root.hex()},
       "operations": s24["operations"], "head": {"seq": 24}}
(work / "fork-base.json").write_bytes(
    json.dumps(doc, separators=(",", ":")).encode())
PY
		fi
		openssl cms -sign -binary -md sha512 -in "$work/$name.json" \
			-signer "$FIXTURE_WORK/trusted/cert.der" \
			-inkey "$FIXTURE_WORK/trusted/signing_key.pem" \
			-outform DER -out "$work/$name.sig" \
			-nosmimecap -nocerts -keyid
		python3 - "$into" "$work" "$name" "$tag" <<'PY'
import hashlib
import json
import pathlib
import sys

repo, work = map(pathlib.Path, sys.argv[1:3])
name, tag = sys.argv[3:5]


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


payload = (work / (name + ".json")).read_bytes()
signature = (work / (name + ".sig")).read_bytes()
empty_config = b"{}"
for body in (payload, signature, empty_config):
    (repo / "blobs" / digest(body)).write_bytes(body)
# In the form bpm tree append writes, the one a target takes.
manifest = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "artifactType": "application/vnd.shirudo.upatch.tree.v1",
    "config": {"mediaType": "application/vnd.oci.empty.v1+json",
               "digest": digest(empty_config), "size": len(empty_config)},
    "layers": [
        {"mediaType": "application/vnd.shirudo.upatch.tree.v1+json",
         "digest": digest(payload), "size": len(payload)},
        {"mediaType": "application/vnd.shirudo.upatch.tree.signature.v1",
         "digest": digest(signature), "size": len(signature)},
    ],
}, sort_keys=True, separators=(",", ":")).encode()
for ref in (tag, digest(manifest)):
    (repo / "manifests" / ref).write_bytes(manifest)
PY
	done
}

# A Java agent jar, a load and an unload of it, a BPF unload directive
# that names its payload, and a load of it that a key the target does not
# enroll signed.
build_java_fixture()
{
	local builder="$REPO_ROOT/tools/shirudo-build/shirudo-build"
	local jar="$FIXTURE_WORK/shirudo-test-java.jar"
	local out="$TMP_DIR/fixtures/shirudo-test-java"
	local trusted="$FIXTURE_WORK/trusted"
	local payload

	python3 -I - "$jar" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("META-INF/MANIFEST.MF",
               "Manifest-Version: 1.0\nPremain-Class: shirudo.test.Agent\n"
               "Shirudo-Agent-Version: 1\n\n")
    z.writestr("shirudo/test/Agent.class", b"\xca\xfe\xba\xbe")
PY
	cp "$jar" "$out.jar"
	"$builder" "$jar" -o "$out.upatch" --name shirudo-test-java \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	payload="$("$REPO_ROOT/shirudo" upatch info "$out.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$builder" --unload shirudo-test-java --java --payload-sha256 "$payload" \
		-o "$out.unload.upatch" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	"$builder" --unload shirudo-test-java --payload-sha256 "$payload" \
		-o "$out.bpf-unload.upatch" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	"$builder" "$jar" -o "$out-foreign.upatch" --name shirudo-test-java-foreign \
		--key "$FIXTURE_WORK/foreign/signing_key.pem" \
		--cert "$FIXTURE_WORK/foreign/cert.der"
}

# The java-watch upatch of upatches/java-watch and its unload, and a Java
# upatch of an agent that sets its property and does nothing else, whose
# jar is also a JVM to watch.
# idle_agent_jar JAR RELEASE: the agent of testing/fixtures/java-agent with
# the class that runs every agent, as that release of it.
idle_agent_jar()
{
	local jar="$1" release="$2"
	local work="$FIXTURE_WORK/idle-agent"

	if [[ ! -d "$work/classes" ]]; then
		mkdir -p "$work/classes"
		javac --release 11 -d "$work/classes" \
			"$REPO_ROOT"/testing/fixtures/java-agent/shirudo/test/*.java \
			"$REPO_ROOT"/upatches/java-agent/src/com/shirudo/agent/v1/*.java
	fi
	printf '%s\n' 'Premain-Class: shirudo.test.Idle' \
		'Agent-Class: shirudo.test.Idle' \
		'Shirudo-Agent-Version: 1' >"$work/manifest"
	mkdir -p "$work/$release"
	printf '%s\n' "$release" >"$work/$release/release"
	jar --create --file "$jar" --manifest "$work/manifest" \
		-C "$work/classes" . -C "$work/$release" release
}

build_java_watch_fixture()
{
	local builder="$REPO_ROOT/tools/shirudo-build/shirudo-build"
	local trusted="$FIXTURE_WORK/trusted"
	local out="$TMP_DIR/fixtures"
	local agent=shirudo-test-java-watch
	local payload

	(
		cd "$REPO_ROOT"
		"$builder" upatches/java-watch/java-watch.bpf.c \
			-o "$out/java-watch.upatch" --name java-watch \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	)
	payload="$("$REPO_ROOT/shirudo" upatch info "$out/java-watch.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$builder" --unload java-watch --payload-sha256 "$payload" \
		-o "$out/java-watch.unload.upatch" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"

	idle_agent_jar "$out/idle-agent.jar" 1
	"$builder" "$out/idle-agent.jar" -o "$out/$agent.upatch" --name "$agent" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	payload="$("$REPO_ROOT/shirudo" upatch info "$out/$agent.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$builder" --unload "$agent" --java --payload-sha256 "$payload" \
		-o "$out/$agent.unload.upatch" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"

	# The agent under the same name with another payload, as a later
	# release of it is.
	idle_agent_jar "$FIXTURE_WORK/idle-agent-next.jar" 2
	"$builder" "$FIXTURE_WORK/idle-agent-next.jar" -o "$out/$agent-next.upatch" \
		--name "$agent" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
	payload="$("$REPO_ROOT/shirudo" upatch info "$out/$agent-next.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$builder" --unload "$agent" --java --payload-sha256 "$payload" \
		-o "$out/$agent-next.unload.upatch" \
		--key "$trusted/signing_key.pem" --cert "$trusted/cert.der"
}

build_obs_fixture()
{
	local keys_dir="$1"
	local source_dir="$FIXTURE_WORK/kernel-obs"

	# The fixture watches reserved addresses so attempts against the
	# watch list can be exercised without external network state.
	mkdir -p "$source_dir/decoders"
	for source in \
		kernel-obs.bpf.c obs_common.h obs_table.h obs_priv.bpf.c \
		obs_exec.bpf.c obs_net.bpf.c obs_dns.bpf.c obs_file.bpf.c \
		gen_watch.py gen_file_watch.py file-watch.list; do
		cp "$REPO_ROOT/upatches/kernel-obs/$source" "$source_dir/$source"
	done
	cp "$REPO_ROOT/upatches/kernel-obs/decoders/"*.lua "$source_dir/decoders/"
	cat >"$source_dir/watch.list" <<'EOF'
203.0.113.10/32
2001:db8::10/128
EOF
	python3 "$source_dir/gen_watch.py" \
		"$source_dir/watch.list" "$source_dir/watch_generated.h"
	python3 "$source_dir/gen_file_watch.py" \
		"$source_dir/file-watch.list" "$source_dir/file_watch_generated.h"

	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$source_dir/kernel-obs.bpf.c" \
			-o "$TMP_DIR/fixtures/kernel-obs.upatch" \
			--name kernel-obs --vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
		--key "$keys_dir/signing_key.pem" \
		--cert "$keys_dir/cert.der"
	)
	sed 's/^#define BPF_NO_KFUNC_PROTOTYPES/#define TEST_CRED_ANOMALY\
#define BPF_NO_KFUNC_PROTOTYPES/' \
		"$source_dir/kernel-obs.bpf.c" \
		>"$source_dir/kernel-obs-cred-anomaly.bpf.c"
	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$source_dir/kernel-obs-cred-anomaly.bpf.c" \
			-o "$TMP_DIR/fixtures/kernel-obs-cred-anomaly.upatch" \
			--name kernel-obs --vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der"
	)
}

build_af_alg_block_fixture()
{
	local source_dir="$REPO_ROOT/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail"
	local keys_dir="$1"

	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$source_dir/mitigation/cve-2026-31431-af-alg-block.bpf.c" \
			-o "$TMP_DIR/fixtures/cve-2026-31431-af-alg-block.upatch" \
			--name cve-2026-31431-af-alg-block \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der"
	)
}

build_alg_splice_block_fixture()
{
	local source_dir="$REPO_ROOT/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail"
	local keys_dir="$1"

	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$source_dir/mitigation/cve-2026-31431-alg-splice-block.bpf.c" \
			-o "$TMP_DIR/fixtures/cve-2026-31431-alg-splice-block.upatch" \
			--name cve-2026-31431-alg-splice-block \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der"
	)
}

build_copyfail_detector_fixture()
{
	local source_dir="$REPO_ROOT/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail"
	local keys_dir="$1"

	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$source_dir/observability/cve-2026-31431-copyfail-detector.bpf.c" \
			-o "$TMP_DIR/fixtures/cve-2026-31431-copyfail-detector.upatch" \
			--name cve-2026-31431-copyfail-detector \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$keys_dir/signing_key.pem" \
			--cert "$keys_dir/cert.der"
	)
}

# A package of testing/fixtures/<name>, signed by the trusted key, whose
# upatch the guest finds as shirudo-test-<name>. The other arguments go to
# bpm build.
build_package_fixture()
{
	local name="$1"
	local source_dir="$FIXTURE_WORK/$name"
	local package="$FIXTURE_WORK/$name-1.0.0.bee"
	local suffix

	shift
	mkdir -p "$source_dir"
	cp "$REPO_ROOT/testing/fixtures/$name/Beefile" \
		"$REPO_ROOT/testing/fixtures/$name/$name.bpf.c" \
		"$source_dir/"
	ln -s "$REPO_ROOT/vendor" "$source_dir/vendor"
	ln -s "$REPO_ROOT/bpf" "$source_dir/bpf"
	(
		cd "$FIXTURE_WORK"
		SHIRUDO_BUILD="$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$REPO_ROOT/shirudo" bpm build "$source_dir" \
			--version 1.0.0 --keys-dir "$FIXTURE_WORK/trusted" \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" "$@"
	)
	for suffix in upatch unload.upatch; do
		tar -xOf "$package" "$name-1.0.0/upatches/$name.$suffix" \
			>"$TMP_DIR/fixtures/shirudo-test-$name.$suffix"
	done
}

# Its uprobe target lies on the root disk as well, at a path of its own.
build_uprobe_root_fixture()
{
	(
		cd "$REPO_ROOT"
		"$REPO_ROOT/tools/shirudo-build/shirudo-build" \
			"$REPO_ROOT/testing/fixtures/uprobe-root.bpf.c" \
			-o "$TMP_DIR/fixtures/shirudo-test-uprobe-root.upatch" \
			--name shirudo-test-uprobe-root \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" \
			--extra-cflags "-I$REPO_ROOT/vendor/libbpf" \
			--key "$FIXTURE_WORK/trusted/signing_key.pem" \
			--cert "$FIXTURE_WORK/trusted/cert.der" \
			--uprobe-file /usr/local/lib/shirudo-test-other/uprobe-target=/tmp/shirudo-test-uprobe-target
	)
}

# t6116 loads basic.bpf.c signed again by the trusted key with do_exit
# for do_nanosleep in its attach metadata: metadata that names another
# function than the one its signed loader attaches, as a trusted signer
# could write it.
build_scope_fentry_fixture()
{
	build_fixture basic.bpf.c shirudo-test-scope-fentry "$FIXTURE_WORK/trusted"
	python3 - "$TMP_DIR/fixtures/shirudo-test-scope-fentry.upatch" \
		"$FIXTURE_WORK/trusted" <<'PY'
import hashlib, pathlib, struct, subprocess, sys
path, keys = pathlib.Path(sys.argv[1]), sys.argv[2]
upatch = path.read_bytes()
loader_off, loader_len, sig_off, sig_len = struct.unpack_from("<4I", upatch, 304)
data_off, data_len = struct.unpack_from("<II", upatch, 328)
data = bytearray(upatch[data_off:data_off + data_len])
magic, version, directory, count = struct.unpack_from("<4sIII", data, data_len - 16)
assert magic == b"SGTR" and version == 1
for i in range(count):
    tag, _, off, length = struct.unpack_from("<4sIII", data, directory + 16 * i)
    if tag == b"UPGM":
        break
else:
    raise SystemExit("no signed attach metadata")
at = data.find(b"do_nanosleep\0", off, off + length)
assert at >= 0, "do_nanosleep not in the attach metadata"
data[at:at + 13] = b"do_exit".ljust(13, b"\0")
payload = upatch[loader_off:loader_off + loader_len] + data
sig = subprocess.run(
    ["openssl", "cms", "-sign", "-binary", "-md", "sha512", "-nosmimecap",
     "-nocerts", "-keyid", "-no_signing_time", "-signer", keys + "/cert.der",
     "-inkey", keys + "/signing_key.pem", "-outform", "DER"],
    input=payload, capture_output=True, check=True).stdout
header = bytearray(upatch[:loader_off])
header[272:304] = hashlib.sha256(payload).digest()
struct.pack_into("<I", header, 316, len(sig))
struct.pack_into("<I", header, 328, sig_off + len(sig))
path.write_bytes(bytes(header) + upatch[loader_off:sig_off] + sig + data)
PY
}

# t7135 installs a package a publisher whose key the target does not
# trust built and listed in an index of its own, and its import: bpm
# import checks both against the publisher's certificate and signs the
# upatch again with the trusted key. The report says what payload the
# target must end up running.
build_import_fixture()
{
	local work="$FIXTURE_WORK/import"
	local builder="$REPO_ROOT/tools/shirudo-build/shirudo-build"
	local publisher="$FIXTURE_WORK/publisher"
	local pid port digest registry

	mkdir -p "$work/pkg"
	cp "$REPO_ROOT/testing/fixtures/basic.bpf.c" \
		"$work/pkg/shirudo-test-import.bpf.c"
	printf '[package]\nname = "import-fixture"\n\n[[upatches]]\nsource = "shirudo-test-import.bpf.c"\n' \
		>"$work/pkg/Beefile"
	ln -s "$REPO_ROOT/vendor" "$work/pkg/vendor"
	ln -s "$REPO_ROOT/bpf" "$work/pkg/bpf"
	"$REPO_ROOT/shirudo" genkey --keys-dir "$publisher" >/dev/null
	(
		cd "$work"
		SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm build \
			"$work/pkg" --version 1.0.0 --keys-dir "$publisher" \
			--vmlinux "$REPO_ROOT/vendor/linux/vmlinux.h" >/dev/null
	)
	registry="$work/registry"
	port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
	python3 "$REPO_ROOT/testing/helper/test-oci-registry.py" \
		--root "$registry" --port "$port" --writable \
		--ready-file "$work/ready" &
	pid=$!
	for _ in $(seq 50); do
		[ -e "$work/ready" ] && break
		sleep 0.1
	done
	[ -e "$work/ready" ] || die "the import registry did not start"
	digest=$(env -u BPM_OCI_CA_FILE -u BPM_OCI_USERNAME -u BPM_OCI_PASSWORD \
		BPM_OCI_SCHEME=http REGISTRY_AUTH_FILE="$work/absent-auth.json" \
		NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
		SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm push \
		"$work/import-fixture-1.0.0.bee" \
		"oci://127.0.0.1:$port/publisher/import-fixture" \
		--keys-dir "$publisher" --new-index | cut -d' ' -f2) ||
		{ kill "$pid"; die "bpm push of the import fixture failed"; }
	env -u BPM_OCI_CA_FILE -u BPM_OCI_USERNAME -u BPM_OCI_PASSWORD \
		BPM_OCI_SCHEME=http REGISTRY_AUTH_FILE="$work/absent-auth.json" \
		NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
		SHIRUDO_BUILD="$builder" "$REPO_ROOT/shirudo" bpm import \
		"oci://127.0.0.1:$port/publisher/import-fixture:1.0.0" \
		--package-digest "$digest" --index-cert "$publisher/cert.der" \
		--signer-cert "$publisher/cert.der" \
		--keys-dir "$FIXTURE_WORK/trusted" \
		-o "$TMP_DIR/fixtures/import-fixture-1.0.0.bee" \
		--report "$TMP_DIR/fixtures/import-report.json" ||
		{ kill "$pid"; die "bpm import of the import fixture failed"; }
	kill "$pid"
	wait "$pid" 2>/dev/null || :
	cp "$work/import-fixture-1.0.0.bee" \
		"$TMP_DIR/fixtures/import-publisher-1.0.0.bee"
}

log "building target-test fixtures"
mkdir -p "$TMP_DIR/fixtures/decoders" "$FIXTURE_WORK/trusted" \
	"$FIXTURE_WORK/foreign" "$FIXTURE_WORK/own" "$FIXTURE_WORK/third"
# Fixture keys are ML-DSA-87 like every shirudo key; the OpenSSL that builds
# them must be 3.5 or newer, which the operator build already requires.
"$REPO_ROOT/shirudo" genkey --keys-dir "$FIXTURE_WORK/trusted" >/dev/null
"$REPO_ROOT/shirudo" genkey --keys-dir "$FIXTURE_WORK/foreign" >/dev/null
"$REPO_ROOT/shirudo" genkey --keys-dir "$FIXTURE_WORK/own" >/dev/null
"$REPO_ROOT/shirudo" genkey --keys-dir "$FIXTURE_WORK/third" >/dev/null

"${CC:-cc}" -O0 -g -Wl,--build-id=sha1 \
	-o /tmp/shirudo-test-uprobe-target \
	"$REPO_ROOT/testing/fixtures/uprobe-target.c"
"${CC:-cc}" -O2 -g -Wl,--build-id=sha1 \
	-o /tmp/shirudo-test-usdt-target \
	"$REPO_ROOT/testing/fixtures/usdt-target.c"

pids=()
if [[ -d "$FIXTURE_WORK/rust-objects" ]]; then
	for object in "$FIXTURE_WORK"/rust-objects/*.bpf.o; do
		name=${object##*/}
		queue_fixture build_rust_fixture "${name%.bpf.o}"
	done
fi
queue_fixture build_fixture basic.bpf.c shirudo-test-basic "$FIXTURE_WORK/trusted"
queue_fixture build_fixture basic.bpf.c shirudo-test-lifecycle "$FIXTURE_WORK/trusted"
queue_fixture build_fixture basic.bpf.c shirudo-test-tree-match "$FIXTURE_WORK/trusted"
queue_fixture build_fixture basic.bpf.c shirudo-test-tree-skip "$FIXTURE_WORK/trusted"
queue_fixture build_fixture observer.bpf.c shirudo-test-observer "$FIXTURE_WORK/trusted"
queue_fixture build_fixture observer.bpf.c shirudo-test-observer-hand "$FIXTURE_WORK/trusted"
queue_fixture build_fixture marker.bpf.c shirudo-test-marker "$FIXTURE_WORK/trusted"
queue_fixture build_fixture label-kfunc.bpf.c shirudo-test-label-kfunc-1 "$FIXTURE_WORK/trusted" -DLABEL_KFUNC=1
queue_fixture build_fixture label-kfunc.bpf.c shirudo-test-label-kfunc-2 "$FIXTURE_WORK/trusted" -DLABEL_KFUNC=2
queue_fixture build_fixture label-kfunc.bpf.c shirudo-test-label-kfunc-3 "$FIXTURE_WORK/trusted" -DLABEL_KFUNC=3
queue_fixture build_fixture label-kfunc-loader.bpf.c shirudo-test-label-kfunc-loader "$FIXTURE_WORK/trusted"
queue_fixture build_fixture map-export.bpf.c shirudo-test-map-export "$FIXTURE_WORK/trusted"
queue_fixture build_fixture map-by-id.bpf.c shirudo-test-map-by-id "$FIXTURE_WORK/trusted"
queue_fixture build_fixture otel-backend.bpf.c shirudo-test-otel-backend "$FIXTURE_WORK/trusted"
queue_fixture build_fixture serialized-metric.bpf.c shirudo-test-serialized-metric "$FIXTURE_WORK/trusted"
queue_fixture build_fixture serialized-metric.bpf.c shirudo-test-sealed-counters "$FIXTURE_WORK/trusted" \
	'-DFIXTURE_NAME="shirudo-test-sealed-counters"' --confidential
queue_fixture build_fixture arena-tree-serializer.bpf.c shirudo-test-arena-tree "$FIXTURE_WORK/trusted"
queue_fixture build_fixture uprobe-multi.bpf.c shirudo-test-uprobe-multi "$FIXTURE_WORK/trusted"
queue_fixture build_fixture uretprobe-multi.bpf.c shirudo-test-uretprobe-multi "$FIXTURE_WORK/trusted"
queue_fixture build_fixture uprobe-multi-sleepable.bpf.c shirudo-test-uprobe-multi-sleepable "$FIXTURE_WORK/trusted"
queue_fixture build_fixture uprobe.bpf.c shirudo-test-uprobe "$FIXTURE_WORK/trusted"
queue_fixture build_fixture uretprobe.bpf.c shirudo-test-uretprobe "$FIXTURE_WORK/trusted"
queue_fixture build_fixture kprobe-multi.bpf.c shirudo-test-kprobe-multi "$FIXTURE_WORK/trusted"
queue_fixture build_fixture kprobe-multi-module.bpf.c shirudo-test-kprobe-multi-module "$FIXTURE_WORK/trusted"
queue_fixture build_fixture kprobe-multi-missing.bpf.c shirudo-test-kprobe-multi-missing "$FIXTURE_WORK/trusted"
queue_fixture build_fixture status-many.bpf.c shirudo-test-tracepoint "$FIXTURE_WORK/trusted"
queue_fixture build_fixture fentry-fexit.bpf.c shirudo-test-fentry-fexit "$FIXTURE_WORK/trusted"
queue_fixture build_fixture fmod-ret.bpf.c shirudo-test-fmod-ret "$FIXTURE_WORK/trusted"
queue_fixture build_fixture fmod-ret-tagged.bpf.c shirudo-test-fmod-ret-tagged "$FIXTURE_WORK/trusted"
queue_fixture build_fixture fmod-ret-unlisted.bpf.c shirudo-test-fmod-ret-unlisted "$FIXTURE_WORK/trusted"
# The entry point of a system call carries the architecture in its name.
case "$TEST_VM_ARCH" in
aarch64) fixture_arch=arm64 ;;
*) fixture_arch=x86 ;;
esac
queue_fixture build_fixture sleepable.bpf.c shirudo-test-sleepable "$FIXTURE_WORK/trusted" \
	"-D__TARGET_ARCH_$fixture_arch"
# usdt.bpf.h reads the instruction pointer through bpf_tracing.h.
queue_fixture build_fixture usdt.bpf.c shirudo-test-usdt "$FIXTURE_WORK/trusted" \
	"-D__TARGET_ARCH_$fixture_arch"
queue_fixture build_fixture usdt-sleepable.bpf.c shirudo-test-usdt-sleepable "$FIXTURE_WORK/trusted" \
	"-D__TARGET_ARCH_$fixture_arch"
queue_fixture build_fixture scope-netfilter.bpf.c shirudo-test-scope-netfilter "$FIXTURE_WORK/trusted"
queue_fixture build_fixture scope-cgroup.bpf.c shirudo-test-scope-cgroup "$FIXTURE_WORK/trusted"
queue_fixture build_fixture scope-kprobe.bpf.c shirudo-test-scope-kprobe "$FIXTURE_WORK/trusted"
queue_fixture build_scope_fentry_fixture
queue_fixture build_fixture xdp-virtual.bpf.c shirudo-test-xdp-virtual "$FIXTURE_WORK/trusted"
queue_fixture build_fixture xdp-virtual.bpf.c shirudo-test-xdp-conflict "$FIXTURE_WORK/trusted"
queue_fixture build_fixture xdp-vm.bpf.c shirudo-test-xdp-vm "$FIXTURE_WORK/trusted"
queue_fixture build_fixture tcx-dscp.bpf.c shirudo-test-tcx-dscp "$FIXTURE_WORK/trusted"
queue_fixture build_fixture tcx-dscp.bpf.c shirudo-test-tcx-second "$FIXTURE_WORK/trusted"
queue_fixture build_fixture tcx-ingress.bpf.c shirudo-test-tcx-ingress "$FIXTURE_WORK/trusted"
queue_fixture build_fixture tcx-xdp.bpf.c shirudo-test-tcx-xdp "$FIXTURE_WORK/trusted"
queue_fixture build_fixture basic.bpf.c shirudo-test-foreign "$FIXTURE_WORK/foreign"
queue_fixture build_fixture basic.bpf.c shirudo-test-own-keyring "$FIXTURE_WORK/own"
queue_fixture build_plain_bpf_fixture
queue_fixture build_package_fixture policy-labels
queue_fixture build_package_fixture policy-exec-graph
queue_fixture build_package_fixture policy-fds
# The uprobe target lies on the root disk, where a reboot keeps it.
queue_fixture build_package_fixture root-targets \
	--uprobe-file /usr/local/lib/shirudo-test/uprobe-target=/tmp/shirudo-test-uprobe-target
queue_fixture build_uprobe_root_fixture
queue_fixture build_import_fixture
queue_fixture build_obs_fixture "$FIXTURE_WORK/trusted"
queue_fixture build_af_alg_block_fixture "$FIXTURE_WORK/trusted"
queue_fixture build_alg_splice_block_fixture "$FIXTURE_WORK/trusted"
queue_fixture build_copyfail_detector_fixture "$FIXTURE_WORK/trusted"
queue_fixture build_java_fixture
queue_fixture build_java_watch_fixture
queue_fixture build_config_fixtures
wait_fixture_jobs

basic_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-basic.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
marker_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-marker.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
map_export_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-map-export.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
map_by_id_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-map-by-id.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
lifecycle_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-lifecycle.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
tree_match_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-tree-match.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
tree_skip_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-tree-skip.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uprobe_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uprobe-multi.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
config_absent_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-config-absent.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
config_absent_a_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-config-absent-a.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uretprobe_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uretprobe-multi.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uprobe_sleepable_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uprobe-multi-sleepable.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uprobe_single_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uprobe.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uprobe_root_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uprobe-root.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
usdt_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-usdt.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
usdt_sleepable_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-usdt-sleepable.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uretprobe_single_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uretprobe.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
kprobe_multi_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-kprobe-multi.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
tracepoint_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-tracepoint.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
fentry_fexit_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-fentry-fexit.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
sleepable_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-sleepable.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
fmod_ret_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-fmod-ret.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
fmod_ret_tagged_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-fmod-ret-tagged.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
otel_backend_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-otel-backend.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
serialized_metric_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-serialized-metric.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
sealed_counters_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-sealed-counters.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
arena_tree_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-arena-tree.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
af_alg_block_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/cve-2026-31431-af-alg-block.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
alg_splice_block_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/cve-2026-31431-alg-splice-block.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
copyfail_detector_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/cve-2026-31431-copyfail-detector.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
observability_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/kernel-obs.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
observability_anomaly_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/kernel-obs-cred-anomaly.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
for xdp_name in shirudo-test-xdp-virtual shirudo-test-xdp-conflict \
	shirudo-test-xdp-vm shirudo-test-tcx-dscp shirudo-test-tcx-second \
	shirudo-test-tcx-ingress shirudo-test-tcx-xdp; do
	xdp_payload="$($REPO_ROOT/shirudo upatch info \
		"$TMP_DIR/fixtures/$xdp_name.upatch" --json | \
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	"$REPO_ROOT/tools/shirudo-build/shirudo-build" --unload "$xdp_name" \
		--payload-sha256 "$xdp_payload" \
		-o "$TMP_DIR/fixtures/$xdp_name.unload.upatch" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der"
done

for scope in netfilter cgroup kprobe fentry; do
	scope_payload="$($REPO_ROOT/shirudo upatch info \
		"$TMP_DIR/fixtures/shirudo-test-scope-$scope.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
	queue_fixture "$REPO_ROOT/tools/shirudo-build/shirudo-build" --unload \
		"shirudo-test-scope-$scope" --payload-sha256 "$scope_payload" \
		-o "$TMP_DIR/fixtures/shirudo-test-scope-$scope.unload.upatch" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der"
done
wait_fixture_jobs
# Enough loaded upatches to outgrow the fixed part of a status document.
mkdir -p "$TMP_DIR/fixtures/many"
pids=()
for i in $(seq -w 1 80); do
	queue_fixture build_many_fixture "$i"
done
wait_fixture_jobs
pids=()
while read -r name payload output; do
	queue_fixture "$REPO_ROOT/tools/shirudo-build/shirudo-build" --unload \
		"$name" --payload-sha256 "$payload" \
		-o "$TMP_DIR/fixtures/$output" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der"
done <<EOF
shirudo-test-basic $basic_payload shirudo-test-basic.unload.upatch
shirudo-test-basic $(printf 'aa%.0s' {1..32}) shirudo-test-basic-mismatch.unload.upatch
shirudo-test-marker $marker_payload shirudo-test-marker.unload.upatch
shirudo-test-lifecycle $lifecycle_payload shirudo-test-lifecycle.unload.upatch
shirudo-test-tree-match $tree_match_payload shirudo-test-tree-match.unload.upatch
shirudo-test-tree-skip $tree_skip_payload shirudo-test-tree-skip.unload.upatch
shirudo-test-map-export $map_export_payload shirudo-test-map-export.unload.upatch
shirudo-test-map-by-id $map_by_id_payload shirudo-test-map-by-id.unload.upatch
shirudo-test-otel-backend $otel_backend_payload shirudo-test-otel-backend.unload.upatch
shirudo-test-serialized-metric $serialized_metric_payload shirudo-test-serialized-metric.unload.upatch
shirudo-test-sealed-counters $sealed_counters_payload shirudo-test-sealed-counters.unload.upatch
shirudo-test-arena-tree $arena_tree_payload shirudo-test-arena-tree.unload.upatch
kernel-obs $observability_payload kernel-obs.unload.upatch
cve-2026-31431-af-alg-block $af_alg_block_payload cve-2026-31431-af-alg-block.unload.upatch
cve-2026-31431-alg-splice-block $alg_splice_block_payload cve-2026-31431-alg-splice-block.unload.upatch
cve-2026-31431-copyfail-detector $copyfail_detector_payload cve-2026-31431-copyfail-detector.unload.upatch
kernel-obs $observability_anomaly_payload kernel-obs-cred-anomaly.unload.upatch
shirudo-test-uprobe-multi $uprobe_payload shirudo-test-uprobe-multi.unload.upatch
shirudo-test-uretprobe-multi $uretprobe_payload shirudo-test-uretprobe-multi.unload.upatch
shirudo-test-uprobe-multi-sleepable $uprobe_sleepable_payload shirudo-test-uprobe-multi-sleepable.unload.upatch
shirudo-test-uprobe $uprobe_single_payload shirudo-test-uprobe.unload.upatch
shirudo-test-uprobe-root $uprobe_root_payload shirudo-test-uprobe-root.unload.upatch
shirudo-test-uretprobe $uretprobe_single_payload shirudo-test-uretprobe.unload.upatch
shirudo-test-usdt $usdt_payload shirudo-test-usdt.unload.upatch
shirudo-test-usdt-sleepable $usdt_sleepable_payload shirudo-test-usdt-sleepable.unload.upatch
shirudo-test-kprobe-multi $kprobe_multi_payload shirudo-test-kprobe-multi.unload.upatch
shirudo-test-tracepoint $tracepoint_payload shirudo-test-tracepoint.unload.upatch
shirudo-test-fentry-fexit $fentry_fexit_payload shirudo-test-fentry-fexit.unload.upatch
shirudo-test-sleepable $sleepable_payload shirudo-test-sleepable.unload.upatch
shirudo-test-fmod-ret $fmod_ret_payload shirudo-test-fmod-ret.unload.upatch
shirudo-test-fmod-ret-tagged $fmod_ret_tagged_payload shirudo-test-fmod-ret-tagged.unload.upatch
EOF
wait_fixture_jobs

tree_match_unload_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-tree-match.unload.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
uprobe_root_unload_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-uprobe-root.unload.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
tree_skip_unload_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-tree-skip.unload.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
java_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-java.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
java_unload_payload="$($REPO_ROOT/shirudo upatch info \
	"$TMP_DIR/fixtures/shirudo-test-java.unload.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')"
build_tree_test_registry
build_tree_segments_registry
build_tree_bound_registry
build_tree_deferred_publication

mv /tmp/shirudo-test-uprobe-target \
	"$TMP_DIR/fixtures/shirudo-test-uprobe-target"
mv /tmp/shirudo-test-usdt-target \
	"$TMP_DIR/fixtures/shirudo-test-usdt-target"

cp "$REPO_ROOT/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/cve-2026-31431-repro.py" \
	"$TMP_DIR/fixtures/cve-2026-31431-repro.py"
cp "$REPO_ROOT/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/cve-2026-31431-splice-probe.py" \
	"$TMP_DIR/fixtures/cve-2026-31431-splice-probe.py"
cp "$FIXTURE_WORK/trusted/cert.der" "$TMP_DIR/fixtures/cert.der"
cp "$FIXTURE_WORK/own/cert.der" "$TMP_DIR/fixtures/own.der"
# The own certificate joins the enrolled set vouched for by the trusted
# key; the third one is for the tests of `keys add` at runtime.
cp "$FIXTURE_WORK/third/cert.der" "$TMP_DIR/fixtures/third.der"
for vouched in own third; do
	"$REPO_ROOT/tools/shirudo-build/shirudo-build" keys vouch \
		"$TMP_DIR/fixtures/$vouched.der" \
		-o "$TMP_DIR/fixtures/$vouched.vouch" \
		--key "$FIXTURE_WORK/trusted/signing_key.pem" \
		--cert "$FIXTURE_WORK/trusted/cert.der" >/dev/null
done
if [[ -n "$PACKAGE_CERT" ]]; then
	install -m 0644 "$PACKAGE_CERT" "$TMP_DIR/fixtures/package-cert.der"
else
	install -m 0644 "$FIXTURE_WORK/trusted/cert.der" \
		"$TMP_DIR/fixtures/package-cert.der"
fi
(
	cd "$TMP_DIR/fixtures"
	sha256sum -- *.upatch cert.der own.der own.vouch third.der \
		third.vouch package-cert.der > manifest
)

"$REPO_ROOT/testing/vm/bundle-images.sh" "$TMP_DIR" "$FIXTURE_WORK" \
	"$FIXTURE_WORK/trusted" "$FIXTURE_WORK/own"
