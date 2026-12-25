#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -euo pipefail
umask 077

source_dir=$(cd "$(dirname "$0")/../.." && pwd)
templates="$source_dir/testing/vm/files"
keys_dir=
boot_keys_dir=
output=
segments_port=
builtin_key=${TEST_VM_BUILTIN_SIGNING_KEY:-}
builtin_cert=${TEST_VM_BUILTIN_SIGNING_CERT:-}
while [ $# -gt 0 ]; do
	case "$1" in
	--boot-keys-dir) boot_keys_dir=${2:?}; shift 2 ;;
	--keys-dir) keys_dir=${2:?}; shift 2 ;;
	--output) output=${2:?}; shift 2 ;;
	--segments-port) segments_port=${2:?}; shift 2 ;;
	*)
		printf 'usage: %s --keys-dir <operator-keys> [--boot-keys-dir <operator-keys>] [--segments-port <port>] --output <new-directory>\n' \
			"$0" >&2
		exit 2
		;;
	esac
done
[ -n "$keys_dir" ] && [ -n "$output" ] || exit 2
keys_dir=$(realpath "$keys_dir")
[ -s "$keys_dir/cert.der" ] && [ -s "$keys_dir/signing_key.pem" ]
[ ! -e "$output" ] && [ ! -L "$output" ] || {
	printf 'Refusing existing output: %s\n' "$output" >&2
	exit 1
}
if [ -n "$builtin_key$builtin_cert" ]; then
	[ -r "$builtin_key" ] && [ -r "$builtin_cert" ] || {
		printf 'both built-in signing key and certificate are required\n' >&2
		exit 1
	}
fi
operator="$source_dir/shirudo"
builder="$source_dir/tools/shirudo-build/shirudo-build"
validator="$source_dir/testing/helper/test-image-keys"
[ -x "$operator" ] && [ -x "$builder" ] && [ -x "$validator" ]
mkdir -m 0700 "$output"
output=$(realpath "$output")
mkdir "$output/private" "$output/public" "$output/source"

for name in boot live; do
	if [ "$name" = boot ] && [ -n "$boot_keys_dir" ]; then
		mkdir "$output/private/boot"
		cp "$boot_keys_dir/cert.der" "$boot_keys_dir/signing_key.pem" \
			"$output/private/boot/"
	else
		"$operator" genkey --keys-dir "$output/private/$name" \
			>"$output/$name-genkey.log" 2>&1
	fi
	"$operator" bpm key fingerprint "$output/private/$name/cert.der" \
		>"$output/public/$name.fingerprint"
	cp "$output/private/$name/cert.der" "$output/public/$name.der"
done
boot_fp=$(cat "$output/public/boot.fingerprint")
live_fp=$(cat "$output/public/live.fingerprint")
[[ "$boot_fp" =~ ^[a-f0-9]{64}$ ]] && [[ "$live_fp" =~ ^[a-f0-9]{64}$ ]]
[ "$boot_fp" != "$live_fp" ]
cp "$keys_dir/cert.der" "$output/public/primary.der"
primary_fp=$("$operator" bpm key fingerprint "$keys_dir/cert.der")
# A signer no target takes, as its key is not ML-DSA-87. shirudo-build
# vouches for no such certificate, so openssl signs what keys vouch would
# with the primary key: the prefix, its NUL and the DER.
mkdir "$output/private/rsa"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
	-subj '/CN=shirudo-test-rsa-signer' \
	-keyout "$output/private/rsa/signing_key.pem" -outform DER \
	-out "$output/public/rsa.der" 2>"$output/rsa-genkey.log"
rsa_fp=$("$operator" bpm key fingerprint "$output/public/rsa.der")
openssl x509 -inform DER -in "$keys_dir/cert.der" \
	-out "$output/private/primary.pem"
{ printf 'shirudo-key-vouch\0'; cat "$output/public/rsa.der"; } \
	>"$output/private/rsa/vouch.payload"
openssl cms -sign -binary -md sha512 -in "$output/private/rsa/vouch.payload" \
	-signer "$output/private/primary.pem" \
	-inkey "$keys_dir/signing_key.pem" -outform DER -nocerts -nosmimecap \
	-keyid -out "$output/private/rsa/rsa.vouch" 2>"$output/rsa-vouch.log"
for name in config-c config-d config-untrusted; do
	"$operator" genkey --keys-dir "$output/private/$name" \
		>"$output/$name-genkey.log" 2>&1
	cp "$output/private/$name/cert.der" "$output/public/$name.der"
done

# The image of $root signed with the key and certificate given, without
# the generator and its checks of the source.
build_image()
{
	truncate -s 8M "$output/private/$name.img"
	mkfs.ext4 -q -F -b 4096 -O '^has_journal' -E root_owner=0:0 \
		-d "$root" "$output/private/$name.img"
	"$builder" image build "$output/private/$name.img" \
		-o "$output/public/$name" --key "$1" --cert "$2" \
		>"$output/$name-build.log" 2>&1
}

# The TLS identity of the scripted enrollment service t4105 starts in the
# guest. The config image is built before the test runs and names its
# authority, so the authority is made here. Its server key goes to the
# bundle, which the guests read: it protects nothing, the service enrolls
# only the suite's own nodes.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
	-keyout "$output/private/enroll-ca.key" -out "$output/public/enroll-ca.pem" \
	-days 3650 -subj /CN=shirudo-test-enroll-ca \
	-addext 'basicConstraints=critical,CA:TRUE' \
	-addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
	-keyout "$output/public/enroll-server.key" \
	-out "$output/private/enroll-server.csr" \
	-subj /CN=shirudo-test-enroll 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,IP:10.0.2.2\n' \
	>"$output/private/enroll-server.ext"
openssl x509 -req -in "$output/private/enroll-server.csr" \
	-CA "$output/public/enroll-ca.pem" -CAkey "$output/private/enroll-ca.key" \
	-CAcreateserial -out "$output/public/enroll-server.pem" -days 3650 \
	-extfile "$output/private/enroll-server.ext" 2>/dev/null

# The token of the tenant acme, which config-tree-service-down carries,
# beside the digest the services' policies name it by. It is the suite's
# own.
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' \
	>"$output/public/tenant-token"
sha256sum <"$output/public/tenant-token" | cut -d' ' -f1 \
	>"$output/public/tenant-token.sha256"

for name in config-boot-keys config-live-new-key config-live-revoke-a config-rsa-signer \
	config-a config-b config-bad config-revoke \
	config-tree-stable config-tree-updated config-tree-deleted config-tree-restored \
	config-tree-kconfig config-tree-reloaded config-tree-outcomes \
	config-tree-stopped config-tree-fetched config-tree-fixes \
	config-tree-keepalive config-tree-unmatched config-tree-java-added \
	config-tree-java-deleted config-tree-config-skipped \
	config-tree-pinned config-tree-mispinned \
	config-tree-nameless config-tree-migrate-a config-tree-migrate-a2 \
	config-tree-migrate-b config-tree-migrate-b-any \
	config-tree-service-down config-tree-service-up \
	config-tree-service-reference \
	config-tree-service-outside config-tree-oci-ca \
	config-tree-segments config-tree-segments-other \
	config-tree-segments-none config-tree-segments-named \
	config-tree-segments-otel \
	config-tree-empty config-tree-limit config-tree-bound \
	config-tree-bound-next \
	config-tree-scoped config-scope config-policy-unslotted \
	config-otel config-jsonl config-jsonl-bad config-interrupted config-end2end \
	config-edge config-core config-assign \
	config-records config-records-file config-records-none \
	config-enroll-local config-enroll-badtoken \
	config-local-stack \
	config-builtin config-untrusted; do
	[ "$name" != config-builtin ] || [ -n "$builtin_key" ] || continue
	case $name in
	config-tree-segments*|config-tree-empty|config-tree-limit)
		[ -n "$segments_port" ] || continue ;;
	esac
	root="$output/source/$name"
	mkdir -p "$root/etc/shirudo" "$root/keys/trusted" "$root/keys/revoked"
	sed "s/@name@/$name/g" "$templates/config.conf.in" \
		>"$root/etc/shirudo/shirudo.conf"
	# t7108 sends the keepalive of a node on the segment tree to a
	# collector: the segment image with the endpoint of config-otel.
	[ "$name" != config-tree-segments-otel ] ||
		grep '^map_export\.' "$templates/otel.conf" \
			>>"$root/etc/shirudo/shirudo.conf"
	case "$name" in
	config-tree-*)
		mkdir -p "$root/etc/shirudo/bpm"
		cp "$templates/node.labels" "$root/etc/shirudo/node.labels"
		reference=${name#config-tree-}
		# The segment tree's artifacts name the port it was published
		# on. Its other images follow the same tree with labels the
		# node has not: one the tree's other upatch selects, and one
		# no operation selects.
		case $name in
		config-tree-segments*)
			reference=segments
			case $name in
			*-other) printf 'env=not-this-node\n' ;;
			*-none) printf 'env=none\n' ;;
			*) cat "$templates/node.labels" ;;
			esac >"$root/etc/shirudo/node.labels"
			;;
		esac
		# These name the last publication of the fixture tree, and
		# the tree a node takes: that one, one no fixture holds, and
		# one that is no tree ID.
		case $name in
		config-tree-pinned) tree_id=shirudo-test-tree ;;
		config-tree-mispinned) tree_id=shirudo-test-other ;;
		config-tree-nameless) tree_id=not/a/name ;;
		*) tree_id= ;;
		esac
		[ -z "$tree_id" ] || reference=java-deleted
		# t7118 moves a node between the fixture tree, at two of
		# its publications, and the second tree of the registry.
		case $name in
		config-tree-migrate-a) reference=stable tree_id=shirudo-test-tree ;;
		config-tree-migrate-a2) reference=updated tree_id=shirudo-test-tree ;;
		config-tree-migrate-b) reference=stable tree_id=shirudo-test-move ;;
		config-tree-migrate-b-any) reference=stable ;;
		# t7120 follows the tree bpm tree create published beside
		# the segment tree.
		config-tree-empty) reference=empty tree_id=shirudo-test-empty ;;
		# t7121 leaves that tree for the segment tree, which a
		# subscription has to name for a node to leave its own.
		config-tree-segments-named) tree_id=shirudo-test-segments ;;
		# t7123 follows the tree that adds more upatches than a
		# target holds, in the same registry.
		config-tree-limit) reference=limit tree_id=shirudo-test-limit ;;
		# t7132 leaves the tree of t7131 for another one there.
		config-tree-bound-next) reference=bound tree_id=shirudo-test-bound-next ;;
		esac
		sed "s/@reference@/$reference/g" \
			"$templates/upatch-tree.conf.in" \
			>"$root/etc/shirudo/bpm/upatch-tree.conf"
		# t7119: a tree service nothing listens at, the one
		# tree-mock.py is there, and subscriptions that mix the keys
		# of a service with those of a repository.
		conf="$root/etc/shirudo/bpm/upatch-tree.conf"
		case $name in
		config-tree-service-down|config-tree-service-up)
			# The node asks with its tenant's token, so it has
			# one, whether or not a service answers.
			printf 'endpoint = shirudo://127.0.0.1:9\n' >"$conf"
			printf '%s\n' 'tenant.token_file = /etc/shirudo/tenant-token' \
				>"$root/etc/shirudo/shirudo.conf"
			install -m 0600 "$output/public/tenant-token" \
				"$root/etc/shirudo/tenant-token"
			# The mock serves under the certificate of the
			# enrollment fixtures, which names 127.0.0.1.
			[ "$name" != config-tree-service-up ] || {
				printf 'endpoint = shirudo://127.0.0.1:15448\nca_file = /etc/shirudo/enroll-ca.pem\n' >"$conf"
				install -m 0644 "$output/public/enroll-ca.pem" \
					"$root/etc/shirudo/enroll-ca.pem"
			} ;;
		config-tree-service-reference)
			printf 'endpoint = shirudo://127.0.0.1:9\nreference = stable\n' >"$conf" ;;
		config-tree-service-outside)
			printf 'endpoint = shirudo://127.0.0.1:9\nca_file = /etc/ssl/certs/ca-certificates.crt\n' >"$conf" ;;
		config-tree-oci-ca)
			printf 'ca_file = /etc/shirudo/ca.pem\n' >>"$conf" ;;
		esac
		[ "${name#config-tree-migrate-b}" = "$name" ] ||
			sed -i "s|/shirudo/upatch-tree\$|/shirudo/upatch-tree-move|" \
				"$root/etc/shirudo/bpm/upatch-tree.conf"
		[ -z "$tree_id" ] ||
			printf 'tree_id = %s\n' "$tree_id" \
				>>"$root/etc/shirudo/bpm/upatch-tree.conf"
		[ "$reference" != segments ] ||
			sed -i "s|127.0.0.1:5443/shirudo/upatch-tree|127.0.0.1:$segments_port/shirudo/segments|" \
				"$root/etc/shirudo/bpm/upatch-tree.conf"
		[ "$name" != config-tree-empty ] ||
			sed -i "s|127.0.0.1:5443/shirudo/upatch-tree|127.0.0.1:$segments_port/shirudo/empty|" \
				"$root/etc/shirudo/bpm/upatch-tree.conf"
		[ "$name" != config-tree-limit ] ||
			sed -i "s|127.0.0.1:5443/shirudo/upatch-tree|127.0.0.1:$segments_port/shirudo/limit|" \
				"$root/etc/shirudo/bpm/upatch-tree.conf"
		;;
	config-otel)
		cp "$templates/otel.conf" "$root/etc/shirudo/shirudo.conf"
		;;
	config-records*)
		# The key that t8107 opens envelopes with, from its seed, and
		# an endpoint, a file or neither for the map export.
		case $name in
		config-records-file)
			cp "$templates/jsonl.conf" "$root/etc/shirudo/shirudo.conf" ;;
		config-records-none) ;;
		*) cp "$templates/otel.conf" "$root/etc/shirudo/shirudo.conf" ;;
		esac
		"$source_dir/testing/helper/test-records" key \
			"$(printf '%064d' 7)" "$root/etc/shirudo/records.pub"
		;;
	config-enroll-local)
		cp "$templates/enroll-local.conf" "$root/etc/shirudo/shirudo.conf"
		cp "$output/public/enroll-ca.pem" "$root/etc/shirudo/enroll-ca.pem"
		chmod 0644 "$root/etc/shirudo/enroll-ca.pem"
		# A token of the image's own: enroll-mock.py takes any.
		openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' \
			>"$root/etc/shirudo/tenant-token"
		chmod 0600 "$root/etc/shirudo/tenant-token"
		;;
	config-enroll-badtoken)
		# A token one character short of the shortest one.
		cp "$templates/enroll-local.conf" "$root/etc/shirudo/shirudo.conf"
		cp "$output/public/enroll-ca.pem" "$root/etc/shirudo/enroll-ca.pem"
		chmod 0644 "$root/etc/shirudo/enroll-ca.pem"
		printf 'abcdefghijklmnopqrstu\n' >"$root/etc/shirudo/tenant-token"
		chmod 0600 "$root/etc/shirudo/tenant-token"
		;;
	config-jsonl|config-jsonl-bad)
		cp "$templates/${name#config-}.conf" "$root/etc/shirudo/shirudo.conf"
		;;
	config-local-stack)
		mkdir -p "$root/etc/shirudo/bpm"
		cp "$templates/local-stack.conf" "$root/etc/shirudo/shirudo.conf"
		cp "$templates/local-stack-tree.conf" "$root/etc/shirudo/bpm/upatch-tree.conf"
		printf 'role=local\n' >"$root/etc/shirudo/node.labels"
		;;
	config-end2end)
		mkdir -p "$root/etc/shirudo/bpm"
		printf 'role=edge\n' >"$root/etc/shirudo/node.labels"
		cp "$templates/end2end-tree.conf" \
			"$root/etc/shirudo/bpm/upatch-tree.conf"
		cp "$templates/end2end.conf" "$root/etc/shirudo/shirudo.conf"
		printf 'OTEL_EXPORTER_OTLP_CERTIFICATE=/etc/shirudo/end2end-ca.pem\n' \
			>"$root/etc/shirudo/map-export.env"
		;;
	config-edge|config-core)
		mkdir -p "$root/etc/shirudo/bpm"
		printf 'role=%s\n' "${name#config-}" >"$root/etc/shirudo/node.labels"
		cp "$templates/pipeline-tree.conf" \
			"$root/etc/shirudo/bpm/upatch-tree.conf"
		cp "$templates/pipeline.conf" "$root/etc/shirudo/shirudo.conf"
		printf 'OTEL_EXPORTER_OTLP_CERTIFICATE=/etc/shirudo/end2end-ca.pem\n' \
			>"$root/etc/shirudo/map-export.env"
		;;
	config-assign)
		# t9121: an edge node whose tree comes from the tree service
		# the host runs, tree-mock.py under the certificate of the
		# enrollment fixtures, which names 10.0.2.2. The node asks
		# with the suite's token.
		mkdir -p "$root/etc/shirudo/bpm"
		printf 'role=edge\n' >"$root/etc/shirudo/node.labels"
		printf '%s\n' 'endpoint = shirudo://10.0.2.2:15447' \
			'ca_file = /etc/shirudo/enroll-ca.pem' \
			>"$root/etc/shirudo/bpm/upatch-tree.conf"
		cp "$templates/pipeline.conf" "$root/etc/shirudo/shirudo.conf"
		printf '%s\n' 'tenant.token_file = /etc/shirudo/tenant-token' \
			>>"$root/etc/shirudo/shirudo.conf"
		cp "$output/public/enroll-ca.pem" "$root/etc/shirudo/enroll-ca.pem"
		chmod 0644 "$root/etc/shirudo/enroll-ca.pem"
		install -m 0600 "$output/public/tenant-token" \
			"$root/etc/shirudo/tenant-token"
		;;
	esac
	cp "$output/public/boot.der" "$root/keys/trusted/$boot_fp.der"
	"$builder" keys vouch "$output/public/boot.der" \
		-o "$root/keys/trusted/$boot_fp.vouch" --keys-dir "$keys_dir" \
		>"$output/$name-boot-vouch.log" 2>&1
	# t2104 and t7128: the boot signer may sign one name and nothing else.
	# The boot config gives it every grant and policy slot 1, which t3109
	# loads its policy-label upatch in, and config-policy-unslotted no
	# slot.
	case "$name" in
	config-scope|config-tree-scoped)
		printf 'upatch shirudo-test-scoped\n' \
			>"$root/keys/trusted/$boot_fp.scope"
		;;
	config-boot-keys)
		printf 'upatch *\nvouch\ntree\npolicy 1\n' \
			>"$root/keys/trusted/$boot_fp.scope"
		;;
	config-policy-unslotted)
		printf 'upatch *\nvouch\ntree\n' \
			>"$root/keys/trusted/$boot_fp.scope"
		;;
	esac
	if [[ "$name" == config-live-new-key || "$name" == config-live-revoke-a ]]; then
		cp "$output/public/live.der" "$root/keys/trusted/$live_fp.der"
		"$builder" keys vouch "$output/public/live.der" \
			-o "$root/keys/trusted/$live_fp.vouch" \
			--keys-dir "$output/private/boot" \
			>"$output/$name-live-vouch.log" 2>&1
	fi
	if [ "$name" = config-rsa-signer ]; then
		cp "$output/public/rsa.der" "$root/keys/trusted/$rsa_fp.der"
		cp "$output/private/rsa/rsa.vouch" \
			"$root/keys/trusted/$rsa_fp.vouch"
	fi
	if [ "$name" = config-live-revoke-a ]; then
		cp "$output/public/primary.der" "$root/keys/revoked/$primary_fp.der"
	elif [[ "$name" == config-revoke || "$name" == config-interrupted ]]; then
		cp "$output/public/boot.der" "$root/keys/revoked/$boot_fp.der"
	elif [ "$name" = config-bad ]; then
		printf 'invalid certificate\n' >"$root/keys/revoked/$boot_fp.der"
	fi
	if [ "$name" = config-rsa-signer ]; then
		if "$validator" "$keys_dir/cert.der" "$root" \
			>"$output/$name-validation.log" 2>&1; then
			printf 'Unexpected acceptance of an RSA signer\n' >&2
			exit 1
		fi
		grep -q 'rc=-129 ' "$output/$name-validation.log"
	elif [ "$name" != config-bad ]; then
		"$validator" "$keys_dir/cert.der" "$root" >"$output/$name-validation.log"
		expected=2
		[[ "$name" != config-revoke && "$name" != config-interrupted ]] || expected=1
		[ "$name" != config-live-new-key ] || expected=3
		[ "$name" != config-live-revoke-a ] || expected=2
		grep -q "signers=$expected" "$output/$name-validation.log"
	fi
	signing_keys="$output/private/config-c"
	case "$name" in
	config-b|config-live-revoke-a) signing_keys="$output/private/config-d" ;;
	config-untrusted) signing_keys="$output/private/config-untrusted" ;;
	esac
	verify_cert="$signing_keys/cert.der"
	if [ "$name" = config-builtin ]; then
		build_image "$builtin_key" "$builtin_cert"
		verify_cert="$builtin_cert"
		cp "$builtin_cert" "$output/public/builtin.der"
	elif [ "$name" = config-rsa-signer ]; then
		# shirudo-gen-image refuses a source with such a certificate.
		build_image "$signing_keys/signing_key.pem" \
			"$signing_keys/cert.der"
	else
		"$source_dir/tools/gen-image/shirudo-gen-image" --source "$root" \
			--output "$output/public/$name" --keys-dir "$signing_keys" \
			--builder "$builder" >"$output/$name-build.log" 2>&1
	fi
	SHIRUDO_BUILD="$builder" "$operator" image verify "$output/public/$name" \
		--cert "$verify_cert" >"$output/public/$name.root"

done

"$builder" "$source_dir/testing/fixtures/basic.bpf.c" \
	-o "$output/public/shirudo-test-revoked-key.upatch" \
	--name shirudo-test-revoked-key \
	--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
	--extra-cflags "-I$source_dir/vendor/libbpf" \
	--key "$output/private/boot/signing_key.pem" \
	--cert "$output/public/boot.der"

# t5104: the same name signed by the primary key, which a revocation of
# the boot signer under a mount must leave loaded.
"$builder" "$source_dir/testing/fixtures/basic.bpf.c" \
	-o "$output/public/shirudo-test-revoked-key-primary.upatch" \
	--name shirudo-test-revoked-key \
	--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
	--extra-cflags "-I$source_dir/vendor/libbpf" \
	--key "$keys_dir/signing_key.pem" \
	--cert "$keys_dir/cert.der"

"$builder" "$source_dir/testing/fixtures/basic.bpf.c" \
	-o "$output/public/shirudo-test-scoped.upatch" \
	--name shirudo-test-scoped \
	--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
	--extra-cflags "-I$source_dir/vendor/libbpf" \
	--key "$output/private/boot/signing_key.pem" \
	--cert "$output/public/boot.der"

# t3109: a policy-label upatch the boot signer signed, which loads in its
# policy slot.
unsandbox="$output/source/policy-unsandbox"
mkdir "$unsandbox"
cp "$source_dir/testing/fixtures/policy-unsandbox/Beefile" \
	"$source_dir/testing/fixtures/policy-unsandbox/policy-unsandbox.bpf.c" \
	"$unsandbox/"
ln -s "$source_dir/vendor" "$unsandbox/vendor"
ln -s "$source_dir/bpf" "$unsandbox/bpf"
(
	cd "$output/source"
	SHIRUDO_BUILD="$builder" "$operator" bpm build "$unsandbox" \
		--version 1.0.0 --keys-dir "$output/private/boot" \
		--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
		>"$output/policy-unsandbox-build.log" 2>&1
)
for suffix in upatch unload.upatch; do
	tar -xOf "$output/source/policy-unsandbox-1.0.0.bee" \
		"policy-unsandbox-1.0.0/upatches/policy-unsandbox.$suffix" \
		>"$output/public/shirudo-test-policy-unsandbox.$suffix"
done

# t3127: the programs and the rules of upatches/app-sandbox with the
# sandbox of fixtures/app-sandbox, signed by the primary key, whose slot
# is 0, and by the boot signer, which the boot config gives slot 1.
for slot in 0 1; do
	sandbox="$output/source/slot-$slot/app-sandbox"
	mkdir -p "$sandbox/policy"
	cp "$source_dir/upatches/app-sandbox/app-sandbox.bpf.c" \
		"$source_dir/upatches/app-sandbox/sandbox.h" "$sandbox/"
	cp "$source_dir/testing/fixtures/app-sandbox/probe.Beefile" \
		"$sandbox/Beefile"
	cp "$source_dir/upatches/app-sandbox/policy/app-sandbox-policy.bpf.c" \
		"$source_dir/upatches/app-sandbox/policy/Beefile" \
		"$source_dir/upatches/app-sandbox/policy/gen_policy.py" \
		"$source_dir/testing/fixtures/app-sandbox/sandbox.toml" \
		"$sandbox/policy/"
	ln -s "$source_dir/vendor" "$source_dir/bpf" "$sandbox/"
	ln -s "$source_dir/vendor" "$source_dir/bpf" "$sandbox/policy/"
	signer=$keys_dir
	[ "$slot" = 0 ] || signer=$output/private/boot
	for package in app-sandbox app-sandbox-policy; do
		context=$sandbox
		[ "$package" = app-sandbox ] || context=$sandbox/policy
		(
			cd "$output/source/slot-$slot"
			SHIRUDO_BUILD="$builder" "$operator" bpm build "$context" \
				--version 1.0.0 --keys-dir "$signer" \
				--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
				>"$output/$package-slot-$slot-build.log" 2>&1
		)
		for suffix in upatch unload.upatch; do
			tar -xOf "$output/source/slot-$slot/$package-1.0.0.bee" \
				"$package-1.0.0/upatches/$package.$suffix" \
				>"$output/public/shirudo-test-$package-slot-$slot.$suffix"
		done
	done
done

# t2104 unloads with the boot signer a name inside its scope and one outside.
for name in shirudo-test-scoped shirudo-test-revoked-key; do
	payload=$("$operator" upatch info "$output/public/$name.upatch" --json |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
	"$builder" --unload "$name" --payload-sha256 "$payload" \
		-o "$output/public/$name.unload.upatch" \
		--key "$output/private/boot/signing_key.pem" \
		--cert "$output/public/boot.der" >/dev/null
done
payload=$("$operator" upatch info \
	"$output/public/shirudo-test-revoked-key-primary.upatch" --json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
"$builder" --unload shirudo-test-revoked-key --payload-sha256 "$payload" \
	-o "$output/public/shirudo-test-revoked-key-primary.unload.upatch" \
	--key "$keys_dir/signing_key.pem" --cert "$keys_dir/cert.der" >/dev/null

"$builder" "$source_dir/testing/fixtures/basic.bpf.c" \
	-o "$output/public/shirudo-test-live-key.upatch" \
	--name shirudo-test-live-key \
	--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
	--extra-cflags "-I$source_dir/vendor/libbpf" \
	--key "$output/private/live/signing_key.pem" \
	--cert "$output/public/live.der"

"$builder" "$source_dir/testing/fixtures/xdp-virtual.bpf.c" \
	-o "$output/public/shirudo-test-revoked-xdp.upatch" \
	--name shirudo-test-revoked-xdp \
	--vmlinux "$source_dir/vendor/linux/vmlinux.h" \
	--extra-cflags "-I$source_dir/vendor/libbpf" \
	--key "$output/private/boot/signing_key.pem" \
	--cert "$output/public/boot.der"

# These host checks validate the fixture graph before the real target test.
mkdir "$output/check-live" "$output/check-boot"
"$validator" "$keys_dir/cert.der" "$output/source/config-boot-keys" \
	"$output/check-boot" "$keys_dir/cert.der" "$output/public/boot.der" \
	>"$output/check-boot.log"
grep -qx 'extends=1 activations=1' "$output/check-boot.log"
grep -qx 'rc=0 mutations=0 signers=2' "$output/check-boot.log"
if "$validator" "$keys_dir/cert.der" "$output/source/config-live-new-key" \
	"$output/check-live" "$keys_dir/cert.der" "$output/public/boot.der" \
	>"$output/check-live.log"; then
	printf 'Unexpected acceptance of missing live signer\n' >&2
	exit 1
fi
grep -qx 'extends=0 activations=0' "$output/check-live.log"
grep -qx 'rc=-126 mutations=0 signers=3' "$output/check-live.log"
printf 'Target artifacts only: %s/public\n' "$output"
printf 'Private operator keys remain in: %s/private\n' \
	"$output"
