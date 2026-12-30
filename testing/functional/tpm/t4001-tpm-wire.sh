#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4001 -- util/tpm_wire: the policy digests the register is defined
# under, NV and object names, and the attestation structures the
# verifier parses, each against values computed independently here.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

H=helper/test-tpm-wire
Z=0000000000000000000000000000000000000000000000000000000000000000

py() { python3 -c "$1"; }

# The writer's TPMT_PUBLIC for a point given as x || y in hex: ECC,
# SHA-256, the writer's attributes, no policy, no protector, ECDSA with
# SHA-256, NIST P-384 and no KDF, then x and y as TPM2Bs.
area() {
	python3 -c 'import struct, sys
p = bytes.fromhex(sys.argv[1])
head = struct.pack(">HHIHHHHHHH", 0x23, 11, 0x40472, 0, 0x10, 0x18, 11, 4, 0x10, 48)
print((head + p[:48] + struct.pack(">H", 48) + p[48:]).hex())' "$1"
}
POINT=$(py 'print("80" + "00"*94 + "01")')
PUB=$(area "$POINT")

test_expect_success 'the writer public area fixes P-384, ECDSA and SHA-256' '
	[ "$(./$H writer-public "$POINT")" = "$PUB" ] &&
	zero=$(py "print(\"00\"*96)") &&
	even=$(py "print(\"80\" + \"00\"*95)") &&
	[ "$(./$H writer-public "$zero")" = "$(area "$zero")" ] &&
	[ "$(./$H writer-public "$even")" = "$(area "$even")" ] &&
	! ./$H writer-public 00 &&
	! ./$H writer-public "$PUB"
'

test_expect_success 'PolicyNvWritten(YES) = H(prev || CC || 01)' '
	want=$(py "import hashlib; print(hashlib.sha256(bytes(32) + bytes.fromhex(\"0000018f01\")).hexdigest())") &&
	[ "$(./$H nv-written $Z 1)" = "$want" ]
'

test_expect_success 'PolicyPCR folds the SHA-256 selection of PCR 15 and the digest' '
	d=$(py "print(\"ab\"*32)") &&
	want=$(py "import hashlib; print(hashlib.sha256(bytes(32) + bytes.fromhex(\"0000017f\") + bytes.fromhex(\"00000001000b03008000\") + bytes.fromhex(\"ab\"*32)).hexdigest())") &&
	[ "$(./$H pcr $Z 0x8000 $d)" = "$want" ]
'

test_expect_success 'PolicyOR starts from zero and folds both branches' '
	a=$(py "print(\"11\"*32)") && b=$(py "print(\"22\"*32)") &&
	want=$(py "import hashlib; print(hashlib.sha256(bytes(32) + bytes.fromhex(\"00000171\") + bytes.fromhex(\"11\"*32) + bytes.fromhex(\"22\"*32)).hexdigest())") &&
	[ "$(./$H or $a $b)" = "$want" ]
'

test_expect_success 'PolicySigned binds the writer Name and policy reference' '
	p=$(py "print(\"12\"*32)") &&
	want=$(py "import hashlib; name=bytes.fromhex(\"000b\")+hashlib.sha256(bytes.fromhex(\"$PUB\")).digest(); d=hashlib.sha256(bytes.fromhex(\"$p\")+bytes.fromhex(\"00000160\")+name).digest(); print(hashlib.sha256(d+b\"shirudo-nv-writer-v1\").hexdigest())") &&
	[ "$(./$H policy-signed $p $POINT)" = "$want" ]
'

test_expect_success 'PolicyCommandCode folds the authorized command as a u32' '
	p=$(py "print(\"34\"*32)") &&
	want=$(py "import hashlib; print(hashlib.sha256(bytes.fromhex(\"34\"*32 + \"0000016c00000136\")).hexdigest())") &&
	[ "$(./$H command-code $p 0x136)" = "$want" ] &&
	[ "$(./$H command-code $p 0x137)" != "$want" ]
'

test_expect_success 'register final policy requires the writer and only NV_Extend' '
	a=$(py "print(\"11\"*32)") && b=$(py "print(\"22\"*32)") &&
	want=$(py "
import hashlib
digest = hashlib.sha256(bytes(32) + bytes.fromhex(\"00000171\" + \"11\"*32 + \"22\"*32)).digest()
name = bytes.fromhex(\"000b\") + hashlib.sha256(bytes.fromhex(\"$PUB\")).digest()
digest = hashlib.sha256(digest + bytes.fromhex(\"00000160\") + name).digest()
digest = hashlib.sha256(digest + b\"shirudo-nv-writer-v1\").digest()
print(hashlib.sha256(digest + bytes.fromhex(\"0000016c00000136\")).hexdigest())
") &&
	[ "$(./$H register-final $a $b $POINT)" = "$want" ] &&
	[ "$(./$H or $a $b)" != "$want" ]
'

test_expect_success 'register policy = OR(written, init) -> Signed -> NV_Extend' '
	v9=$(py "print(\"cd\"*32)") && v11=$(py "print(\"ef\"*32)") &&
	out=$(./$H register-policy 0xa00 $v9 $v11 $POINT) &&
	want=$(py "
import hashlib
def h(data):
    return hashlib.sha256(data).digest()
written = h(bytes(32) + bytes.fromhex(\"0000018f01\"))
unwritten = h(bytes(32) + bytes.fromhex(\"0000018f00\"))
values = h(bytes.fromhex(\"cd\"*32 + \"ef\"*32))
init = h(unwritten + bytes.fromhex(\"0000017f00000001000b03000a00\") + values)
policy = h(bytes(32) + bytes.fromhex(\"00000171\") + written + init)
name = bytes.fromhex(\"000b\") + h(bytes.fromhex(\"$PUB\"))
policy = h(policy + bytes.fromhex(\"00000160\") + name)
policy = h(policy + b\"shirudo-nv-writer-v1\")
policy = h(policy + bytes.fromhex(\"0000016c00000136\"))
print(written.hex())
print(init.hex())
print(policy.hex())
") &&
	[ "$out" = "$want" ]
'

test_expect_success 'NV_Extend cpHash includes both Names and the TPM2B event' '
	name=000b$(py "print(\"ab\"*32)") &&
	event=$(py "print(\"cd\"*32)") &&
	want=$(py "import hashlib; print(hashlib.sha256(bytes.fromhex(\"00000136$name$name\"+\"0020\"+\"$event\")).hexdigest())") &&
	[ "$(./$H extend-cphash "$name" "$event")" = "$want" ]
'

test_expect_success 'writer authorization covers nonce, zero expiry, cpHash and reference' '
	cp=$(py "print(\"cd\"*32)") &&
	for length in 1 32 64; do
		nonce=$(py "print(\"ab\"*$length)") &&
		want=$(py "import hashlib; print(hashlib.sha256(bytes.fromhex(\"$nonce\"+\"00000000\"+\"$cp\")+b\"shirudo-nv-writer-v1\").hexdigest())") &&
		[ "$(./$H writer-auth "$nonce" "$cp")" = "$want" ] || exit 1
	done &&
	! ./$H writer-auth "" "$cp"
'

test_expect_success 'NV name = 000b || H(TPMS_NV_PUBLIC)' '
	p=$(py "print(\"ef\"*32)") &&
	want=$(py "import hashlib; print(\"000b\" + hashlib.sha256(bytes.fromhex(\"01818e00\") + bytes.fromhex(\"000b\") + bytes.fromhex(\"0e060048\") + bytes.fromhex(\"0020\") + bytes.fromhex(\"ef\"*32) + bytes.fromhex(\"0020\")).hexdigest())") &&
	[ "$(./$H nv-name 0x01818e00 0x0e060048 $p)" = "$want" ]
'

test_expect_success 'a P-384 ECDSA public area parses and names itself' '
	x=$(py "print(\"33\"*48)") && y=$(py "print(\"44\"*48)") &&
	pub="0023000b00050032000000100018000c00040010""0030$x""0030$y" &&
	out=$(./$H ecc-public $pub) &&
	echo "$out" | grep -qx "rc=0" &&
	echo "$out" | grep -qx "attrs=0x00050032 scheme=0x0018 hash=0x000c curve=0x0004" &&
	want=$(py "import hashlib; print(\"000b\" + hashlib.sha256(bytes.fromhex(\"$pub\")).hexdigest())") &&
	[ "$(./$H object-name $pub)" = "$want" ]
'

test_expect_success 'a public area named with SHA-384 and protected with AES-256 parses' '
	p=$(py "print(\"ab\"*48)") && x=$(py "print(\"33\"*48)") && y=$(py "print(\"44\"*48)") &&
	pub="0023000c000300f20030$p""00060100004300100004""0010""0030$x""0030$y" &&
	out=$(./$H public $pub) &&
	echo "$out" | grep -qx "rc=0" &&
	echo "$out" | grep -q "^type=0x0023 name_alg=0x000c attrs=0x000300f2 policy_len=48 sym=0x0006/256/0x0043 " &&
	echo "$out" | grep -qx "marshal_rc=0 same=1" &&
	p=$(py "print(\"ab\"*32)") &&
	./$H public "0023000c000300f20020$p""00060100004300100004""0010""0030$x""0030$y" | grep -qx "rc=-22"
'

test_expect_success 'an attestation key of another curve or hash is refused' '
	x=$(py "print(\"33\"*32)") && y=$(py "print(\"44\"*32)") &&
	./$H ecc-public "0023000b00050032000000100018000b00030010""0020$x""0020$y" | grep -qx "rc=-93" &&
	./$H ecc-public "0023000b00050032000000100018000b00050010""0020$x""0020$y" | grep -qx "rc=-93" &&
	x=$(py "print(\"33\"*48)") && y=$(py "print(\"44\"*48)") &&
	./$H ecc-public "0023000b00050032000000100018000b00040010""0030$x""0030$y" | grep -qx "rc=-93"
'

# The endorsement keys of the TCG templates up to their unique field:
# on P-384 a SHA-384 name, a policy of 48 bytes, AES-256-CFB and no
# scheme, on RSA-2048 a SHA-256 name, a policy of 32 bytes and
# AES-128-CFB.
POLICY32=$(py "print(\"ab\"*32)")
POLICY48=$(py "print(\"ab\"*48)")
POINT48="0030$(py "print(\"33\"*48)")0030$(py "print(\"44\"*48)")"
N2048="0100$(py "print(\"80\" + \"00\"*254 + \"01\")")"
EK384="0023000c000300f20030$POLICY48""0006010000430010""00040010$POINT48"
EKRSA="0001000b000300b20020$POLICY32""0006008000430010""080000000000$N2048"

test_expect_success 'an endorsement key has the name of its name algorithm' '
	want=$(py "import hashlib; print(\"000c\" + hashlib.sha384(bytes.fromhex(\"$EK384\")).hexdigest())") &&
	[ "$(./$H ek-name $EK384)" = "$want" ] &&
	! ./$H object-name $EK384 &&
	./$H ecc-public $EK384 | grep -qx "rc=-93" &&
	out=$(./$H public $EKRSA) &&
	echo "$out" | grep -qx "rc=0" &&
	echo "$out" | grep -q "^type=0x0001 name_alg=0x000b attrs=0x000300b2 policy_len=32 sym=0x0006/128/0x0043 scheme=0x0010/0x0000 " &&
	echo "$out" | grep -qx "marshal_rc=0 same=1" &&
	want=$(py "import hashlib; print(\"000b\" + hashlib.sha256(bytes.fromhex(\"$EKRSA\")).hexdigest())") &&
	[ "$(./$H object-name $EKRSA)" = "$want" ] &&
	[ "$(./$H ek-name $EKRSA)" = "$want" ]
'

test_expect_success 'a SHA-384 name is for the endorsement key on P-384 alone' '
	./$H public "0023000c000300f20030$POLICY48""0006008000430010""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000c000300f20030$POLICY48""00100010""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000c000300f20030$POLICY48""000601000043""0018000c""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000c000500320030$POLICY48""0010""0018000c""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0001000c000300f20030$POLICY48""0006010000430010""080000000000$N2048" | grep -qx "rc=-93"
'

test_expect_success 'a P-384 key with a SHA-256 name signs with SHA-384 and protects nothing' '
	./$H public "0023000b000300b20000""0006008000430010""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000b000300f20000""0006010000430010""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000b000300b20000""00100010""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000b000500320000""000600800043""0018000c""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000b000500320000""0010""0018000b""00040010$POINT48" | grep -qx "rc=-93" &&
	./$H public "0023000b000500320000""0010""0018000c""00040010$POINT48" | grep -qx "rc=0"
'

test_expect_success 'an RSA-2048 key protects with AES-128-CFB and has no scheme' '
	./$H public "0001000b000300b20020$POLICY32""00100010""080000000000$N2048" | grep -qx "rc=-93" &&
	./$H public "0001000b000300b20020$POLICY32""0006010000430010""080000000000$N2048" | grep -qx "rc=-93" &&
	./$H public "0001000b000300b20020$POLICY32""000600800043""0018000c""080000000000$N2048" | grep -qx "rc=-93" &&
	./$H public "0001000b000300b20020$POLICY32""0006008000430010""080000010001$N2048" | grep -qx "rc=0" &&
	./$H public "0001000b000300b20020$POLICY32""0006008000430010""080000000003$N2048" | grep -qx "rc=-93"
'

test_expect_success 'a policy has the size of the name algorithm, and a name algorithm is SHA-256 or SHA-384' '
	./$H public "0023000c000300f20020$POLICY32""0006010000430010""00040010$POINT48" | grep -qx "rc=-22" &&
	./$H public "0023000b000500320030$POLICY48""00100018000c""00040010$POINT48" | grep -qx "rc=-22" &&
	./$H public "0023000d000300f20030$POLICY48""0006010000430010""00040010$POINT48" | grep -qx "rc=-22" &&
	./$H public "0023000c000300f20000""0006010000430010""00040010$POINT48" | grep -qx "rc=0" &&
	! ./$H ek-name "0023000d000300f20000" &&
	! ./$H ek-name "0023"
'

test_expect_success 'a P-384 ECDSA signature yields r and s' '
	r=$(py "print(\"55\"*48)") && s=$(py "print(\"66\"*48)") &&
	out=$(./$H signature "0018000c0030$r""0030$s") &&
	echo "$out" | grep -qx "rc=0" &&
	[ "$(echo "$out" | sed -n 2p)" = "$r" ] &&
	[ "$(echo "$out" | sed -n 3p)" = "$s" ] &&
	./$H signature "0018000b0030$r""0030$s" | grep -qx "rc=-22" &&
	r=$(py "print(\"55\"*32)") &&
	./$H signature "0018000c0020$r""0020$r" | grep -qx "rc=-22" &&
	./$H signature "0018000b0020$r""0020$r" | grep -qx "rc=-22"
'

test_expect_success 'a quote attestation parses: signer, nonce, selection, digest' '
	name=$(py "print(\"000b\" + \"77\"*32)") && dg=$(py "print(\"88\"*48)") &&
	head="ff544347""8018""0022$name""00046e6f6e63""0000000000000100""00000002""00000003""01""0000000000000004""00000001000b03fffa00" &&
	out=$(./$H attest "$head""0030$dg") &&
	echo "$out" | grep -qx "rc=0" &&
	echo "$out" | grep -qx "type=0x8018 reset=2 restart=3 safe=1" &&
	echo "$out" | grep -qx "signer=$name" &&
	echo "$out" | grep -qx "extra=6e6f6e63" &&
	echo "$out" | grep -qx "mask=0x00faff" &&
	echo "$out" | grep -qx "pcr_digest=$dg"
'

test_expect_success 'a quote carries a PCR digest of SHA-384, and of no other size' '
	name=$(py "print(\"000b\" + \"77\"*32)") &&
	head="ff544347""8018""0022$name""00046e6f6e63""0000000000000100""00000002""00000003""01""0000000000000004""00000001000b03fffa00" &&
	for n in 0 20 32 47 49 64; do
		dg=$(py "print(\"%04x\" % $n + \"88\"*$n)") &&
		./$H attest "$head$dg" | grep -qx "rc=-22" || return 1
	done
'

test_expect_success 'an NV certification parses: index name, offset, contents' '
	name=$(py "print(\"000b\" + \"77\"*32)") && iname=$(py "print(\"000b\" + \"99\"*32)") &&
	val=$(py "print(\"aa\"*32)") &&
	blob="ff544347""8014""0022$name""0000""0000000000000100""00000002""00000003""00""0000000000000004""0022$iname""0000""0020$val" &&
	out=$(./$H attest $blob) &&
	echo "$out" | grep -qx "rc=0" &&
	echo "$out" | grep -qx "index_name=$iname" &&
	echo "$out" | grep -qx "offset=0" &&
	echo "$out" | grep -qx "nv=$val"
'

test_expect_success 'a truncated or mis-tagged attestation is rejected' '
	./$H attest "ff54434780180022" | grep -qx "rc=-22" &&
	./$H attest "ff544348801800020000" | grep -qx "rc=-22"
'

test_expect_success 'the endorsement policy is PolicySecret over the endorsement hierarchy' '
	[ "$(./$H ek-policy)" = "$(py "import hashlib; h = hashlib.sha256(bytes(32) + bytes.fromhex(\"00000151\") + bytes.fromhex(\"4000000b\")).digest(); print(hashlib.sha256(h).hexdigest())")" ]
'

test_expect_success 'the high-range endorsement policy is PolicyOR of PolicySecret and the second branch, in SHA-384' '
	[ "$(./$H ek-policy-sha384)" = "$(py "
import hashlib
a = hashlib.sha384(bytes(48) + bytes.fromhex(\"00000151\") + bytes.fromhex(\"4000000b\")).digest()
a = hashlib.sha384(a).digest()
c = bytes.fromhex(\"d6032ce61f2fb3c240eb3cf6a33237ef2b6a16f4293c22b455e261cffd217ad5b4947c2d73e63005eed2dc2b3593d165\")
print(hashlib.sha384(bytes(48) + bytes.fromhex(\"00000171\") + a + c).hexdigest())
")" ]
'

# What KDFa derives with the hash named in $1, against the same
# derivation in Python.
kdfa_matches() {
	hash=$1 bytes=$2 &&
	key=$(py "print(\"11\" * $bytes)") &&
	name=000b$(py "print(\"22\" * 32)") &&
	[ "$(./$H kdfa "$hash" "$key" STORAGE "$name" 16)" = "$(py "import hmac, hashlib; print(hmac.new(bytes.fromhex(\"$key\"), (1).to_bytes(4, \"big\") + b\"STORAGE\\0\" + bytes.fromhex(\"$name\") + (128).to_bytes(4, \"big\"), hashlib.$hash).hexdigest()[:32])")" ] &&
	[ "$(./$H kdfa "$hash" "$key" INTEGRITY - "$bytes")" = "$(py "import hmac, hashlib; print(hmac.new(bytes.fromhex(\"$key\"), (1).to_bytes(4, \"big\") + b\"INTEGRITY\\0\" + ($bytes * 8).to_bytes(4, \"big\"), hashlib.$hash).hexdigest())")" ]
}

test_expect_success 'KDFa derives as the TPM does with SHA-256' '
	kdfa_matches sha256 32
'

test_expect_success 'KDFa derives as the TPM does with SHA-384' '
	kdfa_matches sha384 48
'

test_expect_success 'KDFa fills an output longer than one digest from a second block' '
	key=$(py "print(\"11\" * 48)") &&
	[ "$(./$H kdfa sha384 $key STORAGE - 64)" = "$(py "import hmac, hashlib; print(b\"\".join(hmac.new(bytes.fromhex(\"$key\"), i.to_bytes(4, \"big\") + b\"STORAGE\\0\" + (512).to_bytes(4, \"big\"), hashlib.sha384).digest() for i in (1, 2))[:64].hex())")" ]
'

test_expect_success 'KDFe derives with SHA-384 as the TPM does' '
	z=$(py "print(\"66\" * 48)") && u=$(py "print(\"77\" * 48)") && v=$(py "print(\"88\" * 48)") &&
	[ "$(./$H kdfe $z IDENTITY $u $v)" = "$(py "import hashlib; print(hashlib.sha384((1).to_bytes(4, \"big\") + bytes.fromhex(\"$z\") + b\"IDENTITY\\0\" + bytes.fromhex(\"$u$v\")).hexdigest())")" ]
'

# The helper exits 1 when the function it calls refuses its arguments.
refused() {
	"$@"
	[ $? = 1 ]
}

test_expect_success 'KDFa derives with SHA-256 and SHA-384 alone' '
	key=$(py "print(\"11\" * 32)") &&
	refused ./$H kdfa sha512 $key STORAGE - 16
'

# The blob the helper makes under an endorsement key whose name
# algorithm is $1 and whose cipher is AES with a key of $2 bits, against
# Part 1, 24.4 in Python where the host has the cryptography module.
credential_matches() {
	hash=$1 bits=$2 bytes=$3 &&
	seed=$(py "print(\"33\" * $bytes)") &&
	name=000b$(py "print(\"44\" * 32)") &&
	cred=$(py "print(\"55\" * 32)") &&
	blob=$(./$H credential "$hash" "$bits" "$seed" "$name" "$cred") &&
	[ "${#blob}" = "$((2 * (2 + bytes + 2 + 32)))" ] &&
	[ "$(echo "$blob" | cut -c1-4)" = "$(printf %04x "$bytes")" ] &&
	if py "import cryptography" 2>/dev/null; then
		[ "$blob" = "$(py "
import hmac, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
seed, name, cred = (bytes.fromhex(h) for h in (\"$seed\", \"$name\", \"$cred\"))
def kdfa(key, label, ctx, n):
    return hmac.new(key, (1).to_bytes(4, \"big\") + label + b\"\\0\" + ctx + (n * 8).to_bytes(4, \"big\"), hashlib.$hash).digest()[:n]
enc = Cipher(algorithms.AES(kdfa(seed, b\"STORAGE\", name, $bits // 8)), modes.CFB(bytes(16))).encryptor()
e = enc.update((32).to_bytes(2, \"big\") + cred) + enc.finalize()
mac = hmac.new(kdfa(seed, b\"INTEGRITY\", b\"\", $bytes), e + name, hashlib.$hash).digest()
print((($bytes).to_bytes(2, \"big\") + mac + e).hex())
")" ]
	else
		echo "python cryptography missing; blob format not cross-checked" >&2
	fi
}

test_expect_success 'the credential blob is the TPM2B_ID_OBJECT of Part 1, 24.4' '
	credential_matches sha256 128 32
'

test_expect_success 'so is the blob for an endorsement key with a SHA-384 name and AES-256' '
	credential_matches sha384 256 48
'

test_expect_success 'a credential is protected with AES-128 or AES-256, under SHA-256 or SHA-384 alone' '
	seed=$(py "print(\"33\" * 48)") &&
	name=000b$(py "print(\"44\" * 32)") &&
	cred=$(py "print(\"55\" * 32)") &&
	refused ./$H credential sha384 192 $seed $name $cred &&
	refused ./$H credential sha512 256 $seed $name $cred
'

test_done
