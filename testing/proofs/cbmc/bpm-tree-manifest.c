// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The manifest of a tree publication, from bpm_tree_manifest() as bpm tree
 * append writes it to tree_manifest_canonical() as a node takes it, both
 * of util/bpm_package.c, for the payload and signature layers LEN picks:
 * bpm_oci_parse_manifest() reads back the two layers as written, and the
 * node takes those bytes as the canonical form; the layers swapped, or two
 * payloads in the publisher's own form, it refuses. The node takes the two
 * layers under tree_earlier_manifest_emit()'s key order as well, by digest
 * too, and refuses them swapped there too. The manifest of the payload
 * alone, as bpm tree append writes a segment, reads back as its one
 * layer, and tree_manifest_named() takes it, and the signed form, by
 * digest, while tree_manifest_canonical(), for the publication a chain
 * starts from, refuses it; by digest too the layers swapped or two
 * payloads are refused. And the manifest of
 * a tree's snapshot, from bpm_tree_snapshot_manifest() to
 * tree_snapshot_layer(), for a document of the first size: it reads back
 * as its one layer and is taken under the digest it hashes to, refused
 * under another, and a publication's manifest is no snapshot's. SHA-256
 * is a stub.
 */

/* As proof.h, before the system headers can include <ctype.h>. */
#define __NO_CTYPE 1

#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include <curl/curl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#define PROOF_MEMCPY_BYTEWISE
#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/json.c"
#include "../../../util/bpm_oci.c"
#include "../../../util/bpm_package.c"

/* Past the manifest, of the 8 KiB its callers ask for. */
#define DOC_MAX		768

#define DIGEST_A							\
	"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define DIGEST_B							\
	"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

int sha256_buffer(const void *data, size_t len, __u8 out[32])
{
	memset(out, 0x5a, 32);
	return 0;
}

/*
 * The allocator hands out an object of its size, so that the bytes
 * written are the bytes read back: the canonical form in DOC_MAX bytes of
 * the 8 KiB asked for.
 */
void *xmalloc(size_t size)
{
	static char want[DOC_MAX];

	__CPROVER_assert(size == BPM_TREE_MANIFEST_CAP,
			 "only the canonical form is allocated so");
	return want;
}

void xfree(void *p, size_t size)
{
}

static bool same(const struct bpm_descriptor *a,
		 const struct bpm_descriptor *b)
{
	return !strcmp(a->media, b->media) && !strcmp(a->digest, b->digest) &&
	       a->size == b->size;
}

static void snapshot(__s64 size, const struct bpm_buffer *publication)
{
	static char doc[DOC_MAX];
	struct bpm_descriptor document = { .size = size }, layer, read[2];
	char named[BPM_MAX_DIGEST], other[] = DIGEST_B;
	struct bpm_buffer manifest;
	size_t len;
	int n = 0;

	bpm_copy_string(document.media, sizeof(document.media),
			BPM_TREE_SNAPSHOT_MEDIA);
	bpm_copy_string(document.digest, sizeof(document.digest), DIGEST_A);
	__CPROVER_assert(!bpm_tree_snapshot_manifest(&document, doc,
						     sizeof(doc), &len) &&
			 len < sizeof(doc), "the snapshot's manifest written");
	__CPROVER_assert(!bpm_oci_parse_manifest((const __u8 *)doc, len, read,
						 2, &n, NULL, 0) &&
			 n == 1 && same(&read[0], &document),
			 "which reads back as its one layer");
	manifest = (struct bpm_buffer){ (__u8 *)doc, len, sizeof(doc) };
	__CPROVER_assert(!bpm_sha256_digest(doc, len, named, sizeof(named)),
			 "and hashes");
	__CPROVER_assert(!tree_snapshot_layer(&manifest, named, &layer) &&
			 same(&layer, &document),
			 "taken under its digest, with that layer");
	__CPROVER_assert(tree_snapshot_layer(&manifest, other, &layer) ==
			 -EKEYREJECTED, "refused under another digest");
	__CPROVER_assert(tree_snapshot_layer(publication, named, &layer) ==
			 -EBADMSG, "a publication's manifest is no snapshot's");
}

/*
 * A segment named by digest: payload alone, then the signed manifest and
 * layers the harness made, the layers swapped and two payloads.
 */
static void by_digest(const struct bpm_descriptor *payload,
		      const struct bpm_buffer *signed_manifest,
		      const struct bpm_descriptor *layers,
		      const struct bpm_descriptor *swapped)
{
	static char doc[DOC_MAX];
	struct bpm_descriptor read[2];
	struct bpm_buffer manifest;
	size_t len;
	int n = 0;

	__CPROVER_assert(!bpm_tree_manifest(payload, NULL, doc, sizeof(doc),
					    &len) && len < sizeof(doc),
			 "the manifest of a segment written");
	__CPROVER_assert(!bpm_oci_parse_manifest((const __u8 *)doc, len, read,
						 2, &n, NULL, 0) &&
			 n == 1 && same(&read[0], payload),
			 "which reads back as its one layer");
	manifest = (struct bpm_buffer){ (__u8 *)doc, len, sizeof(doc) };
	__CPROVER_assert(!tree_manifest_named(&manifest, read, n),
			 "taken by digest without a signature layer");
	__CPROVER_assert(tree_manifest_canonical(&manifest, read, n) ==
			 -EBADMSG,
			 "and refused as the publication a chain starts from");
	__CPROVER_assert(!tree_manifest_named(signed_manifest, layers, 2),
			 "a signed manifest taken by digest as well");
	__CPROVER_assert(tree_manifest_named(signed_manifest, swapped, 2) ==
			 -EBADMSG, "its layers swapped refused by digest");
}

static void earlier(const struct bpm_descriptor *payload,
		    const struct bpm_descriptor *sig)
{
	const struct bpm_descriptor *const signed_layers[] = { payload, sig };
	static char doc[DOC_MAX];
	struct bpm_descriptor layers[2], swapped[2];
	struct bpm_buffer manifest;
	size_t len;
	int n = 0;

	__CPROVER_assert(!tree_earlier_manifest_emit(BPM_TREE_ARTIFACT,
						     signed_layers, 2, doc,
						     sizeof(doc), &len) &&
			 len < sizeof(doc), "the earlier manifest written");
	__CPROVER_assert(!bpm_oci_parse_manifest((const __u8 *)doc, len, layers,
						 2, &n, NULL, 0) &&
			 n == 2 && same(&layers[0], payload) &&
			 same(&layers[1], sig),
			 "which reads back as its two layers");
	manifest = (struct bpm_buffer){ (__u8 *)doc, len, sizeof(doc) };
	__CPROVER_assert(!tree_manifest_canonical(&manifest, layers, n),
			 "and is taken");
	__CPROVER_assert(!tree_manifest_named(&manifest, layers, n),
			 "and by digest, as a segment sealed in that form");
	swapped[0] = layers[1];
	swapped[1] = layers[0];
	__CPROVER_assert(tree_manifest_canonical(&manifest, swapped, n) ==
			 -EBADMSG, "the layers swapped refused");
}

void harness(void)
{
	static const __s64 sizes[][2] = {
		{ 0, 0 }, { 1, 4096 }, { INT64_MAX, 1 },
	};
	static char doc[DOC_MAX];
	struct bpm_descriptor payload = { .size = sizes[LEN][0] };
	struct bpm_descriptor sig = { .size = sizes[LEN][1] };
	struct bpm_descriptor layers[2], swapped[2];
	struct bpm_buffer manifest;
	size_t len;
	int n = 0;

	bpm_copy_string(payload.media, sizeof(payload.media), BPM_TREE_MEDIA);
	bpm_copy_string(payload.digest, sizeof(payload.digest), DIGEST_A);
	bpm_copy_string(sig.media, sizeof(sig.media), BPM_TREE_SIG_MEDIA);
	bpm_copy_string(sig.digest, sizeof(sig.digest), DIGEST_B);
	__CPROVER_assert(!bpm_tree_manifest(&payload, &sig, doc, sizeof(doc),
					    &len) && len < sizeof(doc),
			 "the manifest written");
	__CPROVER_assert(!bpm_oci_parse_manifest((const __u8 *)doc, len, layers,
						 2, &n, NULL, 0) &&
			 n == 2 && same(&layers[0], &payload) &&
			 same(&layers[1], &sig),
			 "which reads back as its two layers");
	manifest = (struct bpm_buffer){ (__u8 *)doc, len, sizeof(doc) };
	__CPROVER_assert(!tree_manifest_canonical(&manifest, layers, n),
			 "and is the canonical form of them");
	swapped[0] = layers[1];
	swapped[1] = layers[0];
	__CPROVER_assert(tree_manifest_canonical(&manifest, swapped, n) ==
			 -EBADMSG, "the layers swapped refused");
	by_digest(&payload, &manifest, layers, swapped);
	earlier(&payload, &sig);
	snapshot(sizes[LEN][0], &manifest);
	/* Two payloads, written as the publisher would write them. */
	bpm_copy_string(sig.media, sizeof(sig.media), BPM_TREE_MEDIA);
	__CPROVER_assert(!bpm_tree_manifest(&payload, &sig, doc, sizeof(doc),
					    &len) &&
			 !bpm_oci_parse_manifest((const __u8 *)doc, len, layers,
						 2, &n, NULL, 0) && n == 2,
			 "a manifest of two payloads read");
	manifest = (struct bpm_buffer){ (__u8 *)doc, len, sizeof(doc) };
	__CPROVER_assert(tree_manifest_canonical(&manifest, layers, n) ==
			 -EBADMSG, "and refused, in its own form too");
	__CPROVER_assert(tree_manifest_named(&manifest, layers, n) == -EBADMSG,
			 "and by digest");
}
