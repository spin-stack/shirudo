// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The two fetches of a tree publication in util/bpm_package.c, with the
 * registry, the digests and the signature checks stubs that answer
 * anything or fail. A chain of publications is held to a signature only
 * where it starts. bpm_tree_fetch_document(), of the publication at a tag,
 * returns a document only after a check of its signature against the
 * signer set or the certificate passed, and with a signer set only when
 * the scope of the member that signed allows trees.
 * bpm_tree_fetch_named_document(),
 * of a publication another names by digest, checks no signature and reads
 * no signature layer, and returns a document only under the manifest
 * digest that named it: the blob of a document layer, held to that layer's
 * digest. The canonical form of a manifest, which bpm-tree-manifest
 * proves, is empty here: the JSON writer is a stub.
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

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/bpm_package.c"

#define MANIFEST_MAX	2
#define BLOB_MAX	4

/* The code compares digests and never reads their form. */
#define NAMED	"sha256:a"
#define OTHER	"sha256:b"

/* A literal into an array that holds it, without a loop to unwind. */
#define COPY(dst, lit)	memcpy(dst, lit, sizeof(lit))

static bool at_tag, checked, passed, may_publish, matched, document_layer;
static __u8 signed_by;
static __u8 *blob;

/* A digest of the two, as the registry's bytes may hash to either. */
static void either_digest(char *out)
{
	bool other;

	if (other)
		COPY(out, OTHER);
	else
		COPY(out, NAMED);
}

int bpm_oci_url(const struct bpm_oci_client *c, const char *repo,
		const char *kind, const char *ref, char *out, size_t sz)
{
	bool fail;

	out[0] = '\0';
	return fail ? -ENAMETOOLONG : 0;
}

int bpm_oci_get_memory(struct bpm_oci_client *c, const char *url,
		       const char *accept, struct bpm_buffer *out)
{
	size_t len;
	bool fail;

	if (fail)
		return -EIO;
	__CPROVER_assume(len <= MANIFEST_MAX);
	*out = (struct bpm_buffer){ any_bytes(MANIFEST_MAX), len,
				    MANIFEST_MAX };
	return 0;
}

int bpm_oci_get_blob(struct bpm_oci_client *c, const char *url,
		     const char *accept, struct bpm_buffer *out)
{
	size_t len;
	bool fail;

	__CPROVER_assert(strcmp(accept, BPM_TREE_SIG_MEDIA),
			 "no signature layer is read by digest");
	document_layer = !strcmp(accept, BPM_TREE_MEDIA);
	if (fail)
		return -EIO;
	__CPROVER_assume(len <= BLOB_MAX);
	blob = any_bytes(BLOB_MAX);
	*out = (struct bpm_buffer){ blob, len, BLOB_MAX };
	return 0;
}

int bpm_oci_get_signed(struct bpm_oci_client *c, const char *repository,
		       const struct bpm_descriptor *layers, int n_layers,
		       const char *payload_media, const char *sig_media,
		       struct bpm_buffer *payload, struct bpm_buffer *sig)
{
	bool fail;

	__CPROVER_assert(at_tag, "only the publication at a tag reads a signature");
	if (fail)
		return -EKEYREJECTED;
	*payload = (struct bpm_buffer){ any_bytes(BLOB_MAX), BLOB_MAX,
					BLOB_MAX };
	*sig = (struct bpm_buffer){ any_bytes(BLOB_MAX), BLOB_MAX, BLOB_MAX };
	return 0;
}

/*
 * Up to three layers, each a document, a signature or something else, of
 * either digest and any size.
 */
int bpm_oci_parse_manifest(const __u8 *body, size_t len,
			   struct bpm_descriptor *layers, int max_layers,
			   int *n_layers, char *package_name,
			   size_t package_name_sz)
{
	bool fail;
	int n;

	if (fail)
		return -EBADMSG;
	__CPROVER_assume(n >= 0 && n <= max_layers && n <= 3);
	for (int i = 0; i < n; i++) {
		__u32 m;
		__s64 size;

		if (m == 0)
			COPY(layers[i].media, BPM_TREE_MEDIA);
		else if (m == 1)
			COPY(layers[i].media, BPM_TREE_SIG_MEDIA);
		else
			COPY(layers[i].media, "x");
		either_digest(layers[i].digest);
		layers[i].size = size;
	}
	*n_layers = n;
	return 0;
}

int bpm_sha256_digest(const void *data, size_t len, char *out,
		      size_t out_sz)
{
	__CPROVER_assert(out_sz >= sizeof(NAMED), "room for a digest");
	either_digest(out);
	return 0;
}

int bpm_sha256_hex(const void *data, size_t len, char *hex, size_t hex_sz)
{
	char digest[sizeof(NAMED)];

	__CPROVER_assert(hex_sz >= sizeof(NAMED) - 7, "room for the hex");
	either_digest(digest);
	memcpy(hex, digest + 7, sizeof(NAMED) - 7);
	return 0;
}

bool bpm_digest_matches(const char *want, const char *hex)
{
	matched = str_has_prefix(want, "sha256:") && !strcmp(want + 7, hex);
	return matched;
}

void json_obj_open(struct json_emit *e)
{
}

void json_obj_open_key(struct json_emit *e, const char *key)
{
}

void json_obj_close(struct json_emit *e)
{
}

void json_arr_open(struct json_emit *e, const char *key)
{
}

void json_arr_close(struct json_emit *e)
{
}

void json_kv_int(struct json_emit *e, const char *key, __s64 val)
{
}

void json_kv_string(struct json_emit *e, const char *key, const char *val)
{
}

void bpm_oci_emit_descriptor(struct json_emit *e, const char *key,
			     const struct bpm_descriptor *d, const char *title)
{
}

void bpm_buffer_free(struct bpm_buffer *b)
{
	*b = (struct bpm_buffer){};
}

static void signature_checked(void)
{
	bool fail;

	__CPROVER_assert(at_tag, "only the publication at a tag is held to a signature");
	checked = true;
	passed = !fail;
}

int keys_verify_signature(const struct trusted_set *set,
			  const __u8 *payload, size_t payload_sz,
			  const __u8 *sig, size_t sig_sz, __u8 signer[32])
{
	__u8 id;

	signature_checked();
	signed_by = id;
	signer[0] = id;
	return passed ? 0 : -EKEYREJECTED;
}

/* The signer is a member, or has left the set since. */
const struct trusted_cert *keys_member(const struct trusted_set *set,
				       const __u8 fingerprint[32])
{
	static struct trusted_cert member;
	bool gone;

	__CPROVER_assert(passed && fingerprint[0] == signed_by,
			 "the scope read is that of the member that signed");
	return gone ? NULL : &member;
}

bool keys_may_publish_tree(const struct trusted_cert *c)
{
	bool allowed;

	may_publish = c && allowed;
	return may_publish;
}

void hex_encode(const __u8 *in, size_t n, char *out)
{
	out[0] = '\0';
}

void pr_err(const char *fmt, ...)
{
}

int cert_read_file(const char *path, struct cert *cert)
{
	bool fail;

	return fail ? -ENOENT : 0;
}

int verify_detached(const __u8 *payload, size_t payload_len,
		    const __u8 *signature, size_t signature_len,
		    const struct cert *cert)
{
	signature_checked();
	return passed ? 0 : -EKEYREJECTED;
}

void cert_free(struct cert *cert)
{
}

/* The canonical form, empty here, in MANIFEST_MAX bytes of the 8 KiB. */
void *xmalloc(size_t size)
{
	static char want[MANIFEST_MAX];

	__CPROVER_assert(size == BPM_TREE_MANIFEST_CAP,
			 "only the canonical form is allocated so");
	return want;
}

/* Room for the three layers the parse stub writes at most. */
void *xcalloc(size_t nmemb, size_t size)
{
	static struct bpm_descriptor layers[3];

	__CPROVER_assert(nmemb == BPM_MAX_ENTRIES && size == sizeof(*layers),
			 "only the layers of a manifest are allocated");
	return layers;
}

void xfree(void *p, size_t size)
{
}

void harness(void)
{
	static struct trusted_set set;
	struct bpm_oci_client c = {};
	struct bpm_buffer payload = {};
	char digest[BPM_MAX_DIGEST];
	bool tag, with_set;
	int ret;

	at_tag = tag;
	if (at_tag) {
		ret = bpm_tree_fetch_document(&c, "r", "stable", "cert",
					      with_set ? &set : NULL,
					      &payload, digest,
					      sizeof(digest));
		__CPROVER_assert(ret || (checked && passed),
				 "the publication at a tag is taken only after its signature passed");
		__CPROVER_assert(ret || !with_set || may_publish,
				 "and from a signer set only when its signer's scope allows trees");
		return;
	}
	ret = bpm_tree_fetch_named_document(&c, "r", NAMED, &payload, digest,
					    sizeof(digest));
	__CPROVER_assert(!checked,
			 "a publication named by digest is held to no signature");
	__CPROVER_assert(ret || !strcmp(digest, NAMED),
			 "and taken only under the digest that named it");
	__CPROVER_assert(ret || (payload.data == blob && document_layer &&
				 matched),
			 "its document the blob of a document layer, held to that layer's digest");
}
