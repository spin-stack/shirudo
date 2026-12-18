/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The certificates a target trusts: the primary one and the trusted set.
 */

#ifndef SHIRUDO_UTIL_KEYS_H
#define SHIRUDO_UTIL_KEYS_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

#include <shirudo/enforcement.h>
#include <shirudo/misc.h>

#define KEYS_MAX	16
#define KEYS_DER_MAX	(1024 * 1024)

/*
 * A vouch is a detached CMS signature by a member's key over this
 * prefix, NUL included, followed by the vouched certificate's DER.
 */
#define KEYS_VOUCH_PREFIX	"shirudo-key-vouch"

#define KEYS_SCOPE_MAX		4096	/* bytes of a .scope file */
#define KEYS_SCOPE_RULES_MAX	32

/* A upatch name, or a prefix of one ending in '*', which alone is any. */
struct key_scope_rule {
	char		pattern[NAME_MAX + 1];
	bool		deny;
};

/*
 * What a certificate of keys/trusted may sign when a .scope file lies
 * beside it: a upatch whose name a rule allows and no rule denies, and
 * vouches and tree publications only when the file says so. has_policy
 * says a "policy" line named policy_slot, the slot of the policy state
 * the key's upatches label and read.
 */
struct key_scope {
	struct key_scope_rule	rules[KEYS_SCOPE_RULES_MAX];
	size_t			n;
	bool			vouch;
	bool			tree;
	bool			has_policy;
	__u8			policy_slot;
};

/*
 * voucher is the admitting member's fingerprint, zero for the primary.
 * scope is NULL for a member without a .scope file, which may sign
 * anything the primary may; the store of the loader owns it.
 */
struct trusted_cert {
	char		path[PATH_MAX];
	__u8		sha256[32];		/* of the DER file */
	__u8		fingerprint[32];	/* of the public key */
	__u8		voucher[32];
	bool		primary;		/* cert.der */
	const struct key_scope	*scope;
};

/*
 * The set is sorted by DER digest and holds each public key once. A
 * trusted certificate is a member only with a vouch beside it that
 * verifies under the primary or under a member admitted before it;
 * one without is counted in n_unvouched and is not a member, nor is
 * one whose fingerprint the revoked directory names. n_revoked counts
 * that directory's certificates. A set holds ML-DSA-87 keys alone: each
 * loader below refuses the whole set, with -EKEYREJECTED after the
 * message of keys_require_mldsa87(), when cert.der or a certificate
 * under trusted/ holds another key. They return that error for nothing
 * else: the pre-flight check cert_algorithm tells the refusal by it.
 */
struct trusted_set {
	struct trusted_cert	certs[KEYS_MAX];
	size_t				n;
	size_t				n_revoked;
	size_t				n_unvouched;
};

/*
 * The lines of a .scope file: "upatch <pattern>", "upatch !<pattern>",
 * "vouch", "tree", "policy <slot>" once with a slot below POLICY_SLOTS,
 * a comment starting with '#' or nothing. -EINVAL with the number of
 * the first line that is none of these in *bad_line.
 */
int keys_scope_parse(const char *text, size_t len, struct key_scope *scope,
		     size_t *bad_line);

/* What a member may do; NULL is no member and may do nothing. */
bool keys_may_sign_name(const struct trusted_cert *c, const char *name);
bool keys_may_vouch(const struct trusted_cert *c);
bool keys_may_publish_tree(const struct trusted_cert *c);
/* Whether a member of the set has a scope. */
bool keys_set_scoped(const struct trusted_set *set);

/*
 * The policy slot a member's upatches label files and bind policy maps
 * in: 0 for a member without a scope, the slot its scope names, or
 * -ENOENT for no member and for a scope that names none, whose key may
 * sign no upatch with policy labels.
 */
int keys_policy_slot(const struct trusted_cert *c);

/* Room for any scope keys_scope_text() writes, its terminator included. */
#define KEYS_SCOPE_TEXT_MAX	(KEYS_SCOPE_RULES_MAX * (NAME_MAX + 1) + 64)

/*
 * A member's scope on one line, as keys and status show it after
 * "scope ": "none (any upatch, vouch, tree)" for NULL, else the names
 * it allows, those it denies after "not", whether it may vouch and
 * publish trees and its policy slot, as in "upatch tls-* web; not
 * tls-debug; vouch no; tree yes; policy 2". -E2BIG when size is short
 * of KEYS_SCOPE_TEXT_MAX and the line does not fit.
 */
int keys_scope_text(const struct key_scope *scope, char *buf, size_t size);

/* That line on standard output after indent and "scope ", "?" if cut. */
void keys_scope_print(const char *indent, const struct key_scope *scope);

struct json_emit;

/*
 * The "scope" key of a member's JSON object: null for NULL, else an
 * object of "upatch" and "upatch_denied", the patterns in file order,
 * the booleans "vouch" and "tree", and "policy", the slot or null.
 */
void keys_scope_json(struct json_emit *e, const struct key_scope *scope);

/*
 * Load cert.der and, when with_trusted, trusted/<fingerprint>.der from
 * the keys directory, leaving out the keys revoked_dir names; NULL
 * means revoked/ beside them. A member takes the scope of the .scope
 * file beside it, and one that does not parse fails the load with
 * -EINVAL. A certificate vouched for by a member whose scope allows no
 * vouching is counted in n_unvouched. -ENOENT when there is no cert.der.
 */
int keys_load(const char *keys_dir, const char *revoked_dir,
	      bool with_trusted, struct trusted_set *set);

/*
 * The set every load and unload check enforces: the active config
 * image's certificates, read through its verified root, else the
 * authenticated runtime image's less what /var/lib/shirudo/keys/revoked
 * names. Its primary is RUNTIME_CERT_PATH either way. status reports
 * this set, so no command shows an operator members or scopes a check
 * does not use. Its errors are keys_load()'s.
 */
int keys_load_enforced(bool with_trusted, struct trusted_set *set);

/*
 * The set of a config image, read through its root descriptor; historical
 * vouches are validated before revoked signing keys are excluded.
 */
int keys_load_image_at(const char *primary, int keys_fd,
		       bool with_trusted,
		       struct trusted_set *set);
/* The same from the image root, whose keys directory is opened beneath it. */
int keys_load_image_root(const char *primary, int root_fd,
			 bool with_trusted,
			 struct trusted_set *set);

struct cert;

/*
 * A member's DER as the loader read it, owned by the store, or its
 * parsed certificate; -ENOKEY for a member no loader of this process
 * admitted.
 */
int keys_cert_der(const struct trusted_cert *c, const __u8 **der,
		  size_t *len);
/* The member with that fingerprint, or NULL. */
const struct trusted_cert *keys_member(const struct trusted_set *set,
				       const __u8 fingerprint[32]);
int keys_cert_read(const struct trusted_cert *c,
		   struct cert *cert);

/*
 * The certificate, DER or PEM, of an authority a setting names with an
 * absolute path. With a config image active the path is taken beneath
 * the image's verified root, as image_open_relative() opens it, so a
 * path or a link that leaves the image is refused; otherwise it is opened
 * as open_trusted() does.
 */
int keys_read_authority(const char *path, struct cert *cert) __must_check;

/* A whole file of at most KEYS_DER_MAX bytes, xmalloc'd. */
int keys_read_der(const char *path, __u8 **out,
		  size_t *out_sz);
int keys_read_der_fd(int fd, __u8 **out, size_t *out_sz);

/*
 * 0 for a certificate that holds an ML-DSA-87 key, the only kind shirudo
 * trusts. -EKEYREJECTED for any other, and the error of cert_read_der()
 * for bytes that are no certificate, each after a message that names
 * what.
 */
int keys_require_mldsa87(const __u8 *der, size_t der_sz, const char *what);

int keys_digest_der(const __u8 *der, size_t der_sz,
		    __u8 sha256[32], __u8 fingerprint[32]);
int keys_digest_file(const char *path, __u8 sha256[32],
		     __u8 fingerprint[32]);

/*
 * The digest the init event covers: the one certificate's digest, or
 * the SHA-256 over the sorted digests of several. The same function
 * serves the operator predicting a register for a set.
 */
int keys_anchor_digest(const __u8 sha256[][32], size_t n,
		       __u8 out[32]);
int keys_set_digest(const struct trusted_set *set,
		    __u8 out[32]);

bool keys_is_revoked(const char *revoked_dir,
		     const __u8 fingerprint[32]);

/* The bytes a vouch signs: the prefix and the certificate, xmalloc'd. */
int keys_vouch_payload(const __u8 *der, size_t der_sz,
		       __u8 **out, size_t *out_sz);

/* Verify a detached signature under a member; signer may be NULL. */
int keys_verify_signature(const struct trusted_set *set,
			  const __u8 *payload, size_t payload_sz,
			  const __u8 *sig, size_t sig_sz,
			  __u8 signer[32]);

/*
 * Whether a member of the set signed the vouch for this certificate:
 * 0 with the member's fingerprint in voucher, -EKEYREJECTED when none did.
 */
int keys_verify_vouch(const struct trusted_set *set,
		      const __u8 *der, size_t der_sz,
		      const __u8 *sig, size_t sig_sz,
		      __u8 voucher[32]);

/*
 * Write the certificate and its vouch under <keys_dir>/trusted, named
 * by fingerprint, the vouch first so a visible certificate always has
 * one. out gets the certificate's path.
 */
int keys_install(const char *keys_dir, const __u8 *der,
		 size_t der_sz, const __u8 *sig,
		 size_t sig_sz, char *out, size_t cap);

#endif /* SHIRUDO_UTIL_KEYS_H */
