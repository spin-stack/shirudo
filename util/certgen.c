// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The fields of shirudo's self-signed signing certificate.
 */

#include <openssl/asn1.h>
#include <openssl/x509v3.h>

#include "certgen.h"
#include "crypto.h"

#define CERT_CN		"shirudo"
#define CERT_NO_EXPIRY	"99991231235959Z"

/*
 * OpenSSL 4.0 returns the certificate's own names const, so build the
 * name apart and set it as both, which copies it.
 */
static int set_subject_and_issuer(X509 *c)
{
	X509_NAME *name = X509_NAME_new();
	int ret = -1;

	if (!name) {
		openssl_complain("X509_NAME_new");
		return -1;
	}
	if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
				       (const __u8 *)CERT_CN,
				       -1, -1, 0) != 1)
		openssl_complain("X509_NAME_add_entry_by_txt");
	else if (X509_set_subject_name(c, name) != 1)
		openssl_complain("X509_set_subject_name");
	else if (X509_set_issuer_name(c, name) != 1)
		openssl_complain("X509_set_issuer_name");
	else
		ret = 0;
	X509_NAME_free(name);
	return ret;
}

static int add_ext(X509 *c, int nid, const char *value)
{
	X509_EXTENSION *ex;
	X509V3_CTX ctx;
	int ret;

	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, c, c, NULL, NULL, 0);

	ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
	if (!ex) {
		openssl_complain("X509V3_EXT_conf_nid");
		return -1;
	}
	ret = X509_add_ext(c, ex, -1);
	X509_EXTENSION_free(ex);
	if (ret != 1) {
		openssl_complain("X509_add_ext");
		return -1;
	}
	return 0;
}

static int build_serial(X509 *c)
{
	if (ASN1_INTEGER_set(X509_get_serialNumber(c), 1) != 1) {
		openssl_complain("ASN1_INTEGER_set");
		return -1;
	}
	return 0;
}

/*
 * Neither shirudo nor the kernel compares a certificate's validity with
 * the clock; a key is retired by revoking it. notAfter therefore holds
 * the value RFC 5280 4.1.2.5 gives a certificate with no well-defined
 * expiration, not a date that reads as the end of the key's trust.
 */
static int build_validity(X509 *c)
{
	if (!X509_gmtime_adj(X509_getm_notBefore(c), 0)) {
		openssl_complain("X509_gmtime_adj notBefore");
		return -1;
	}
	if (ASN1_TIME_set_string_X509(X509_getm_notAfter(c),
				      CERT_NO_EXPIRY) != 1) {
		openssl_complain("ASN1_TIME_set_string_X509 notAfter");
		return -1;
	}
	return 0;
}

int certgen_fields(X509 *c, EVP_PKEY *pub)
{
	if (X509_set_version(c, 2) != 1) {	/* X.509 v3 */
		openssl_complain("X509_set_version");
		return -1;
	}
	if (build_serial(c) != 0)
		return -1;
	if (build_validity(c) != 0)
		return -1;
	if (X509_set_pubkey(c, pub) != 1) {
		openssl_complain("X509_set_pubkey");
		return -1;
	}
	if (set_subject_and_issuer(c) != 0)
		return -1;

	if (add_ext(c, NID_basic_constraints, "critical,CA:FALSE") != 0)
		return -1;
	if (add_ext(c, NID_key_usage, "digitalSignature") != 0)
		return -1;
	if (add_ext(c, NID_subject_key_identifier, "hash") != 0)
		return -1;
	if (add_ext(c, NID_authority_key_identifier, "keyid:always") != 0)
		return -1;
	return 0;
}
