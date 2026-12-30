// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <openssl/x509v3.h>

#include "certgen.h"
#include "unit.h"

static X509 *filled(EVP_PKEY **key)
{
	X509 *c;

	*key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87");
	if (!*key)
		return NULL;
	c = X509_new();
	if (c && certgen_fields(c, *key)) {
		X509_free(c);
		c = NULL;
	}
	return c;
}

/* What a target and the kernel read of the certificate genkey writes. */
static void fields_are_genkeys(void)
{
	char cn[16] = {};
	ASN1_TIME *end;
	EVP_PKEY *key;
	X509 *c;

	c = filled(&key);
	ASSERT_TRUE(c);
	EXPECT_EQ(X509_get_version(c), 2);
	EXPECT_EQ(ASN1_INTEGER_get(X509_get0_serialNumber(c)), 1);
	EXPECT_EQ(X509_NAME_get_text_by_NID(X509_get_subject_name(c),
					    NID_commonName, cn, sizeof(cn)), 7);
	EXPECT_STREQ(cn, "shirudo");
	EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(c),
				X509_get_issuer_name(c)), 0);
	end = ASN1_TIME_new();
	ASSERT_TRUE(end);
	ASSERT_EQ(ASN1_TIME_set_string_X509(end, "99991231235959Z"), 1);
	EXPECT_EQ(ASN1_TIME_compare(X509_get0_notAfter(c), end), 0);
	ASN1_TIME_free(end);
	EXPECT_EQ(EVP_PKEY_eq(X509_get0_pubkey(c), key), 1);
	X509_free(c);
	EVP_PKEY_free(key);
}

/* The subject key identifier is what a CMS signature names its signer by. */
static void extensions_are_genkeys(void)
{
	EVP_PKEY *key;
	X509 *c;
	int at;

	c = filled(&key);
	ASSERT_TRUE(c);
	at = X509_get_ext_by_NID(c, NID_basic_constraints, -1);
	ASSERT_TRUE(at >= 0);
	EXPECT_EQ(X509_EXTENSION_get_critical(X509_get_ext(c, at)), 1);
	EXPECT_EQ(X509_check_ca(c), 0);
	EXPECT_UEQ(X509_get_key_usage(c), KU_DIGITAL_SIGNATURE);
	ASSERT_TRUE(X509_get0_subject_key_id(c));
	ASSERT_TRUE(X509_get0_authority_key_id(c));
	EXPECT_EQ(ASN1_OCTET_STRING_cmp(X509_get0_subject_key_id(c),
					X509_get0_authority_key_id(c)), 0);
	EXPECT_EQ(X509_get_ext_count(c), 4);
	X509_free(c);
	EVP_PKEY_free(key);
}

static const struct unit_case cases[] = {
	UNIT_CASE(fields_are_genkeys),
	UNIT_CASE(extensions_are_genkeys),
	{}
};

UNIT_SUITE(certgen, cases);
