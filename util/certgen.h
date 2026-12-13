/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The fields of shirudo's self-signed signing certificate, for genkey and
 * for a certificate over a key held elsewhere.
 */

#ifndef SHIRUDO_CERTGEN_H
#define SHIRUDO_CERTGEN_H

#include <openssl/evp.h>
#include <openssl/x509.h>

/*
 * Fills every field of c but the signature for pub: X.509 v3, serial 1,
 * subject and issuer CN=shirudo, valid from now with no expiration date,
 * and the extensions basicConstraints (critical, CA:FALSE), keyUsage
 * digitalSignature, the subjectKeyIdentifier a signature names its
 * signer by, and authorityKeyIdentifier. Only a public key is read.
 * 0, or -1 with the OpenSSL error logged.
 */
int certgen_fields(X509 *c, EVP_PKEY *pub);

#endif /* SHIRUDO_CERTGEN_H */
