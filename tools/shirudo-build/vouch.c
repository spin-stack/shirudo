// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo-build keys vouch`: sign a vouch for another certificate,
 * `keys check`: whether certificates hold the key a vouch takes, and
 * `keys cert`: the certificate for a key the signing command holds.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm.h"
#include "util/certgen.h"
#include "util/crypto.h"
#include "util/hex.h"
#include "util/io.h"
#include "util/keys.h"
#include "util/log.h"
#include "util/help.h"
#include "util/malloc.h"
#include "util/options.h"
#include "util/paths.h"
#include "util/sign.h"

#define VOUCH_SIG_MAX	(64u * 1024u)

enum vouch_opt {
	VOUCH_OUTPUT,
	VOUCH_KEYS_DIR,
	VOUCH_KEY,
	VOUCH_KEY_FD,
	VOUCH_CERT,
};

static const struct opt_spec vouch_opts[] = {
	[VOUCH_OUTPUT] = { "--output", 'o', 0, "<file>",
		"where to write the vouch (default <cert.der>.vouch)" },
	[VOUCH_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der from <dir>" },
	[VOUCH_KEY] = { "--key", 0, 0, "<signing_key.pem>",
		"the signing key (overrides --keys-dir)" },
	[VOUCH_KEY_FD] = { "--key-fd", 0, 0, "<n>",
		"the signing key in PEM on inherited descriptor <n> (overrides --keys-dir)" },
	[VOUCH_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the signing certificate (overrides --keys-dir)" },
};

static const struct help_section vouch_sections[] = {
	HELP_OPTIONS("options:", vouch_opts),
};

static const struct help vouch_help = {
	.usage	    = "shirudo keys vouch <cert.der> [-o <file>] "
		      "[--keys-dir <dir>]\n"
		      "                          [--key <signing_key.pem> | --key-fd <n>] "
		      "[--cert <cert.der>]",
	.summary    = "Sign a vouch for another operator's certificate with "
		      "this operator's key,\nfor `shirudo keys add --vouch` on "
		      "the targets that enroll this key.\nPrints the vouched "
		      "certificate's fingerprint. Runs on the operator host.",
	.sections   = vouch_sections,
	.n_sections = ARRAY_SIZE(vouch_sections),
	.footer	    = "Examples:\n"
		      "  shirudo keys vouch second-operator.der "
		      "--keys-dir ~/shirudo-keys",
};

static int write_file(const char *path, const void *data, size_t len)
{
	int fd, ret;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;
	ret = write_complete(fd, data, len);
	if (close(fd) && !ret)
		ret = -errno;
	if (ret)
		unlink(path);
	return ret;
}

int build_keys_vouch(int argc, const char **argv)
{
	const char *pkey = SIGNING_KEY_PATH, *cert = CERT_PATH;
	const char *keys_dir_arg = NULL, *input = NULL, *output = NULL;
	const char *key_fd = NULL;
	__u8 *der = NULL, *own = NULL, *payload = NULL;
	size_t der_sz = 0, own_sz = 0, payload_sz = 0;
	struct sign_io io = {};
	__u8 sha[32], fp[32], own_fp[32];
	int pkey_explicit = 0, cert_explicit = 0;
	char fp_hex[65], own_hex[65];
	char pkey_path[PATH_MAX];
	char cert_path[PATH_MAX];
	char out_path[PATH_MAX];
	struct opt_parser p;
	const char *keys_dir;
	int ret = 1, opt;

	OPT_INIT(&p, "keys vouch", vouch_opts, &vouch_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case VOUCH_OUTPUT:
			output = p.value;
			break;
		case VOUCH_KEYS_DIR:
			keys_dir_arg = p.value;
			break;
		case VOUCH_KEY:
			pkey = p.value;
			pkey_explicit = 1;
			break;
		case VOUCH_KEY_FD:
			key_fd = p.value;
			pkey_explicit = 1;
			break;
		case VOUCH_CERT:
			cert = p.value;
			cert_explicit = 1;
			break;
		case OPT_ARG:
			if (input) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			input = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!input) {
		opt_usage(&p, "takes <cert.der>");
		return EXIT_USAGE;
	}
	if (key_fd) {
		ret = build_key_fd(&p, VOUCH_KEY, key_fd, &pkey);
		if (ret)
			return ret;
	}
	keys_dir = keys_dir_resolve(keys_dir_arg);
	if (keys_dir) {
		if (!pkey_explicit) {
			if (format_key_path(pkey_path, sizeof(pkey_path),
					    keys_dir,
					    SIGNING_KEY_FILE)) {
				pr_err("invalid keys dir %s", keys_dir);
				return 2;
			}
			pkey = pkey_path;
		}
		if (!cert_explicit) {
			if (format_key_path(cert_path, sizeof(cert_path),
					    keys_dir, CERT_FILE)) {
				pr_err("invalid keys dir %s", keys_dir);
				return 2;
			}
			cert = cert_path;
		}
	}
	if (build_check_keys(pkey, cert))
		return 1;
	if (!output) {
		if (strsprintf(out_path, sizeof(out_path), "%s.vouch", input) < 0) {
			pr_err("keys vouch: output path too long");
			return 2;
		}
		output = out_path;
	}

	ret = keys_read_der(input, &der, &der_sz);
	if (ret) {
		pr_err("keys vouch: read %s: %s", input, strerror(-ret));
		return 1;
	}
	ret = keys_digest_der(der, der_sz, sha, fp);
	if (ret) {
		pr_err("keys vouch: %s is not a DER certificate", input);
		goto out;
	}
	ret = keys_require_mldsa87(der, der_sz, input);
	if (ret)
		goto out;
	ret = keys_read_der(cert, &own, &own_sz);
	if (ret) {
		pr_err("keys vouch: read %s: %s", cert, strerror(-ret));
		goto out;
	}
	ret = keys_digest_der(own, own_sz, sha, own_fp);
	if (ret) {
		pr_err("keys vouch: %s is not a DER certificate", cert);
		goto out;
	}
	hex_encode(fp, 32, fp_hex);
	hex_encode(own_fp, 32, own_hex);
	if (!memcmp(fp, own_fp, 32)) {
		pr_err("keys vouch: %s holds the signing key itself; a key "
		       "cannot vouch for its own certificate", input);
		ret = -EINVAL;
		goto out;
	}
	ret = keys_vouch_payload(der, der_sz, &payload, &payload_sz);
	if (ret)
		goto out;
	io.insns = payload;
	io.insns_sz = payload_sz;
	io.signature_sz = VOUCH_SIG_MAX;
	io.signature = xmalloc(VOUCH_SIG_MAX);
	if (!io.signature) {
		ret = -ENOMEM;
		goto out;
	}
	ret = cms_sign(&io, pkey, cert);
	if (ret) {
		pr_err("keys vouch: sign: %s", strerror(-ret));
		goto out;
	}
	ret = write_file(output, io.signature, io.signature_sz);
	if (ret) {
		pr_err("keys vouch: write %s: %s", output, strerror(-ret));
		goto out;
	}
	pr_info("keys vouch: %s vouched for by %s, written to %s", fp_hex,
		own_hex, output);
	printf("%s\n", fp_hex);
out:
	xfree(io.signature, VOUCH_SIG_MAX);
	xfree(payload, payload_sz);
	xfree(own, own_sz);
	xfree(der, der_sz);
	return ret ? 1 : 0;
}

/*
 * What the image generators call for the certificates they put in an
 * image: a target refuses any that is not ML-DSA-87, and then at boot.
 */
int build_keys_check(int argc, const char **argv)
{
	bool refused = false;
	size_t der_sz, n = 0;
	struct opt_parser p;
	int opt, ret;
	__u8 *der;

	opt_init(&p, "keys check", NULL, 0, NULL, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case OPT_ARG:
			n++;
			ret = keys_read_der(p.value, &der, &der_sz);
			if (ret) {
				pr_err("keys check: read %s: %s", p.value,
				       strerror(-ret));
				refused = true;
				break;
			}
			if (keys_require_mldsa87(der, der_sz, p.value))
				refused = true;
			xfree(der, der_sz);
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!n) {
		opt_usage(&p, "takes <cert.der>...");
		return EXIT_USAGE;
	}
	return refused ? 1 : 0;
}

enum cert_opt {
	CERT_OUTPUT,
};

static const struct opt_spec cert_opts[] = {
	[CERT_OUTPUT] = { "--output", 'o', 0, "<cert.der>",
		"where to write the certificate" },
};

static const struct help_section cert_sections[] = {
	HELP_OPTIONS("options:", cert_opts),
};

static const struct help cert_help = {
	.usage	    = "shirudo keys cert <public-key.der> -o <cert.der>",
	.summary    = "Write the self-signed certificate genkey writes, for an "
		      "ML-DSA-87 public key\n(SubjectPublicKeyInfo, DER) whose "
		      "private key only " SIGN_COMMAND_ENV "\nsigns with. "
		      "Prints the certificate's fingerprint.",
	.sections   = cert_sections,
	.n_sections = ARRAY_SIZE(cert_sections),
};

static EVP_PKEY *read_public_key(const char *path)
{
	EVP_PKEY *pub = NULL;
	const __u8 *p;
	size_t der_sz;
	__u8 *der;
	int ret;

	ret = keys_read_der(path, &der, &der_sz);
	if (ret) {
		pr_err("keys cert: cannot read %s: %s", path, strerror(-ret));
		return NULL;
	}
	p = der;
	if (der_sz <= LONG_MAX)
		pub = d2i_PUBKEY(NULL, &p, (long)der_sz);
	if (pub && p != der + der_sz) {
		EVP_PKEY_free(pub);
		pub = NULL;
	}
	if (!pub) {
		pr_err("keys cert: %s is not a DER SubjectPublicKeyInfo", path);
	} else if (!EVP_PKEY_is_a(pub, "ML-DSA-87")) {
		pr_err("keys cert: %s is %s; shirudo accepts only ML-DSA-87",
		       path, EVP_PKEY_get0_type_name(pub) ?: "unknown");
		EVP_PKEY_free(pub);
		pub = NULL;
	}
	xfree(der, der_sz);
	return pub;
}

/*
 * OpenSSL sets a certificate's algorithm identifiers and the encoding of
 * its signature only when it signs, with a private key it holds. A
 * throwaway ML-DSA-87 key gives c those fields as genkey's certificate
 * has them; the signature the command makes over the same tbsCertificate
 * then takes the place of the throwaway one, which has its length.
 */
static int sign_cert(X509 *c)
{
	EVP_PKEY *throwaway = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87");
	const ASN1_BIT_STRING *signature;
	__u8 sig[MLDSA87_SIG_LEN];
	__u8 *tbs = NULL;
	int tbs_len, ret;

	if (!throwaway)
		return -ENOMEM;
	ret = X509_sign(c, throwaway, NULL) ? 0 : -EIO;
	EVP_PKEY_free(throwaway);
	if (ret)
		return ret;
	tbs_len = i2d_re_X509_tbs(c, &tbs);
	if (tbs_len <= 0)
		return -EIO;
	ret = sign_command_run(tbs, (size_t)tbs_len, sig);
	OPENSSL_free(tbs);
	if (ret)
		return ret;
	X509_get0_signature(&signature, NULL, c);
	if (!ASN1_STRING_set((ASN1_STRING *)signature, sig, sizeof(sig)))
		return -ENOMEM;
	if (X509_verify(c, X509_get0_pubkey(c)) != 1) {
		pr_err("keys cert: the signature %s wrote does not verify under the public key",
		       SIGN_COMMAND_ENV);
		return -EKEYREJECTED;
	}
	return 0;
}

int build_keys_cert(int argc, const char **argv)
{
	const char *input = NULL, *output = NULL;
	__u8 sha[32], fp[32];
	EVP_PKEY *pub = NULL;
	struct opt_parser p;
	__u8 *der = NULL;
	X509 *c = NULL;
	int der_len = 0;
	char fp_hex[65];
	int ret = 1, opt;

	OPT_INIT(&p, "keys cert", cert_opts, &cert_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case CERT_OUTPUT:
			output = p.value;
			break;
		case OPT_ARG:
			if (input) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			input = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!input || !output) {
		opt_usage(&p, "takes <public-key.der> and -o <cert.der>");
		return EXIT_USAGE;
	}
	if (!sign_command()) {
		pr_err("keys cert: set %s to the command that signs with the private key",
		       SIGN_COMMAND_ENV);
		return 1;
	}
	pub = read_public_key(input);
	if (!pub)
		return 1;
	c = X509_new();
	if (!c || certgen_fields(c, pub))
		goto out;
	ret = sign_cert(c);
	if (ret) {
		pr_err("keys cert: cannot sign: %s", strerror(-ret));
		goto out;
	}
	ret = -EIO;
	der_len = i2d_X509(c, &der);
	if (der_len <= 0 ||
	    keys_digest_der(der, (size_t)der_len, sha, fp))
		goto out;
	ret = write_file(output, der, (size_t)der_len);
	if (ret) {
		pr_err("keys cert: cannot write %s: %s", output, strerror(-ret));
		goto out;
	}
	hex_encode(fp, 32, fp_hex);
	pr_info("keys cert: wrote %s for %s", output, fp_hex);
	printf("%s\n", fp_hex);
out:
	OPENSSL_free(der);
	X509_free(c);
	EVP_PKEY_free(pub);
	return ret ? 1 : 0;
}
