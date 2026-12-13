// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (C) 2025 Google LLC.
 * Copyright (c) 2026 Authors of shirudo
 *
 * Vendored from tools/bpf/bpftool/sign.c (dual-licensed
 * (GPL-2.0-only OR BSD-2-Clause); shirudo consumes the BSD branch).
 * Adapted to take pkey/cert paths as arguments, route errors
 * through util/log.h, and present a shirudo-local I/O struct
 * instead of libbpf's bpf_load_and_run_opts (shirudo issues raw
 * BPF_PROG_LOAD; the bpftool struct is incidental). The
 * register_session_key() helper, which adds a cert to the calling
 * task's session keyring, is dropped -- shirudo's operator side
 * doesn't need it; the target side uses util/keyring.c against
 * the named "shirudo" keyring.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/asn1t.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "io.h"
#include "log.h"
#include "malloc.h"
#include "sign.h"

#define OPEN_SSL_ERR_BUF_LEN	256

#if !defined(OPENSSL_VERSION_MAJOR) || (OPENSSL_VERSION_MAJOR < 3)
#define ERR_get_error_all(file, line, func, data, flags) \
	ERR_get_error_line_data(file, line, data, flags)
#endif

static void display_openssl_errors(void)
{
	char buf[OPEN_SSL_ERR_BUF_LEN];
	const char *file;
	const char *data;
	unsigned long e;
	int flags;
	int line;

	while ((e = ERR_get_error_all(&file, &line, NULL, &data, &flags))) {
		ERR_error_string_n(e, buf, sizeof(buf));
		if (data && (flags & ERR_TXT_STRING))
			pr_err("OpenSSL %s: %s:%d: %s", buf, file, line, data);
		else
			pr_err("OpenSSL %s: %s:%d", buf, file, line);
	}
}

#define DISPLAY_OSSL_ERR(cond)				\
	do {						\
		bool __cond = (cond);			\
		if (__cond && ERR_peek_error())		\
			display_openssl_errors();	\
	} while (0)

int open_signing_key(const char *cmd, const char *pkey_path)
{
	struct stat st;
	int fd, ret;

	/* A FIFO in its place would block open() before fstat() refuses it. */
	fd = open(pkey_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: signing key %s: %s; run `shirudo genkey` or give --key",
		       cmd, pkey_path, strerror(errno));
		return ret;
	}
	if (fstat(fd, &st)) {
		ret = -errno;
		pr_err("%s: signing key %s: %s", cmd, pkey_path,
		       strerror(errno));
		goto err;
	}
	ret = -EPERM;
	if (!S_ISREG(st.st_mode)) {
		pr_err("%s: signing key %s is not a regular file", cmd,
		       pkey_path);
		goto err;
	}
	if ((st.st_mode & 07777) != 0600) {
		pr_err("%s: signing key %s has mode 0%o, where it must be 0600; `chmod 0600 %s` sets it",
		       cmd, pkey_path, (__u32)(st.st_mode & 07777), pkey_path);
		goto err;
	}
	return fd;
err:
	close(fd);
	return ret;
}

/* A PEM ML-DSA-87 private key is about 7 KiB. */
#define SIGN_KEY_FD_MAX		(64 * 1024)

const char *const sign_key_fd = "the --key-fd descriptor";
static EVP_PKEY *fd_key;

/* What fd holds, to its end; a pipe gives it in pieces. */
static int read_key_fd(int fd, __u8 *buf, size_t cap, size_t *len)
{
	ssize_t n;

	*len = 0;
	for (;;) {
		n = read(fd, buf + *len, cap - *len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -errno;
		if (!n)
			return 0;
		*len += (size_t)n;
		if (*len == cap)
			return -E2BIG;
	}
}

int sign_key_read_fd(const char *cmd, const char *value)
{
	size_t len = 0;
	__u64 fd = 0;
	__u8 *buf;
	BIO *b;
	int ret;

	if (fd_key)
		return -EALREADY;
	if (sign_command()) {
		pr_err("%s: --key-fd and %s name two signers; give one", cmd,
		       SIGN_COMMAND_ENV);
		return -EINVAL;
	}
	if (parse_u64(value, strlen(value), INT_MAX, &fd)) {
		pr_err("%s: --key-fd %s is not a descriptor number", cmd, value);
		return -EINVAL;
	}
	buf = xmalloc(SIGN_KEY_FD_MAX);
	if (!buf)
		return -ENOMEM;
	ret = read_key_fd((int)fd, buf, SIGN_KEY_FD_MAX, &len);
	close((int)fd);
	if (ret) {
		pr_err("%s: cannot read the signing key from descriptor %llu: %s",
		       cmd, fd, strerror(-ret));
		goto out;
	}
	ret = -EINVAL;
	b = BIO_new_mem_buf(buf, (int)len);
	if (b)
		fd_key = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
	BIO_free(b);
	ERR_clear_error();
	if (!fd_key) {
		pr_err("%s: descriptor %llu holds no PEM private key", cmd, fd);
		goto out;
	}
	ret = 0;
out:
	memzero_explicit(buf, len);
	xfree(buf, SIGN_KEY_FD_MAX);
	return ret;
}

static EVP_PKEY *read_private_key(const char *pkey_path)
{
	EVP_PKEY *private_key = NULL;
	BIO *b;
	int fd;

	if (pkey_path == sign_key_fd)
		return fd_key && EVP_PKEY_up_ref(fd_key) ? fd_key : NULL;
	fd = open_signing_key("sign", pkey_path);
	if (fd < 0)
		return NULL;
	b = BIO_new_fd(fd, BIO_CLOSE);
	if (!b) {
		close(fd);
		DISPLAY_OSSL_ERR(1);
		return NULL;
	}
	private_key = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
	BIO_free(b);
	DISPLAY_OSSL_ERR(!private_key);
	return private_key;
}

static X509 *read_x509(const char *x509_name)
{
	unsigned char buf[2];
	X509 *x509 = NULL;
	BIO *b;
	int n;

	b = BIO_new_file(x509_name, "rb");
	if (!b)
		goto cleanup;

	/* sniff the first two bytes: 0x30 + length-of-length -> raw DER */
	n = BIO_read(b, buf, 2);
	if (n != 2)
		goto cleanup;
	if (BIO_reset(b) != 0)
		goto cleanup;

	if (buf[0] == 0x30 && buf[1] >= 0x81 && buf[1] <= 0x84)
		x509 = d2i_X509_bio(b, NULL);
	else
		x509 = PEM_read_bio_X509(b, NULL, NULL, NULL);

cleanup:
	BIO_free(b);
	DISPLAY_OSSL_ERR(!x509);
	return x509;
}

/*
 * Only ML-DSA-87: the target's trust set refuses the smaller parameter
 * sets, so an artifact signed with one could never load.
 */
static bool pkey_is_mldsa87(const EVP_PKEY *pkey)
{
	return EVP_PKEY_is_a(pkey, "ML-DSA-87");
}

const char *sign_command(void)
{
	const char *command = getenv(SIGN_COMMAND_ENV);

	return command && *command ? command : NULL;
}

static int sign_command_wait(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return 0;
	if (WIFEXITED(status))
		pr_err("sign: %s exited with status %d", SIGN_COMMAND_ENV,
		       WEXITSTATUS(status));
	else
		pr_err("sign: %s was killed by signal %d", SIGN_COMMAND_ENV,
		       WTERMSIG(status));
	return -EIO;
}

/*
 * The bytes reach the command from a memfd rather than a pipe, so a
 * command that exits without reading them cannot leave shirudo-build
 * blocked in a write or killed by SIGPIPE.
 */
static int sign_command_spawn(int in, int out, pid_t *pid)
{
	*pid = fork();
	if (*pid < 0)
		return -errno;
	if (*pid)
		return 0;
	if (dup2(in, STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0)
		_exit(126);
	execl("/bin/sh", "sh", "-c", sign_command(), (char *)NULL);
	_exit(127);
}

int sign_command_run(const void *tbs, size_t tbs_len,
		     __u8 sig[MLDSA87_SIG_LEN])
{
	int in, out[2] = { -1, -1 };
	__u8 *written = NULL;
	size_t len = 0;
	pid_t pid;
	int ret;

	in = memfd_create("shirudo-sign", MFD_CLOEXEC);
	if (in < 0)
		return -errno;
	ret = write_complete(in, tbs, tbs_len);
	if (!ret && lseek(in, 0, SEEK_SET))
		ret = -errno;
	if (!ret && pipe2(out, O_CLOEXEC))
		ret = -errno;
	if (!ret)
		ret = sign_command_spawn(in, out[1], &pid);
	close(in);
	if (out[1] >= 0)
		close(out[1]);
	if (ret) {
		pr_err("sign: cannot run %s: %s", SIGN_COMMAND_ENV,
		       strerror(-ret));
		goto out;
	}
	ret = read_stream(out[0], MLDSA87_SIG_LEN, &written, &len);
	/* Closed first: a command still writing gets EPIPE, not a reader that waits. */
	close(out[0]);
	out[0] = -1;
	if (sign_command_wait(pid)) {
		ret = -EIO;
	} else if (ret == -EFBIG || (!ret && len != MLDSA87_SIG_LEN)) {
		pr_err("sign: %s wrote %s bytes, not the %u of an ML-DSA-87 signature",
		       SIGN_COMMAND_ENV, ret ? "more" : "fewer",
		       MLDSA87_SIG_LEN);
		ret = -EINVAL;
	} else if (ret) {
		pr_err("sign: cannot read the signature from %s: %s",
		       SIGN_COMMAND_ENV, strerror(-ret));
	} else {
		memcpy(sig, written, MLDSA87_SIG_LEN);
	}
out:
	if (out[0] >= 0)
		close(out[0]);
	xfree(written, len + 1);
	return ret;
}

/*
 * What CMS_SignerInfo_sign() encodes and signs: the signed attributes
 * as a DER SET, sorted, which is how a SignerInfo encodes them too.
 * The template is at the end of the file: checkpatch reads its macros
 * as a statement that runs on into the code after them.
 */
static const struct ASN1_ITEM_st *signed_attrs_it(void);

static int signed_attrs_der(CMS_SignerInfo *si, __u8 **der)
{
	struct stack_st_X509_ATTRIBUTE *attrs = sk_X509_ATTRIBUTE_new_null();
	int i, len = -1;

	if (!attrs)
		return -1;
	for (i = 0; i < CMS_signed_get_attr_count(si); i++)
		if (!sk_X509_ATTRIBUTE_push(attrs, CMS_signed_get_attr(si, i)))
			goto out;
	*der = NULL;
	len = ASN1_item_i2d((ASN1_VALUE *)attrs, der,
			    ASN1_ITEM_rptr(signed_attrs));
out:
	sk_X509_ATTRIBUTE_free(attrs);
	return len;
}

/*
 * Never a signing time: the kernel refuses a signature whose signing
 * time falls outside the signer's validity period
 * (crypto/asymmetric_keys/pkcs7_verify.c), which would let a
 * certificate's dates decide what loads. Every OpenSSL shirudo builds
 * with has the flag, so it is not guarded.
 */
#define SIGNER_FLAGS	(CMS_NOCERTS | CMS_BINARY | CMS_NOSMIMECAP | \
			 CMS_NO_SIGNING_TIME | CMS_USE_KEYID | CMS_NOATTR)

static int add_key_signer(CMS_ContentInfo *cms, X509 *x509, BIO *bd_in,
			  const char *pkey_path)
{
	EVP_PKEY *private_key;
	int err = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && OPENSSL_VERSION_NUMBER < 0x40000000L
	/*
	 * OpenSSL 3.x cannot combine ML-DSA with CMS_NOATTR, so fall back
	 * to signedAttrs, where the kernel accepts only SHA-512 for ML-DSA
	 * (crypto/asymmetric_keys/public_key.c). Same workaround as
	 * bpftool and module signing; OpenSSL 4 signs the content directly.
	 */
	unsigned int signer_flags = SIGNER_FLAGS & ~CMS_NOATTR;
	const EVP_MD *cms_digest = EVP_sha512();
#else
	unsigned int signer_flags = SIGNER_FLAGS;
	const EVP_MD *cms_digest = EVP_sha256();
#endif

	private_key = read_private_key(pkey_path);
	if (!private_key)
		return -EINVAL;
	if (!pkey_is_mldsa87(private_key)) {
		pr_err("%s: %s key; shirudo signs with ML-DSA-87 only "
		       "(re-key with shirudo genkey)", pkey_path,
		       EVP_PKEY_get0_type_name(private_key) ?: "unknown");
		err = -EINVAL;
		goto out;
	}

	if (!CMS_add1_signer(cms, x509, private_key, cms_digest,
			     signer_flags))
		err = -EINVAL;
	else if (CMS_final(cms, bd_in, NULL, CMS_NOCERTS | CMS_BINARY) != 1)
		err = -EIO;
out:
	EVP_PKEY_free(private_key);
	return err;
}

/*
 * The SignerInfo add_key_signer() makes on OpenSSL 3.x, signed
 * attributes over SHA-512 included, on every OpenSSL: the command gets
 * the encoded attributes, a few hundred bytes, never the content, which
 * a signer such as KMS takes only up to 4096 bytes. The certificate's
 * own key stands in for the private one, which CMS_add1_signer() only
 * matches against the certificate.
 */
static int add_command_signer(CMS_ContentInfo *cms, X509 *x509,
			      const void *content, size_t content_sz)
{
	__u8 digest[SHA512_DIGEST_LENGTH], sig[MLDSA87_SIG_LEN];
	EVP_PKEY *pub = X509_get0_pubkey(x509);
	CMS_SignerInfo *si;
	__u8 *tbs = NULL;
	int tbs_len, err;

	if (!pub || !pkey_is_mldsa87(pub)) {
		pr_err("sign: the signing certificate's key is not ML-DSA-87; shirudo signs with ML-DSA-87 only");
		return -EINVAL;
	}
	si = CMS_add1_signer(cms, x509, pub, EVP_sha512(),
			     SIGNER_FLAGS & ~CMS_NOATTR);
	if (!si)
		return -EINVAL;
	if (EVP_Digest(content, content_sz, digest, NULL, EVP_sha512(),
		       NULL) != 1 ||
	    !CMS_signed_add1_attr_by_NID(si, NID_pkcs9_messageDigest,
					 V_ASN1_OCTET_STRING, digest,
					 sizeof(digest)) ||
	    !CMS_signed_add1_attr_by_NID(si, NID_pkcs9_contentType,
					 V_ASN1_OBJECT,
					 CMS_get0_eContentType(cms), -1))
		return -EIO;
	tbs_len = signed_attrs_der(si, &tbs);
	if (tbs_len <= 0)
		return -EIO;
	err = sign_command_run(tbs, (size_t)tbs_len, sig);
	OPENSSL_free(tbs);
	if (err)
		return err;
	if (!ASN1_STRING_set(CMS_SignerInfo_get0_signature(si), sig,
			     sizeof(sig)))
		return -ENOMEM;
	if (CMS_SignerInfo_verify(si) != 1) {
		pr_err("sign: the signature %s wrote does not verify under the signing certificate",
		       SIGN_COMMAND_ENV);
		return -EKEYREJECTED;
	}
	return 0;
}

int cms_sign(struct sign_io *io,
	     const char *pkey_path, const char *cert_path)
{
	unsigned int hash_len = SHA256_LEN;
	BIO *bd_in = NULL, *bd_out = NULL;
	CMS_ContentInfo *cms = NULL;
	long actual_sig_len = 0;
	void *content = NULL;
	X509 *x509 = NULL;
	size_t content_sz = 0;
	int err = 0;

	/*
	 * The signature and the payload hash both span insns || data --
	 * the concatenation the kernel folds and verifies at load. Build
	 * that once and feed it to both the signer and the digest.
	 */
	if (check_add_overflow(io->insns_sz, io->data_sz, &content_sz) ||
	    content_sz > INT_MAX) {
		err = -E2BIG;
		goto cleanup;
	}
	content = xmalloc(content_sz);
	if (!content) {
		err = -ENOMEM;
		goto cleanup;
	}
	memcpy(content, io->insns, io->insns_sz);
	if (io->data_sz)
		memcpy((char *)content + io->insns_sz, io->data, io->data_sz);

	bd_in = BIO_new_mem_buf(content, (int)content_sz);
	if (!bd_in) {
		err = -ENOMEM;
		goto cleanup;
	}

	x509 = read_x509(cert_path);
	if (!x509) {
		err = -EINVAL;
		goto cleanup;
	}

	cms = CMS_sign(NULL, NULL, NULL, NULL,
		       CMS_NOCERTS | CMS_PARTIAL | CMS_BINARY | CMS_DETACHED |
		       CMS_STREAM);
	if (!cms) {
		err = -EINVAL;
		goto cleanup;
	}

	if (sign_command())
		err = add_command_signer(cms, x509, content, content_sz);
	else
		err = add_key_signer(cms, x509, bd_in, pkey_path);
	if (err)
		goto cleanup;

	if (EVP_Digest(content, content_sz, io->payload_sha256,
		       &hash_len, EVP_sha256(), NULL) != 1) {
		err = -EIO;
		goto cleanup;
	}

	bd_out = BIO_new(BIO_s_mem());
	if (!bd_out) {
		err = -ENOMEM;
		goto cleanup;
	}

	if (!i2d_CMS_bio_stream(bd_out, cms, NULL, 0)) {
		err = -EIO;
		goto cleanup;
	}

	actual_sig_len = BIO_get_mem_data(bd_out, NULL);
	if (actual_sig_len <= 0) {
		err = -EIO;
		goto cleanup;
	}

	if ((size_t)actual_sig_len > io->signature_sz) {
		err = -ENOSPC;
		goto cleanup;
	}

	if (BIO_read(bd_out, io->signature, actual_sig_len) != actual_sig_len) {
		err = -EIO;
		goto cleanup;
	}

	io->signature_sz = (size_t)actual_sig_len;
cleanup:
	BIO_free(bd_out);
	CMS_ContentInfo_free(cms);
	X509_free(x509);
	BIO_free(bd_in);
	xfree(content, content_sz);
	DISPLAY_OSSL_ERR(err < 0);
	return err;
}

ASN1_ITEM_TEMPLATE(signed_attrs) =
	ASN1_EX_TEMPLATE_TYPE(ASN1_TFLG_SET_ORDER, 0, signed_attrs,
			      X509_ATTRIBUTE)
static_ASN1_ITEM_TEMPLATE_END(signed_attrs)
