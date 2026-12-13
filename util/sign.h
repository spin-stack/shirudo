/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * CMS/PKCS#7 signer. Linked only into shirudo-build.
 */

#ifndef SHIRUDO_SIGN_H
#define SHIRUDO_SIGN_H

#include <stddef.h>

#include <shirudo/misc.h>

#define SHA256_LEN	32

#define SIGN_COMMAND_ENV	"SHIRUDO_SIGN_COMMAND"
/* The size FIPS 204 gives every ML-DSA-87 signature. */
#define MLDSA87_SIG_LEN		4627U

/*
 * The signature and payload_sha256 both span insns || data, the bytes
 * the kernel reconstructs at BPF_PROG_LOAD; data may be empty.
 * signature_sz comes back as the actual size.
 */
struct sign_io {
	const void	*insns;
	size_t		insns_sz;

	const void	*data;
	size_t		data_sz;

	void		*signature;
	size_t		signature_sz;

	__u8		payload_sha256[SHA256_LEN];
};

/*
 * -ENOSPC when the signature buffer is too small, -EINVAL on a parse
 * failure, -EIO on an OpenSSL failure.
 */
int cms_sign(struct sign_io *io,
	     const char *pkey_path, const char *cert_path);

/*
 * Opens the private key and checks, on that descriptor, that it is a
 * regular file of mode 0600. The descriptor, or -errno logged.
 */
int open_signing_key(const char *cmd, const char *pkey_path);

/*
 * The key path a command passes for the key --key-fd read: a key on a
 * descriptor has no path, and cms_sign() knows this one by its address.
 */
extern const char *const sign_key_fd;

/*
 * Reads, for the command cmd, the PEM private key on the inherited descriptor value names,
 * once, and closes it; the key stays in the process, which shirudo-build
 * locks in memory, until it exits. 0, or -errno logged: -EBADF for a
 * descriptor that is not open or not readable, -EINVAL for one that
 * holds no private key, -EALREADY after an earlier call.
 */
int sign_key_read_fd(const char *cmd, const char *value);

/*
 * Defined in tools/shirudo-build/sign-command.c, since only the
 * operator's program runs another.
 *
 * The command SHIRUDO_SIGN_COMMAND names, or NULL when it is unset or
 * empty. When there is one, cms_sign() signs through it and reads no
 * private key, and sign_key_read_fd() refuses.
 */
const char *sign_command(void);

/*
 * Runs the command under /bin/sh with tbs on its stdin, and takes from
 * its stdout the raw ML-DSA-87 signature over tbs. 0, or -errno logged:
 * -EIO when the command fails, -EINVAL when it writes another length.
 */
int sign_command_run(const void *tbs, size_t tbs_len,
		     __u8 sig[MLDSA87_SIG_LEN]);

#endif /* SHIRUDO_SIGN_H */
