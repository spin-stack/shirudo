// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Generate the shirudo X.509 self-signed signing cert.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/certgen.h"
#include "util/help.h"
#include "util/identity.h"
#include "util/io.h"
#include "util/log.h"
#include "util/options.h"
#include "util/crypto.h"
#include "util/paths.h"
#include "util/seal.h"

#define NEW_KEY		SIGNING_KEY_FILE ".new"
#define NEW_CERT	CERT_FILE ".new"
#define OLD_KEY		SIGNING_KEY_FILE ".old"

/*
 * ML-DSA-87 (FIPS 204, NIST category 5) is the only key type: the
 * kernel verifies it natively (CONFIG_CRYPTO_MLDSA) and the largest
 * parameter set gives a fleet-wide trust anchor that must outlive
 * hardware generations the most margin for about 2 KiB per signature.
 * Neither the smaller sets nor a classical algorithm are offered.
 */
#define GENKEY_ALG	"ML-DSA-87"

static int open_default_user_keys_dir(void)
{
	const char *keys_dir = KEYS_DIR;
	char component[NAME_MAX + 1];
	struct stat st;
	const char *p, *end;
	int dirfd, nextfd, ret = 0;

	dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return -errno;
	if (fstat(dirfd, &st) != 0) {
		ret = -errno;
		close(dirfd);
		return ret;
	}
	if (st.st_uid != 0 || (st.st_mode & 0022)) {
		close(dirfd);
		return -EPERM;
	}
	for (p = keys_dir + 1; *p; p = end ? end + 1 : p + strlen(p)) {
		size_t len;
		int final;

		end = strchr(p, '/');
		len = end ? (size_t)(end - p) : strlen(p);
		if (!len)
			continue;
		if (len > NAME_MAX) {
			ret = -ENAMETOOLONG;
			break;
		}
		memcpy(component, p, len);
		component[len] = '\0';
		nextfd = openat(dirfd, component,
				O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (nextfd < 0) {
			ret = -errno;
			break;
		}
		if (fstat(nextfd, &st) != 0) {
			ret = -errno;
			close(nextfd);
			break;
		}
		final = !end || end[1] == '\0';
		if ((st.st_uid != 0 && st.st_uid != geteuid()) ||
		    (final && st.st_uid != geteuid()) ||
		    (st.st_mode & 0022)) {
			ret = -EPERM;
			close(nextfd);
			break;
		}
		close(dirfd);
		dirfd = nextfd;
		if (final)
			break;
	}
	if (ret) {
		close(dirfd);
		return ret;
	}
	return dirfd;
}

static int open_keys_dir(const char *keys_dir)
{
	int fd;

	if (!strcmp(keys_dir, "/")) {
		pr_err("keys dir cannot be /");
		return -EINVAL;
	}
	fd = seal_mkdir_open(keys_dir, 0700);
	if (fd < 0) {
		pr_err("mkdir %s: %s", keys_dir, strerror(-fd));
		return fd;
	}
	if (geteuid() == 0 || strcmp(keys_dir, KEYS_DIR))
		return fd;

	close(fd);
	fd = open_default_user_keys_dir();
	if (fd < 0) {
		pr_err("genkey: %s: %s; the default keys directory must be the user's own and not writable by group or others, so run genkey as root or give --keys-dir <dir>",
		       KEYS_DIR, strerror(-fd));
	}
	return fd;
}

static EVP_PKEY *gen_keypair(void)
{
	EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, GENKEY_ALG);

	if (!k) {
		openssl_complain("EVP_PKEY_Q_keygen");
		if (OPENSSL_version_major() < 3 ||
		    (OPENSSL_version_major() == 3 &&
		     OPENSSL_version_minor() < 5))
			pr_err("genkey: %s needs OpenSSL 3.5 or newer "
			       "(running %s); upgrade libcrypto",
			       GENKEY_ALG, OpenSSL_version(OPENSSL_VERSION));
	}
	return k;
}

/* ML-DSA hashes the message internally; OpenSSL requires a NULL digest. */
static int build_cert(X509 *c, EVP_PKEY *pkey)
{
	if (certgen_fields(c, pkey) != 0)
		return -1;
	if (X509_sign(c, pkey, NULL) == 0) {
		openssl_complain("X509_sign");
		return -1;
	}
	return 0;
}

static int write_private_pem(EVP_PKEY *pkey, int dir, const char *path)
{
	int fd, ret = -1;
	BIO *b = NULL;

	fd = openat(dir, path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		pr_err("open %s: %s", path, strerror(errno));
		return -1;
	}
	if (fchmod(fd, 0600) != 0) {
		pr_err("fchmod %s: %s", path, strerror(errno));
		goto out;
	}
	/* Unbuffered, where a FILE would keep the key in memory freed unscrubbed. */
	b = BIO_new_fd(fd, BIO_NOCLOSE);
	if (!b) {
		openssl_complain("BIO_new_fd");
		goto out;
	}
	if (PEM_write_bio_PrivateKey(b, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
		openssl_complain("PEM_write_bio_PrivateKey");
		goto out;
	}
	if (fsync(fd) != 0) {
		pr_err("flush %s: %s", path, strerror(errno));
		goto out;
	}
	ret = 0;
out:
	BIO_free(b);
	close(fd);
	if (ret != 0)
		unlinkat(dir, path, 0);
	return ret;
}

static int write_cert_der(X509 *c, int dir, const char *path)
{
	int fd, ret = -1;
	BIO *bio = NULL;

	fd = openat(dir, path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		pr_err("open %s: %s", path, strerror(errno));
		return -1;
	}
	if (fchmod(fd, 0600) != 0) {
		pr_err("fchmod %s: %s", path, strerror(errno));
		goto out;
	}
	bio = BIO_new_fd(fd, BIO_NOCLOSE);
	if (!bio) {
		openssl_complain("BIO_new_fd");
		goto out;
	}
	if (i2d_X509_bio(bio, c) != 1) {
		openssl_complain("i2d_X509_bio");
		goto out;
	}
	if (fsync(fd) != 0) {
		pr_err("fsync %s: %s", path, strerror(errno));
		goto out;
	}
	ret = 0;
out:
	BIO_free(bio);
	close(fd);
	if (ret != 0)
		unlinkat(dir, path, 0);
	return ret;
}

static int key_entry_exists(int dir, const char *name)
{
	struct stat st;

	if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
		return errno == ENOENT ? 0 : -errno;
	return 1;
}

static BIO *open_pair_member(int dir, const char *name)
{
	struct stat st;
	int fd;

	fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return NULL;
	if (!fstat(fd, &st) && S_ISREG(st.st_mode) &&
	    st.st_uid == geteuid() && (st.st_mode & 0777) == 0600) {
		BIO *bio = BIO_new_fd(fd, BIO_CLOSE);

		if (bio)
			return bio;
	}
	close(fd);
	return NULL;
}

static int no_password(char *buf, int size, int rwflag, void *ctx)
{
	return 0;
}

static bool key_matches_cert(int dir, const char *key, const char *cert)
{
	BIO *key_in = open_pair_member(dir, key);
	BIO *cert_in = open_pair_member(dir, cert);
	EVP_PKEY *pkey = NULL;
	X509 *x509 = NULL;
	bool matches = false;

	if (key_in && cert_in) {
		pkey = PEM_read_bio_PrivateKey(key_in, NULL, no_password, NULL);
		x509 = d2i_X509_bio(cert_in, NULL);
		matches = pkey && x509 && X509_check_private_key(x509, pkey) == 1;
	}
	ERR_clear_error();
	EVP_PKEY_free(pkey);
	X509_free(x509);
	BIO_free(key_in);
	BIO_free(cert_in);
	return matches;
}

static int clear_pair_staging(int dir)
{
	if ((unlinkat(dir, NEW_CERT, 0) && errno != ENOENT) ||
	    (unlinkat(dir, NEW_KEY, 0) && errno != ENOENT) ||
	    (unlinkat(dir, OLD_KEY, 0) && errno != ENOENT) || fsync(dir))
		return -errno;
	return 0;
}

static bool staged_key_is_installed(int dir)
{
	struct stat staged, installed;

	return !fstatat(dir, NEW_KEY, &staged, AT_SYMLINK_NOFOLLOW) &&
	       S_ISREG(staged.st_mode) &&
	       !fstatat(dir, SIGNING_KEY_FILE, &installed, AT_SYMLINK_NOFOLLOW) &&
	       staged.st_dev == installed.st_dev && staged.st_ino == installed.st_ino;
}

static int complete_linked_pair(int dir)
{
	if (!key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE)) {
		if (!key_matches_cert(dir, SIGNING_KEY_FILE, NEW_CERT))
			return -EUCLEAN;
		if (linkat(dir, NEW_CERT, dir, CERT_FILE, 0))
			return -errno;
	}
	return fsync(dir) ? -errno : 0;
}

static int recover_pair(int dir)
{
	int key, cert, backup, ret;
	bool finished = false;

	key = key_entry_exists(dir, NEW_KEY);
	cert = key_entry_exists(dir, NEW_CERT);
	backup = key_entry_exists(dir, OLD_KEY);
	if (key < 0 || cert < 0 || backup < 0)
		return min(min(key, cert), backup);
	if (!key && !cert && !backup)
		return 0;
	if (key && staged_key_is_installed(dir)) {
		ret = complete_linked_pair(dir);
		if (ret)
			return ret;
		finished = true;
	} else if (!key && cert && key_matches_cert(dir, SIGNING_KEY_FILE, NEW_CERT)) {
		if (renameat(dir, NEW_CERT, dir, CERT_FILE) || fsync(dir))
			return -errno;
		finished = true;
	} else if (backup && !key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE)) {
		if (!key_matches_cert(dir, OLD_KEY, CERT_FILE))
			return -EUCLEAN;
		if (renameat(dir, OLD_KEY, dir, SIGNING_KEY_FILE) || fsync(dir))
			return -errno;
	} else if (!key && cert && !key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE) &&
		   key_entry_exists(dir, SIGNING_KEY_FILE)) {
		return -EUCLEAN;
	} else if (!key && !cert && backup) {
		finished = true;
	}
	ret = clear_pair_staging(dir);
	return ret ? ret : finished;
}

static int install_pair_member(int dir, const char *staged, const char *name,
			       bool force)
{
	int ret;

	if (force) {
		ret = renameat(dir, staged, dir, name);
	} else {
		ret = renameat2(dir, staged, dir, name, RENAME_NOREPLACE);
		if (ret && (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS))
			ret = linkat(dir, staged, dir, name, 0);
	}
	return ret || fsync(dir) ? -errno : 0;
}

static int replace_pair(int dir, bool force)
{
	int ret;

	if (force && linkat(dir, SIGNING_KEY_FILE, dir, OLD_KEY, 0) &&
	    errno != ENOENT)
		return -errno;
	if (fsync(dir))
		return -errno;
	ret = install_pair_member(dir, NEW_KEY, SIGNING_KEY_FILE, force);
	if (!ret)
		ret = install_pair_member(dir, NEW_CERT, CERT_FILE, force);
	if (ret)
		return ret;
	return clear_pair_staging(dir);
}

static int pair_target_regular(int dir, const char *name)
{
	struct stat st;

	if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
		return errno == ENOENT ? 0 : -errno;
	return S_ISREG(st.st_mode) ? 0 : -EINVAL;
}

enum genkey_opt {
	GENKEY_FORCE,
	GENKEY_KEYS_DIR,
};

static const struct opt_spec genkey_opts[] = {
	[GENKEY_FORCE] = { "--force", 'f', 0, NULL,
		"overwrite an existing key and certificate, which it refuses otherwise" },
	[GENKEY_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"write signing_key.pem and cert.der in <dir>, where "
		KEYS_DIR_ENV " points otherwise" },
};

static const struct help_section genkey_help_sections[] = {
	HELP_OPTIONS("options:", genkey_opts),
};

static const struct help genkey_help = {
	.usage   = "shirudo genkey [--force] [--keys-dir <dir>]",
	.summary = "Generate an ML-DSA-87 (FIPS 204) signing key and a "
		   "self-signed X.509\ncertificate for it, the pair that "
		   "build signs upatches with. Without\n--keys-dir or "
		   KEYS_DIR_ENV " they go in " KEYS_DIR ". Runs on\nthe "
		   "operator host.",
	.sections   = genkey_help_sections,
	.n_sections = ARRAY_SIZE(genkey_help_sections),
	.footer  = "Examples:\n"
		   "  shirudo genkey --keys-dir ~/.shirudo/keys\n"
		   "  SHIRUDO_KEYS_DIR=~/.shirudo/keys shirudo build probe.bpf.c",
};

int cmd_genkey(int argc, const char **argv)
{
	const char *keys_dir_arg = NULL;
	char pkey_path[PATH_MAX];
	char cert_path[PATH_MAX];
	EVP_PKEY *pkey = NULL;
	struct opt_parser p;
	const char *keys_dir;
	X509 *cert = NULL;
	int force = 0;
	int ret = 1;
	int opt, dir, err;

	OPT_INIT(&p, "genkey", genkey_opts, &genkey_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case GENKEY_FORCE:
			force = 1;
			break;
		case GENKEY_KEYS_DIR:
			keys_dir_arg = p.value;
			break;
		case OPT_DONE:
			return 0;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		default:
			return EXIT_USAGE;
		}
	}

	/*
	 * A target never holds a private key, and its task has the authority
	 * the seal denies root, which would write the pair wherever root asks.
	 */
	if (enforcement_active()) {
		pr_err("genkey: refusing on a target: the signing key belongs on the operator host");
		return 1;
	}

	keys_dir = keys_dir_resolve(keys_dir_arg);

	ret = key_paths(keys_dir, pkey_path, sizeof(pkey_path),
			cert_path, sizeof(cert_path));
	if (ret) {
		pr_err("genkey: invalid keys dir %s: %s",
		       keys_dir, strerror(-ret));
		return 1;
	}

	dir = open_keys_dir(keys_dir);
	if (dir < 0)
		return 1;
	err = lock_exclusive(dir);
	if (!err)
		err = recover_pair(dir);
	ret = 1;
	if (err < 0) {
		pr_err("genkey: cannot recover the keypair in %s: %s",
		       keys_dir, strerror(-err));
		goto out;
	}
	if (err)
		goto recorded;
	err = pair_target_regular(dir, SIGNING_KEY_FILE);
	if (!err)
		err = pair_target_regular(dir, CERT_FILE);
	if (err) {
		pr_err("genkey: cannot replace the keypair in %s: %s",
		       keys_dir, strerror(-err));
		goto out;
	}
	if (!force && (key_entry_exists(dir, SIGNING_KEY_FILE) ||
		       key_entry_exists(dir, CERT_FILE))) {
		pr_err("genkey: %s or %s already exists; pass --force",
		       pkey_path, cert_path);
		goto out;
	}

	pkey = gen_keypair();
	if (!pkey)
		goto out;
	cert = X509_new();
	if (!cert) {
		openssl_complain("X509_new");
		goto out;
	}
	if (build_cert(cert, pkey) != 0)
		goto out;

	if (write_private_pem(pkey, dir, NEW_KEY) ||
	    write_cert_der(cert, dir, NEW_CERT))
		goto out;
	err = replace_pair(dir, force);
	if (err) {
		pr_err("genkey: cannot install the keypair in %s: %s",
		       keys_dir, strerror(-err));
		goto out;
	}

recorded:
	pr_info("genkey: wrote %s, the %s private key, mode 0600", pkey_path,
		GENKEY_ALG);
	pr_info("genkey: wrote %s, a self-signed X.509 certificate without an expiration date",
		cert_path);
	pr_audit("genkey: created shirudo %s signing material at %s",
		 GENKEY_ALG, keys_dir);
	ret = 0;
out:
	close(dir);
	X509_free(cert);
	EVP_PKEY_free(pkey);
	return ret;
}
