// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Pre-flight infrastructure-prerequisite gate.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/keyctl.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "config.h"
#include "initrd.h"
#include "io.h"
#include "kernel_abi.h"
#include "kernel_prereq.h"
#include "keys.h"
#include "loader.h"
#include "malloc.h"
#include "paths.h"
#include "preflight.h"
#include "upatch_resolve.h"

#ifndef KEY_SPEC_USER_KEYRING
#define KEY_SPEC_USER_KEYRING	(-4)
#endif
#ifndef KEY_SPEC_THREAD_KEYRING
#define KEY_SPEC_THREAD_KEYRING	(-1)
#endif
#ifndef KEY_SPEC_BPF_KEYRING
#define KEY_SPEC_BPF_KEYRING	(-9)
#endif

#define PREFLIGHT_CERT_MAX	(1u * 1024u * 1024u)

static const char *const check_text[PRE__MAX] = {
	[PRE_SETTINGS]		= "the authenticated image settings load",
	[PRE_ROOT]		= "init runs as root",
	[PRE_BPF_LSM]		= "the BPF LSM is active",
	[PRE_BPFFS]		= "the kernel supports bpffs",
	[PRE_SIGNED_LOADER_ABI]	= "the kernel has the signed-loader interface",
	[PRE_LSM_HOOKS]		= "the kernel has every LSM hook shirudo attaches to",
	[PRE_MODULE_SIG]	= "the kernel checks module signatures or loads none",
	[PRE_LOCKDOWN]		= "kernel lockdown is not at confidentiality",
	[PRE_CERT_ON_DISK]	= "the primary certificate exists",
	[PRE_CERT_ALGORITHM]	= "every trusted certificate holds an ML-DSA-87 key",
	[PRE_CERT_KERNEL_ALGO]	= "the kernel can parse every trusted certificate",
	[PRE_KEYRING]		= "the kernel has keyrings and a .bpf keyring",
	[PRE_EMBEDDED_LOADER]	= "the embedded enforcement objects are present",
	[PRE_TPM]		= "a TPM 2.0 answers",
};

static struct preflight_check *
next_slot(struct preflight_result *r, enum preflight_id id,
	  const char *name)
{
	struct preflight_check *c = &r->checks[r->n++];

	c->id = id;
	c->name = name;
	c->text = check_text[id];
	c->skipped = false;
	c->detail[0] = '\0';
	return c;
}

static void pass(struct preflight_check *c)
{
	c->ok = true;
}

/* Passed for the count, as a check that cannot run blocks nothing. */
static void skip(struct preflight_check *c, const char *why)
{
	c->ok = true;
	c->skipped = true;
	if (strscpy(c->detail, why, sizeof(c->detail)) < 0)
		strscpy_literal(c->detail, "?");
}

__printf(3, 4)
static void fail(struct preflight_result *r,
		 struct preflight_check *c, const char *fmt, ...)
{
	va_list ap;

	c->ok = false;
	va_start(ap, fmt);
	if (vstrsprintf(c->detail, sizeof(c->detail), fmt, ap) < 0)
		strscpy_literal(c->detail, "?");
	va_end(ap);
	r->n_failed++;
}

static void check_settings(struct preflight_result *r, int err)
{
	struct preflight_check *c =
		next_slot(r, PRE_SETTINGS, "image_settings");

	if (!err)
		pass(c);
	else
		fail(r, c, "%s",
		     strerror(-err));
}

static void check_root(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_ROOT, "root");

	if (geteuid() == 0)
		pass(c);
	else
		fail(r, c, "must run as root (EUID=%u)",
		     (__u32)geteuid());
}

/* The text of a securityfs file as a string in buf, or a negative errno. */
static ssize_t read_securityfs(const char *path, char *buf, size_t size)
{
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = read(fd, buf, size - 1);
	if (n < 0)
		n = -errno;
	close(fd);
	if (n >= 0 && span_to_str(buf, size, buf, (size_t)n))
		return -EINVAL;
	return n;
}

static bool lsm_lists_bpf(void)
{
	char buf[1024 + 1];
	const char *name;
	size_t len;
	ssize_t n;

	n = read_securityfs("/sys/kernel/security/lsm", buf, sizeof(buf));
	if (n <= 0)
		return false;
	for_each_token(name, len, buf, (size_t)n, ",\n") {
		if (span_equals(name, len, "bpf"))
			return true;
	}
	return false;
}

static void check_bpf_lsm(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_BPF_LSM, "bpf_lsm_active");

	if (lsm_lists_bpf())
		pass(c);
	else
		fail(r, c,
		     "/sys/kernel/security/lsm has no \"bpf\" entry "
		     "(needs CONFIG_BPF_LSM=y, bpf in CONFIG_LSM)");
}

#define FILESYSTEMS_LINE_MAX	127u

static bool bpffs_in_proc_filesystems(void)
{
	FILE *f = fopen("/proc/filesystems", "re");
	size_t capacity = 0;
	bool found = false;
	char *line = NULL;
	int got;

	if (!f)
		return false;
	while ((got = read_text_line(f, &line, &capacity,
				     FILESYSTEMS_LINE_MAX)) != 0) {
		char *tab, *name, *nl;

		if (got == -E2BIG)
			continue;
		if (got < 0)
			break;
		tab = strchr(line, '\t');
		if (!tab)
			continue;
		name = tab + 1;
		nl = strchr(name, '\n');
		if (nl)
			*nl = '\0';
		if (strcmp(name, "bpf") == 0) {
			found = true;
			break;
		}
	}
	libc_free(line);
	fclose(f);
	return found;
}

static void check_bpffs(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_BPFFS, "bpffs_supported");

	if (bpffs_in_proc_filesystems())
		pass(c);
	else
		fail(r, c,
		     "/proc/filesystems does not advertise bpf "
		     "(needs CONFIG_BPF_FS=y)");
}

static void check_signed_loader_abi(struct preflight_result *r,
				    const struct btf *btf)
{
	struct preflight_check *c =
		next_slot(r, PRE_SIGNED_LOADER_ABI,
			  "signed_loader_kernel_abi");

	if (kernel_abi_validate_btf(btf, c->detail, sizeof(c->detail)) == 0) {
		pass(c);
	} else {
		c->ok = false;
		r->n_failed++;
	}
}

/*
 * The hooks come from the embedded objects themselves, so a program
 * added on a hook only a carried kernel patch provides is checked
 * without a list here to keep in step.
 */
static void check_lsm_hooks(struct preflight_result *r, const struct btf *btf)
{
	const struct embedded_bpf *objs[] = { bpf2_blob(), seal_blob() };
	struct preflight_check *c =
		next_slot(r, PRE_LSM_HOOKS, "kernel_lsm_hooks");
	struct lsm_hooks hooks = {};
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(objs); i++) {
		if (!objs[i]->size) {
			skip(c, "not checked, the embedded objects are missing");
			return;
		}
		ret = kernel_abi_lsm_hooks(objs[i], &hooks);
		if (ret) {
			fail(r, c, "cannot read the LSM hooks of the embedded %s object: %s",
			     objs[i]->name, strerror(-ret));
			return;
		}
	}
	if (kernel_abi_validate_lsm_hooks(btf, &hooks, c->detail,
					  sizeof(c->detail)) == 0) {
		pass(c);
	} else {
		c->ok = false;
		r->n_failed++;
	}
}

static void check_module_signatures(struct preflight_result *r,
				    const struct kernel_options *opts)
{
	struct preflight_check *c =
		next_slot(r, PRE_MODULE_SIG, "module_signatures");

	if (!opts)
		fail(r, c, "cannot read the kernel BTF");
	else if (!opts->modules || opts->module_sig)
		pass(c);
	else
		fail(r, c, "the kernel loads modules without checking their "
		     "signatures (needs CONFIG_MODULE_SIG=y, or CONFIG_MODULES=n)");
}

#define LOCKDOWN_PATH	"/sys/kernel/security/lockdown"

/*
 * Lockdown at confidentiality withholds bpf_probe_read_kernel(), which
 * every BPF_CORE_READ() of the embedded programs compiles to, so init
 * would stop at the first program it loads. A kernel without the
 * lockdown LSM has no file to read and locks nothing down.
 */
static void check_lockdown(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_LOCKDOWN, "kernel_lockdown");
	char buf[128 + 1];
	ssize_t n;
	int level;

	n = read_securityfs(LOCKDOWN_PATH, buf, sizeof(buf));
	if (n == -ENOENT) {
		pass(c);
		return;
	}
	if (n < 0) {
		fail(r, c, LOCKDOWN_PATH ": %s", strerror((int)-n));
		return;
	}
	level = kernel_prereq_lockdown(buf, (size_t)n);
	if (level == LOCKDOWN_LEVEL_CONFIDENTIALITY)
		fail(r, c, "lockdown is at confidentiality, which withholds bpf_probe_read_kernel() from shirudo's programs (needs lockdown at integrity or none)");
	else if (level < 0)
		fail(r, c, LOCKDOWN_PATH " marks no lockdown level shirudo knows");
	else
		pass(c);
}

static void check_kernel_options(struct preflight_result *r,
				 const struct btf *btf)
{
	struct kernel_options opts = {};

	if (btf)
		kernel_prereq_options(btf, &opts);
	check_module_signatures(r, btf ? &opts : NULL);
}

static void check_cert(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_CERT_ON_DISK, "cert_on_disk");
	struct stat st;

	if (stat(get_cert_path(), &st) == 0 &&
	    S_ISREG(st.st_mode) && st.st_size > 0)
		pass(c);
	else
		fail(r, c,
		     "%s missing or empty (copy the operator's cert)",
		     get_cert_path());
}

/*
 * The loader names a certificate whose key is not ML-DSA-87 and refuses
 * its set with -EKEYREJECTED, which it returns for nothing else.
 */
static void check_cert_algorithm(struct preflight_result *r, int loaded)
{
	struct preflight_check *c =
		next_slot(r, PRE_CERT_ALGORITHM, "cert_algorithm");

	if (loaded == -EKEYREJECTED) {
		fail(r, c,
		     "a certificate under %s is not ML-DSA-87 (re-key with `shirudo genkey`)",
		     get_keys_dir());
		return;
	}
	if (loaded)
		skip(c, "not checked, the certificates cannot be read");
	else
		pass(c);
}

/*
 * The only authoritative answer to "can this kernel use the cert" is the
 * kernel's own X.509 parser. An ML-DSA cert on a kernel without
 * CONFIG_CRYPTO_MLDSA fails add_key(2) with ENOENT (parser knows the
 * OID, no "mldsa87" algorithm is registered) or ENOPKG (parser predates
 * the OID); the same probe triggers module autoload where the algorithm
 * is modular. The probe key goes into the thread keyring, which is
 * private to this thread and discarded with it, so no durable kernel
 * state is touched; it is cleared right away regardless.
 */
static void check_cert_kernel_algo(struct preflight_result *r,
				   const struct trusted_set *set)
{
	struct preflight_check *c =
		next_slot(r, PRE_CERT_KERNEL_ALGO, "cert_kernel_support");
	size_t i;

	if (!set) {
		skip(c, "not checked, the certificates cannot be read");
		return;
	}
	for (i = 0; i < set->n; i++) {
		const __u8 *der = NULL;
		size_t der_sz = 0;
		int ret, err;
		long key;

		ret = keys_cert_der(&set->certs[i], &der, &der_sz);
		if (ret) {
			fail(r, c, "%s: %s", set->certs[i].path, strerror(-ret));
			return;
		}
		key = syscall(__NR_add_key, "asymmetric", "", der, der_sz,
			      (long)KEY_SPEC_THREAD_KEYRING);
		err = key < 0 ? errno : 0;
		syscall(__NR_keyctl, KEYCTL_CLEAR,
			(long)KEY_SPEC_THREAD_KEYRING, 0L, 0L, 0L);
		if (!err)
			continue;
		if (err == ENOENT || err == ENOPKG)
			fail(r, c,
			     "kernel cannot verify the public-key algorithm of %s (ML-DSA certs need CONFIG_CRYPTO_MLDSA=y and CONFIG_CRYPTO_SHA512=y)",
			     set->certs[i].path);
		else
			fail(r, c, "kernel rejected %s: %s "
			     "(add_key asymmetric)", set->certs[i].path,
			     strerror(err));
		return;
	}
	pass(c);
}

/*
 * The certificates beside the binary, cert.der and the trusted set: in
 * the initrd the copy shirudo-gen-initrd installed, which init does not
 * enroll. Its set is the runtime image's, which no pre-flight can read:
 * the image is mounted only once init changes kernel state.
 */
static void check_trusted_set(struct preflight_result *r)
{
	const struct trusted_set *have = NULL;
	struct trusted_set set;
	int ret;

	ret = keys_load(get_keys_dir(), KEYS_REVOKED_DIR, true, &set);
	if (!ret)
		have = &set;
	check_cert_algorithm(r, ret);
	check_cert_kernel_algo(r, have);
}

static void check_keyring(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_KEYRING, "kernel_keyring");
	long ret;

	ret = syscall(__NR_keyctl, KEYCTL_GET_KEYRING_ID,
		      (long)KEY_SPEC_USER_KEYRING, 0L, 0L, 0L);
	if (ret < 0) {
		fail(r, c,
		     "keyctl(GET_KEYRING_ID, USER) failed: %s "
		     "(needs CONFIG_KEYS=y)", strerror(errno));
		return;
	}
	ret = syscall(__NR_keyctl, KEYCTL_GET_KEYRING_ID,
		      (long)KEY_SPEC_BPF_KEYRING, 0L, 0L, 0L);
	if (ret >= 0)
		pass(c);
	else
		fail(r, c,
		     "keyctl(GET_KEYRING_ID, BPF) failed: %s (the kernel has "
		     "no bpf keyring)", strerror(errno));
}

static void check_embedded_loader(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_EMBEDDED_LOADER, "embedded_loader");
	const struct embedded_bpf *bpf2 = bpf2_blob();
	const struct embedded_bpf *seal = seal_blob();

	if (bpf2 && bpf2->size && seal && seal->size)
		pass(c);
	else
		fail(r, c, "embedded BPF objects missing");
}

static void check_tpm(struct preflight_result *r)
{
	struct preflight_check *c =
		next_slot(r, PRE_TPM, "tpm2_reachable");

	/*
	 * A TCTI override points at a software TPM, where the kernel resource
	 * manager is not in play, so the device check would refuse a valid
	 * setup. The operator's expectation still rejects what a fake TPM
	 * produces, so this is a convenience, not a relaxation.
	 */
	{
		struct config cfg __cleanup(config_clear) = {};
		bool override = config_load(&cfg) == 0 && cfg.tpm_tcti[0];

		if (override) {
			pass(c);
			if (strsprintf(c->detail, sizeof(c->detail),
				       "TCTI from the config: %s",
				       cfg.tpm_tcti) < 0)
				strscpy_literal(c->detail,
						"TCTI from the config");
		}
		if (override)
			return;
	}
	if (access("/dev/tpmrm0", R_OK | W_OK) == 0)
		pass(c);
	else
		fail(r, c,
		     "/dev/tpmrm0: %s (shirudo requires a TPM 2.0; for swtpm set tpm.tcti = swtpm:host=...,port=... in /etc/shirudo/shirudo.conf)",
		     strerror(errno));
}

/*
 * The kernel's BTF is ~5 MB to read and parse, so its three checks share
 * one copy; one that cannot be read fails each of them.
 */
void preflight_run(struct preflight_result *out, int settings_err)
{
	const struct btf *btf;

	memset(out, 0, sizeof(*out));
	check_settings(out, settings_err);
	if (kernel_vmlinux_btf_shared(&btf, NULL))
		btf = NULL;
	check_root(out);
	check_bpf_lsm(out);
	check_bpffs(out);
	check_signed_loader_abi(out, btf);
	check_lsm_hooks(out, btf);
	check_kernel_options(out, btf);
	check_lockdown(out);
	check_cert(out);
	check_trusted_set(out);
	check_keyring(out);
	check_embedded_loader(out);
	check_tpm(out);
}
