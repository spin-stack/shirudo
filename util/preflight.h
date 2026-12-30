/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Pre-flight infrastructure-prerequisite gate for `shirudo init`.
 */

#ifndef SHIRUDO_PREFLIGHT_H
#define SHIRUDO_PREFLIGHT_H

#include <stdbool.h>

#define PREFLIGHT_DETAIL_MAX	256

enum preflight_id {
	PRE_SETTINGS,
	PRE_ROOT,
	PRE_BPF_LSM,
	PRE_BPFFS,
	PRE_SIGNED_LOADER_ABI,
	PRE_LSM_HOOKS,
	PRE_MODULE_SIG,
	PRE_LOCKDOWN,
	PRE_CERT_ON_DISK,
	PRE_CERT_ALGORITHM,
	PRE_CERT_KERNEL_ALGO,
	PRE_KEYRING,
	PRE_EMBEDDED_LOADER,
	PRE_TPM,
	PRE__MAX,
};

/* A check that could not run is ok and skipped, with the reason. */
struct preflight_check {
	enum preflight_id	id;
	const char			*name;	/* the JSON name */
	const char			*text;	/* what passing means */
	bool				ok;
	bool				skipped;
	char				detail[PREFLIGHT_DETAIL_MAX];
};

struct preflight_result {
	struct preflight_check	checks[PRE__MAX];
	int				n;
	int				n_failed;
};

/*
 * Every check runs and every one is hard: no opt-out for a missing TPM
 * or a classical certificate. settings_err is what loading the
 * authenticated image settings returned, the first check. Nothing is
 * printed; the caller presents the outcome.
 */
void preflight_run(struct preflight_result *out, int settings_err);

#endif /* SHIRUDO_PREFLIGHT_H */
