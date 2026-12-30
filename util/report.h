/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The JSON report of `upatch load` and `unload --report`: category and
 * phase tell a policy problem from a code problem, and the verifier
 * log comes verbatim.
 */

#ifndef SHIRUDO_REPORT_H
#define SHIRUDO_REPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/* Keep enough room for verbose accepted-program verifier traces. */
#define VERIFIER_LOG_MAX	(16 * 1024 * 1024)

/*
 * Phase strings (failure-report ordering):
 *   pre_flight, parse, signed_loader_load, payload_load, link_create,
 *   pin, persist, tpm_extend, done
 * Category strings: ok, tampered, keyring_missing, lsm_denied,
 *   signature_rejected, verifier_rejected, parser_rejected,
 *   payload_mismatch, already_loaded, already_unloaded, detach_failed,
 *   tpm_error, not_initialized, xdp_multibuf_unsupported,
 *   xdp_driver_refused, xdp_device_occupied, base_missing,
 *   base_mismatch, base_in_use, unknown.
 */
/* The JVMs running at the load of a Java upatch, by what became of them. */
struct java_attach_counts {
	size_t	attached;	/* took the agent now */
	size_t	present;	/* had it already */
	size_t	unreached;	/* run without it */
};

struct op_report {
	bool		ok;
	const char	*op;		/* "upatch_load" / "upatch_unload" */
	const char	*phase;
	int		err;		/* errno (>0); 0 = none */
	const char	*category;
	char		message[256];
	char		*verifier_log;	/* heap, owned by the report; may be NULL */
	int		loader_return;
	const char	*path;
	const char	*name;
	char		payload_hex[65];
	bool		tpm_present;
	char		chain_after[65];
	/* NULL unless the load asked the running JVMs to take the agent. */
	struct java_attach_counts	*java_attach;
	struct java_attach_counts	java_attach_counts;
};

int report_emit(const char *path, const struct op_report *r);

/*
 * Write doc to path, created with mode, as report_emit() writes a report,
 * or to standard output for "-", whose write is checked too. what
 * prefixes the messages.
 */
int report_write(const char *what, const char *path, const char *doc,
		 mode_t mode);

/*
 * The document report_emit() writes, for a kernel of that release, in
 * *out, xmalloc'd to *cap bytes.
 */
int report_encode(const struct op_report *r, const char *kernel_release,
		  char **out, size_t *cap);

void report_set_log(struct op_report *r, const char *log);
void report_free(struct op_report *r);

#endif /* SHIRUDO_REPORT_H */
