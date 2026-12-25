// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * bpm_build_parse_beefile() on a Beefile, which bpm build reads from the
 * package source and bpm tree append from a package archive.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "malloc.h"
#include "sign.h"
#include "tools/shirudo-build/bpm.h"
#include "tools/shirudo-build/compile.h"
#include "tools/shirudo-build/package.h"
#include "tools/shirudo-build/vmlinux.h"

/* What bpm build does with a parsed Beefile is out of reach from here. */
const char *build_cmd = "bpm build";
bool build_cmd_reports;

int build_bpm_push(int argc, const char **argv)
{
	return -ENOSYS;
}

int build_bpm_tree(int argc, const char **argv)
{
	return -ENOSYS;
}

int build_bpm_import(int argc, const char **argv)
{
	return -ENOSYS;
}

int build_bpm_index(int argc, const char **argv)
{
	return -ENOSYS;
}

int build_check_keys(const char *pkey, const char *cert)
{
	return -ENOSYS;
}

const char *const sign_key_fd = "";

int sign_key_read_fd(const char *cmd, const char *value)
{
	return -ENOSYS;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags)
{
	return -ENOSYS;
}

int build_find_rust(struct build_rust_toolchain *toolchain, const char *sysroot)
{
	return -ENOSYS;
}

int build_compile_rust(const char *source, const char *output,
		       const struct build_rust_toolchain *toolchain)
{
	return -ENOSYS;
}

int build_core_versions(char **clang, char **opt, char **link)
{
	return -ENOSYS;
}

int build_compile_rust_core(const char *source, const char *output,
			    const char *rustc, const char *sysroot,
			    const char *vmlinux_h)
{
	return -ENOSYS;
}

const char *build_locate_vmlinux(const char *override)
{
	return NULL;
}

int build_package_load(const char *bpf_o, const char *src_path,
		       const char *out_upatch, const char *upatch_name,
		       const struct upatch_policy_label_entry *policies,
		       __u32 nr_policies, const struct upatch_config *config,
		       bool confidential, struct uprobe_source *uprobe_src,
		       const char *pkey_path, const char *cert_path)
{
	return -ENOSYS;
}

int build_package_unload(const char *name,
			 const __u8 payload_sha256[32],
			 const char *out_upatch,
			 const char *pkey_path, const char *cert_path)
{
	return -ENOSYS;
}

int build_package_java_load(const char *jar_path, const char *out_upatch,
			    const char *upatch_name,
			    const char *pkey_path, const char *cert_path)
{
	return -ENOSYS;
}

int build_package_java_unload(const char *name,
			      const __u8 payload_sha256[32],
			      const char *out_upatch,
			      const char *pkey_path, const char *cert_path)
{
	return -ENOSYS;
}

int build_package_patch_rodata(const char *input, const char *output,
			       const char *symbol, const __u8 *value,
			       size_t value_len, const char *pkey_path,
			       const char *cert_path)
{
	return -ENOSYS;
}

int build_package_verify(const char *input, const char *cert_path)
{
	return -ENOSYS;
}

#define FIX_ID_BYTES \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-"

/* The publisher emits fixes as parsed: valid IDs in byte order, each once. */
static void check_fixes(const struct bpm_fixes *fixes)
{
	if (fixes->n < 0 || fixes->n > BPM_BUILD_MAX_FIXES)
		abort();
	for (int i = 0; i < fixes->n; i++) {
		const char *id = fixes->ids[i];

		if (!id[0])
			abort();
		for (const char *p = id; *p; p++)
			if (!strchr(FIX_ID_BYTES, *p))
				abort();
		if (i && strcmp(fixes->ids[i - 1], id) >= 0)
			abort();
	}
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct bpm_build_spec *spec = xcalloc(1, sizeof(*spec));

	if (!spec)
		return 0;
	if (!bpm_build_parse_beefile(data, size, spec)) {
		for (size_t i = 0; i < spec->n_upatches; i++)
			check_fixes(&spec->upatches[i].tree.fixes);
	}
	bpm_build_spec_free(spec);
	return 0;
}
