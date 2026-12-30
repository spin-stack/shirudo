/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * gen_loader + CMS sign + .upatch container writer.
 */

#ifndef SHIRUDO_BUILD_PACKAGE_H
#define SHIRUDO_BUILD_PACKAGE_H

#include <stdbool.h>

#include <shirudo/misc.h>

struct upatch;
struct upatch_config;
struct upatch_policy_label_entry;
struct uprobe_source;

/*
 * uprobe_src says which file to read for a uprobe's binary; NULL its path.
 * config makes a config upatch of an object without programs, whose
 * .rodata goes into the slot config->key of config->map of the base
 * config->base; its map_idx is not read. NULL for any other upatch.
 * confidential marks a upatch that is no config as one whose map contents
 * the target shows only sealed to the key of its config image.
 */
int build_package_load(const char *bpf_o, const char *src_path,
		       const char *out_upatch, const char *upatch_name,
		       const struct upatch_policy_label_entry *policies,
		       __u32 nr_policies, const struct upatch_config *config,
		       bool confidential, struct uprobe_source *uprobe_src,
		       const char *pkey_path, const char *cert_path);

int build_package_unload(const char *name,
			 const __u8 payload_sha256[32],
			 const char *out_upatch,
			 const char *pkey_path,
			 const char *cert_path);

/* An unsigned .upatch: the header, then the ELF bytes of obj_path. */
int build_package_bpf_object(const char *obj_path, const char *out_upatch,
			     const char *upatch_name);

/* A Java agent jar, and the unload directive of a Java upatch. */
int build_package_java_load(const char *jar_path, const char *out_upatch,
			    const char *upatch_name,
			    const char *pkey_path, const char *cert_path);
int build_package_java_unload(const char *name,
			      const __u8 payload_sha256[32],
			      const char *out_upatch,
			      const char *pkey_path, const char *cert_path);

int build_package_patch_rodata(const char *input, const char *output,
			       const char *symbol, const __u8 *value,
				      size_t value_len, const char *pkey_path,
				      const char *cert_path);
int build_package_verify(const char *input, const char *cert_path);
int build_package_verify_unload(const char *input, const char *cert_path);
/* Whether u, already open, is a load cert_path signed: 0 or -errno. */
int build_package_verify_load(const struct upatch *u, const char *cert_path);

/*
 * Verifies the load at input against signer_cert and writes it to output
 * with its loader and data unchanged, signed with pkey_path and
 * cert_path, so its payload sha256 stays the one signer_cert signed.
 * 0, or a negative errno with no output left behind.
 */
int build_package_import(const char *input, const char *signer_cert,
			 const char *output, const char *pkey_path,
			 const char *cert_path);

/*
 * The command the shared build code names in its messages, "build" or
 * "bpm build", and whether it prints a line for each artifact it
 * writes, which bpm build, writing them to a staging directory, does not.
 */
extern const char *build_cmd;
extern bool build_cmd_reports;

#endif /* SHIRUDO_BUILD_PACKAGE_H */
