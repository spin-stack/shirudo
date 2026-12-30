/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-only BPM commands and the Beefile model they share.
 */

#ifndef SHIRUDO_BUILD_BPM_H
#define SHIRUDO_BUILD_BPM_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <zlib.h>

#include <shirudo/misc.h>

#include "bpm_tree.h"
#include "crypto.h"
#include "upatch.h"

#define BPM_BUILD_MAX_ENTRIES 128
#define BPM_BUILD_MAX_RODATA 16
#define BPM_BUILD_MAX_COMMAND_ARGS 16
#define BPM_BUILD_MAX_POLICIES 64
#define BPM_BUILD_MAX_FIXES 16
#define BPM_FIX_ID_CHARS \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-"

struct bpm_build_policy {
	char id[UPATCH_POLICY_NAME_MAX];
	char paths[16][TREE_STRING_MAX];
	int n_paths;
	__u64 bit;
};

struct bpm_build_rodata {
	char symbol[128];
	char input[PATH_MAX];
	char generator[BPM_BUILD_MAX_COMMAND_ARGS][TREE_STRING_MAX];
	char update[BPM_BUILD_MAX_COMMAND_ARGS][TREE_STRING_MAX];
	int n_generator;
	int n_update;
};

struct bpm_build_input_override {
	char name[128];
	char path[PATH_MAX];
};

struct bpm_build_file {
	char source[PATH_MAX];
	char target[PATH_MAX];
};

struct bpm_fixes {
	char ids[BPM_BUILD_MAX_FIXES][TREE_STRING_MAX];
	int n;
};

/*
 * Optional [upatches.tree] table. Publication metadata read by `bpm tree
 * append` on the operator; the target consumes the signed publication and
 * never sees the Beefile. The selector lives on the heap because it is
 * large and rarely present.
 */
struct bpm_build_tree {
	bool present;
	char id[UPATCH_NAME_MAX];
	char load_artifact[PATH_MAX];
	char unload_artifact[PATH_MAX];
	struct bpm_fixes fixes;
	struct tree_selector *selector;
};

struct bpm_build_upatch {
	char source[PATH_MAX];
	char type[16];
	char load_target[PATH_MAX];
	char unload_target[PATH_MAX];
	char load_path[PATH_MAX];
	char unload_path[PATH_MAX];
	char name[UPATCH_NAME_MAX + 1];
	char payload_sha256[CRYPTO_SHA256_LEN * 2 + 1];
	struct bpm_build_tree tree;
	struct bpm_build_rodata *rodata;
	size_t n_rodata;
	struct bpm_build_policy *policies;
	size_t n_policies;
	bool config_present;	/* [upatches.config] */
	bool config_key_set;
	struct upatch_config config;
	bool confidential;
};

struct bpm_build_spec {
	char name[128];
	char scope[PATH_MAX];
	char stage[PATH_MAX];
	__u8 *build_file;
	size_t build_file_len;
	char *rustc_version;
	char *llc_version;
	char *clang_version, *opt_version, *llvm_link_version;
	struct bpm_build_file files[BPM_BUILD_MAX_ENTRIES];
	size_t n_files;
	struct bpm_build_upatch upatches[BPM_BUILD_MAX_ENTRIES];
	size_t n_upatches;
};

/*
 * Parse a Beefile into spec. The spec keeps a copy of the original bytes
 * in build_file (the archive embeds them verbatim). Release with
 * bpm_build_spec_free(); the spec itself is large and belongs on the heap.
 */
int bpm_build_parse_beefile(const __u8 *body, size_t len,
			    struct bpm_build_spec *spec);
void bpm_build_spec_free(struct bpm_build_spec *spec);
/* Sort n rows in byte order. A list of zero rows may be NULL. */
void bpm_strings_sort(char strings[][TREE_STRING_MAX], int n);
bool bpm_fix_id_ok(const char *id);

int build_bpm(int argc, const char **argv);
int build_bpm_push(int argc, const char **argv);
int build_bpm_tree(int argc, const char **argv);
int build_bpm_tree_show(int argc, const char **argv);
int build_bpm_import(int argc, const char **argv);
int build_bpm_index(int argc, const char **argv);

struct bpm_buffer;
struct bpm_index_entry;
struct bpm_oci_client;
struct trusted_set;

/*
 * The signed repository index beside repository: its repository, the
 * namespace's bpm-index, into out, and the entries of the one published
 * there, checked against cert, into entries. document, when not NULL,
 * keeps the checked document bytes for bpm_buffer_free(). Messages start
 * with cmd. -ENOENT when the registry has no index there, -EKEYREJECTED
 * when the one it has is not a document and a signature cert verifies,
 * or one bpm reads.
 */
int build_index_repository(const char *repository, char *out, size_t out_sz);
int build_fetch_index(struct bpm_oci_client *c, const char *repository,
		      const char *cert, const char *cmd,
		      struct bpm_index_entry *entries, int *n,
		      struct bpm_buffer *document);

/*
 * A package archive being written: members go in with tar_entry(),
 * of type '0' or '5', and tar_write() of 1024 zero bytes ends it.
 * total counts the content against what a target extracts, -EFBIG past it.
 */
struct bpm_tar {
	gzFile gz;
	__u64 total;
};

int tar_write(struct bpm_tar *tar, const void *data, size_t len);
int tar_entry(struct bpm_tar *tar, const char *name, const void *data,
	      size_t len, mode_t mode, char type);

/* --keys-dir, or the default keys directory, with a leading ~ expanded. */
const char *build_resolve_keys_dir(const char *arg, char *out, size_t cap);
/* Removes path and everything below it; 0 when it is not there. */
int build_remove_tree(const char *path);

/*
 * As tree sync, these check a signature only where a chain of
 * publications starts. build_tree_fetch_signed() fetches the publication
 * at reference, a tag or a manifest digest where a chain starts, checks
 * it against trusted, or cert_path when trusted is NULL, and parses it
 * into pub.
 * build_tree_fetch_named() fetches one the chain names by its digest,
 * named, held to that digest and not to a signature. document, when not
 * NULL, keeps the checked bytes for bpm_buffer_free().
 *
 * build_tree_fetch_sealed() fetches the sealed segment succ names as a
 * node walking back does: by digest, checked, and the one that ends where
 * succ starts.
 */
int build_tree_fetch_signed(struct bpm_oci_client *c, const char *repository,
			    const char *reference, const char *cert_path,
			    const struct trusted_set *trusted,
			    struct bpm_buffer *document,
			    struct tree_publication *pub,
			    char *manifest_digest, size_t digest_sz);
int build_tree_fetch_named(struct bpm_oci_client *c, const char *repository,
			   const char *named, struct bpm_buffer *document,
			   struct tree_publication *pub,
			   char *manifest_digest, size_t digest_sz);
int build_tree_fetch_sealed(struct bpm_oci_client *c, const char *repository,
			    const struct tree_publication *succ,
			    struct tree_publication *pred,
			    char *manifest_digest, size_t digest_sz);

int build_check_keys(const char *pkey, const char *cert);

struct opt_parser;

/*
 * --key-fd <value> of a command whose --key is key_opt: reads the key on
 * that descriptor and points *pkey at it. EXIT_USAGE when --key is given
 * too, 1 when the descriptor gives no key, else 0.
 */
int build_key_fd(struct opt_parser *p, int key_opt, const char *value,
		 const char **pkey);

/*
 * Downloads the package layer of the manifest at reference, an
 * oci://host/repository:tag, into a new file made from the mkstemp()
 * template path, and checks it against want, the manifest digest the
 * operator named: a tag is the registry's to point at any package the
 * key ever signed, an older one included. Messages start with cmd. 0, or
 * a negative errno with no file left behind; -EKEYREJECTED when the
 * registry serves other bytes.
 */
int build_download_package(const char *cmd, const char *reference,
			   const char *want, char *path);

/* The file name of source less the source or object suffix. 0 or -E2BIG. */
int build_upatch_name(const char *source, char *out, size_t cap);

int build_keys_vouch(int argc, const char **argv);
int build_keys_check(int argc, const char **argv);
int build_keys_cert(int argc, const char **argv);

#endif /* SHIRUDO_BUILD_BPM_H */
