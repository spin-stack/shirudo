/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * .upatch container parser. On-disk layout in <shirudo/upatch.h>.
 */

#ifndef SHIRUDO_UTIL_UPATCH_H
#define SHIRUDO_UTIL_UPATCH_H

#include <shirudo/misc.h>
#include <shirudo/upatch.h>
#include <dirent.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>

#include "usdt.h"

/* The largest container the parser accepts. */
#define UPATCH_FILE_MAX		(16u * 1024u * 1024u)

/* struct upatch_header as parse_header() reads it, in host order. */
struct upatch_host_header {
	__u64		magic;
	__u32		version;
	__u32		flags;
	char		name[UPATCH_NAME_MAX];
	__u8		payload_sha256[UPATCH_PAYLOAD_HASH_LEN];
	__u32		loader_insns_off;
	__u32		loader_insns_len;
	__u32		signature_off;
	__u32		signature_len;
	__u32		reserved2;
	__u32		reserved3;
	__u32		data_off;
	__u32		data_len;
	__u32		log_buf_sz;
	__u32		nr_maps;
	__u32		nr_progs;
	__u32		rodata_data_off;
	__u32		type;
	__u32		reserved1;
};

struct upatch {
	struct upatch_host_header	hdr;
	const __u8			*map;
	size_t				map_size;
	bool				owned;
	bool				rodata_offset_in_header;
	const struct upatch_decoder_blob *decoder_blob;
	__u32				nr_decoders;
	const char			*signed_name;	/* UPATCH_NAME_MAX */
	const __u8			*signed_attach;
	__u32				signed_attach_len;
	const __u8			*signed_unload_payload;	/* 32 bytes */
	const void			*signed_policy_labels;
	__u32				signed_policy_labels_len;
	__u32				signed_policy_map_idx;
	__u32				signed_socket_policy_map_idx;
	__u32				signed_slot_map_idx;
	/* For a message: the version of policy labels not taken, or 0. */
	__u32				refused_policy_labels_version;
	const __u8			*signed_type;	/* __le32 */
	const __u8			*signed_jar;
	__u32				signed_jar_len;
	const __u8			*signed_config;	/* binding */
	bool				signed_confidential;
	bool				signed_observer;
};

/* A struct upatch_config_binding in host order. */
struct upatch_config {
	__u32		map_idx;
	__u32		key;
	char		base[UPATCH_NAME_MAX];
	char		map[UPATCH_CONFIG_MAP_MAX];
};

struct upatch_decoder_view {
	__u32		language;
	__u32		api_version;
	__u32		input_format;
	__u32		export_signal;
	char		upatch[64];
	char		map[16];
	char		source_name[64];
	char		entrypoint[32];
	const char	*source;
	__u32		source_len;
};

/*
 * Returns 0 on success, -errno on failure. Logs nothing -- caller
 * decides whether to emit user-facing diagnostics. An unsigned BPF
 * object, which no command reads, is -ENOEXEC.
 */
int  upatch_open(const char *path, struct upatch *out);
int  upatch_open_fd(int fd, struct upatch *out);
int  upatch_open_memory(const void *data, size_t size,
			struct upatch *out);
void upatch_close(struct upatch *u);

/*
 * Section accessors. Pointers reference the mmap; valid only until
 * upatch_close().
 */
const void *upatch_loader(const struct upatch *u);
const void *upatch_signature(const struct upatch *u);
const void *upatch_data(const struct upatch *u);

bool upatch_is_unload(const struct upatch *u);
const char *upatch_type_str(const struct upatch *u);

bool upatch_has_decoders(const struct upatch *u);
int upatch_decoder_view(const struct upatch *u, __u32 idx,
			struct upatch_decoder_view *out);

/*
 * The signed sections, NULL where the data carries none: the name,
 * NUL-padded to UPATCH_NAME_MAX like the header's; the attach
 * metadata of a load; the payload digest an unload directive expects.
 * A load or unload refuses what it needs and does not find; inspection
 * shows what there is.
 */
const char *upatch_signed_name(const struct upatch *u);

/*
 * The version of the policy labels that made the reader take the signed
 * sections for none, 0 when their version did not. It explains a missing
 * section and says nothing of the rest of the labels.
 */
__u32 upatch_refused_policy_labels_version(const struct upatch *u);

/*
 * A member of a set of measured upatches, as an init record and the
 * commands that predict one list it: a name upatch_name_valid() takes and
 * the 64 hex digits of its payload's SHA-256.
 */
bool upatch_member_valid(const char *name, const char *payload_hex);

/* The name in the header, which the file need not terminate, with a NUL. */
void upatch_header_name(const struct upatch *u, char out[UPATCH_NAME_MAX + 1]);
/*
 * Whether the header's name is the one the signed sections carry: the
 * header's is what the pins, the archive and the eventlog go by.
 */
bool upatch_name_signed(const struct upatch *u);
/*
 * The name the loader program takes, zero-padded to size: at most
 * size - 1 bytes of the header's, with every byte but those
 * bpf_obj_name_cpy() takes, an alphanumeric, '_' or '.', made '_'.
 */
void upatch_prog_name(const struct upatch *u, char *out, size_t size);
const void *upatch_signed_attach(const struct upatch *u,
				 __u32 *len);
const __u8 *upatch_signed_unload_payload(const struct upatch *u);

const void *upatch_signed_policy_labels(const struct upatch *u,
					__u32 *len);
/*
 * The payload type the signed sections carry, or UPATCH_TYPE_SIGNED_BPF
 * when there is no type section. It must match the header's type.
 */
__u32 upatch_signed_type(const struct upatch *u);
/* The agent .jar of a Java load, NULL where there is none. */
const void *upatch_signed_jar(const struct upatch *u, __u32 *len);
/* Whether u is a config upatch, with its binding in out when it is. */
bool upatch_signed_config(const struct upatch *u, struct upatch_config *out);
/* Whether u is signed as one whose maps are shown sealed alone. */
bool upatch_signed_confidential(const struct upatch *u);
/* Whether u is signed as one whose programs only observe. */
bool upatch_signed_observer(const struct upatch *u);
/*
 * Decode a struct upatch_config_binding of len bytes: false unless it
 * names a valid upatch and a map a upatch pins by its name.
 */
bool upatch_config_parse(const void *p, size_t len, struct upatch_config *out);

/*
 * A upatch name: [A-Za-z0-9._-]+ not starting with '.', so nothing that
 * leaves the bpffs or the archive directory, and short enough for its pin
 * directory, which spells each '.' in two bytes, to fit NAME_MAX.
 */
bool upatch_name_valid(const char *name);

/* A scandir() filter for the archived .upatch files. */
int upatch_select(const struct dirent *e);
/*
 * Reorder the n entries of the directory dir that upatch_select() took
 * so that the config upatches come last, for loads to find their base,
 * or first with configs_first, for unloads to free it; each group keeps
 * the order it had. open_read opens an entry, as the reader of the
 * archives does, without following a link or waiting on a FIFO; an
 * entry it refuses or that is no regular upatch file counts as no
 * config, for that reader to refuse. 0 or -ENOMEM.
 */
int upatch_order_configs(const char *dir, struct dirent **names, int n,
			 bool configs_first,
			 int (*open_read)(const char *path));

struct prog_spec {
	__u32 role;
	__u32 kind;
	__u32 device_classes;
	__u64 offset;
	char target[UPATCH_ATTACH_TARGET_MAX];
	char map[UPATCH_PROG_MAP_MAX];
	char *uprobe_path;
	__u8 build_id[UPATCH_BUILD_ID_MAX];
	__u32 build_id_len;
	__u64 *uprobe_offsets;
	__u32 nr_uprobe_offsets;
	char *kprobe_sym_buf;
	size_t kprobe_sym_buf_len;
	const char **kprobe_syms;
	__u32 nr_kprobe_syms;
	/* The UPUS block, which every usdt program holds a copy of. */
	__u16 usdt_machine;
	struct usdt_spec *usdt_specs;
	__u32 nr_usdt_specs;
	/* By site, one for each of uprobe_offsets. */
	__u32 *usdt_spec_ids;
	__u64 *usdt_ref_ctr_offsets;
	int target_fd;
	struct stat target_stat;
};

static inline bool kind_is_uprobe_multi(__u32 kind)
{
	return kind == UPATCH_ATTACH_UPROBE_MULTI || kind == UPATCH_ATTACH_URETPROBE_MULTI;
}

static inline bool kind_is_uprobe_single(__u32 kind)
{
	return kind == UPATCH_ATTACH_UPROBE || kind == UPATCH_ATTACH_URETPROBE;
}

static inline bool kind_is_usdt(__u32 kind)
{
	return kind == UPATCH_ATTACH_USDT;
}

/* The kinds that attach to a userspace binary named in the UPUT block. */
static inline bool kind_has_uprobe_target(__u32 kind)
{
	return kind_is_uprobe_multi(kind) || kind_is_uprobe_single(kind) || kind_is_usdt(kind);
}

static inline bool kind_is_kprobe_multi(__u32 kind)
{
	return kind == UPATCH_ATTACH_KPROBE_MULTI || kind == UPATCH_ATTACH_KRETPROBE_MULTI;
}

/* The kinds whose target the signed loader looks up in the kernel's BTF. */
static inline bool kind_has_btf_target(__u32 kind)
{
	return kind == UPATCH_ATTACH_FENTRY || kind == UPATCH_ATTACH_FEXIT ||
	       kind == UPATCH_ATTACH_FMOD_RET || kind == UPATCH_ATTACH_LSM ||
	       kind == UPATCH_ATTACH_TP_BTF;
}

static inline bool kind_is_tcx(__u32 kind)
{
	return kind == UPATCH_ATTACH_TCX_INGRESS || kind == UPATCH_ATTACH_TCX_EGRESS;
}

/*
 * The kinds that attach once per device of their signed classes, each
 * kept loaded by a program pin of its own while no device runs it.
 */
static inline bool kind_on_device(__u32 kind)
{
	return kind == UPATCH_ATTACH_XDP || kind_is_tcx(kind);
}

/*
 * Whether the size bytes at path hold a string that a policy label can
 * name files with: an absolute path of at most UPATCH_POLICY_PATH_LEN_MAX
 * bytes that does not end in '/', with '*' and '?' in its last component
 * alone.
 */
bool policy_path_valid(const char *path, size_t size);

/*
 * The last component of a path policy_path_valid() took where it is a
 * pattern for name_glob_match(), else NULL: the path then names one file.
 */
const char *policy_path_pattern(const char *path);

/* The name of an attach kind as `upatch get` prints it, or "unknown". */
const char *upatch_attach_kind_name(__u32 kind);

/*
 * Whether the len bytes at sym can be one name of a kprobe multi target:
 * 1 to UPATCH_KPROBE_SYM_MAX - 1 printable ASCII bytes, none of them a
 * space or one of the list and glob characters ",*?|".
 */
bool kprobe_sym_valid(const char *sym, size_t len);

/*
 * Whether target can be what the kernel names of the link of a kind with a
 * BTF target: a function of the kernel's by its name alone and one of a
 * module's as <module>:<function>. An LSM hook and a tracepoint take a
 * name alone, as they are looked up in the kernel's BTF with a prefix.
 */
bool btf_target_valid(__u32 kind, const char *target);

/*
 * The attach metadata of a load upatch, parsed strictly into one spec
 * per program, target_fd -1. 0 or -errno; free with prog_specs_free().
 */
int prog_specs_parse(const void *metadata, __u32 metadata_len,
		     __u32 nr_maps, __u32 nr_progs, struct prog_spec **out);
void prog_specs_free(struct prog_spec *specs, __u32 nr_progs);
/* Every device class an XDP program among the specs selects. */
__u32 prog_specs_xdp_classes(const struct prog_spec *specs, __u32 nr_progs);

/*
 * The uprobe target whose check stopped a load before it loaded
 * anything: err is the errno of the check, 0 when no target stopped it.
 */
struct upatch_target_err {
	int	err;
	char	path[UPATCH_UPROBE_PATH_MAX];
};

/*
 * The target's upatch lifecycle, which builtin-upatch.c implements for
 * init, bpm and keys: boot restore, install, unload. A restore takes
 * the directory open_in_root() resolves the upatch's uprobe targets and
 * policy label paths in, -1 for the caller's root, and says in *target,
 * where that is not NULL, whether a uprobe target stopped it.
 */
int upatch_restore(const char *path, int root_fd,
		   struct upatch_target_err *target);
/*
 * Has the kernel check the signature of u and its data as a restore
 * would, and loads nothing: 0, or 1 once it has said why, naming u as
 * label.
 */
int upatch_verify(struct upatch *u, const char *label);
/*
 * An install and a removal that a sync of the tree with ID tree applies:
 * the install records that tree on the archive, and a upatch whose
 * archive records a tree is removed only by that tree's.
 */
int upatch_install(const char *path, const char *tree);
int upatch_remove(const char *path, const char *tree);

/* A tree ID is a package name, shorter than BPM_MAX_NAME. */
#define TREE_ID_MAX	128

/*
 * The tree whose add loaded the archive of name in the archive
 * directory dir, or with held the one boot restore holds: 0 with the ID
 * in tree, -ENODATA when no tree loaded it, or as
 * upatch_archive_open_at() fails, -ENOENT without the file.
 */
int upatch_archive_tree(int dir, const char *name, bool held,
			char tree[TREE_ID_MAX]);

/*
 * Where boot restore holds the archive of a upatch a tree loaded and it
 * could not restore, or did not as its signer says that it only observes:
 * beside the archives, under a name no scan of them selects, until that
 * tree's sync loads it again or its delete removes it.
 */
#define UPATCH_HELD_SUFFIX	".upatch.held"
/*
 * Loads again the held archive of name, as the add of the tree with ID
 * tree whose state still holds the payload: only when the archive
 * records that tree and carries that payload. The load removes the held
 * archive; one that fails leaves it held and marks the upatch for status,
 * unless boot restore did. With configs it loads a config
 * upatch alone, and without it any other, as a config loads only after
 * its base. 0 when there is none, it is of the other kind or it is
 * loaded, or -errno.
 */
int upatch_reload_held(const char *tree, const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		       bool configs);
/*
 * As a bpm package does, from a file the caller holds open: fd is read,
 * and path only names it in messages and reports.
 */
int upatch_install_fd(const char *path, int fd);
int upatch_remove_fd(const char *path, int fd);

/* A missing optional kprobe module permits tree projection advancement. */
#define UPATCH_INSTALL_TARGET_MISSING	2
/* A config upatch whose base is not loaded, which a tree skips with it. */
#define UPATCH_INSTALL_BASE_MISSING	3

struct cert;

/*
 * Detach, unpin and unarchive without a directive, because the key
 * that signed the upatch was revoked: 1 when the unload was measured,
 * 0 when only the archive went, UPATCH_PURGE_OTHER_SIGNER when the archive
 * stays because another key signed it, UPATCH_PURGE_NO_ARCHIVE when the
 * name has none, UPATCH_PURGE_NO_SIGNER when it stays because no signer
 * can be read from it and nothing runs under its name, -errno on
 * failure: -ESTALE when pins of another payload than the archive's run
 * under the name, -EXDEV for a mount over the archives. An -ENOENT is a
 * failure like any other: the register lock or a pin was not there.
 */
#define UPATCH_PURGE_OTHER_SIGNER	2
#define UPATCH_PURGE_NO_ARCHIVE		3
#define UPATCH_PURGE_NO_SIGNER		4
int upatch_purge(const char *name, const struct cert *signer,
		 const char *reason);

/*
 * Whether upatch_purge() could tell who signed the archive of name: 0,
 * UPATCH_PURGE_NO_ARCHIVE without an archive, -errno for one that does
 * not parse, is filed under another name than it signs or has no
 * signer, and when the register lock cannot be taken. It first undoes
 * what a stopped load or unload left, as every upatch command does.
 */
int upatch_purge_check(const char *name);

/*
 * Detach, unpin and unarchive the upatch name of this type and payload
 * without a directive, because the node leaves the upatch tree with ID
 * tree that loaded it: 1 when the unload was measured, 0 when the name
 * holds another payload or none, or an archive that records another tree
 * or none, which the tree did not load, or only an archive of this
 * payload, which goes without an unload, -errno on failure, as when what
 * the name holds cannot be read. What this boot's records do not cover
 * is undone first, as a load and an unload do it, so that a leave
 * stopped between an unload's event and its detach does not measure that
 * unload twice.
 */
int upatch_leave(const char *tree, const char *name, __u32 type,
		 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]);

#endif /* SHIRUDO_UTIL_UPATCH_H */
