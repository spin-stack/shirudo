/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * On-disk .upatch container layout. Little-endian throughout.
 */

#ifndef SHIRUDO_UPATCH_H
#define SHIRUDO_UPATCH_H

#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>

#define UPATCH_MAGIC		0x53485244554e4150ULL	/* "SHRDUNAP" */
/*
 * The PKCS#7 signature covers insns || data (the gen_loader metadata
 * blob), verified by the kernel at load time; payload_sha256 is SHA-256
 * of that same concatenation. A Java payload has no insns, and the target
 * verifies its signature over the data against the sealed certificates.
 * See the kernel's Documentation/bpf/signing.rst and
 * Documentation/reference/formats/upatch-format.rst in this tree.
 */
#define UPATCH_VERSION		1u
#define UPATCH_HEADER_SIZE	360u

#define DIRECTIVE_UNLOAD	(1u << 0)

enum upatch_type {
	UPATCH_TYPE_SIGNED_BPF = 1,
	UPATCH_TYPE_JAVA = 2,
	UPATCH_TYPE_PLAIN_BPF = 3,
};

#define UPATCH_NAME_MAX		256
#define UPATCH_BPFFS_NAME_MAX	(2 * UPATCH_NAME_MAX)
#define UPATCH_PAYLOAD_HASH_LEN	32	/* SHA-256 */

struct upatch_header {
	__le64		magic;			/* UPATCH_MAGIC */
	__le32		version;		/* UPATCH_VERSION */
	__le32		flags;			/* DIRECTIVE_* */
	char		name[UPATCH_NAME_MAX];
	/*
	 * SHA-256 of the signed content, insns || data. Distinct from the
	 * loader's excl_prog_hash (SHA-256 of insns alone), which the target
	 * recomputes at load. This is the value recorded as the pin xattr,
	 * the TPM register event, and the unload match target.
	 */
	__u8		payload_sha256[UPATCH_PAYLOAD_HASH_LEN];
	__le32		loader_insns_off;	/* file offset */
	__le32		loader_insns_len;
	__le32		signature_off;
	__le32		signature_len;
	__le32		reserved2;		/* zero */
	__le32		reserved3;		/* zero */
	__le32		data_off;		/* gen_loader_opts.data */
	__le32		data_len;
	__le32		log_buf_sz;		/* verifier-log buf size */
	__le32		nr_maps;		/* loader ctx bpf_map_desc count */
	__le32		nr_progs;		/* loader ctx bpf_prog_desc count */
	__le32		rodata_data_off;	/* offset in gen_loader_opts.data */
	__le32		type;			/* enum upatch_type */
	__le32		reserved1;		/* zero; keeps the header 8-byte aligned */
};

BUILD_BUG_ON(sizeof(struct upatch_header) != UPATCH_HEADER_SIZE);

/*
 * The signed sections: what the target needs beyond the loader and its
 * data, appended to the data section before signing so the kernel's
 * signature check covers them, and located through a trailer in the
 * data's last 16 bytes, which the section directory ends at. The loader
 * ignores the bytes behind its own.
 * A LOAD carries its name and its attach metadata, an UNLOAD directive
 * the name of its target and the payload digest it expects, and a LOAD
 * carries decoders when its programs declare any. A Java upatch carries
 * its payload type, which the header's type must match, and a Java LOAD
 * its agent .jar. A config LOAD carries its binding to the base whose
 * outer map takes its .rodata, and no programs. A BPF LOAD that is no
 * config may carry a mark that its maps' contents are confidential, and
 * one that its programs only observe.
 */
#define UPATCH_SIGNED_TRAILER_MAGIC	0x52544753u	/* "SGTR" le */
#define UPATCH_SIGNED_VERSION		1u
#define UPATCH_SIGNED_SECTIONS_MAX	8u

enum upatch_section_tag {
	UPATCH_SECTION_NAME	= 0x454d414eu,	/* "NAME" le */
	UPATCH_SECTION_ATTACH	= 0x4d475055u,	/* "UPGM" le */
	UPATCH_SECTION_UNLOAD	= 0x444c4e55u,	/* "UNLD" le */
	UPATCH_SECTION_DECODERS	= 0x42444344u,	/* "DCDB" le */
	UPATCH_SECTION_POLICY_LABELS	= 0x4c504853u,	/* "SHPL" le */
	UPATCH_SECTION_TYPE	= 0x50595450u,	/* "PTYP" le */
	UPATCH_SECTION_JAR	= 0x4156414au,	/* "JAVA" le */
	UPATCH_SECTION_CONFIG	= 0x47464355u,	/* "UCFG" le */
	UPATCH_SECTION_CONFIDENTIAL	= 0x464e4f43u,	/* "CONF" le */
	UPATCH_SECTION_OBSERVER	= 0x5653424fu,	/* "OBSV" le */
};

/* The one value of the CONFIDENTIAL section, a __le32. */
#define UPATCH_CONFIDENTIAL_VERSION	1u

/* The one value of the OBSERVER section, a __le32. */
#define UPATCH_OBSERVER_VERSION		1u

#define UPATCH_POLICY_LABELS_MAGIC	0x4c504853u	/* "SHPL" le */
#define UPATCH_POLICY_LABELS_VERSION	2u
#define UPATCH_MAPS_MAX			64u
#define UPATCH_POLICY_NAME_MAX		64u
#define UPATCH_POLICY_PATH_MAX		4096u
/* The longest path a label names, less than the field holds. */
#define UPATCH_POLICY_PATH_LEN_MAX	255u

struct upatch_policy_label_header {
	__le32	magic;
	__le32	version;
	__le32	count;
	__le32	policy_map_idx;
	__le32	socket_policy_map_idx;
	__le32	slot_map_idx;
};

struct upatch_policy_label_entry {
	__le64	bit;
	char	policy[UPATCH_POLICY_NAME_MAX];
	char	path[UPATCH_POLICY_PATH_MAX];
};

BUILD_BUG_ON(sizeof(struct upatch_policy_label_header) != 24);
BUILD_BUG_ON(sizeof(struct upatch_policy_label_entry) != 4168);

#define UPATCH_CONFIG_MAGIC		0x47464355u	/* "UCFG" le */
#define UPATCH_CONFIG_VERSION		1u
#define UPATCH_CONFIG_MAP_MAX		16u		/* BPF_OBJ_NAME_LEN */

/*
 * A config upatch puts its map at map_idx, its .rodata, into the slot
 * key of the outer map named map that the loaded upatch base pinned.
 */
struct upatch_config_binding {
	__le32	magic;
	__le32	version;
	__le32	map_idx;	/* in the loader's map descriptors */
	__le32	key;
	char	base[UPATCH_NAME_MAX];
	char	map[UPATCH_CONFIG_MAP_MAX];
};

BUILD_BUG_ON(sizeof(struct upatch_config_binding) != 288);

struct upatch_signed_section {
	__le32		tag;		/* enum upatch_section_tag */
	__le32		reserved;	/* zero */
	__le32		off;		/* from the start of data */
	__le32		len;
};

struct upatch_signed_trailer {
	__le32		magic;		/* UPATCH_SIGNED_TRAILER_MAGIC */
	__le32		version;	/* UPATCH_SIGNED_VERSION */
	__le32		dir_off;	/* the section directory, from the start of data */
	__le32		nr_sections;
};

/*
 * Decoders embedded inside the signature-covered data section. BPF
 * programs declare a struct decoder_manifest in .rodata; shirudo-build
 * resolves and embeds the decoder source before signing.
 */
#define DECODER_MANIFEST_MAGIC	0x44434544u	/* "DECD" le */
#define UPATCH_DECODER_MAGIC	0x42444344u	/* "DCDB" le */
#define UPATCH_DECODER_VERSION	1u
#define UPATCH_DECODER_LANG_LUA	1u
#define UPATCH_DECODER_INPUT_MAP_V1	1u

enum upatch_decoder_export_signal {
	UPATCH_DECODER_EXPORT_LOG = 1,
	UPATCH_DECODER_EXPORT_METRIC = 2,
};

struct decoder_manifest {
	__le32		magic;
	__le16		version;
	__le16		language;
	__le16		api_version;
	__le16		input_format; /* UPATCH_DECODER_INPUT_MAP_V1 */
	__le16		export_signal;
	__le16		reserved;
	char	upatch[64];
	char	map[16];
	char	source[64];
	char	entrypoint[32];
};

/*
 * A upatch whose programs only observe declares one of these in .rodata.
 * shirudo-build signs the OBSERVER section for it, or refuses an object
 * it can tell does more. A target may load a upatch with that section
 * after the root file system's init started, and any other before.
 */
#define OBSERVER_MANIFEST_MAGIC	0x524556524553424full	/* "OBSERVER" le */

struct observer_manifest {
	__le64		magic;
	__le32		version;	/* UPATCH_OBSERVER_VERSION */
	__le32		reserved;	/* zero */
};

struct upatch_decoder_entry {
	__le32		language;
	__le32		api_version;
	__le32		input_format;
	__le32		export_signal;
	char	upatch[64];
	char	map[16];
	char	source[64];
	char	entrypoint[32];
	__le32		source_off;
	__le32		source_len;
};

struct upatch_decoder_blob {
	__le32		magic;
	__le32		version;
	__le32		nr_decoders;
	__le32		reserved;
	struct upatch_decoder_entry decoders[];
};

/*
 * The attach metadata of a LOAD upatch, its ATTACH section: how the
 * target attaches each program after the signed loader has created it.
 * The program bytes are hash-locked by the signed loader; the site a
 * kprobe, uprobe, cgroup or netfilter program attaches at, and the device
 * classes an XDP or tcx program may attach to, come from here, which is
 * why it is signed. The loader looks up the function, LSM hook or
 * tracepoint of an fentry, fexit, fmod_ret, lsm or tp_btf program in the
 * kernel's BTF by the name recorded here, and the target holds the link
 * to that name. A upatch that records no such name has RAW_TRACEPOINT
 * for these programs, except fmod_ret, whose function is always named.
 */
#define UPATCH_ATTACH_TARGET_MAX	128u
#define UPATCH_PROG_MAGIC	0x4d475055u	/* "UPGM" le */
#define UPATCH_PROG_VERSION	1u
#define UPATCH_PROG_MAP_MAX	16u		/* BPF_OBJ_NAME_LEN */
#define UPATCH_UPROBE_TARGET_MAGIC	0x54555055u /* "UPUT" le */
#define UPATCH_UPROBE_TARGET_VERSION	1u
#define UPATCH_UPROBE_PATH_MAX	4096u
#define UPATCH_BUILD_ID_MAX	64u
#define UPATCH_UPROBE_OFFSETS_MAX	(1u << 20)
#define UPATCH_KPROBE_TARGET_MAGIC	0x534b5055u /* "UPKS" le */
#define UPATCH_KPROBE_TARGET_VERSION	1u
#define UPATCH_KPROBE_SYM_MAX		512u		/* KSYM_NAME_LEN */
#define UPATCH_KPROBE_SYMS_MAX		(1u << 20)	/* MAX_KPROBE_MULTI_CNT */
#define UPATCH_USDT_MAGIC		0x53555055u /* "UPUS" le */
#define UPATCH_USDT_VERSION		1u
#define UPATCH_USDT_SPECS_MAX		4096u
#define UPATCH_USDT_ARGS_MAX		12u		/* BPF_USDT_MAX_ARG_CNT */

enum upatch_attach_kind {
	UPATCH_ATTACH_RAW_TRACEPOINT = 0,
	UPATCH_ATTACH_KPROBE = 1,
	UPATCH_ATTACH_KRETPROBE = 2,
	UPATCH_ATTACH_CGROUP_SKB_INGRESS = 3,
	UPATCH_ATTACH_CGROUP_SKB_EGRESS = 4,
	UPATCH_ATTACH_FMOD_RET = 5,
	UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING = 6,
	UPATCH_ATTACH_UPROBE_MULTI = 7,
	UPATCH_ATTACH_XDP = 8,
	UPATCH_ATTACH_URETPROBE_MULTI = 9,
	UPATCH_ATTACH_UPROBE = 10,
	UPATCH_ATTACH_URETPROBE = 11,
	UPATCH_ATTACH_KPROBE_MULTI = 12,
	UPATCH_ATTACH_KRETPROBE_MULTI = 13,
	UPATCH_ATTACH_USDT = 14,
	/*
	 * spin-stack's own kinds, from 128 so that a kind upstream adds never
	 * takes one's number: the number is signed into every upatch.
	 */
	UPATCH_ATTACH_TCX_INGRESS = 128,
	UPATCH_ATTACH_TCX_EGRESS = 129,
	UPATCH_ATTACH_FENTRY = 130,
	UPATCH_ATTACH_FEXIT = 131,
	UPATCH_ATTACH_LSM = 132,
	UPATCH_ATTACH_TP_BTF = 133,
};

/*
 * The numbers TCX_INGRESS to TP_BTF had before usdt took 14. A host
 * restores the upatches signed with them from its archive at every boot,
 * so a reader still takes them.
 */
#define UPATCH_ATTACH_EARLIER_FIRST	14u	/* TCX_INGRESS */
#define UPATCH_ATTACH_EARLIER_LAST	19u	/* TP_BTF */

/* Bit 4 is not a class: loopback has no native XDP, so nothing selects it. */
enum upatch_xdp_device_class {
	UPATCH_XDP_NETWORK = 1,
	UPATCH_XDP_VIRTUAL = 2,
	UPATCH_XDP_VM = 8,
	UPATCH_XDP_UNKNOWN = 16,
	UPATCH_XDP_ALL = 27,
};

enum upatch_prog_role {
	UPATCH_PROG_ROLE_ATTACH = 0,
	UPATCH_PROG_ROLE_SERIALIZER = 1,
	UPATCH_PROG_ROLE_TEST_RUN = 2,
};

struct upatch_prog_entry {
	__le32		role;		/* enum upatch_prog_role */
	__le32		kind;		/* enum upatch_attach_kind */
	union {
		__le64 offset;		/* kprobe or uprobe offset in the function */
		/* XDP and tcx: the classes of the devices it attaches to. */
		struct {
			__le32 device_classes;
			__le32 reserved;
		} device;
	};
	char		target[UPATCH_ATTACH_TARGET_MAX]; /* symbol, glob or BTF name */
	char		map[UPATCH_PROG_MAP_MAX];
};

struct upatch_prog_metadata {
	__le32		magic;		/* UPATCH_PROG_MAGIC */
	__le32		version;		/* UPATCH_PROG_VERSION */
	__le32		nr_progs;
	__le32		nr_maps;
	/*
	 * Then: nr_progs struct upatch_prog_entry entries in
	 * libbpf/gen_loader program iteration order.
	 */
	struct upatch_prog_entry progs[];
};

/*
 * UPGM v1 optionally appends one UPUT block after the fixed program
 * entries. It is required when any program has a uprobe attach kind and
 * absent otherwise; a single uprobe has one offset. Each record is followed by
 * path_len path bytes (without NUL), build_id_len build-ID bytes, and
 * nr_offsets little-endian __u64 file offsets. Records have no padding.
 */
struct upatch_uprobe_targets {
	__le32		magic;		/* UPATCH_UPROBE_TARGET_MAGIC */
	__le32		version;	/* UPATCH_UPROBE_TARGET_VERSION */
	__le32		nr_targets;
	__le32		reserved;
};

struct upatch_uprobe_target {
	__le32		prog_idx;
	__le32		path_len;
	__le32		build_id_len;
	__le32		nr_offsets;
};

/*
 * One UPKS block follows the UPUT block, or the fixed entries when there
 * is none. It is required when any program has a kprobe multi attach kind
 * and absent otherwise. Each record is followed by syms_len bytes holding
 * nr_syms NUL-terminated names in strictly ascending strcmp() order.
 */
struct upatch_kprobe_targets {
	__le32		magic;		/* UPATCH_KPROBE_TARGET_MAGIC */
	__le32		version;	/* UPATCH_KPROBE_TARGET_VERSION */
	__le32		nr_targets;
	__le32		reserved;
};

struct upatch_kprobe_target {
	__le32		prog_idx;
	__le32		nr_syms;
	__le32		syms_len;
};

/*
 * One UPUS block follows the UPKS block, or the blocks before it when
 * there is none. It is required when any program has the usdt attach
 * kind and absent otherwise. nr_specs specs follow the header, each with
 * nr_args args, then nr_targets records, each with one site per offset
 * the program's UPUT record holds, in that order. A site's spec_id is
 * the BPF cookie of its offset, and its ref_ctr_offset the file offset of
 * its semaphore, or 0. Registers are numbered as util/usdt.h numbers them
 * for the machine. Nothing has padding.
 */
struct upatch_usdt_specs {
	__le32		magic;		/* UPATCH_USDT_MAGIC */
	__le32		version;	/* UPATCH_USDT_VERSION */
	__le32		machine;	/* e_machine of the binaries */
	__le32		nr_specs;
	__le32		nr_targets;
	__le32		reserved;
};

struct upatch_usdt_spec {
	__le32		nr_args;
	__le32		reserved;
};

struct upatch_usdt_arg {
	__u8		type;
	__u8		size;
	__u8		is_signed;
	__u8		scale_shift;
	__u8		reg;
	__u8		idx_reg;
	__le16		reserved;
	__le64		val_off;
};

struct upatch_usdt_target {
	__le32		prog_idx;
	__le32		nr_sites;
};

struct upatch_usdt_site {
	__le32		spec_id;
	__le32		reserved;
	__le64		ref_ctr_offset;
};


#endif /* SHIRUDO_UPATCH_H */
