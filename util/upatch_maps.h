/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The pinned maps of loaded upatches, for `upatch map` and status.
 * Arena maps are read through the upatch's serializer alone.
 */

#ifndef SHIRUDO_UTIL_UPATCH_MAPS_H
#define SHIRUDO_UTIL_UPATCH_MAPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

#include "upatch_resolve.h"

/* Default truncation cap; --show-full lifts it. */
#define MAP_ENTRIES_DEFAULT	256

#define MAP_NAME_MAX		16	/* BPF_OBJ_NAME_LEN */
#define MAP_TYPENAME_MAX	64

struct json_emit;

struct map_entry {
	void		*key;		/* key_size bytes */
	void		*value;		/* value_stride * (per-CPU ? n_cpus : 1) */
};

/*
 * MAP_TYPEDEF_MAX bounds the multi-line struct/array
 * "definition" string captured at read time (struct foo { __u32 a; ... }).
 * Big enough for the common shirudo case (~10 fields); structs larger
 * than this are truncated with "; ..." and the renderer still works.
 */
#define MAP_TYPEDEF_MAX		1024

struct btf;

struct serial_page {
	__u32		page_index;
	__u64		cursor;
	__u64		next_cursor;
	__u32		flags;
	__u32		chunks;
	__u32		bytes;
	bool		done;
	void		*data;
};

struct map_view {
	char		upatch[UPATCH_NAME_MAX + 1];
	char		name[MAP_NAME_MAX + 1];
	char		location[UPATCH_LOCATION_MAX];
	__u32		type;		/* BPF_MAP_TYPE_* */
	const char	*type_name;	/* "percpu_array" / "hash" / ... */
	__u32		key_size;
	__u32		value_size;	/* per-CPU value size (not multiplied) */
	__u32		value_stride;	/* per-CPU kernel ABI stride; else value_size */
	__u32		max_entries;
	__u32		n_entries;	/* live entries iterated */
	__u32		n_cpus;		/* 1 for non-percpu types */
	__u64		lifetime_start_ns; /* pin-dir ctime; metric reset boundary */
	bool		has_payload;	/* the pin directory's payload digest */
	__u8		payload[UPATCH_PAYLOAD_HASH_LEN];
	bool		confidential;	/* signed as one: shown sealed alone */
	__u64		loaded_ns;	/* boot clock at its load, when confidential */
	bool		truncated;
	__u32		n_truncated_at;
	bool		serialized;
	__u32		n_serial_pages;
	__u64		serial_bytes_total;
	struct serial_page *serial_pages;
	bool		skipped;
	const char	*skipped_reason;
	char		btf_key_type[MAP_TYPENAME_MAX];
	char		btf_value_type[MAP_TYPENAME_MAX];
	char		key_type_def[MAP_TYPEDEF_MAX];
	char		value_type_def[MAP_TYPEDEF_MAX];
	__u32		key_type_id;
	__u32		value_type_id;
	struct btf	*btf;		/* heap; owned by the view */
	struct map_entry	*entries;	/* n_entries long */
	size_t		entries_cap;
};

void map_view_free(struct map_view *v);

/* Name, type and max_entries alone, without reading entries. */
struct map_summary {
	char		upatch[UPATCH_NAME_MAX + 1];
	char		name[MAP_NAME_MAX + 1];
	__u32		type;
	const char	*type_name;
	__u32		max_entries;
	__u32		n_cpus;
};

int  upatch_maps_list_all(struct map_summary **out,
			  size_t *n_out);
int  upatch_maps_list_one(const char *upatch,
			  struct map_summary **out,
			  size_t *n_out);
void map_summary_free(struct map_summary *list, size_t n);

/*
 * Read one map's contents. <max_entries_cap> bounds the number of
 * (key, value) pairs returned; MAP_ENTRIES_DEFAULT for the
 * default, 0 for unlimited (--show-full). Returns 0/-errno.
 *
 * Serializer-backed maps are drained by a read, as the map-export timer
 * expects. MAP_READ_PEEK asks the serializer for the interval
 * being collected without taking it from the exporter.
 *
 * A map of a confidential upatch is -EPERM without MAP_READ_SEALED, by
 * which the caller says that it seals what it shows of one.
 */
#define MAP_READ_PEEK	(1u << 0)
#define MAP_READ_SEALED	(1u << 1)

int  upatch_maps_read(const char *upatch, const char *map,
		      __u32 max_entries_cap, __u32 flags,
		      struct map_view *out);

void upatch_maps_print_summary(const struct map_summary *list,
			       size_t n);
void upatch_maps_print_detail(const struct map_view *v);

/*
 * What a map's decoder returned, doc of len bytes, under the map's
 * heading: upatch_maps_outline() prints it on f as an outline, a member
 * as "<key>: <value>", a nested value two columns in under its key and
 * an array element after "- ", each line indent columns in. 0, or the
 * -errno of a document json_walk() refuses, after the lines before it.
 */
int upatch_maps_outline(FILE *f, const char *doc, size_t len,
			__u32 indent);
int upatch_maps_print_decoded(const struct map_view *v, const char *doc,
			      size_t len);

/* NULL v emits nothing. The shape is part of the status report. */
void upatch_maps_emit_json_fields(struct json_emit *e,
				  const struct map_view *v);
void upatch_maps_emit_json_object(struct json_emit *e,
				  const struct map_view *v);

bool upatch_map_is_percpu(__u32 type);
__u32 upatch_map_value_stride(const struct map_view *v);
char *upatch_map_format_cell(const struct map_view *v,
			     __u32 type_id, const void *value,
			     __u32 value_size,
			     const char *btf_type);
/*
 * The sum over every CPU of a per-CPU value 1, 2, 4 or 8 bytes wide, as a
 * decimal string to free; NULL for a value of another width, or without
 * memory.
 */
char *upatch_map_format_percpu_sum(const struct map_view *v,
				   const void *values_per_cpu,
				   const char *btf_type);

int prog_test_run(int prog_fd, void *ctx, __u32 ctx_sz,
		  __u32 *retval);

#endif /* SHIRUDO_UTIL_UPATCH_MAPS_H */
