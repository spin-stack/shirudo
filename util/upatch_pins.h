/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#ifndef SHIRUDO_UTIL_UPATCH_PINS_H
#define SHIRUDO_UTIL_UPATCH_PINS_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

struct upatch_config;

struct upatch_pins {
	bool	has_link;
	bool	has_config;
	__u32	nr_links;
	__u32	first_link;
	__u32	last_link;
	__u32	nr_device_progs;
	__u32	first_device_prog;
	/* XDP_PROG_PIN_PREFIX or TCX_PROG_PIN_PREFIX, that of first_device_prog. */
	const char *first_device_prefix;
};

void upatch_pins_note(struct upatch_pins *pins, const char *entry);
bool upatch_pins_loaded(const struct upatch_pins *pins);

/*
 * Whether the pins are the links of a upatch of nr_attach programs none
 * of which attaches per device.
 */
bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach);

/*
 * 0, or a negative errno; -ENOENT when the upatch has no pin directory.
 * On an error out holds no pins, whatever was read before it.
 */
int upatch_pins_read(const char *name, struct upatch_pins *out);

/*
 * By name alone, so a caller without the task mark adds no denied
 * BPF_OBJ_GET to the tamper counters. 1 when loaded, 0 when not or
 * without a pin directory, -errno when the directory cannot be read.
 */
int upatch_loaded_pins(const char *name);

/*
 * 1 when the upatch has its pin directory, loaded or part way there, 0
 * when it has none, otherwise -errno: a pin directory that cannot be
 * looked at may hold a link, so it is never taken for none.
 */
int upatch_pinned(const char *name);

/*
 * The binding a config upatch's pin directory records: 0, -ENODATA for
 * a upatch that is no config, -ENOENT without a pin directory, -EINVAL
 * for a record that does not parse.
 */
int upatch_pin_config(const char *name, struct upatch_config *out);

/*
 * The pin directory of name, open, and whether it is still the one open
 * on dir: the pins opened by name in between are then those of one load.
 */
int upatch_pins_open(const char *name);
bool upatch_pins_same(int dir, const char *name);

/*
 * 1 when the load whose pin directory is open on dir was signed as
 * confidential, 0 when not, -errno when its record cannot be read. The
 * load records it before it pins a map.
 */
int upatch_pins_confidential(int dir);

/*
 * The number of loaded config upatches whose binding names base, with
 * the first one's name in first; -errno when the pin directories cannot
 * be read.
 */
int upatch_configs_of(const char *base, char *first, size_t cap);

/*
 * Calls cb for each link_<n> pin, in directory order, and stops at the
 * first nonzero return, which it returns; -errno when a read of the
 * directory fails.
 */
int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx);

/* Numbered link index in the pin directory dir: 0 or -ENAMETOOLONG. */
int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index);

/* The pin prefix of a program of kind, XDP or tcx, that attaches per device. */
const char *upatch_device_prog_prefix(__u32 kind);

/*
 * The pin, prefix and index, that keeps a device program of name loaded:
 * 0 or -ENAMETOOLONG.
 */
int upatch_device_prog_pin(char *out, size_t cap, const char *name,
			   const char *prefix, __u32 index);

/*
 * The fd of the device program pinned for name under prefix and index, its
 * id in *id, or -errno; -ESTALE when the pin holds a program of another
 * type than the prefix names, XDP or sched_cls.
 */
int upatch_device_prog_open(const char *name, const char *prefix,
			    __u32 index, __u32 *id);

/*
 * The payload hash a load set on the pin directory of name: 0,
 * -ENAMETOOLONG, -EINVAL when it is not a hash, or the -errno of the read.
 */
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN]);

/*
 * The path a load recorded for the first uprobe or uretprobe program of
 * name, a string in out: 0, -ENAMETOOLONG, -ENODATA when the upatch has
 * none, -EINVAL for a NUL in it, -ERANGE when it does not fit in cap, or
 * the -errno of the read.
 */
int upatch_pin_uprobe_path(const char *name, char *out, size_t cap);

/*
 * Calls cb with the name of each upatch that has a pin directory and stops
 * at the first nonzero return, which it returns. No directory at all is 0,
 * any other failure to read it -errno.
 */
int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx);

#endif /* SHIRUDO_UTIL_UPATCH_PINS_H */
