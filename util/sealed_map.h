/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a command shows of a confidential upatch's map: its records in an
 * envelope only the holder of the private key opens.
 */

#ifndef SHIRUDO_SEALED_MAP_H
#define SHIRUDO_SEALED_MAP_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#include "hpke.h"

struct json_emit;
struct map_view;

struct sealed_map {
	__u8	*envelope;
	size_t	len;
	char	*text;		/* the envelope in base64 */
	size_t	text_size;
};

/*
 * The public key of the signed config image: 0, -ENOENT when there is no
 * image or no key in it, -EINVAL for a file that is no key.
 */
int sealed_map_key(__u8 key[HPKE_KEY_LEN]) __must_check;

/*
 * Seal what the map's decoder makes of v, or v as read when it has none or
 * raw asks for that, under the names of the upatch and the map. seq and
 * value are those of records_envelope().
 */
int sealed_map_make(const struct map_view *v, bool raw,
		    const __u8 key[HPKE_KEY_LEN], __u64 seq,
		    const __u8 *value, struct sealed_map *out) __must_check;
void sealed_map_free(struct sealed_map *s);

/* The line that carries s, with the names a reader sorts lines by. */
void sealed_map_emit(struct json_emit *e, const char *upatch,
		     const char *map, const struct sealed_map *s);

#endif /* SHIRUDO_SEALED_MAP_H */
