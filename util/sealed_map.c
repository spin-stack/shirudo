// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The records of a confidential upatch's map, sealed.
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hpke.h"
#include "image_config.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "records.h"
#include "sealed_map.h"
#include "upatch_decode.h"
#include "upatch_maps.h"

/* The names around the records, whose document the decoder bounds. */
#define PLAIN_MAX	(JSON_MAX_BYTES + 1024)

int sealed_map_key(__u8 key[HPKE_KEY_LEN])
{
	size_t len = 0;
	__u8 *raw;
	int fd, ret;

	fd = image_open(IMAGE_RECORDS_KEY, O_RDONLY);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, "records key", HPKE_KEY_LEN, &raw, &len);
	close(fd);
	if (ret)
		return ret == -EFBIG ? -EINVAL : ret;
	if (len == HPKE_KEY_LEN)
		memcpy(key, raw, HPKE_KEY_LEN);
	xfree(raw, len + 1);
	return len == HPKE_KEY_LEN ? hpke_key_check(key) : -EINVAL;
}

static int emit_records(struct json_emit *e, const struct map_view *v,
			bool raw)
{
	size_t len = 0;
	char *doc;
	int ret;

	ret = raw ? -ENODATA : upatch_decode_map_json(v, &doc, &len);
	if (!ret) {
		json_kv_raw(e, "records", doc, len);
		xfree(doc, len + 1);
		return 0;
	}
	if (ret != -ENODATA)
		return ret;
	json_key(e, "records");
	json_obj_value_open(e);
	upatch_maps_emit_json_fields(e, v);
	json_obj_close(e);
	return 0;
}

int sealed_map_make(const struct map_view *v, bool raw,
		    const __u8 key[HPKE_KEY_LEN], __u64 seq,
		    const __u8 *value, struct sealed_map *out)
{
	struct json_emit e = { .max = PLAIN_MAX };
	int ret;

	memset(out, 0, sizeof(*out));
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "upatch", v->upatch);
	json_kv_string(&e, "map", v->name);
	if (v->loaded_ns)
		json_kv_u64(&e, "loaded_boottime_ns", v->loaded_ns);
	ret = emit_records(&e, v, raw);
	json_obj_close(&e);
	if (!ret)
		ret = e.err;
	if (!ret)
		ret = records_envelope(key, seq, value, e.buf, e.len,
				       &out->envelope);
	if (!ret) {
		out->len = e.len + RECORDS_OVERHEAD;
		out->text_size = BASE64_SIZE(out->len);
		out->text = xmalloc(out->text_size);
		ret = !out->text ? -ENOMEM :
		      base64_encode(out->envelope, out->len, out->text,
				    out->text_size);
	}
	xfree(e.buf, e.cap);
	if (ret)
		sealed_map_free(out);
	return ret;
}

void sealed_map_free(struct sealed_map *s)
{
	xfree(s->envelope, s->len);
	xfree(s->text, s->text_size);
	memset(s, 0, sizeof(*s));
}

void sealed_map_emit(struct json_emit *e, const char *upatch,
		     const char *map, const struct sealed_map *s)
{
	json_obj_open(e);
	json_kv_int(e, "schema", 1);
	json_kv_string(e, "upatch", upatch);
	json_kv_string(e, "map", map);
	json_kv_string(e, "envelope", s->text);
	json_obj_close(e);
}
