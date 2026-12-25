// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The config binding of a .upatch, the UCFG section: util/upatch.c
 * parses one of any bytes only at its size, with its magic and version,
 * a terminated base of upatch name characters that is not empty and
 * does not start with a dot, and a valid map name (LEN 0). It takes a
 * valid binding as a section, for any header counts, exactly when the
 * map index is below the map count and the upatch has no programs, and
 * keeps it beside a second section of LEN bytes only when that one is no
 * policy labels, unload digest, payload type, jar or mark that the upatch
 * is confidential or only observes (LEN above 0).
 */

#define PROOF_MEMCHR_QUANTIFIED
#include "proof.h"
#include "../../../util/upatch.c"

#define BINDING_LEN	sizeof(struct upatch_config_binding)
#define DATA_LEN	(BINDING_LEN + LEN + \
			 2 * sizeof(struct upatch_signed_section) + \
			 sizeof(struct upatch_signed_trailer))

static bool terminated(const char *s, size_t cap)
{
	return memchr(s, '\0', cap);
}

static bool name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

static void binding_contract(void)
{
	const __u8 *p = any_bytes(BINDING_LEN);
	struct upatch_config c, before;
	size_t len, base_len, i;

	__CPROVER_assume(len <= 2 * BINDING_LEN);
	memcpy(&before, &c, sizeof(c));
	if (!upatch_config_parse(p, len, &c)) {
		__CPROVER_assert(!memcmp(&before, &c, sizeof(c)),
				 "a refused binding writes nothing");
		return;
	}
	__CPROVER_assert(len == BINDING_LEN, "the binding is BINDING_LEN bytes");
	__CPROVER_assert(get_le32(p) == UPATCH_CONFIG_MAGIC &&
			 get_le32(p + 4) == UPATCH_CONFIG_VERSION,
			 "the binding's magic and version");
	base_len = strnlen(c.base, sizeof(c.base));
	__CPROVER_assert(base_len && base_len < sizeof(c.base) &&
			 c.base[0] != '.',
			 "a base that is terminated, not empty and not hidden");
	if (i < base_len)
		__CPROVER_assert(name_char(c.base[i]),
				 "a base of upatch name characters");
	__CPROVER_assert(terminated(c.map, sizeof(c.map)) &&
			 config_map_valid(c.map, sizeof(c.map)),
			 "a map name a upatch pins");
}

static void put_section(__u8 *dir, __u32 i, __u32 tag, __u32 off, __u32 len)
{
	struct upatch_signed_section s = {
		.tag = cpu_to_le32(tag),
		.off = cpu_to_le32(off),
		.len = cpu_to_le32(len),
	};

	memcpy(dir + i * sizeof(s), &s, sizeof(s));
}

static void binding_alone(void)
{
	struct upatch_config_binding binding = {
		.magic = cpu_to_le32(UPATCH_CONFIG_MAGIC),
		.version = cpu_to_le32(UPATCH_CONFIG_VERSION),
		.base = "b",
		.map = "m",
	};
	__u8 *data = any_bytes(DATA_LEN);
	struct upatch_signed_trailer tr = {
		.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC),
		.version = cpu_to_le32(UPATCH_SIGNED_VERSION),
		.dir_off = cpu_to_le32(BINDING_LEN + LEN),
		.nr_sections = cpu_to_le32(2),
	};
	__u32 other, map_idx, nr_maps, nr_progs;
	struct upatch u = {};

	__CPROVER_assume(other == UPATCH_SECTION_UNLOAD ||
			 other == UPATCH_SECTION_POLICY_LABELS ||
			 other == UPATCH_SECTION_TYPE ||
			 other == UPATCH_SECTION_JAR ||
			 other == UPATCH_SECTION_DECODERS ||
			 other == UPATCH_SECTION_NAME ||
			 other == UPATCH_SECTION_ATTACH ||
			 other == UPATCH_SECTION_CONFIDENTIAL ||
			 other == UPATCH_SECTION_OBSERVER);
	binding.map_idx = cpu_to_le32(map_idx);
	memcpy(data, &binding, sizeof(binding));
	put_section(data + BINDING_LEN + LEN, 0, UPATCH_SECTION_CONFIG, 0,
		    BINDING_LEN);
	put_section(data + BINDING_LEN + LEN, 1, other, BINDING_LEN, LEN);
	memcpy(data + DATA_LEN - sizeof(tr), &tr, sizeof(tr));
	u.map = data;
	u.map_size = DATA_LEN;
	u.hdr.data_len = DATA_LEN;
	u.hdr.nr_maps = nr_maps;
	u.hdr.nr_progs = nr_progs;
	__CPROVER_assert(config_section_valid(&u, data, BINDING_LEN) ==
			 (map_idx < nr_maps && map_idx < UPATCH_MAPS_MAX &&
			  !nr_progs),
			 "a binding is valid exactly for a map of a upatch without programs");
	parse_signed_sections(&u);
	__CPROVER_assert(!u.signed_config ||
			 (!u.signed_policy_labels &&
			  !u.signed_unload_payload && !u.signed_type &&
			  !u.signed_jar && !u.signed_confidential &&
			  !u.signed_observer),
			 "a binding is kept only on a BPF load without policy labels or a mark");
	__CPROVER_assert(!u.signed_config ||
			 u.signed_config == data,
			 "the binding kept is the section the directory names");
	__CPROVER_assert(!u.signed_config ||
			 (map_idx < nr_maps && map_idx < UPATCH_MAPS_MAX &&
			  !nr_progs),
			 "a binding names a map of a upatch without programs");
}

void harness(void)
{
	if (LEN)
		binding_alone();
	else
		binding_contract();
}
