// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo upatch {info,load,unload,list} -- subcommand router.
 */

#include <endian.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <linux/if_link.h>
#include <linux/keyctl.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/enforcement.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/chain.h"
#include "util/config.h"
#include "util/crypto.h"
#include "util/eventlog.h"
#include "util/elf_target.h"
#include "util/format.h"
#include "util/help.h"
#include "util/io.h"
#include "util/jar.h"
#include "util/java_agent.h"
#include "util/java_attach.h"
#include "util/json.h"
#include "util/kernel_abi.h"
#include "util/kernel_btf.h"
#include "util/identity.h"
#include "util/keyring.h"
#include "util/tamper.h"
#include "util/tpm.h"
#include "util/log.h"
#include "util/measured.h"
#include "util/options.h"
#include "util/hex.h"
#include "util/malloc.h"
#include "util/paths.h"
#include "util/records.h"
#include "util/report.h"
#include "util/seal.h"
#include "util/sealed_map.h"
#include "util/timefmt.h"
#include "util/upatch.h"
#include "util/upatch_decode.h"
#include "util/upatch_files.h"
#include "util/upatch_maps.h"
#include "util/upatch_maps_otel.h"
#include "util/upatch_pins.h"
#include "util/upatch_resolve.h"
#include "util/upatch_verify.h"
#include "util/upatch_table.h"
#include "util/tcx.h"
#include "util/upatch_usdt.h"
#include "util/version.h"
#include "util/xdp.h"

#ifndef NFPROTO_IPV6
#define NFPROTO_IPV6			10
#endif
#ifndef NF_INET_PRE_ROUTING
#define NF_INET_PRE_ROUTING		0
#endif
#ifndef NF_IP6_PRI_RAW_BEFORE_DEFRAG
#define NF_IP6_PRI_RAW_BEFORE_DEFRAG	(-450)
#endif

static void rep_fail(struct op_report *rep, const char *phase,
		     const char *cat, int err, const char *msg)
{
	if (!rep)
		return;
	rep->ok = false;
	rep->phase = phase;
	rep->category = cat;
	rep->err = err < 0 ? -err : err;
	if (msg && strscpy(rep->message, msg, sizeof(rep->message)) < 0)
		memcpy(rep->message + sizeof(rep->message) - 4, "...", 4);
}

/*
 * ENOPKG is the kernel's X.509 parser meeting an algorithm it was not
 * built with: an ML-DSA signature without CONFIG_CRYPTO_MLDSA.
 */
static const char *cat_from_load_errno(int e)
{
	switch (e) {
	case EKEYREJECTED:
		return "signature_rejected";
	case ENOKEY:
		return "keyring_missing";
	case ENOPKG:
		return "signature_unsupported";
	case EACCES:
	case EPERM:
		return "lsm_denied";
	default:
		return "verifier_rejected";
	}
}

/* Only a pin that is gone or holds another object says what the pin is. */
static const char *cat_from_pin_errno(int e)
{
	switch (e) {
	case EACCES:
	case EPERM:
		return "lsm_denied";
	case ENOENT:
	case ESTALE:
		return "tampered";
	default:
		return "unknown";
	}
}

static const char *cat_from_target_errno(int e)
{
	switch (e) {
	case ENOENT:
	case ENOTDIR:
		return "attach_target_missing";
	case ESTALE:
		return "binary_mismatch";
	case EACCES:
	case EPERM:
		return "lsm_denied";
	case ERANGE:
	case EINVAL:
	case E2BIG:
		return "parser_rejected";
	default:
		return "unknown";
	}
}

/*
 * attach_and_pin_progs() fails with a negative errno, or with a positive
 * enum xdp_attach_err for an XDP device.
 */
static const char *cat_from_attach_err(int err)
{
	switch (err) {
	case XDP_ERR_NO_MULTIBUF:
		return "xdp_multibuf_unsupported";
	case XDP_ERR_DRIVER_SETTINGS:
		return "xdp_driver_refused";
	case XDP_ERR_OCCUPIED:
		return "xdp_device_occupied";
	case XDP_ERR_LINK_SCOPE:
	case -EXDEV:
		return "attach_scope_mismatch";
	case -ENOENT:
	case -ENOTDIR:
	case -ESRCH:
		return "attach_target_missing";
	case -ESTALE:
		return "binary_mismatch";
	case -EOPNOTSUPP:
		return "kernel_abi_unsupported";
	case -EACCES:
	case -EPERM:
		return "lsm_denied";
	default:
		return "unknown";
	}
}

static const char *decoder_language_str(__u32 language)
{
	return language == UPATCH_DECODER_LANG_LUA ? "lua" : "unknown";
}

static const char *decoder_input_str(__u32 input_format)
{
	return input_format == UPATCH_DECODER_INPUT_MAP_V1 ?
		"shirudo.map.v1" : "unknown";
}

static const char *decoder_signal_str(__u32 signal)
{
	return signal == UPATCH_DECODER_EXPORT_LOG ? "log" :
		signal == UPATCH_DECODER_EXPORT_METRIC ? "metric" :
		"unknown";
}

static int print_sha256_hex(const __u8 hash[32])
{
	char hex[65];

	hex_encode(hash, 32, hex);
	return fputs(hex, stdout) < 0 ? -1 : 0;
}

enum upatch_info_opt {
	UPATCH_INFO_JSON,
};

static const struct opt_spec upatch_info_opts[] = {
	[UPATCH_INFO_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section upatch_info_sections[] = {
	HELP_OPTIONS("options:", upatch_info_opts),
};

enum upatch_list_opt {
	UPATCH_LIST_JSON,
};

static const struct opt_spec upatch_list_opts[] = {
	[UPATCH_LIST_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section upatch_list_sections[] = {
	HELP_OPTIONS("options:", upatch_list_opts),
};

enum upatch_op_opt {
	UPATCH_OP_EXPECT_CHAIN,
	UPATCH_OP_EXPECT_VERSION_ID,
	UPATCH_OP_REPORT,
	/* Of a load alone. */
	UPATCH_OP_NO_JAVA_ATTACH,
	UPATCH_OP_GET,
};

static const struct opt_spec upatch_load_opts[] = {
	[UPATCH_OP_EXPECT_CHAIN] = { "--expect-chain", 0, 0, "<register>",
		"refuse unless the register holds this" },
	[UPATCH_OP_EXPECT_VERSION_ID] = { "--expect-version-id", 0, 0,
		"<version-id>", "refuse unless SHIRUDO_VERSION_ID is this" },
	[UPATCH_OP_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report; - for standard output" },
	[UPATCH_OP_NO_JAVA_ATTACH] = { "--no-java-attach", 0, 0, NULL,
		"do not ask running JVMs to load a Java upatch's agent" },
	[UPATCH_OP_GET] = { "--get", 0, 0, "<path>",
		"once loaded, write what `upatch get --json --show-full` "
		"prints of it; - for standard output" },
};

static const struct opt_spec upatch_unload_opts[] = {
	[UPATCH_OP_EXPECT_CHAIN] = { "--expect-chain", 0, 0, "<register>",
		"refuse unless the register holds this" },
	[UPATCH_OP_EXPECT_VERSION_ID] = { "--expect-version-id", 0, 0,
		"<version-id>", "refuse unless SHIRUDO_VERSION_ID is this" },
	[UPATCH_OP_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report; - for standard output" },
};

static const struct help_section upatch_load_sections[] = {
	HELP_OPTIONS("options:", upatch_load_opts),
};

static const struct help_section upatch_unload_sections[] = {
	HELP_OPTIONS("options:", upatch_unload_opts),
};

static const struct help upatch_info_help = {
	.usage   = "shirudo upatch info [--json] <file>",
	.summary = "Describe a .upatch file: its header, signature, payload "
		   "digest, attach\nmetadata and signed decoders. Reads only "
		   "the file, on any host;\n`shirudo upatch get` describes a "
		   "upatch as the target kernel has it.",
	.footer  =
"Examples:\n"
"  shirudo upatch info cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch info --json /var/lib/shirudo/upatches/kernel-obs.upatch",
	.sections   = upatch_info_sections,
	.n_sections = ARRAY_SIZE(upatch_info_sections),
};

static const struct help upatch_list_help = {
	.usage   = "shirudo upatch list [--json]",
	.summary = "List the upatches archived under /var/lib/shirudo/upatches, "
		   "which init\nrestores at boot, with whether each is loaded "
		   "now, and any upatch\nloaded without an archive (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch list\n"
"  shirudo upatch list --json",
	.sections   = upatch_list_sections,
	.n_sections = ARRAY_SIZE(upatch_list_sections),
};

static const struct help upatch_load_help = {
	.usage   = "shirudo upatch load [--expect-chain <register>]\n"
		   "                           [--expect-version-id <version-id>]\n"
		   "                           [--report <path>] [--no-java-attach]\n"
		   "                           [--get <path>] <file>",
	.summary = "Load a signed .upatch into the kernel: verify its "
		   "signature, run its\nloader, pin what it attached and "
		   "extend this boot's TPM measurement\nregister (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch load cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --expect-chain \\\n"
"    c50b22ac27c5bb6a90ee5ff9b440fbbd5bb60b84a2aa7b395daec3f330886fcd \\\n"
"    cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --report - cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --get - cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --no-java-attach java-base64.upatch",
	.sections   = upatch_load_sections,
	.n_sections = ARRAY_SIZE(upatch_load_sections),
};

static const struct help upatch_unload_help = {
	.usage   = "shirudo upatch unload [--expect-chain <register>]\n"
		   "                             [--expect-version-id <version-id>]\n"
		   "                             [--report <path>] <directive>",
	.summary = "Apply a signed unload directive: detach the upatch it "
		   "names, remove its\npins and archive, and extend this "
		   "boot's TPM measurement register, which\nan unload moves "
		   "forward like a load (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch unload cve-2026-31431-af-alg-block.unload.upatch\n"
"  shirudo upatch unload --report - \\\n"
"    cve-2026-31431-af-alg-block.unload.upatch",
	.sections   = upatch_unload_sections,
	.n_sections = ARRAY_SIZE(upatch_unload_sections),
};

enum upatch_map_opt {
	UPATCH_MAP_ALL,
	UPATCH_MAP_JSON,
	UPATCH_MAP_SHOW_FULL,
	UPATCH_MAP_PEEK,
	UPATCH_MAP_RAW,
	UPATCH_MAP_OTEL,
};

static const struct opt_spec upatch_map_opts[] = {
	[UPATCH_MAP_ALL] = { "--all", 0, 0, NULL,
		"show or export every map of every loaded upatch" },
	[UPATCH_MAP_JSON] = { "--json", 0, OPT_OPTIONAL, "<path>",
		"print one JSON document per map, or append to <path>" },
	[UPATCH_MAP_SHOW_FULL] = { "--show-full", 0, 0, NULL,
		"show every entry of a map, not the first 256" },
	[UPATCH_MAP_PEEK] = { "--peek", 0, 0, NULL,
		"export serializer-backed maps without draining them" },
	[UPATCH_MAP_RAW] = { "--raw", 0, 0, NULL,
		"show the map as read, not what its decoder returns" },
	[UPATCH_MAP_OTEL] = { "--otel", 0, 0, NULL,
		"send the maps to the OTLP collector map_export names" },
};

static const struct help_section upatch_map_sections[] = {
	HELP_OPTIONS("options:", upatch_map_opts),
};

static const struct help upatch_map_help = {
	.usage      = "shirudo upatch map [--all] [--json[=<path>]] "
		      "[--show-full] [--peek]\n"
		      "                          [--raw] [--otel] "
		      "[<upatch> [<map>]]",
	.summary    = "Read the pinned maps of loaded upatches. With no "
		      "arguments, list every\npinned map; with <upatch>, the "
		      "maps of that upatch. With <upatch> <map>,\nshow what "
		      "the map's signed decoder returns, or the map as read "
		      "when it\nhas none: its entries typed from BTF where the "
		      "build kept it, or the\npages its serializer returns. "
		      "With --all, show or export every loaded\nmap as the "
		      "command line and the map_export settings say. The "
		      "maps of a\nconfidential upatch are shown sealed, and "
		      "only an export to the collector\nor to the file "
		      "map_export names takes their records (target).",
	.sections   = upatch_map_sections,
	.n_sections = ARRAY_SIZE(upatch_map_sections),
	.footer     =
"Examples:\n"
"  shirudo upatch map\n"
"  shirudo upatch map kernel-obs\n"
"  shirudo upatch map kernel-obs exec\n"
"  shirudo upatch map kernel-obs exec --json\n"
"  shirudo upatch map cve-2026-63984-rpl-detector hits --raw --show-full\n"
"  shirudo upatch map kernel-obs exec --json=/var/log/shirudo/maps.ndjson\n"
"  shirudo upatch map kernel-obs exec --otel\n"
"  shirudo upatch map --all",
};

enum upatch_get_opt {
	UPATCH_GET_JSON,
	UPATCH_GET_SHOW_FULL,
	UPATCH_GET_SOURCE,
};

static const struct opt_spec upatch_get_opts[] = {
	[UPATCH_GET_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
	[UPATCH_GET_SHOW_FULL] = { "--show-full", 0, 0, NULL,
		"read every entry of a map, not the first 256" },
	[UPATCH_GET_SOURCE] = { "--source", 0, 0, NULL,
		"print the source lines the kernel holds" },
};

static const struct help_section upatch_get_sections[] = {
	HELP_OPTIONS("options:", upatch_get_opts),
};

static const struct help upatch_get_help = {
	.usage   = "shirudo upatch get <name> [--json] [--show-full] [--source]",
	.summary = "Describe a loaded upatch as the kernel has it: when it "
		   "was loaded, its\npayload, its programs with where they "
		   "attach and the runs the kernel\nskipped, and its maps "
		   "with their entries. --source adds the source lines\nits "
		   "BTF line_info keeps, which --json always has. Reads only, "
		   "and drains\nno serializer (target).",
	.sections   = upatch_get_sections,
	.n_sections = ARRAY_SIZE(upatch_get_sections),
	.footer  =
"Examples:\n"
"  shirudo upatch get kernel-obs\n"
"  shirudo upatch get cve-2026-63984-rpl-detector --source\n"
"  shirudo upatch get cve-2026-63984-rpl-detector --json",
};

/*
 * upatch info checks no signature, so the names it prints are as the
 * file has them.
 */
static char *printable(char *s)
{
	text_sanitize(s, strlen(s), false);
	return s;
}

static void print_decoders(const struct upatch *u)
{
	struct upatch_decoder_view d;
	__u32 j, n = 0;

	for (j = 0; j < u->nr_decoders; j++)
		n += !upatch_decoder_view(u, j, &d);
	printf("\nDecoders (%u):\n", n);
	if (!n)
		printf("  none\n");
	for (j = 0, n = 0; j < u->nr_decoders; j++) {
		if (upatch_decoder_view(u, j, &d))
			continue;
		if (n++)
			printf("\n");
		printf("  %-22s %s\n", "upatch:",
		       d.upatch[0] ? printable(d.upatch) : "none");
		printf("  %-22s %s\n", "Map:", printable(d.map));
		printf("  %-22s %s\n", "Language:",
		       decoder_language_str(d.language));
		printf("  %-22s %u\n", "API version:", d.api_version);
		printf("  %-22s %s\n", "Input format:",
		       decoder_input_str(d.input_format));
		printf("  %-22s %s\n", "Export signal:",
		       decoder_signal_str(d.export_signal));
		printf("  %-22s %s\n", "Source file:", printable(d.source_name));
		printf("  %-22s %s\n", "Entrypoint:", printable(d.entrypoint));
		printf("  %-22s %u bytes\n", "Source length:", d.source_len);
	}
}

static int cmd_upatch_info(int argc, const char **argv)
{
	char name[UPATCH_NAME_MAX + 1];	/* not NUL-term on disk */
	const __u8 *unload_payload;
	struct upatch_config config;
	char file[PATH_MAX];
	struct upatch u;
	const char *path = NULL;
	bool is_config;
	struct opt_parser p;
	int opt, err, ret = 1;
	bool json = false;
	__u32 attach_len, jar_len;

	OPT_INIT(&p, "upatch info", upatch_info_opts, &upatch_info_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_INFO_JSON:
			json = true;
			break;
		case OPT_ARG:
			if (path) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			path = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!path) {
		opt_usage(&p, "takes <file>");
		return EXIT_USAGE;
	}

	err = upatch_open(path, &u);
	if (err == -ENOEXEC) {
		pr_err("upatch info: %s is an unsigned BPF object from `shirudo build --bpf`; upatch info reads only signed upatches",
		       path);
		return 1;
	}
	if (err != 0) {
		pr_err("upatch info: %s: %s", path, strerror(-err));
		return 1;
	}

	upatch_header_name(&u, name);
	upatch_signed_attach(&u, &attach_len);
	upatch_signed_jar(&u, &jar_len);
	unload_payload = upatch_signed_unload_payload(&u);
	is_config = upatch_signed_config(&u, &config);

	if (json) {
		struct json_emit e = { .max = JSON_MAX_BYTES };
		char payload_hex[2 * 32 + 1];

		hex_encode(u.hdr.payload_sha256, 32, payload_hex);
		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_kv_string_lossy(&e, "path", path);
		json_kv_string_lossy(&e, "name", name);
		json_kv_string(&e, "type",
			       upatch_is_unload(&u) ? "unload" : "load");
		json_kv_string(&e, "payload_type",
			       upatch_type_str(&u));
		json_kv_int(&e, "format_version", u.hdr.version);
		json_kv_string(&e, "payload_sha256", payload_hex);
		json_kv_int(&e, "file_size", (__s64)u.map_size);
		json_kv_int(&e, "loader_insns_off", u.hdr.loader_insns_off);
		json_kv_int(&e, "loader_insns_len",
			    u.hdr.loader_insns_len);
		json_kv_int(&e, "log_buffer_size", u.hdr.log_buf_sz);
		json_kv_int(&e, "data_off", u.hdr.data_off);
		json_kv_int(&e, "data_len", u.hdr.data_len);
		json_kv_int(&e, "signature_off", u.hdr.signature_off);
		json_kv_int(&e, "signature_len", u.hdr.signature_len);
		if (upatch_signed_name(&u)) {
			memcpy(name, upatch_signed_name(&u), sizeof(u.hdr.name));
			json_kv_string_lossy(&e, "signed_name", name);
		} else {
			json_kv_null(&e, "signed_name");
		}
		json_kv_int(&e, "attach_metadata_len", attach_len);
		json_kv_int(&e, "jar_len", jar_len);
		if (unload_payload) {
			hex_encode(unload_payload, 32, payload_hex);
			json_kv_string(&e, "unload_payload_sha256", payload_hex);
		} else {
			json_kv_null(&e, "unload_payload_sha256");
		}
		if (is_config) {
			json_kv_string(&e, "config_base", config.base);
			json_kv_string(&e, "config_map", config.map);
			json_kv_u64(&e, "config_key", config.key);
		} else {
			json_kv_null(&e, "config_base");
			json_kv_null(&e, "config_map");
			json_kv_null(&e, "config_key");
		}
		json_kv_bool(&e, "confidential", upatch_signed_confidential(&u));
		json_kv_bool(&e, "observes_only", upatch_signed_observer(&u));
		json_arr_open(&e, "decoders");
		for (__u32 j = 0; j < u.nr_decoders; j++) {
			struct upatch_decoder_view d;

			if (upatch_decoder_view(&u, j, &d))
				continue;
			json_obj_open(&e);
			json_kv_string(&e, "language",
				       decoder_language_str(d.language));
			json_kv_int(&e, "api_version", d.api_version);
			json_kv_string(&e, "input_format",
				       decoder_input_str(d.input_format));
			json_kv_string(&e, "export_signal",
				       decoder_signal_str(d.export_signal));
			if (d.upatch[0])
				json_kv_string_lossy(&e, "upatch", d.upatch);
			else
				json_kv_null(&e, "upatch");
			json_kv_string_lossy(&e, "map", d.map);
			json_kv_string_lossy(&e, "source_file", d.source_name);
			json_kv_string_lossy(&e, "entrypoint", d.entrypoint);
			json_kv_int(&e, "source_len", d.source_len);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		json_obj_close(&e);
		if (e.err)
			pr_err("upatch info: cannot encode the JSON: %s",
			       strerror(-e.err));
		else
			printf("%s\n", e.buf);
		xfree(e.buf, e.cap);
		ret = e.err ? 1 : 0;
		goto out;
	}

	if (strscpy(file, path, sizeof(file)) < 0)
		strscpy_literal(file, "?");
	printf("%-22s %s\n", "Path:", printable(file));
	printf("%-22s %s\n", "Name:", printable(name));
	printf("%-22s %s\n", "Type:", upatch_is_unload(&u) ? "unload" : "load");
	printf("%-22s %s\n", "Payload type:", upatch_type_str(&u));
	printf("%-22s %u\n", "Format version:", u.hdr.version);
	printf("%-22s ", "Payload sha256:");
	print_sha256_hex(u.hdr.payload_sha256);
	printf("\n");
	printf("%-22s %zu bytes\n", "File size:", u.map_size);

	/* A Java upatch runs no loader; its jar is a signed section. */
	if (u.hdr.type != UPATCH_TYPE_JAVA) {
		printf("\nLoader:\n");
		printf("  %-22s %u\n", "Instructions offset:",
		       u.hdr.loader_insns_off);
		printf("  %-22s %u bytes\n", "Instructions length:",
		       u.hdr.loader_insns_len);
		printf("  %-22s %u bytes\n", "Log buffer size:",
		       u.hdr.log_buf_sz);
		printf("  %-22s %u\n", "Data offset:", u.hdr.data_off);
		printf("  %-22s %u bytes\n", "Data length:", u.hdr.data_len);
	}

	printf("\nSignature:\n");
	printf("  %-22s %u\n", "Offset:", u.hdr.signature_off);
	printf("  %-22s %u bytes\n", "Length:", u.hdr.signature_len);

	printf("\nSigned sections:\n");
	if (upatch_signed_name(&u)) {
		memcpy(name, upatch_signed_name(&u), sizeof(u.hdr.name));
		printf("  %-22s %s\n", "Name:", printable(name));
	} else {
		printf("  %-22s none\n", "Name:");
	}
	if (attach_len)
		printf("  %-22s %u bytes\n", "Attach metadata:", attach_len);
	else
		printf("  %-22s none\n", "Attach metadata:");
	if (jar_len)
		printf("  %-22s %u bytes\n", "Java agent jar:", jar_len);
	else
		printf("  %-22s none\n", "Java agent jar:");
	if (unload_payload) {
		printf("  %-22s ", "Unload payload:");
		print_sha256_hex(unload_payload);
		printf("\n");
	} else {
		printf("  %-22s none\n", "Unload payload:");
	}
	if (is_config) {
		printf("  %-22s %s\n", "Config base:", config.base);
		printf("  %-22s %s\n", "Config map:", config.map);
		printf("  %-22s %u\n", "Config key:", config.key);
	}
	if (upatch_signed_confidential(&u))
		printf("  %-22s yes\n", "Confidential:");
	if (upatch_signed_observer(&u))
		printf("  %-22s yes\n", "Observes only:");

	print_decoders(&u);
	ret = 0;
out:
	upatch_close(&u);
	return ret;
}

static int is_not_dot(const struct dirent *e)
{
	return strcmp(e->d_name, ".") && strcmp(e->d_name, "..");
}

/* One upatch of the list; NULL or -1 where it cannot be read. */
struct list_row {
	char		name[UPATCH_NAME_MAX + 1];
	int		loaded;		/* 1, 0, or -errno */
	bool		archived;
	const char	*type;
	const char	*kind;
	char		payload[2 * 32 + 1];	/* "" when unknown */
	int		err;		/* of reading the archive */
};

static void list_row_loaded(struct list_row *row, bool java)
{
	row->loaded = java ? java_agent_loaded(row->name) :
			     upatch_pinned(row->name);
	if (row->loaded < 0)
		pr_err("upatch list: cannot read the pins of %s: %s",
		       row->name, strerror(-row->loaded));
}

static int list_archived(const char *file, struct list_row *row)
{
	char path[PATH_MAX];
	struct upatch u;
	size_t len;
	int ret;

	if (strsprintf(path, sizeof(path), "%s/%s", UPATCHES_DIR, file) < 0)
		return -ENAMETOOLONG;
	row->archived = true;
	ret = upatch_open(path, &u);
	if (ret) {
		/* The file is named after its upatch: <name>.upatch. */
		len = strlen(file) - strlen(".upatch");
		if (strscpy(row->name, file, min(len + 1, sizeof(row->name))) < 0)
			strscpy_literal(row->name, "?");
		row->err = ret;
		pr_err("upatch list: cannot read %s: %s", path, strerror(-ret));
		if (upatch_name_valid(row->name))
			list_row_loaded(row, false);
		else
			row->loaded = -EINVAL;
		return 0;
	}
	upatch_header_name(&u, row->name);
	hex_encode(u.hdr.payload_sha256, 32, row->payload);
	row->type = upatch_is_unload(&u) ? "unload" : "load";
	row->kind = upatch_type_str(&u);
	list_row_loaded(row, u.hdr.type == UPATCH_TYPE_JAVA);
	upatch_close(&u);
	return 0;
}

/* A pinned upatch is a BPF load; its digest is on the pin. */
static void list_pinned(const char *name, struct list_row *row)
{
	if (strscpy(row->name, name, sizeof(row->name)) < 0)
		strscpy_literal(row->name, "?");
	row->loaded = 1;
	row->type = "load";
	row->kind = "bpf";
	upatch_payload_sha256(name, row->payload, sizeof(row->payload));
}

static void list_rows_print(const struct list_row *rows, size_t n_rows)
{
	size_t width = NAME_COLUMN_MIN;
	char payload[19];
	size_t i;

	printf("upatches (%zu):\n", n_rows);
	if (!n_rows) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < n_rows; i++)
		width = max(width, strlen(rows[i].name));
	printf("  %-*s  %-6s  %-8s  %-6s  %-4s  %s\n", (int)width, "NAME",
	       "LOADED", "ARCHIVED", "TYPE", "KIND", "PAYLOAD");
	for (i = 0; i < n_rows; i++) {
		const struct list_row *r = &rows[i];

		if (strsprintf(payload, sizeof(payload), "%.16s..",
			       r->payload) < 0 || !r->payload[0])
			strscpy_literal(payload, "?");
		printf("  %-*s  %-6s  %-8s  %-6s  %-4s  %s\n", (int)width,
		       r->name, r->loaded < 0 ? "?" : r->loaded ? "yes" : "no",
		       r->archived ? "yes" : "no", r->type ? r->type : "?",
		       r->kind ? r->kind : "?", payload);
	}
}

static void json_kv_string_or_null(struct json_emit *e, const char *key,
				   const char *s)
{
	if (s && s[0])
		json_kv_string(e, key, s);
	else
		json_kv_null(e, key);
}

static int list_rows_json(const struct list_row *rows, size_t n_rows)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	int ret = 0;
	size_t i;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_arr_open(&e, "upatches");
	for (i = 0; i < n_rows; i++) {
		const struct list_row *r = &rows[i];

		json_obj_open(&e);
		json_kv_string(&e, "name", r->name);
		if (r->loaded < 0)
			json_kv_null(&e, "loaded");
		else
			json_kv_bool(&e, "loaded", r->loaded);
		json_kv_bool(&e, "archived", r->archived);
		json_kv_string_or_null(&e, "type", r->type);
		json_kv_string_or_null(&e, "payload_type", r->kind);
		json_kv_string_or_null(&e, "payload_sha256", r->payload);
		json_kv_string_or_null(&e, "error",
				       r->err ? strerror(-r->err) : NULL);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);
	if (e.err) {
		pr_err("upatch list: cannot encode the JSON: %s",
		       strerror(-e.err));
		ret = 1;
	} else {
		printf("%s\n", e.buf);
	}
	xfree(e.buf, e.cap);
	return ret;
}

/*
 * Drift in either direction is the point: a persisted upatch that is
 * not loaded, or a loaded one with no persisted copy to survive a
 * reboot.
 */
static int cmd_upatch_list(int argc, const char **argv)
{
	struct dirent **persisted = NULL, **active = NULL;
	struct list_row *rows = NULL;
	int np, na, i, ret = 0, opt;
	size_t n_rows = 0;
	struct opt_parser p;
	bool json = false;

	OPT_INIT(&p, "upatch list", upatch_list_opts, &upatch_list_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_LIST_JSON:
			json = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}

	np = scandir(UPATCHES_DIR, &persisted, upatch_select, alphasort);
	if (np < 0)
		np = 0;
	na = scandir(BPFFS_UPATCHES_DIR, &active, is_not_dot, alphasort);
	if (na < 0)
		na = 0;
	if (np || na) {
		rows = xcalloc((size_t)np + (size_t)na, sizeof(*rows));
		if (!rows) {
			pr_err("upatch list: out of memory");
			ret = 1;
			goto out;
		}
	}

	for (i = 0; i < np; i++) {
		struct list_row *row = &rows[n_rows];

		if (list_archived(persisted[i]->d_name, row))
			continue;
		if (row->err || row->loaded < 0)
			ret = 1;
		n_rows++;
	}

	for (i = 0; i < na; i++) {
		char persist[PATH_MAX];
		char raw_name[UPATCH_NAME_MAX + 1];
		struct stat st;

		if (upatch_name_from_bpffs(raw_name, sizeof(raw_name),
					   active[i]->d_name))
			continue;
		if (strsprintf(persist, sizeof(persist), "%s/%s.upatch",
			       UPATCHES_DIR, raw_name) < 0)
			continue;
		if (stat(persist, &st) == 0)
			continue;
		list_pinned(raw_name, &rows[n_rows++]);
	}

	if (json) {
		if (list_rows_json(rows, n_rows))
			ret = 1;
	} else {
		list_rows_print(rows, n_rows);
	}

out:
	for (i = 0; i < np; i++)
		libc_free(persisted[i]);
	libc_free(persisted);
	for (i = 0; i < na; i++)
		libc_free(active[i]);
	libc_free(active);
	xfree(rows, size_mul((size_t)np + (size_t)na, sizeof(*rows)));
	return ret;
}

/*
 * The context and the descriptors trailing it mirror
 * tools/lib/bpf/skel_internal.h, which the loader writes and
 * BPF_PROG_TEST_RUN copies back. libbpf's load wrapper exposes no
 * signature or keyring, so the attr is built by hand.
 */

struct map_desc {
	int		map_fd;
	__u32		max_entries;
	__u64		initial_value;
};

struct prog_desc {
	int		prog_fd;
};

struct loader_ctx {
	__u32		sz;
	__u32		flags;
	__u32		log_level;
	__u32		log_size;
	__u64		log_buf;
	struct map_desc	maps[];
};

static const struct prog_desc *loader_progs(const struct loader_ctx *cx,
					    __u32 nr_maps)
{
	return (const void *)&cx->maps[nr_maps];
}

static int loader_map_create(__u32 value_size, const void *excl_prog_hash,
			     __u32 excl_prog_hash_sz)
{
	union bpf_attr attr = {};
	long fd;

	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = value_size ? value_size : 4;
	attr.max_entries = 1;
	attr.excl_prog_hash = ptr_to_u64(excl_prog_hash);
	attr.excl_prog_hash_size = excl_prog_hash_sz;
	strscpy_literal(attr.map_name, "__loader.map");

	fd = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
	return (int)fd;
}

static int loader_map_update(int map_fd, const void *value, __u32 value_sz)
{
	union bpf_attr attr = {};
	__u8 zero[4] = {};
	__u32 key = 0;
	long ret;

	attr.map_fd = map_fd;
	attr.key = ptr_to_u64(&key);
	attr.value = ptr_to_u64(value_sz ? value : zero);
	attr.flags = 0;
	ret = syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
	return (int)ret;
}

static int loader_map_freeze(int map_fd)
{
	union bpf_attr attr = {};
	long ret;

	attr.map_fd = map_fd;
	ret = syscall(__NR_bpf, BPF_MAP_FREEZE, &attr, sizeof(attr));
	return (int)ret;
}

static int prog_load_signed(const struct bpf_insn *insns, size_t insn_cnt,
			    const char *prog_name,
			    const void *signature, __u32 signature_sz,
			    __s32 keyring_id, int loader_map_fd,
			    char *log_buf, size_t log_sz)
{
	union bpf_attr attr = {};
	int fd_array[1] = { loader_map_fd };
	long fd;

	attr.prog_type = BPF_PROG_TYPE_SYSCALL;
	attr.insn_cnt = (__u32)insn_cnt;
	attr.insns = ptr_to_u64(insns);
	attr.license = ptr_to_u64("Dual BSD/GPL");
	attr.prog_flags = BPF_F_SLEEPABLE;
	attr.log_level = log_buf ? 1 : 0;
	attr.log_size = log_buf ? (__u32)log_sz : 0;
	attr.log_buf = ptr_to_u64(log_buf);
	attr.signature = ptr_to_u64(signature);
	attr.signature_size = signature_sz;
	attr.keyring_id = keyring_id;
	attr.fd_array = ptr_to_u64(fd_array);
	/*
	 * fd_array_cnt makes the verifier resolve the exclusive metadata
	 * map up front and fold its frozen contents into the signed buffer
	 * (insns || metadata). A signed load without it is rejected: the
	 * kernel refuses to bind a map through the sparse fd_array path.
	 */
	attr.fd_array_cnt = 1;
	memcpy(attr.prog_name, prog_name,
	       strnlen(prog_name, sizeof(attr.prog_name)));

	fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	return (int)fd;
}

/* A NULL name attaches at the attach_btf_id the signed program carries. */
static int prog_attach_raw_tp(int prog_fd)
{
	union bpf_attr attr = {};
	long fd;

	attr.raw_tracepoint.name = 0;
	attr.raw_tracepoint.prog_fd = (__u32)prog_fd;
	fd = syscall(__NR_bpf, BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_attach_cgroup_skb(int prog_fd,
				  enum bpf_attach_type attach_type);

static int prog_attach_btf_link(int prog_fd, enum bpf_attach_type attach_type)
{
	union bpf_attr attr = {};
	long fd;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = 0;
	attr.link_create.attach_type = attach_type;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_func_name(int prog_fd, const struct bpf_prog_info *base,
			  char *out, size_t cap)
{
	struct bpf_prog_info info = {};
	struct bpf_func_info fi;
	struct btf *btf;
	const struct btf_type *t;
	const char *name;
	void *recs;
	size_t recs_sz;
	__u32 len;
	int ret = 0;

	if (!out || cap == 0)
		return -EINVAL;
	out[0] = '\0';
	if (base->nr_func_info == 0 || base->func_info_rec_size == 0 ||
	    base->btf_id == 0)
		return -ENOENT;
	if (base->func_info_rec_size < sizeof(struct bpf_func_info))
		return -EINVAL;
	recs_sz = (size_t)base->nr_func_info * base->func_info_rec_size;
	recs = xmalloc(recs_sz);
	if (!recs)
		return -ENOMEM;

	info.nr_func_info = base->nr_func_info;
	info.func_info_rec_size = base->func_info_rec_size;
	info.func_info = ptr_to_u64(recs);
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		goto out_free;
	}
	memcpy(&fi, recs, sizeof(fi));
	btf = btf__load_from_kernel_by_id(base->btf_id);
	if (!btf) {
		ret = -errno;
		goto out_free;
	}
	t = btf__type_by_id(btf, fi.type_id);
	name = t ? btf__name_by_offset(btf, t->name_off) : NULL;
	if (!name || !name[0]) {
		ret = -ENOENT;
	} else if (strscpy(out, name, cap) < 0) {
		out[0] = '\0';
		ret = -ENAMETOOLONG;
	} else {
		ret = 0;
	}
	btf__free(btf);
out_free:
	xfree(recs, recs_sz);
	return ret;
}

static int cgroup_skb_attach_type_from_name(const char *name,
					    enum bpf_attach_type *attach_type)
{
	if (!name || !name[0])
		return -EINVAL;
	if (str_contains(name, "egress") || str_contains(name, "query") ||
	    str_contains(name, "send")) {
		*attach_type = BPF_CGROUP_INET_EGRESS;
		return 0;
	}
	if (str_contains(name, "ingress") || str_contains(name, "response") ||
	    str_contains(name, "recv") || str_contains(name, "receive")) {
		*attach_type = BPF_CGROUP_INET_INGRESS;
		return 0;
	}
	return -EINVAL;
}

static int prog_attach_cgroup_skb_fallback(int prog_fd,
					   const struct bpf_prog_info *info)
{
	enum bpf_attach_type attach_type;
	char func[128];
	int ret;

	ret = prog_func_name(prog_fd, info, func, sizeof(func));
	if (ret) {
		pr_err("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb and function name is unavailable; rebuild the upatch with cgroup_skb metadata");
		return ret;
	}
	ret = cgroup_skb_attach_type_from_name(func, &attach_type);
	if (ret) {
		pr_err("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb and function '%s' does not identify ingress or egress; rebuild the upatch with cgroup_skb metadata",
		       func);
		return ret;
	}
	pr_warn("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb; inferring %s from function '%s'",
		attach_type == BPF_CGROUP_INET_EGRESS ? "egress" : "ingress",
		func);
	ret = prog_attach_cgroup_skb(prog_fd, attach_type);
	if (ret >= 0)
		pr_info("upatch: attached cgroup_skb fallback as %s",
			attach_type == BPF_CGROUP_INET_EGRESS ?
			"egress" : "ingress");
	return ret;
}

static int prog_attach_default(int prog_fd)
{
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	enum bpf_attach_type attach_type;

	if (bpf_prog_get_info_by_fd(prog_fd, &info, &info_len) != 0)
		return -errno;

	switch (info.type) {
	case BPF_PROG_TYPE_LSM:
		attach_type = BPF_LSM_MAC;
		break;
	case BPF_PROG_TYPE_CGROUP_SKB:
		return prog_attach_cgroup_skb_fallback(prog_fd, &info);
	default:
		return prog_attach_raw_tp(prog_fd);
	}

	return prog_attach_btf_link(prog_fd, attach_type);
}

static int prog_attach_cgroup_skb(int prog_fd, enum bpf_attach_type attach_type)
{
	union bpf_attr attr = {};
	int cgroup_fd, ret;
	long fd;

	cgroup_fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cgroup_fd < 0)
		return -errno;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = (__u32)cgroup_fd;
	attr.link_create.attach_type = attach_type;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	ret = fd >= 0 ? (int)fd : -errno;
	close(cgroup_fd);
	return ret;
}

static int prog_attach_netfilter_ipv6_pre_routing(int prog_fd)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts,
		    .netfilter.pf = NFPROTO_IPV6,
		    .netfilter.hooknum = NF_INET_PRE_ROUTING,
		    .netfilter.priority = NF_IP6_PRI_RAW_BEFORE_DEFRAG,
		    .netfilter.flags = 0);

	return bpf_link_create(prog_fd, 0, BPF_NETFILTER, &opts);
}

/* The number after prefix in the file at path, up to INT_MAX. */
static int read_int_file(const char *path, const char *prefix)
{
	size_t skip = strlen(prefix);
	char buf[64];
	__u64 value;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = read(fd, buf, sizeof(buf) - 1);
	if (n < 0) {
		int e = -errno;

		close(fd);
		return e;
	}
	close(fd);
	if (n == 0)
		return -EINVAL;
	buf[n] = '\0';
	if ((size_t)n < skip || memcmp(buf, prefix, skip) ||
	    parse_u64(buf + skip, digits(buf + skip, (size_t)n - skip),
		      INT_MAX, &value))
		return -EINVAL;
	return (int)value;
}

static int pmu_read_int(const char *pmu, const char *file, const char *prefix)
{
	char path[128];

	if (strsprintf(path, sizeof(path), "/sys/bus/event_source/devices/%s/%s",
		       pmu, file) < 0)
		return -E2BIG;
	return read_int_file(path, prefix);
}

/*
 * A perf event of the kprobe or uprobe PMU on every CPU at name, a kernel
 * symbol or a binary's path, and offset.
 */
static int perf_event_open_probe(const char *pmu, const char *name,
				 __u64 offset, bool retprobe)
{
	struct perf_event_attr attr = {};
	int type, bit;
	long fd;

	type = pmu_read_int(pmu, "type", "");
	if (type < 0)
		return type;
	attr.size = sizeof(attr);
	attr.type = (__u32)type;
	attr.config1 = ptr_to_u64(name);
	attr.config2 = offset;
	if (retprobe) {
		bit = pmu_read_int(pmu, "format/retprobe", "config:");
		if (bit < 0)
			return bit;
		if (bit >= 64)
			return -EINVAL;
		attr.config |= 1ULL << bit;
	}

	fd = syscall(__NR_perf_event_open, &attr,
		     -1 /* pid */, 0 /* cpu */,
		     -1 /* group_fd */, PERF_FLAG_FD_CLOEXEC);
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_attach_perf_event(int prog_fd, int perf_fd)
{
	union bpf_attr attr = {};
	long fd;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = (__u32)perf_fd;
	attr.link_create.attach_type = BPF_PERF_EVENT;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

/*
 * UPATCH_ATTACH_RAW_TRACEPOINT is the kind of an fentry, fexit, lsm or
 * tp_btf program whose metadata records no name. The link says which.
 */
static const char *link_kind_name(const struct prog_spec *spec, int link_fd)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	const char *kind = NULL;

	if (spec->kind == UPATCH_ATTACH_RAW_TRACEPOINT &&
	    !bpf_link_get_info_by_fd(link_fd, &info, &len))
		kind = upatch_tracing_link_kind(&info);
	return kind ? kind : upatch_attach_kind_name(spec->kind);
}

static int uprobe_target_unread(const char *path, int err)
{
	pr_err("upatch: uprobe target %s cannot be read: %s", path,
	       strerror(err));
	return -err;
}

static int uprobe_target_reopen(const struct prog_spec *spec, int root_fd,
				struct stat *st)
{
	const char *path = spec->uprobe_path;
	char proc_path[64];
	int path_fd, fd;

	path_fd = open_in_root(root_fd, path, O_PATH);
	if (path_fd < 0) {
		pr_err("upatch: uprobe target %s cannot be opened: %s", path,
		       strerror(-path_fd));
		return path_fd;
	}
	if (fstat(path_fd, st) != 0) {
		fd = uprobe_target_unread(path, errno);
	} else if (!S_ISREG(st->st_mode)) {
		pr_err("upatch: uprobe target %s is not a regular file", path);
		fd = -ESTALE;
	} else if (strsprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d",
			      path_fd) < 0) {
		fd = -E2BIG;
	} else {
		fd = open(proc_path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			fd = uprobe_target_unread(path, errno);
	}
	close(path_fd);
	return fd;
}

static int uprobe_target_check(const struct prog_spec *spec, int fd)
{
	char have[2 * UPATCH_BUILD_ID_MAX + 1];
	char want[2 * UPATCH_BUILD_ID_MAX + 1];
	const char *path = spec->uprobe_path;
	__u8 build_id[UPATCH_BUILD_ID_MAX];
	__u32 build_id_len = 0, i;
	struct stat st;
	int ret;

	if (fstat(fd, &st) != 0)
		return uprobe_target_unread(path, errno);
	if (st.st_dev != spec->target_stat.st_dev ||
	    st.st_ino != spec->target_stat.st_ino) {
		pr_err("upatch: uprobe target %s was replaced while it was opened",
		       path);
		return -ESTALE;
	}
	for (i = 0; i < spec->nr_uprobe_offsets; i++) {
		if (spec->uprobe_offsets[i] < (__u64)st.st_size)
			continue;
		pr_err("upatch: uprobe target %s has %lld bytes, the upatch probes offset 0x%llx",
		       path, (__s64)st.st_size, spec->uprobe_offsets[i]);
		return -ERANGE;
	}
	for (i = 0; spec->usdt_ref_ctr_offsets && i < spec->nr_uprobe_offsets; i++) {
		if (spec->usdt_ref_ctr_offsets[i] < (__u64)st.st_size)
			continue;
		pr_err("upatch: uprobe target %s has %lld bytes, the upatch has a usdt semaphore at offset 0x%llx",
		       path, (__s64)st.st_size, spec->usdt_ref_ctr_offsets[i]);
		return -ERANGE;
	}
	ret = elf_build_id_fd(fd, build_id, &build_id_len);
	if (ret) {
		pr_err("upatch: uprobe target %s has no build ID shirudo can read",
		       path);
		return ret == -EACCES || ret == -EPERM ? ret : -ESTALE;
	}
	if (build_id_len == spec->build_id_len &&
	    !memcmp(build_id, spec->build_id, build_id_len))
		return 0;
	hex_encode(build_id, build_id_len, have);
	hex_encode(spec->build_id, spec->build_id_len, want);
	pr_err("upatch: uprobe target %s has build ID %s, the upatch was built for %s",
	       path, have, want);
	return -ESTALE;
}

/* 0, or the -errno of the first target that fails, which *failed names. */
static int prepare_uprobe_targets(struct prog_spec *specs, __u32 nr_progs,
				  int root_fd, const char **failed)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		struct prog_spec *spec = &specs[i];
		int fd, ret;

		if (!kind_has_uprobe_target(spec->kind))
			continue;
		*failed = spec->uprobe_path;
		/* The specs name registers of the machine the binary was built for. */
		if (kind_is_usdt(spec->kind) &&
		    spec->usdt_machine != usdt_host_machine()) {
			pr_err("upatch: uprobe target %s was built for another machine than this host",
			       spec->uprobe_path);
			return -ESTALE;
		}
		fd = uprobe_target_reopen(spec, root_fd, &spec->target_stat);
		if (fd < 0)
			return fd;
		ret = uprobe_target_check(spec, fd);
		if (ret) {
			close(fd);
			return ret;
		}
		spec->target_fd = fd;
	}
	return 0;
}

/* The BPF cookie of each usdt site, its spec id, as usdt.bpf.h reads it. */
static __u64 *usdt_cookies(const struct prog_spec *spec)
{
	__u64 *cookies;
	__u32 i;

	cookies = xcalloc(spec->nr_uprobe_offsets, sizeof(*cookies));
	if (!cookies)
		return NULL;
	for (i = 0; i < spec->nr_uprobe_offsets; i++)
		cookies[i] = spec->usdt_spec_ids[i];
	return cookies;
}

static int prog_attach_uprobe_multi(int prog_fd,
				    const struct prog_spec *spec)
{
	union bpf_attr attr = {};
	__u64 *cookies = NULL;
	long fd;

	if (spec->target_fd < 0 || !spec->uprobe_path ||
	    !spec->uprobe_offsets || !spec->nr_uprobe_offsets)
		return -EINVAL;
	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.attach_type = BPF_TRACE_UPROBE_MULTI;
	attr.link_create.uprobe_multi.offsets =
		ptr_to_u64(spec->uprobe_offsets);
	attr.link_create.uprobe_multi.cnt = spec->nr_uprobe_offsets;
	attr.link_create.uprobe_multi.flags = BPF_F_UPROBE_MULTI_PATH_FD;
	if (spec->kind == UPATCH_ATTACH_URETPROBE_MULTI)
		attr.link_create.uprobe_multi.flags |= BPF_F_UPROBE_MULTI_RETURN;
	if (kind_is_usdt(spec->kind)) {
		cookies = usdt_cookies(spec);
		if (!cookies)
			return -ENOMEM;
		attr.link_create.uprobe_multi.cookies = ptr_to_u64(cookies);
		attr.link_create.uprobe_multi.ref_ctr_offsets =
			ptr_to_u64(spec->usdt_ref_ctr_offsets);
	}
	attr.link_create.uprobe_multi.path_fd = (__u32)spec->target_fd;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	if (fd < 0)
		fd = -errno;
	xfree(cookies, (size_t)spec->nr_uprobe_offsets * sizeof(*cookies));
	return (int)fd;
}

/*
 * The kernel resolves the binary from a path, so name the descriptor
 * prepare_uprobe_targets() checked: the probe lands in that inode, not in
 * whatever spec->uprobe_path names by now.
 */
static int perf_event_open_uprobe(const struct prog_spec *spec)
{
	char path[64];

	if (spec->target_fd < 0 || !spec->uprobe_offsets || spec->nr_uprobe_offsets != 1)
		return -EINVAL;
	if (strsprintf(path, sizeof(path), "/proc/self/fd/%d", spec->target_fd) < 0)
		return -E2BIG;
	return perf_event_open_probe("uprobe", path, spec->uprobe_offsets[0],
				     spec->kind == UPATCH_ATTACH_URETPROBE);
}

static int prog_attach_kprobe_multi(int prog_fd, const struct prog_spec *spec)
{
	union bpf_attr attr = {};
	long fd;

	if (!spec->kprobe_syms || !spec->nr_kprobe_syms)
		return -EINVAL;
	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.attach_type = BPF_TRACE_KPROBE_MULTI;
	attr.link_create.kprobe_multi.syms = ptr_to_u64(spec->kprobe_syms);
	attr.link_create.kprobe_multi.cnt = spec->nr_kprobe_syms;
	if (spec->kind == UPATCH_ATTACH_KRETPROBE_MULTI)
		attr.link_create.kprobe_multi.flags = BPF_F_KPROBE_MULTI_RETURN;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_attach_for_spec(int prog_fd,
				const struct prog_spec *spec)
{
	int perf_fd, link_fd;

	switch (spec->kind) {
	case UPATCH_ATTACH_RAW_TRACEPOINT:
		return prog_attach_default(prog_fd);
	case UPATCH_ATTACH_CGROUP_SKB_INGRESS:
		return prog_attach_cgroup_skb(prog_fd,
					      BPF_CGROUP_INET_INGRESS);
	case UPATCH_ATTACH_CGROUP_SKB_EGRESS:
		return prog_attach_cgroup_skb(prog_fd,
					      BPF_CGROUP_INET_EGRESS);
	case UPATCH_ATTACH_FENTRY:
	case UPATCH_ATTACH_FEXIT:
	case UPATCH_ATTACH_TP_BTF:
		return prog_attach_raw_tp(prog_fd);
	case UPATCH_ATTACH_FMOD_RET:
		return prog_attach_btf_link(prog_fd, BPF_MODIFY_RETURN);
	case UPATCH_ATTACH_LSM:
		return prog_attach_btf_link(prog_fd, BPF_LSM_MAC);
	case UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING:
		return prog_attach_netfilter_ipv6_pre_routing(prog_fd);
	case UPATCH_ATTACH_UPROBE_MULTI:
	case UPATCH_ATTACH_URETPROBE_MULTI:
	case UPATCH_ATTACH_USDT:
		return prog_attach_uprobe_multi(prog_fd, spec);
	case UPATCH_ATTACH_KPROBE_MULTI:
	case UPATCH_ATTACH_KRETPROBE_MULTI:
		return prog_attach_kprobe_multi(prog_fd, spec);
	case UPATCH_ATTACH_KPROBE:
	case UPATCH_ATTACH_KRETPROBE:
		perf_fd = perf_event_open_probe("kprobe", spec->target, spec->offset,
						spec->kind == UPATCH_ATTACH_KRETPROBE);
		break;
	case UPATCH_ATTACH_UPROBE:
	case UPATCH_ATTACH_URETPROBE:
		perf_fd = perf_event_open_uprobe(spec);
		break;
	default:
		return -EINVAL;
	}
	if (perf_fd < 0)
		return perf_fd;
	link_fd = prog_attach_perf_event(prog_fd, perf_fd);
	close(perf_fd);
	return link_fd;
}

/* The root of the unified cgroup hierarchy. */
#define ROOT_CGROUP_ID		1ULL

/* The attach type of a tracing link of an fentry, fexit, fmod_ret or lsm spec. */
static __u32 tracing_attach_type(__u32 kind)
{
	switch (kind) {
	case UPATCH_ATTACH_FENTRY:
		return BPF_TRACE_FENTRY;
	case UPATCH_ATTACH_FEXIT:
		return BPF_TRACE_FEXIT;
	case UPATCH_ATTACH_LSM:
		return BPF_LSM_MAC;
	default:
		return BPF_MODIFY_RETURN;
	}
}

static int tracing_link_matches(const struct bpf_link_info *info,
				const struct prog_spec *spec)
{
	char hook[MODULE_BTF_NAME_MAX + UPATCH_ATTACH_TARGET_MAX];
	int ret;

	if (info->type != BPF_LINK_TYPE_TRACING ||
	    info->tracing.attach_type != tracing_attach_type(spec->kind))
		return -EXDEV;
	ret = upatch_tracing_link_hook(info, hook, sizeof(hook));
	if (ret && ret != -E2BIG && ret != -EXDEV)
		return ret;
	if (!ret && !strcmp(hook, spec->target))
		return 0;
	pr_err("upatch: %s %s is linked at %s",
	       upatch_attach_kind_name(spec->kind), spec->target,
	       ret ? "a function that shirudo cannot name" : hook);
	return -EXDEV;
}

/*
 * The site a kprobe, uprobe, cgroup or netfilter program attaches at is
 * named by the caller, and the caller's cgroup namespace and mount of
 * the cgroup tree, network namespace and sysfs are root's to arrange:
 * a cgroup_skb program attached under a namespace root or a bind mount
 * of a subtree guards a corner, a netfilter program in a namespace of
 * its own guards nothing, a kprobe opened through a sysfs that names
 * another PMU lands elsewhere, and each is measured as loaded. What the
 * kernel reports about the link is compared with the spec before the
 * link is pinned; -EXDEV when they differ. A uprobe's file name is not:
 * the descriptor it was opened through fixes the inode, and the name the
 * kernel reports can differ from the signed path by a symlink.
 */
struct usdt_link_sites {
	__u64	*offsets;
	__u64	*ref_ctr_offsets;
	__u64	*cookies;
};

static int usdt_link_read(int link_fd, __u32 count, struct usdt_link_sites *sites)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);

	sites->offsets = xcalloc(count, sizeof(__u64));
	sites->ref_ctr_offsets = xcalloc(count, sizeof(__u64));
	sites->cookies = xcalloc(count, sizeof(__u64));
	if (!sites->offsets || !sites->ref_ctr_offsets || !sites->cookies)
		return -ENOMEM;
	info.uprobe_multi.offsets = ptr_to_u64(sites->offsets);
	info.uprobe_multi.ref_ctr_offsets = ptr_to_u64(sites->ref_ctr_offsets);
	info.uprobe_multi.cookies = ptr_to_u64(sites->cookies);
	info.uprobe_multi.count = count;
	if (bpf_link_get_info_by_fd(link_fd, &info, &len))
		return -errno;
	return info.uprobe_multi.count == count ? 0 : -EXDEV;
}

/*
 * The sites, semaphores and cookies of a usdt link, which the kernel
 * reports in the order they were given, against the signed ones.
 */
static int usdt_link_matches(int link_fd, const struct prog_spec *spec)
{
	struct usdt_link_sites sites = {};
	__u32 i, count = spec->nr_uprobe_offsets;
	size_t size = (size_t)count * sizeof(__u64);
	int ret;

	ret = usdt_link_read(link_fd, count, &sites);
	for (i = 0; !ret && i < count; i++) {
		if (sites.offsets[i] != spec->uprobe_offsets[i] ||
		    sites.ref_ctr_offsets[i] != spec->usdt_ref_ctr_offsets[i] ||
		    sites.cookies[i] != spec->usdt_spec_ids[i])
			ret = -EXDEV;
	}
	xfree(sites.offsets, size);
	xfree(sites.ref_ctr_offsets, size);
	xfree(sites.cookies, size);
	return ret;
}

/*
 * The link of an entry that records no name, which a tp_btf, fentry, fexit
 * or lsm program signed by an earlier shirudo has. The entry of every other
 * program names its site.
 */
static int unnamed_link_matches(const struct bpf_link_info *info)
{
	if (info->type == BPF_LINK_TYPE_RAW_TRACEPOINT)
		return 0;
	if (info->type != BPF_LINK_TYPE_TRACING)
		return -EXDEV;
	switch (info->tracing.attach_type) {
	case BPF_TRACE_FENTRY:
	case BPF_TRACE_FEXIT:
	case BPF_LSM_MAC:
		return 0;
	default:
		return -EXDEV;
	}
}

static int link_matches_spec(int link_fd, const struct prog_spec *spec,
			     __u32 ifindex)
{
	char func[UPATCH_ATTACH_TARGET_MAX] = {};
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	bool ret;

	if (spec->kind == UPATCH_ATTACH_KPROBE ||
	    spec->kind == UPATCH_ATTACH_KRETPROBE) {
		info.perf_event.kprobe.func_name = ptr_to_u64(func);
		info.perf_event.kprobe.name_len = sizeof(func);
	} else if (spec->kind == UPATCH_ATTACH_TP_BTF) {
		info.raw_tracepoint.tp_name = ptr_to_u64(func);
		info.raw_tracepoint.tp_name_len = sizeof(func);
	}
	if (bpf_link_get_info_by_fd(link_fd, &info, &len))
		return -errno;
	if (info.type == BPF_LINK_TYPE_CGROUP)
		return info.cgroup.cgroup_id == ROOT_CGROUP_ID ?
		       0 : -EXDEV;
	switch (spec->kind) {
	case UPATCH_ATTACH_XDP:
		if (info.type != BPF_LINK_TYPE_XDP || !ifindex ||
		    info.xdp.ifindex != ifindex)
			return -EXDEV;
		/* The caller's namespace was checked before the devices were read. */
		return 0;
	case UPATCH_ATTACH_TCX_INGRESS:
	case UPATCH_ATTACH_TCX_EGRESS:
		return tcx_link_matches(&info, ifindex,
					tcx_attach_type(spec->kind)) ? 0 : -EXDEV;
	case UPATCH_ATTACH_CGROUP_SKB_INGRESS:
	case UPATCH_ATTACH_CGROUP_SKB_EGRESS:
		return -EXDEV;
	case UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING:
		if (info.type != BPF_LINK_TYPE_NETFILTER ||
		    info.netfilter.pf != NFPROTO_IPV6 ||
		    info.netfilter.hooknum != NF_INET_PRE_ROUTING ||
		    info.netfilter.priority != NF_IP6_PRI_RAW_BEFORE_DEFRAG)
			return -EXDEV;
		return netns_initial();
	case UPATCH_ATTACH_KPROBE:
	case UPATCH_ATTACH_KRETPROBE:
		ret = spec->kind == UPATCH_ATTACH_KRETPROBE;
		if (info.type != BPF_LINK_TYPE_PERF_EVENT ||
		    info.perf_event.type != (ret ? BPF_PERF_EVENT_KRETPROBE :
						   BPF_PERF_EVENT_KPROBE) ||
		    info.perf_event.kprobe.name_len > sizeof(func) ||
		    info.perf_event.kprobe.offset != spec->offset ||
		    strcmp(func, spec->target))
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_UPROBE:
	case UPATCH_ATTACH_URETPROBE:
		ret = spec->kind == UPATCH_ATTACH_URETPROBE;
		if (info.type != BPF_LINK_TYPE_PERF_EVENT ||
		    info.perf_event.type != (ret ? BPF_PERF_EVENT_URETPROBE :
						   BPF_PERF_EVENT_UPROBE) ||
		    spec->nr_uprobe_offsets != 1 ||
		    info.perf_event.uprobe.offset != spec->uprobe_offsets[0] ||
		    info.perf_event.uprobe.ref_ctr_offset)
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_UPROBE_MULTI:
	case UPATCH_ATTACH_URETPROBE_MULTI:
		ret = spec->kind == UPATCH_ATTACH_URETPROBE_MULTI;
		if (info.type != BPF_LINK_TYPE_UPROBE_MULTI ||
		    info.uprobe_multi.count != spec->nr_uprobe_offsets ||
		    !!(info.uprobe_multi.flags & BPF_F_UPROBE_MULTI_RETURN) != ret)
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_USDT:
		if (info.type != BPF_LINK_TYPE_UPROBE_MULTI ||
		    info.uprobe_multi.count != spec->nr_uprobe_offsets ||
		    (info.uprobe_multi.flags & BPF_F_UPROBE_MULTI_RETURN))
			return -EXDEV;
		return usdt_link_matches(link_fd, spec);
	case UPATCH_ATTACH_KPROBE_MULTI:
	case UPATCH_ATTACH_KRETPROBE_MULTI:
		ret = spec->kind == UPATCH_ATTACH_KRETPROBE_MULTI;
		if (info.type != BPF_LINK_TYPE_KPROBE_MULTI ||
		    info.kprobe_multi.count != spec->nr_kprobe_syms ||
		    !!(info.kprobe_multi.flags & BPF_F_KPROBE_MULTI_RETURN) != ret)
			return -EXDEV;
		return upatch_kprobe_multi_check(link_fd, spec->kprobe_syms,
						 spec->nr_kprobe_syms);
	case UPATCH_ATTACH_FENTRY:
	case UPATCH_ATTACH_FEXIT:
	case UPATCH_ATTACH_FMOD_RET:
	case UPATCH_ATTACH_LSM:
		return tracing_link_matches(&info, spec);
	case UPATCH_ATTACH_TP_BTF:
		if (info.type != BPF_LINK_TYPE_RAW_TRACEPOINT ||
		    strcmp(func, spec->target))
			return -EXDEV;
		return 0;
	default:
		return unnamed_link_matches(&info);
	}
}

static int obj_pin(int fd, const char *path)
{
	union bpf_attr attr = {};
	long ret;

	attr.pathname = ptr_to_u64(path);
	attr.bpf_fd = (__u32)fd;
	ret = syscall(__NR_bpf, BPF_OBJ_PIN, &attr, sizeof(attr));
	return ret >= 0 ? 0 : -errno;
}

static int open_upatch_pin_dir(const char *name)
{
	char path[PATH_MAX];
	int root, fd;

	if (upatch_pin_path(path, sizeof(path), name, NULL))
		return -ENAMETOOLONG;
	root = bpffs_root_open();
	if (root < 0)
		return root == -ENOENT ? -ENODEV : root;
	fd = open_beneath_same_mount(root, path + sizeof(BPFFS_DIR), O_RDONLY | O_DIRECTORY);
	close(root);
	return fd;
}

static int pin_grant_request(int fd, __u32 command)
{
	int ret = ioctl(fd, command, 0);

	if (ret < 0 && errno == SHIRUDO_PIN_GRANT_ACK)
		return 0;
	return ret < 0 ? -errno : -EPROTO;
}

/* Holding fd prevents inode reuse until the task no longer has authority. */
static int pin_grant_open(const char *name)
{
	int fd, ret;

	fd = open_upatch_pin_dir(name);
	if (fd < 0)
		return fd;
	ret = pin_grant_request(fd, SHIRUDO_PIN_GRANT_BEGIN);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static void pin_grant_close(int *fd)
{
	if (*fd < 0)
		return;
	if (pin_grant_request(*fd, SHIRUDO_PIN_GRANT_END)) {
		pr_err("upatch: cannot release pin deletion authority; terminating");
		_exit(EXIT_FAILURE);
	}
	close(*fd);
}

/*
 * A pin a load left when it died before its link is bound to maps nothing
 * reaches any more: replace it.
 */
static int obj_repin(int fd, const char *path)
{
	if (unlink(path) && errno != ENOENT)
		return -errno;
	return obj_pin(fd, path);
}

static int mkdir_if_absent(const char *path, mode_t mode, bool *made)
{
	if (mkdir(path, mode) == 0) {
		if (made)
			*made = true;
		return 0;
	}
	return errno == EEXIST ? 0 : -errno;
}

static void count_attach_progs(const struct prog_spec *specs,
			       __u32 nr_progs, __u32 *out)
{
	__u32 i, n = 0;

	for (i = 0; i < nr_progs; i++) {
		if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
			n++;
	}
	*out = n;
}

static int prog_pin_path(char *pin, size_t sz, const char *dir,
			 const char *serializers_dir,
			 const struct prog_spec *spec,
			 __u32 attach_count, __u32 attach_idx)
{
	if (spec->role == UPATCH_PROG_ROLE_SERIALIZER)
		return path_join(pin, sz, serializers_dir, spec->map);
	if (spec->role == UPATCH_PROG_ROLE_TEST_RUN)
		return path_join(pin, sz, dir, "test");
	if (attach_count == 1)
		return path_join(pin, sz, dir, "link");
	return upatch_link_pin(pin, sz, dir, attach_idx);
}

/* What the journal calls a per-device kind. */
static const char *device_kind_label(__u32 kind)
{
	return kind_is_tcx(kind) ? upatch_attach_kind_name(kind) : "XDP";
}

/*
 * Links exist only per device, so with none attached the pin is what keeps
 * the program loaded, and its index is what ties it to its signed classes.
 */
static int pin_device_prog(int prog_fd, const char *name,
			   const struct prog_spec *spec, __u32 index)
{
	char pin[PATH_MAX];
	int ret;

	if (upatch_device_prog_pin(pin, sizeof(pin), name,
				   upatch_device_prog_prefix(spec->kind), index))
		return -ENAMETOOLONG;
	ret = obj_repin(prog_fd, pin);
	if (ret)
		pr_err("upatch: cannot pin %s program %s: %s",
		       device_kind_label(spec->kind),
		       pin, strerror(-ret));
	return ret;
}

/*
 * 0 with the link pinned at pin, an enum xdp_attach_err or a negative errno.
 * Unpinned, a closed link detaches, so a failure here leaves the device as
 * it was.
 */
static int xdp_attach_one(int prog_fd, const struct prog_spec *spec,
			  const struct xdp_device *dev, const char *pin)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = XDP_FLAGS_DRV_MODE);
	__u64 features = 0;
	int fd, ret;

	ret = xdp_device_verify(dev);
	if (ret)
		return ret;
	/* Before the attach: it can reconfigure a NIC, and reconcile retries. */
	ret = xdp_device_features(dev->ifindex, &features);
	if (ret)
		return ret;
	if (xdp_multibuf_refused(features))
		return XDP_ERR_NO_MULTIBUF;
	fd = bpf_link_create(prog_fd, (int)dev->ifindex, BPF_XDP, &opts);
	if (xdp_attach_unsupported(fd, features))
		return XDP_ERR_NO_NATIVE;
	if (fd == -EBUSY || fd == -EEXIST)
		return XDP_ERR_OCCUPIED;
	/* Not a kernel without the link type: EOPNOTSUPP would read as one. */
	if (xdp_driver_refused(fd)) {
		pr_info("xdp: the driver of %s refused the program: %s",
			dev->name, strerror(-fd));
		return XDP_ERR_DRIVER_SETTINGS;
	}
	if (fd < 0)
		return fd;
	ret = link_matches_spec(fd, spec, dev->ifindex);
	/* Not to be read as xdp_device_verify()'s "the device changed". */
	if (ret == -EXDEV)
		ret = XDP_ERR_LINK_SCOPE;
	if (!ret)
		ret = xdp_device_verify(dev);
	if (!ret)
		ret = obj_pin(fd, pin);
	close(fd);
	return ret;
}

/*
 * 0 with the link pinned at pin, XDP_ERR_LINK_SCOPE or a negative errno.
 * BPF_F_BEFORE with no relative program puts it at the head of the chain,
 * before anything attached there already or later without that flag.
 */
static int tcx_attach_one(int prog_fd, const struct prog_spec *spec,
			  const struct xdp_device *dev, const char *pin)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = BPF_F_BEFORE);
	int fd, ret;

	ret = xdp_device_verify(dev);
	if (ret)
		return ret;
	fd = bpf_link_create(prog_fd, (int)dev->ifindex,
			     tcx_attach_type(spec->kind), &opts);
	if (fd < 0)
		return fd;
	ret = link_matches_spec(fd, spec, dev->ifindex);
	if (ret == -EXDEV)
		ret = XDP_ERR_LINK_SCOPE;
	if (!ret)
		ret = xdp_device_verify(dev);
	if (!ret)
		ret = obj_pin(fd, pin);
	close(fd);
	return ret;
}

static int device_attach_one(int prog_fd, const struct prog_spec *spec,
			     const struct xdp_device *dev, const char *pin)
{
	if (kind_is_tcx(spec->kind))
		return tcx_attach_one(prog_fd, spec, dev, pin);
	return xdp_attach_one(prog_fd, spec, dev, pin);
}

static int attach_devices(int prog_fd, const struct prog_spec *spec,
			  const struct xdp_device *devices, size_t count,
			  const char *dir, __u32 *pinned)
{
	const char *label = kind_is_tcx(spec->kind) ? "tcx" : "xdp";
	__u32 attached = 0;
	size_t i;

	for (i = 0; i < count; i++) {
		const struct xdp_device *dev = &devices[i];
		char pin[PATH_MAX + 32];
		int ret;

		if (!xdp_device_selected(devices, count, i, spec->device_classes))
			continue;
		if (*pinned == UINT32_MAX)
			return -EOVERFLOW;
		if (upatch_link_pin(pin, sizeof(pin), dir, *pinned))
			return -ENAMETOOLONG;
		ret = device_attach_one(prog_fd, spec, dev, pin);
		if (ret == XDP_ERR_NO_NATIVE) {
			pr_warn("xdp: skipping %s (ifindex %u, class %u): native XDP unsupported",
				dev->name, dev->ifindex, xdp_device_class(dev));
			continue;
		}
		if (xdp_attach_skippable(ret, dev)) {
			pr_warn("%s: skipping %s (ifindex %u): %s", label,
				dev->name, dev->ifindex,
				xdp_attach_strerror(ret));
			continue;
		}
		if (ret) {
			pr_err("%s: cannot attach to %s (ifindex %u): %s", label,
			       dev->name, dev->ifindex, xdp_attach_strerror(ret));
			return ret;
		}
		(*pinned)++;
		attached++;
		pr_info("%s: attached %s (ifindex %u, class %u) at %s", label,
			dev->name, dev->ifindex, xdp_device_class(dev), pin);
	}
	if (!attached)
		pr_info("%s: no attachable interface matches signed class mask %u yet",
			label, spec->device_classes);
	return 0;
}

/*
 * Serializers are pinned as programs for `upatch map`; the rest as links.
 * A failure unpins what this call pinned: the upatch is then neither
 * archived nor measured, so none of its programs may stay attached.
 */
static int attach_and_pin_progs(const struct prog_desc *progs,
				__u32 nr_progs, const char *name,
				const struct prog_spec *specs)
{
	char dir[PATH_MAX], serializers_dir[PATH_MAX + 16];
	int grant __cleanup(pin_grant_close) = -1;
	bool made_dir = false, made_serializers = false;
	__u32 i, attach_count = 0, attach_seen = 0;
	struct xdp_device *devices = NULL;
	char pin[PATH_MAX + 32];
	__u32 pinned_links = 0;
	size_t nr_devices = 0;
	bool has_device = false;
	bool *made = NULL;
	int test_fd = -1;
	int ret;

	if (nr_progs == 0) {
		pr_warn("upatch carries no programs to attach");
		return 0;
	}
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	for (i = 0; i < nr_progs; i++)
		if (kind_on_device(specs[i].kind))
			has_device = true;

	ret = mkdir_if_absent(BPFFS_UPATCHES_DIR, 0700, NULL);
	if (ret) {
		pr_err("upatch: cannot create %s: %s",
		       BPFFS_UPATCHES_DIR, strerror(-ret));
		return ret;
	}
	if (strsprintf(serializers_dir, sizeof(serializers_dir),
		       "%s/serializers", dir) < 0)
		return -ENAMETOOLONG;
	made = xcalloc(nr_progs, sizeof(*made));
	if (!made)
		return -ENOMEM;
	if (has_device) {
		ret = netns_initial();
		if (!ret)
			ret = xdp_devices_read(&devices, &nr_devices);
		if (ret)
			goto out;
		xdp_devices_warn_unclassified(devices, nr_devices);
	}
	ret = mkdir_if_absent(dir, 0700, &made_dir);
	if (ret) {
		pr_err("upatch: cannot create %s: %s",
		       dir, strerror(-ret));
		goto out;
	}
	grant = pin_grant_open(name);
	if (grant < 0) {
		ret = grant;
		goto out;
	}
	count_attach_progs(specs, nr_progs, &attach_count);

	for (i = 0; i < nr_progs; i++) {
		int inner_fd = progs[i].prog_fd;
		const struct prog_spec *spec = &specs[i];
		const char *kind;
		int link_fd;

		if (inner_fd <= 0) {
			pr_err("upatch: loader produced no fd for prog %u",
			       i);
			ret = -EINVAL;
			goto out;
		}
		ret = prog_pin_path(pin, sizeof(pin), dir, serializers_dir,
				    spec, attach_count, attach_seen);
		if (ret)
			goto out;
		if (spec->role == UPATCH_PROG_ROLE_SERIALIZER) {
			ret = mkdir_if_absent(serializers_dir, 0700,
					      &made_serializers);
			if (ret) {
				pr_err("upatch: cannot create %s: %s",
				       serializers_dir, strerror(-ret));
				goto out;
			}
			ret = obj_repin(inner_fd, pin);
			if (ret) {
				pr_err("upatch: cannot pin serializer %s: %s",
				       pin, strerror(-ret));
				goto out;
			}
			made[i] = true;
			pr_info("upatch load: serializer program %u pinned at %s",
				i, pin);
			continue;
		}
		if (spec->role == UPATCH_PROG_ROLE_TEST_RUN) {
			test_fd = inner_fd;
			ret = obj_repin(inner_fd, pin);
			if (ret) {
				pr_err("upatch: cannot pin test-run program %s: %s",
				       pin, strerror(-ret));
				goto out;
			}
			made[i] = true;
			pr_info("upatch load: test-run program %u pinned at %s",
				i, pin);
			continue;
		}
		attach_seen++;
		if (kind_on_device(spec->kind)) {
			ret = pin_device_prog(inner_fd, name, spec, i);
			if (ret)
				goto out;
			made[i] = true;
			ret = attach_devices(inner_fd, spec, devices, nr_devices,
					     dir, &pinned_links);
			if (ret)
				goto out;
			continue;
		}
		if (has_device) {
			if (pinned_links == UINT32_MAX) {
				ret = -EOVERFLOW;
				goto out;
			}
			ret = upatch_link_pin(pin, sizeof(pin), dir,
					      pinned_links);
			if (ret)
				goto out;
		}

		link_fd = prog_attach_for_spec(inner_fd, spec);
		if (link_fd < 0) {
			if (kind_has_uprobe_target(spec->kind))
				pr_err("upatch: cannot attach program %u (%s %s:%s): %s",
				       i, upatch_attach_kind_name(spec->kind),
				       spec->uprobe_path, spec->target,
				       strerror(-link_fd));
			else if (kind_is_kprobe_multi(spec->kind))
				pr_err("upatch: cannot attach program %u (%s, %u symbols): %s",
				       i, upatch_attach_kind_name(spec->kind),
				       spec->nr_kprobe_syms, strerror(-link_fd));
			else if (spec->target[0])
				pr_err("upatch: cannot attach program %u (%s %s): %s",
				       i, upatch_attach_kind_name(spec->kind),
				       spec->target, strerror(-link_fd));
			else
				pr_err("upatch: cannot attach program %u (%s): %s",
				       i, upatch_attach_kind_name(spec->kind),
				       strerror(-link_fd));
			ret = link_fd;
			goto out;
		}
		/* Unpinned, a closed link detaches. */
		ret = link_matches_spec(link_fd, spec, 0);
		if (ret) {
			if (ret != -EXDEV)
				pr_err("upatch: cannot read where program %u (%s) is linked: %s",
				       i, upatch_attach_kind_name(spec->kind),
				       strerror(-ret));
			else if (kind_is_kprobe_multi(spec->kind))
				pr_err("upatch: program %u (%s, %u symbols) is not linked at the site the metadata names: %s",
				       i, upatch_attach_kind_name(spec->kind),
				       spec->nr_kprobe_syms, strerror(-ret));
			else
				pr_err("upatch: program %u (%s %s) is not linked at the site the metadata names: %s",
				       i, upatch_attach_kind_name(spec->kind),
				       spec->target, strerror(-ret));
			close(link_fd);
			goto out;
		}
		kind = link_kind_name(spec, link_fd);
		ret = obj_pin(link_fd, pin);
		close(link_fd);
		if (ret) {
			pr_err("upatch: cannot pin %s: %s",
			       pin, strerror(-ret));
			goto out;
		}
		made[i] = true;
		if (has_device)
			pinned_links++;
		pr_info("upatch load: program %u (%s) pinned at %s",
			i, kind, pin);
	}
	if (test_fd >= 0) {
		__u64 init_ctx[2] = {};
		__u32 retval = 0;

		/* A zero context is the load-time arena initialization call. */
		ret = prog_test_run(test_fd, init_ctx, sizeof(init_ctx),
				    &retval);
		if (ret || (__s32)retval < 0) {
			pr_err("initialize test-run arena: %s",
			       ret ? strerror(-ret) : strerror(-(__s32)retval));
			if (!ret)
				ret = (__s32)retval;
			goto out;
		}
	}
out:
	if (ret) {
		while (pinned_links) {
			pinned_links--;
			if (!upatch_link_pin(pin, sizeof(pin), dir,
					     pinned_links))
				unlink(pin);
		}
		attach_seen = 0;
		for (i = 0; i < nr_progs; i++) {
			if (made[i] && kind_on_device(specs[i].kind) &&
			    !upatch_device_prog_pin(pin, sizeof(pin), name,
						    upatch_device_prog_prefix(specs[i].kind),
						    i))
				unlink(pin);
			if (made[i] &&
			    !(has_device && specs[i].role == UPATCH_PROG_ROLE_ATTACH) &&
			    !prog_pin_path(pin, sizeof(pin), dir,
					   serializers_dir, &specs[i],
					   attach_count, attach_seen))
				unlink(pin);
			if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
				attach_seen++;
		}
		if (made_serializers)
			rmdir(serializers_dir);
		if (made_dir)
			rmdir(dir);
	}
	xfree(devices, size_mul(nr_devices, sizeof(*devices)));
	xfree(made, nr_progs * sizeof(*made));
	return ret;
}

/* Whether map i of the loader is one of its signer slot's, never its own. */
static bool is_slot_map(const __u32 *slot_map_idx, __u32 i)
{
	for (enum policy_slot_map m = 0; m < POLICY_SLOT_MAPS; m++)
		if (slot_map_idx[m] == i)
			return true;
	return false;
}

/*
 * Best effort: the upatch is loaded, so a map that cannot be pinned is
 * logged and left unobservable until the next load. bpffs reserves dots
 * in path components, so libbpf's .bss, .data and .rodata are skipped.
 */
static int pin_upatch_maps(const struct map_desc *maps,
			   __u32 nr_maps, const __u32 *slot_map_idx,
			   const char *name)
{
	char dir[PATH_MAX], maps_dir[PATH_MAX + 8];
	char pin[PATH_MAX + 32];
	__u32 i;
	int ret;

	if (nr_maps == 0)
		return 0;
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (strsprintf(maps_dir, sizeof(maps_dir), "%s/maps", dir) < 0)
		return -ENAMETOOLONG;
	ret = mkdir_if_absent(maps_dir, 0700, NULL);
	if (ret) {
		pr_warn("upatch maps: mkdir %s: %s (continuing without map pins)",
			maps_dir, strerror(-ret));
		return 0;
	}
	for (i = 0; i < nr_maps; i++) {
		const struct map_desc *md = &maps[i];
		struct bpf_map_info info = {};
		__u32 info_len = sizeof(info);
		struct stat st;
		int err;

		if (is_slot_map(slot_map_idx, i) || md->map_fd <= 0)
			continue;
		err = bpf_map_get_info_by_fd(md->map_fd, &info, &info_len);
		if (err) {
			pr_warn("upatch load: map %u info: %s",
				i, strerror(errno));
			continue;
		}
		if (info.name[0] == '\0')
			continue;
		if (strchr(info.name, '.'))
			continue;
		/* upatch-private maps are intentionally not operator-visible. */
		if (str_has_prefix(info.name, "obs_i_"))
			continue;
		if (strsprintf(pin, sizeof(pin), "%s/%s", maps_dir,
			       info.name) < 0)
			continue;
		if (stat(pin, &st) == 0)
			continue;	/* already pinned (idempotent) */
		if (obj_pin(md->map_fd, pin) != 0) {
			pr_warn("upatch load: pin %s: %s", pin,
				strerror(errno));
			continue;
		}
		pr_info("upatch load: map %u (%s) pinned at %s",
			i, info.name, pin);
	}
	return 0;
}

/*
 * The outer map of the base a config names, writable: -ENOENT when the
 * base pins no such map, -EMEDIUMTYPE when it is no array of maps by a
 * u32 key, -E2BIG when the array has no such key.
 */
static int config_base_map_open(const struct upatch_config *c)
{
	struct bpf_map_info info = {};
	__u32 info_len = sizeof(info);
	char pin[PATH_MAX];
	int fd, ret = 0;

	if (upatch_pin_path(pin, sizeof(pin), c->base, "maps", c->map, NULL))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	if (bpf_map_get_info_by_fd(fd, &info, &info_len))
		ret = -errno;
	else if (info.type != BPF_MAP_TYPE_ARRAY_OF_MAPS ||
		 info.key_size != sizeof(__u32))
		ret = -EMEDIUMTYPE;
	else if (c->key >= info.max_entries)
		ret = -E2BIG;
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

/*
 * lsm/bpf refuses BPF_MAP_DELETE_ELEM to every userspace caller, so an
 * unload fills the slot with an empty map instead: one of the config's
 * shape, all zeros and frozen, with this name and no BTF.
 */
#define CONFIG_EMPTY_MAP	"shirudo_empty"

static int config_map_is_empty(__u32 id)
{
	static const struct bpf_get_fd_by_id_opts ro = {
		.sz = sizeof(ro),
		.open_flags = BPF_F_RDONLY,
	};
	struct bpf_map_info info = {};
	__u32 info_len = sizeof(info);
	int fd, ret;

	fd = bpf_map_get_fd_by_id_opts(id, &ro);
	if (fd < 0)
		return -errno;
	ret = bpf_map_get_info_by_fd(fd, &info, &info_len) ? -errno : 0;
	close(fd);
	if (ret)
		return ret;
	return !info.btf_id && !strcmp(info.name, CONFIG_EMPTY_MAP);
}

/* The id of the config's map in slot key of map_fd, 0 when it is empty. */
static int config_slot_id(int map_fd, __u32 key, __u32 *id)
{
	int ret;

	*id = 0;
	if (bpf_map_lookup_elem(map_fd, &key, id))
		return errno == ENOENT ? 0 : -errno;
	ret = config_map_is_empty(*id);
	if (ret < 0)
		return ret;
	if (ret)
		*id = 0;
	return 0;
}

/*
 * Not bpf_map_create(): libbpf passes the name only once a probe has
 * loaded a program, which lsm/bpf refuses, and the name is the mark.
 */
static int config_empty_map_create(const struct bpf_map_info *like)
{
	union bpf_attr attr = {};
	int fd, ret;

	attr.map_type = like->type;
	attr.key_size = like->key_size;
	attr.value_size = like->value_size;
	attr.max_entries = like->max_entries;
	attr.map_flags = like->map_flags;
	attr.map_extra = like->map_extra;
	strscpy_literal(attr.map_name, CONFIG_EMPTY_MAP);

	fd = (int)syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
	if (fd < 0)
		return -errno;
	if (bpf_map_freeze(fd)) {
		ret = -errno;
		close(fd);
		return ret;
	}
	return fd;
}

/* Put an empty map of the config's shape in place of the config's. */
static int config_slot_empty(int map_fd, __u32 key,
			     const struct bpf_map_info *config_map)
{
	int empty, ret = 0;

	empty = config_empty_map_create(config_map);
	if (empty < 0)
		return empty;
	if (bpf_map_update_elem(map_fd, &key, &empty, BPF_ANY))
		ret = -errno;
	close(empty);
	return ret;
}

/*
 * Empty the slot a config upatch filled, when it still holds the
 * config's map: a load cut short before the fill leaves the slot to
 * whatever another config put there. A base whose map is gone took its
 * slots with it.
 */
static int config_slot_clear(const char *name)
{
	struct bpf_map_info info = {};
	__u32 info_len = sizeof(info);
	struct upatch_config c;
	char pin[PATH_MAX];
	int fd, ret;
	__u32 id;

	ret = upatch_pin_config(name, &c);
	if (ret == -ENODATA || ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	if (upatch_pin_path(pin, sizeof(pin), name, CONFIG_PIN, NULL))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(pin);
	if (fd < 0)
		return errno == ENOENT ? 0 : -errno;
	ret = bpf_map_get_info_by_fd(fd, &info, &info_len) ? -errno : 0;
	close(fd);
	if (ret)
		return ret;
	fd = config_base_map_open(&c);
	if (fd == -ENOENT || fd == -E2BIG)
		return 0;
	if (fd < 0)
		return fd;
	ret = config_slot_id(fd, c.key, &id);
	if (!ret && id == info.id)
		ret = config_slot_empty(fd, c.key, &info);
	close(fd);
	if (!ret && id == info.id)
		pr_info("upatch: %s left slot %u of %s in %s", name, c.key,
			c.map, c.base);
	return ret;
}

static int remove_pin_dir(const char *name);

/*
 * A load that cannot write a record on its pin directory is taken out
 * here: pins without their payload are ones no record covers, which the
 * next upatch command would take out after this load's own record.
 */
static int pin_record_failed(const char *name, const char *what, int err)
{
	pr_err("upatch: cannot record the %s of %s: %s; undoing the load",
	       what, name, strerror(-err));
	if (remove_pin_dir(name))
		pr_err("upatch: %s could not be undone; the next upatch command takes it out",
		       name);
	return err;
}

/* On the pin directory, unforgeable behind bpf2's xattr guard. */
static int set_pin_record(const char *name, const char *xattr,
			  const void *value, size_t len, const char *what)
{
	char dir[PATH_MAX];

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return pin_record_failed(name, what, -ENAMETOOLONG);
	if (setxattr(dir, xattr, value, len, 0))
		return pin_record_failed(name, what, -errno);
	return 0;
}

/*
 * The file each uprobe program probes, in program order: the inode
 * prepare_uprobe_targets() checked, which the links keep, so that status
 * can tell when the path names another.
 */
static int set_pin_probed(const char *name, const struct prog_spec *specs,
			  __u32 nr_progs)
{
	struct upatch_probed *probed;
	size_t nr_probed = 0;
	int ret = 0;
	__u32 i;

	probed = xcalloc(nr_progs, sizeof(*probed));
	if (!probed)
		return pin_record_failed(name, "probed files", -ENOMEM);
	for (i = 0; i < nr_progs; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		probed[nr_probed].dev = specs[i].target_stat.st_dev;
		probed[nr_probed].ino = specs[i].target_stat.st_ino;
		nr_probed++;
	}
	if (nr_probed)
		ret = set_pin_record(name, XATTR_PROBED, probed,
				     nr_probed * sizeof(*probed),
				     "probed files");
	xfree(probed, size_mul(nr_progs, sizeof(*probed)));
	return ret;
}

/*
 * The signed path of the first uprobe or uretprobe program, which the
 * location names when that program is behind the first link: the kernel
 * knows the file by the descriptor perf_event_open_uprobe() named.
 */
static int set_pin_uprobe_path(const char *name, const struct prog_spec *specs,
			       __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		if (kind_is_uprobe_single(specs[i].kind))
			return set_pin_record(name, XATTR_UPROBE_PATH,
					      specs[i].uprobe_path,
					      strlen(specs[i].uprobe_path),
					      "uprobe path");
	}
	return 0;
}

/*
 * The value `upatch unload` checks and every undo pass compares with the
 * records.
 */
static int set_pin_payload(const char *name, const __u8 payload[32])
{
	return set_pin_record(name, XATTR_PAYLOAD, payload, 32, "payload");
}

/* Resolve the kernel BPF keyring and compare it with the frozen record. */
static int trust_anchor_keyring(key_serial_t *keyring, key_serial_t *serial,
				struct op_report *rep)
{
	struct identity id;
	key_serial_t ring;
	int ret;

	ret = identity_read(&id);
	if (ret) {
		pr_err("upatch: no trust anchor frozen this boot: %s (run `shirudo init`)",
		       strerror(-ret));
		rep_fail(rep, "pre_flight", "keyring_missing", -ret,
			 "no trust anchor frozen this boot");
		return -1;
	}
	ring = keyring_bpf_serial();
	if (id.keyring_type != SIG_KEYRING_BPF ||
	    ring <= 0 || ring != id.keyring_serial) {
		pr_err("upatch: the kernel BPF keyring differs from the frozen anchor");
		rep_fail(rep, "pre_flight", "tampered", 0,
			 "BPF keyring is not the frozen anchor");
		return -1;
	}
	*keyring = KEY_SPEC_BPF_KEYRING;
	*serial = ring;
	return 0;
}

/*
 * The loader hands the programs and maps it created over to the caller,
 * whose pins keep them once attached; boot restore applies every archived
 * upatch in one process.
 */
static void close_loader_fds(const struct loader_ctx *cx,
			     __u32 nr_maps, __u32 nr_progs)
{
	const struct prog_desc *pd = loader_progs(cx, nr_maps);
	__u32 i;

	for (i = 0; i < nr_maps; i++) {
		if (cx->maps[i].map_fd > 0)
			close(cx->maps[i].map_fd);
	}
	for (i = 0; i < nr_progs; i++) {
		if (pd[i].prog_fd > 0)
			close(pd[i].prog_fd);
	}
}

/*
 * OR the entry's bit into the signer's slot of the policy label of the
 * file fd is open on, a __u64 per slot from slot 0 on, which keeps the
 * other slots as they are.
 */
static void label_fd(int fd, const char *path,
		     const struct upatch_policy_label_entry *entry, __u32 slot)
{
	__u64 label[POLICY_SLOTS] = {};
	size_t len;
	ssize_t n;

	if (slot >= POLICY_SLOTS)
		return;
	n = fgetxattr(fd, XATTR_POLICY, label, sizeof(label));
	if (n < 0 && (errno == ENODATA || errno == EOPNOTSUPP)) {
		n = 0;
	} else if (n < 0 || n % sizeof(label[0])) {
		pr_warn("upatch: cannot read policy label on %s: %s", path,
			n < 0 ? strerror(errno) : "invalid length");
		return;
	}
	len = max_t(size_t, n, (slot + 1) * sizeof(label[0]));
	label[slot] |= le64_to_cpu(entry->bit);
	if (fsetxattr(fd, XATTR_POLICY, label, len, 0))
		pr_warn("upatch: cannot set policy label on %s: %s", path,
			strerror(errno));
}

static void label_path(const struct upatch_policy_label_entry *entry,
		       __u32 slot, int root_fd)
{
	int fd;

	fd = open_in_root(root_fd, entry->path, O_RDONLY);
	if (fd < 0) {
		pr_warn("upatch: cannot label %s for policy %s: %s",
			entry->path, entry->policy, strerror(-fd));
		return;
	}
	label_fd(fd, entry->path, entry, slot);
	close(fd);
}

/*
 * Root owns the directory and can put a symbolic link under a name the
 * pattern matches, to a file the signed pattern does not name: a match
 * is labeled only where it is a regular file itself.
 */
static bool label_match(int dir_fd, const char *name,
			const struct upatch_policy_label_entry *entry,
			__u32 slot)
{
	struct stat st;
	bool regular;
	int fd;

	fd = openat(dir_fd, name,
		    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return false;
	regular = !fstat(fd, &st) && S_ISREG(st.st_mode);
	if (regular)
		label_fd(fd, name, entry, slot);
	close(fd);
	return regular;
}

/*
 * Returns how many of the entries of dir, which reads dir_fd, the
 * pattern labeled, or a negative errno.
 */
static int label_matches(DIR *dir, int dir_fd, const char *pattern,
			 const struct upatch_policy_label_entry *entry,
			 __u32 slot)
{
	struct dirent *de;
	int nr_labeled = 0;

	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de)
			return errno ? -errno : nr_labeled;
		if (name_glob_match(pattern, de->d_name, strlen(de->d_name)) &&
		    label_match(dir_fd, de->d_name, entry, slot))
			nr_labeled++;
	}
}

static void label_pattern(const struct upatch_policy_label_entry *entry,
			  const char *pattern, __u32 slot, int root_fd)
{
	char dir_path[UPATCH_POLICY_PATH_MAX];
	int dir_fd, nr_labeled;
	DIR *dir;

	/* The directory with its '/', which a pattern in the root keeps. */
	memcpy(dir_path, entry->path, pattern - entry->path);
	dir_path[pattern - entry->path] = '\0';
	dir_fd = open_in_root(root_fd, dir_path, O_RDONLY | O_DIRECTORY);
	if (dir_fd < 0) {
		pr_warn("upatch: cannot label %s for policy %s: %s",
			entry->path, entry->policy, strerror(-dir_fd));
		return;
	}
	dir = fdopendir(dir_fd);
	if (!dir) {
		pr_warn("upatch: cannot label %s for policy %s: %s",
			entry->path, entry->policy, strerror(errno));
		close(dir_fd);
		return;
	}
	nr_labeled = label_matches(dir, dir_fd, pattern, entry, slot);
	closedir(dir);
	if (nr_labeled < 0)
		pr_warn("upatch: cannot label %s for policy %s: %s",
			entry->path, entry->policy, strerror(-nr_labeled));
	else if (!nr_labeled)
		pr_warn("upatch: cannot label %s for policy %s: no regular file matches",
			entry->path, entry->policy);
}

/*
 * From the copy the kernel's signature check covered, not from the file
 * again, which may hold other labels by now.
 */
static void apply_policy_labels(const struct upatch *u, __u32 slot,
				int root_fd)
{
	struct upatch_policy_label_header header;
	struct upatch_policy_label_entry entry;
	const char *pattern;
	const __u8 *labels;
	__u32 len, count;

	labels = upatch_signed_policy_labels(u, &len);
	if (!labels)
		return;
	memcpy(&header, labels, sizeof(header));
	count = le32_to_cpu(header.count);
	for (__u32 i = 0; i < count; i++) {
		memcpy(&entry, labels + sizeof(header) + i * sizeof(entry),
		       sizeof(entry));
		pattern = policy_path_pattern(entry.path);
		if (pattern)
			label_pattern(&entry, pattern, slot, root_fd);
		else
			label_path(&entry, slot, root_fd);
	}
}

/* What the steps of upatch_apply() share. */
struct signed_load {
	const struct upatch	*u;
	const char		*label;
	struct op_report	*rep;		/* NULL for boot restore */
	bool			verify_only;
	int			root_fd;	/* open_in_root() of its signed paths */
	struct upatch_target_err *target_err;	/* boot restore's, or NULL */
	char			upatch_name[UPATCH_NAME_MAX + 1];
	key_serial_t		keyring;
	key_serial_t		serial;
	struct prog_spec	*prog_specs;
	char			*vlog;		/* the verifier's, NULL for none */
	__u64			refusals;	/* the gates' before the load */
	int			map_fd;
	int			prog_fd;
	struct loader_ctx	*cx;
	size_t			ctx_sz;
	int			policy_slot;	/* the signer's, < 0 for none */
	/* The maps of the signer's slot, by enum policy_slot_map. */
	int			slot_map_fd[POLICY_SLOT_MAPS];
	__u32			slot_map_idx[POLICY_SLOT_MAPS];
	__u32			retval;
	bool			is_config;
	struct upatch_config	config;
	int			base_map_fd;	/* the config's base */
};

/*
 * verify_only loads the signed loader purely to make the kernel
 * verify its CMS signature (the unload-directive authorization
 * gate, and that of a upatch boot restore defers) -- so it deliberately
 * accepts an UNLOAD directive and stops before TEST_RUN/attach.
 */
static int refuse_unload_directive(const struct signed_load *sl)
{
	if (!sl->verify_only && upatch_is_unload(sl->u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       sl->label);
		rep_fail(sl->rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		return 1;
	}
	return 0;
}

/*
 * The pin directory, the archive and unload share the raw name. Boot
 * restore reaches here without the command-level check, so validate it
 * again.
 */
static int upatch_signed_name_check(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;

	upatch_header_name(sl->u, sl->upatch_name);
	if (!upatch_name_valid(sl->upatch_name)) {
		pr_err("upatch: refusing unsafe upatch name '%s'",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		return 1;
	}
	/* The header's copy of the name is what everything else reads. */
	if (!upatch_name_signed(sl->u)) {
		pr_err("upatch: the name of '%s' is not signature-covered or differs from the signed one; rebuild the artifact",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "name not signed");
		return 1;
	}
	return 0;
}

/*
 * The signature authorises the load, but payload_sha256 is what the pin
 * xattr, the register event and the unload match record, so a header
 * value that is not SHA-256(insns || data) is refused even when signed.
 */
static int upatch_payload_check(const struct signed_load *sl)
{
	__u8 content_digest[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	int err;

	err = upatch_payload_digest(u, content_digest);
	if (err) {
		pr_err("upatch: cannot hash the payload of '%s': %s",
		       sl->upatch_name, strerror(-err));
		rep_fail(rep, "parse", "unknown", -err,
			 "payload hash failed");
		return 1;
	}
	if (memneq_explicit(content_digest, u->hdr.payload_sha256,
			    sizeof(content_digest))) {
		pr_err("upatch: payload_sha256 does not match signed content (insns || data); refusing");
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "payload_sha256 mismatch");
		return 1;
	}
	return 0;
}

/* A path too long for the note leaves it empty: no target is named. */
static void target_err_note(struct upatch_target_err *target, const char *path,
			    int err)
{
	if (target && strscpy(target->path, path, sizeof(target->path)) >= 0)
		target->err = err;
}

/*
 * A key the config image scopes may sign only the names its scope
 * allows, unload directives and loads alike, and policy labels only
 * with a policy slot. The kernel admits any loader a key of the .bpf
 * keyring signed, so the check is here.
 */
static int signer_scope_check(const struct upatch *u, const char *name,
			      int *slot, struct op_report *rep)
{
	__u8 signer[32];
	char hex[65];
	int ret;

	ret = upatch_signer_scope(u, name, signer, slot);
	if (!ret && (*slot >= 0 || !u->signed_policy_labels))
		return 0;
	if (!ret) {
		hex_encode(signer, sizeof(signer), hex);
		pr_err("upatch: %s has policy labels and is signed by %s, whose scope in the config image names no policy slot",
		       name, hex);
		rep_fail(rep, "signer_scope", "scope_rejected", EACCES,
			 "policy labels outside the signer's scope");
	} else if (ret == -EACCES) {
		hex_encode(signer, sizeof(signer), hex);
		pr_err("upatch: %s is signed by %s, whose scope in the config image leaves out that name",
		       name, hex);
		rep_fail(rep, "signer_scope", "scope_rejected", EACCES,
			 "name outside the signer's scope");
	} else if (ret == -EKEYREJECTED) {
		pr_err("upatch: no trusted certificate verifies the signature of %s",
		       name);
		rep_fail(rep, "signer_scope", "signature_rejected", EKEYREJECTED,
			 "no trusted certificate verifies the signature");
	} else {
		pr_err("upatch: cannot check the scope of the signer of %s: %s",
		       name, strerror(-ret));
		rep_fail(rep, "signer_scope", "unknown", -ret,
			 "cannot read the trusted set");
	}
	return 1;
}

/*
 * The attach metadata is signed with the data, which the kernel has
 * not verified yet at this point: parsing it strictly here keeps a
 * malformed artifact from the keyring, the load that follows keeps
 * a forged one from the sites it names. Every uprobe target is bound
 * to its recorded GNU build ID before any BPF program loads, and the
 * open target fds stay live through link creation to prevent
 * pathname replacement races.
 */
static int upatch_attach_prepare(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	const char *failed = NULL;
	const void *attach;
	__u32 attach_len;
	int ret;

	if (sl->verify_only)
		return 0;
	attach = upatch_signed_attach(u, &attach_len);
	if (!attach) {
		pr_err("upatch: the attach metadata of '%s' is not signature-covered; rebuild the artifact",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "attach metadata not signed");
		return 1;
	}
	ret = prog_specs_parse(attach, attach_len, u->hdr.nr_maps,
			       u->hdr.nr_progs, &sl->prog_specs);
	if (ret) {
		pr_err("upatch program metadata rejected: %s",
		       strerror(-ret));
		rep_fail(rep, "parse", "parser_rejected", -ret,
			 "invalid program attach metadata");
		return 1;
	}
	ret = prepare_uprobe_targets(sl->prog_specs, u->hdr.nr_progs,
				     sl->root_fd, &failed);
	if (ret) {
		const char *cat = cat_from_target_errno(-ret);

		pr_err("upatch: uprobe target verification failed (%s): %s",
		       cat, strerror(-ret));
		rep_fail(rep, "target_verify", cat, -ret,
			 "uprobe target verification failed");
		target_err_note(sl->target_err, failed, -ret);
		return 1;
	}
	return 0;
}

/* Called right after the bpf() call that failed, whose errno it reads. */
static int loader_map_failed(struct op_report *rep, const char *what,
			     const char *msg)
{
	int err = errno;

	pr_err("%s: %s", what, strerror(err));
	rep_fail(rep, "signed_loader_load", cat_from_load_errno(err),
		 err, msg);
	return 1;
}

/*
 * The metadata map is exclusive to the loader by the digest of its
 * instructions alone, which the verifier enforces; payload_sha256
 * covers insns || data.
 */
static int loader_map_prepare(struct signed_load *sl)
{
	__u8 loader_digest[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;

	if (sha256_buffer(upatch_loader(u), u->hdr.loader_insns_len,
			  loader_digest)) {
		pr_err("upatch: __loader.map: cannot hash the loader");
		rep_fail(rep, "signed_loader_load", "unknown", EIO,
			 "loader digest failed");
		return 1;
	}
	sl->map_fd = loader_map_create(u->hdr.data_len, loader_digest,
				       sizeof(loader_digest));
	if (sl->map_fd < 0)
		return loader_map_failed(rep, "__loader.map create",
					 "__loader.map create failed");
	if (loader_map_update(sl->map_fd, upatch_data(u), u->hdr.data_len))
		return loader_map_failed(rep, "__loader.map update",
					 "__loader.map update failed");
	/* The kernel refuses a signed load whose bound map is not frozen. */
	if (loader_map_freeze(sl->map_fd))
		return loader_map_failed(rep, "__loader.map freeze",
					 "__loader.map freeze failed");
	return 0;
}

/* The refusals the gates counted so far, 0 when they cannot be read. */
static __u64 gate_refusals(void)
{
	struct tamper_counts counts;

	return tamper_read(&counts) ? 0 : counts.total;
}

/*
 * Whether a failed pass is to run again for the verifier's log. Not one
 * a gate refused: the log says nothing of that, and the gate would count
 * one load twice.
 */
static bool wants_verifier_log(const struct signed_load *sl)
{
	return !sl->vlog && gate_refusals() == sl->refusals;
}

static int loader_prog_load(struct signed_load *sl)
{
	char prog_name[BPF_OBJ_NAME_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	const struct bpf_insn *insns;
	char *vlog = sl->vlog;
	size_t insn_cnt;
	const void *sig;

	insns = upatch_loader(u);
	sig   = upatch_signature(u);
	if (cms_check_signers(sig, u->hdr.signature_len)) {
		pr_err("upatch: unreadable CMS signer information");
		rep_fail(rep, "signed_loader_load", "parser_rejected", EBADMSG,
			 "invalid CMS signature envelope");
		return 1;
	}
	insn_cnt = u->hdr.loader_insns_len / sizeof(struct bpf_insn);

	upatch_prog_name(u, prog_name, sizeof(prog_name));

	/*
	 * The kernel attests the metadata itself; the loader carries no
	 * self-check.
	 */
	sl->prog_fd = prog_load_signed(insns, insn_cnt, prog_name,
				       sig, u->hdr.signature_len,
				       (__s32)sl->keyring, sl->map_fd,
				       vlog, VERIFIER_LOG_MAX);
	if (sl->prog_fd < 0) {
		int e = errno;

		if (wants_verifier_log(sl))
			return -EAGAIN;
		pr_err("upatch: BPF_PROG_LOAD of the signed loader failed: %s",
		       strerror(e));
		if (vlog && vlog[0])
			fprintf(stderr, "upatch: verifier log of the signed loader:\n%s\n",
				vlog);
		rep_fail(rep, "signed_loader_load", cat_from_load_errno(e), e,
			 "BPF_PROG_LOAD of signed loader failed");
		report_set_log(rep, vlog);
		return 1;
	}

	pr_info("%s: signed loader accepted, keyring %d, %zu instructions",
		!sl->verify_only ? "upatch load" :
		sl->rep ? "upatch unload" : "boot-restore",
		(int)sl->serial, insn_cnt);
	return 0;
}

/*
 * The loader creates the programs and maps from kernel context but
 * cannot attach or pin: gen_loader emits no link-create and
 * bpf_sys_bpf() cannot BPF_OBJ_PIN. Its descriptors trail the context,
 * sized from the header's counts.
 */
static int loader_ctx_alloc(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	size_t ctx_sz, prog_desc_off;
	struct loader_ctx *cx;

	prog_desc_off = size_add(sizeof(struct loader_ctx),
				 size_mul(u->hdr.nr_maps,
					  sizeof(struct map_desc)));
	/*
	 * The loader's max_ctx_offset can exceed the descriptor tail, and
	 * TEST_RUN rejects a smaller ctx_size_in, so pad generously.
	 */
	ctx_sz = size_add(size_add(prog_desc_off,
				   size_mul(u->hdr.nr_progs,
					    sizeof(struct prog_desc))),
			  1024);
	/* TEST_RUN takes no larger a context for a syscall program. */
	if (ctx_sz > UINT16_MAX) {
		pr_err("upatch: %u maps and %u programs do not fit the loader context",
		       u->hdr.nr_maps, u->hdr.nr_progs);
		rep_fail(rep, "payload_load", "unknown", E2BIG,
			 "loader context too large");
		return 1;
	}
	cx = xmalloc(ctx_sz);
	if (!cx) {
		pr_err("upatch: cannot allocate the loader context");
		rep_fail(rep, "payload_load", "unknown", ENOMEM,
			 "ctx alloc failed");
		return 1;
	}
	cx->sz = (__u32)ctx_sz;
	if (sl->vlog) {
		sl->vlog[0] = '\0';
		/*
		 * Level 2 keeps the log of the programs that pass, which can
		 * fill the buffer and fail a valid load with -ENOSPC.
		 */
		cx->log_level = 1;
		cx->log_size = VERIFIER_LOG_MAX;
		cx->log_buf = ptr_to_u64(sl->vlog);
	}
	sl->cx = cx;
	sl->ctx_sz = ctx_sz;
	return 0;
}

/*
 * The maps of the signer's slot alone: a publisher reads and writes its
 * own policy state and never another's. A slot that a scope named after
 * boot has no maps until the next one.
 */
static int loader_ctx_bind_policy_maps(struct signed_load *sl)
{
	static const char *const what[POLICY_SLOT_MAPS] = {
		[POLICY_SLOT_TASK]	= "shirudo_task_policy",
		[POLICY_SLOT_SOCKET]	= "shirudo_sock_policy",
		[POLICY_SLOT_ID]	= "shirudo_policy_slot",
	};
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	char why[64];
	int fd;

	if (!u->signed_policy_labels)
		return 0;
	/* signer_scope_check() refuses this first; never fall back to 0. */
	if (sl->policy_slot < 0) {
		rep_fail(rep, "payload_load", "scope_rejected", EACCES,
			 "no policy slot to bind");
		return 1;
	}
	sl->slot_map_idx[POLICY_SLOT_TASK] = u->signed_policy_map_idx;
	sl->slot_map_idx[POLICY_SLOT_SOCKET] = u->signed_socket_policy_map_idx;
	sl->slot_map_idx[POLICY_SLOT_ID] = u->signed_slot_map_idx;
	for (enum policy_slot_map m = 0; m < POLICY_SLOT_MAPS; m++) {
		fd = policy_slot_map_open((__u32)sl->policy_slot, m);
		if (fd < 0) {
			pr_err("upatch load: open %s of policy slot %d: %s",
			       what[m], sl->policy_slot, strerror(-fd));
			if (strsprintf(why, sizeof(why), "%s binding failed",
				       what[m]) < 0)
				why[0] = '\0';
			rep_fail(rep, "payload_load", "unknown", -fd, why);
			return 1;
		}
		sl->slot_map_fd[m] = fd;
		sl->cx->maps[sl->slot_map_idx[m]].map_fd = fd;
	}
	return 0;
}

static void close_slot_maps(struct signed_load *sl)
{
	for (enum policy_slot_map m = 0; m < POLICY_SLOT_MAPS; m++) {
		if (sl->slot_map_fd[m] >= 0)
			close(sl->slot_map_fd[m]);
		sl->slot_map_fd[m] = -1;
	}
}

static int loader_run(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	struct loader_ctx *cx = sl->cx;
	const struct upatch *u = sl->u;
	size_t ctx_sz = sl->ctx_sz;
	char *vlog = sl->vlog;
	__u32 retval = 0;
	int ret;

	ret = prog_test_run(sl->prog_fd, cx, (__u32)ctx_sz, &retval);
	if (ret) {
		int err = errno;

		if (wants_verifier_log(sl))
			return -EAGAIN;
		pr_err("upatch: BPF_PROG_TEST_RUN of the signed loader failed: %s",
		       strerror(err));
		if (vlog && vlog[0])
			fprintf(stderr, "upatch: runtime log of the signed loader:\n%s\n",
				vlog);
		rep_fail(rep, "payload_load", "verifier_rejected", err,
			 "BPF_PROG_TEST_RUN failed");
		report_set_log(rep, vlog);
		return 1;
	}
	if ((__s32)retval < 0) {
		close_slot_maps(sl);
		/*
		 * The loader closed what it made before it failed; the
		 * numbers left in the context name nothing of ours now.
		 */
		memset(cx->maps, 0, ctx_sz - sizeof(*cx));
		if (wants_verifier_log(sl))
			return -EAGAIN;
		pr_err("upatch: the signed loader returned %d",
		       (__s32)retval);
		if (vlog)
			fprintf(stderr, "upatch: runtime log of the signed loader, %zu bytes, the first 4096:\n%.4096s\n",
				strnlen(vlog, VERIFIER_LOG_MAX), vlog);
		rep_fail(rep, "payload_load", "verifier_rejected",
			 -(__s32)retval, "inner loader returned error");
		if (rep)
			rep->loader_return = (__s32)retval;
		report_set_log(rep, vlog);
		return 1;
	}

	pr_info("upatch load: loader ran, %u map%s and %u program%s",
		u->hdr.nr_maps, u->hdr.nr_maps == 1 ? "" : "s",
		u->hdr.nr_progs, u->hdr.nr_progs == 1 ? "" : "s");
	sl->retval = retval;
	return 0;
}

static void loader_release(struct signed_load *sl)
{
	const struct upatch *u = sl->u;

	if (sl->cx)
		close_loader_fds(sl->cx, u->hdr.nr_maps, u->hdr.nr_progs);
	xfree(sl->cx, sl->ctx_sz);
	if (sl->prog_fd >= 0)
		close(sl->prog_fd);
	if (sl->map_fd >= 0)
		close(sl->map_fd);
	sl->cx = NULL;
	sl->prog_fd = -1;
	sl->map_fd = -1;
}

/* 0, 1 once a failure is reported, or -EAGAIN for one that needs the log. */
static int loader_load_and_run(struct signed_load *sl)
{
	int ret;

	if (loader_map_prepare(sl))
		return 1;
	ret = loader_prog_load(sl);
	if (ret || sl->verify_only)
		return ret;
	if (loader_ctx_alloc(sl) || loader_ctx_bind_policy_maps(sl))
		return 1;
	return loader_run(sl);
}

/*
 * With a log the verifier writes out each instruction it checks and the
 * registers around it, and drops that text when the program passes: half
 * of the CPU time of a load. So only a loader that failed gets one, on a
 * second pass that starts over, because a run changes the metadata map.
 */
static int loader_execute(struct signed_load *sl)
{
	int ret;

	sl->refusals = gate_refusals();
	ret = loader_load_and_run(sl);
	if (ret != -EAGAIN)
		return ret;
	loader_release(sl);
	sl->vlog = xmalloc(VERIFIER_LOG_MAX);
	if (!sl->vlog) {
		pr_err("upatch: cannot allocate the verifier log");
		rep_fail(sl->rep, "signed_loader_load", "unknown", ENOMEM,
			 "out of memory");
		return 1;
	}
	return loader_load_and_run(sl);
}

/* The first usdt program's copy of the specs, NULL without one. */
static const struct prog_spec *usdt_specs_of(const struct prog_spec *specs, __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++)
		if (kind_is_usdt(specs[i].kind))
			return &specs[i];
	return NULL;
}

/* The loader's descriptor of the map the kernel names name, or -ENOENT. */
static int loader_map_by_name(const struct loader_ctx *cx, __u32 nr_maps, const char *name,
			      struct bpf_map_info *info)
{
	const struct map_desc *md = (const void *)(cx + 1);
	int found = -ENOENT;
	__u32 i;

	for (i = 0; i < nr_maps; i++) {
		struct bpf_map_info mi = {};
		__u32 len = sizeof(mi);

		if (md[i].map_fd <= 0 || bpf_map_get_info_by_fd(md[i].map_fd, &mi, &len) ||
		    strcmp(mi.name, name))
			continue;
		if (found >= 0)
			return -EINVAL;
		found = md[i].map_fd;
		*info = mi;
	}
	return found;
}

static int usdt_specs_write(int map_fd, const struct prog_spec *spec)
{
	__u8 value[USDT_BPF_SPEC_SIZE];
	__u32 i;
	int ret;

	for (i = 0; i < spec->nr_usdt_specs; i++) {
		ret = usdt_spec_encode(&spec->usdt_specs[i], value);
		if (ret)
			return ret;
		if (bpf_map_update_elem(map_fd, &i, value, BPF_ANY))
			return -errno;
	}
	return bpf_map_freeze(map_fd) ? -errno : 0;
}

/*
 * The signed specs of the usdt programs in libbpf's spec map, which the
 * signed loader created empty, before any program is attached. The
 * frozen map takes no other write, and the BPF programs none at all.
 */
static int usdt_specs_fill(const struct signed_load *sl)
{
	const struct prog_spec *spec = usdt_specs_of(sl->prog_specs, sl->u->hdr.nr_progs);
	struct bpf_map_info info = {};
	int map_fd;

	if (!spec)
		return 0;
	map_fd = loader_map_by_name(sl->cx, sl->u->hdr.nr_maps, USDT_SPECS_MAP_NAME, &info);
	if (map_fd < 0)
		return map_fd == -ENOENT ? -EINVAL : map_fd;
	if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(__u32) ||
	    info.value_size != USDT_BPF_SPEC_SIZE || info.max_entries < spec->nr_usdt_specs ||
	    !(info.map_flags & BPF_F_RDONLY_PROG))
		return -EINVAL;
	return usdt_specs_write(map_fd, spec);
}

static int usdt_prepare(const struct signed_load *sl)
{
	int ret = usdt_specs_fill(sl);

	if (!ret)
		return 0;
	pr_err("upatch: the usdt spec map of '%s' cannot take its signed specs: %s",
	       sl->upatch_name, strerror(-ret));
	rep_fail(sl->rep, "link_create", "parser_rejected", -ret,
		 "usdt spec map does not fit its specs");
	return 1;
}

/*
 * Without a pinned link a program detaches when this one-shot CLI
 * exits.
 */
static int upatch_attach(const struct signed_load *sl)
{
	int ret;

	ret = attach_and_pin_progs(loader_progs(sl->cx, sl->u->hdr.nr_maps),
				   sl->u->hdr.nr_progs, sl->upatch_name,
				   sl->prog_specs);
	if (!ret)
		return 0;
	rep_fail(sl->rep, "link_create", cat_from_attach_err(ret),
		 -xdp_attach_errno(ret), "attach or pin failed");
	return 1;
}

static int purge_archive_open(int dir, const char *name, struct upatch *u);

/* 1 when the base archived its load with a signer of the config's. */
static int config_base_signed_alike(const struct signed_load *sl)
{
	struct upatch base;
	int dir, ret;

	dir = upatch_archives_open(false);
	if (dir < 0)
		return dir;
	ret = purge_archive_open(dir, sl->config.base, &base);
	close(dir);
	if (ret == UPATCH_PURGE_NO_ARCHIVE)
		return -ENOENT;
	if (ret)
		return ret;
	ret = upatch_same_signer(sl->u, &base);
	upatch_close(&base);
	return ret;
}

static int config_refuse(const struct signed_load *sl, const char *category,
			 int err, const char *why)
{
	pr_err("upatch load: config %s cannot go into slot %u of %s in %s: %s",
	       sl->upatch_name, sl->config.key, sl->config.map,
	       sl->config.base, why);
	rep_fail(sl->rep, "target_verify", category, err, why);
	return 1;
}

/*
 * Before the kernel sees the loader: a config goes only into a free slot
 * of a loaded base that the config's signer signed too.
 */
static int config_prepare(struct signed_load *sl)
{
	const struct upatch_config *c = &sl->config;
	struct upatch_config base_config;
	__u32 id;
	int ret;

	sl->is_config = upatch_signed_config(sl->u, &sl->config);
	if (!sl->is_config)
		return 0;
	ret = upatch_loaded_pins(c->base);
	if (ret < 0)
		return config_refuse(sl, "unknown", -ret,
				     "the pins of the base cannot be read");
	if (!ret)
		return config_refuse(sl, "base_missing", ENOENT,
				     "the base is not loaded");
	ret = upatch_pin_config(c->base, &base_config);
	if (!ret)
		return config_refuse(sl, "base_mismatch", EMEDIUMTYPE,
				     "the base is a config upatch");
	if (ret != -ENODATA)
		return config_refuse(sl, "unknown", -ret,
				     "the binding of the base cannot be read");
	ret = config_base_signed_alike(sl);
	if (ret < 0)
		return config_refuse(sl, "unknown", -ret,
				     "the signers of the base cannot be read");
	if (!ret)
		return config_refuse(sl, "base_mismatch", EKEYREJECTED,
				     "the base has another signer");
	ret = config_base_map_open(c);
	if (ret == -ENOENT)
		return config_refuse(sl, "base_missing", ENOENT,
				     "the base pins no such map");
	if (ret == -EMEDIUMTYPE)
		return config_refuse(sl, "base_mismatch", EMEDIUMTYPE,
				     "the map is not an array of maps with 4-byte keys");
	if (ret == -E2BIG)
		return config_refuse(sl, "base_mismatch", E2BIG,
				     "the key lies past the end of the map");
	if (ret < 0)
		return config_refuse(sl, "unknown", -ret,
				     "the map cannot be opened");
	sl->base_map_fd = ret;
	ret = config_slot_id(sl->base_map_fd, c->key, &id);
	if (ret)
		return config_refuse(sl, "unknown", -ret,
				     "the slot cannot be read");
	if (id)
		return config_refuse(sl, "base_mismatch", EEXIST,
				     "another config holds the slot");
	return 0;
}

/*
 * The config's map is pinned and its binding recorded before the slot
 * takes it, so that the undo pass and an unload find a filled slot by
 * the pin directory.
 */
static int config_pin(const struct signed_load *sl, int map_fd)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], pin[PATH_MAX];
	int ret;

	ret = mkdir_if_absent(BPFFS_UPATCHES_DIR, 0700, NULL);
	if (!ret && upatch_pin_path(dir, sizeof(dir), sl->upatch_name, NULL))
		ret = -ENAMETOOLONG;
	if (!ret)
		ret = mkdir_if_absent(dir, 0700, NULL);
	if (!ret) {
		grant = pin_grant_open(sl->upatch_name);
		if (grant < 0)
			ret = grant;
	}
	if (!ret && path_join(pin, sizeof(pin), dir, CONFIG_PIN))
		ret = -ENAMETOOLONG;
	if (!ret && obj_pin(map_fd, pin))
		ret = -errno;
	if (ret) {
		pr_err("upatch load: cannot pin the map of config %s: %s",
		       sl->upatch_name, strerror(-ret));
		return ret;
	}
	return set_pin_record(sl->upatch_name, XATTR_CONFIG,
			      sl->u->signed_config,
			      sizeof(struct upatch_config_binding),
			      "config binding");
}

/* Takes out what a config load pinned before it failed. */
static void config_attach_undo(const struct signed_load *sl)
{
	char dir[PATH_MAX];

	if (!upatch_pin_path(dir, sizeof(dir), sl->upatch_name, NULL) &&
	    path_exists(dir) && remove_pin_dir(sl->upatch_name))
		pr_err("upatch: %s could not be undone; the next upatch command takes it out",
		       sl->upatch_name);
}

static int config_attach(const struct signed_load *sl)
{
	const struct map_desc *md = (const void *)((const char *)sl->cx +
		sizeof(struct loader_ctx) +
		(size_t)sl->config.map_idx * sizeof(*md));
	__u32 key = sl->config.key;
	int ret;

	if (md->map_fd <= 0) {
		rep_fail(sl->rep, "link_create", "unknown", EBADF,
			 "the loader made no map for the config");
		return 1;
	}
	ret = config_pin(sl, md->map_fd);
	if (ret) {
		config_attach_undo(sl);
		rep_fail(sl->rep, "link_create", "unknown", -ret,
			 "the config's map could not be pinned");
		return 1;
	}
	if (bpf_map_update_elem(sl->base_map_fd, &key, &md->map_fd, BPF_ANY)) {
		ret = -errno;
		config_attach_undo(sl);
		pr_err("upatch load: config %s cannot fill slot %u of %s in %s: %s",
		       sl->upatch_name, key, sl->config.map, sl->config.base,
		       strerror(-ret));
		rep_fail(sl->rep, "link_create",
			 ret == -EINVAL ? "base_mismatch" : "unknown", -ret,
			 "the slot did not take the config's map");
		return 1;
	}
	pr_info("upatch load: config %s fills slot %u of %s in %s",
		sl->upatch_name, key, sl->config.map, sl->config.base);
	return 0;
}

/* Before the maps are pinned: whoever reads one finds the mark. */
static int confidential_record(struct signed_load *sl)
{
	const __le32 mark = cpu_to_le32(UPATCH_CONFIDENTIAL_VERSION);
	int ret;

	if (!upatch_signed_confidential(sl->u))
		return 0;
	ret = set_pin_record(sl->upatch_name, XATTR_CONFIDENTIAL,
			     &mark, sizeof(mark), "confidential mark");
	if (ret)
		rep_fail(sl->rep, "link_create", "unknown", -ret,
			 "cannot record on the pin directory that the upatch is confidential; the load was undone");
	return ret;
}

static int signed_load_run(struct signed_load *sl)
{
	const struct upatch *u = sl->u;
	int ret;

	if (refuse_unload_directive(sl) ||
	    trust_anchor_keyring(&sl->keyring, &sl->serial, sl->rep) ||
	    upatch_signed_name_check(sl) || upatch_payload_check(sl) ||
	    signer_scope_check(u, sl->upatch_name, &sl->policy_slot,
			       sl->rep) ||
	    upatch_attach_prepare(sl) ||
	    (!sl->verify_only && config_prepare(sl)) ||
	    loader_execute(sl))
		return 1;
	if (sl->verify_only)
		return 0;
	if ((sl->is_config ? config_attach(sl) :
			     usdt_prepare(sl) || upatch_attach(sl)) ||
	    confidential_record(sl))
		return 1;

	pin_upatch_maps(sl->cx->maps, u->hdr.nr_maps, sl->slot_map_idx,
			sl->upatch_name);

	/*
	 * After attach and pin, so the payload records a loaded upatch, and
	 * the probed files and the uprobe path before it, so that it records
	 * one whose files status can check and name.
	 */
	ret = set_pin_probed(sl->upatch_name, sl->prog_specs, u->hdr.nr_progs);
	if (!ret)
		ret = set_pin_uprobe_path(sl->upatch_name, sl->prog_specs,
					  u->hdr.nr_progs);
	if (!ret)
		ret = set_pin_payload(sl->upatch_name, u->hdr.payload_sha256);
	if (ret) {
		rep_fail(sl->rep, "link_create", "unknown", ret,
			 "cannot record the payload, the probed files or the uprobe path on the pin directory; the load was undone");
		return 1;
	}
	if (u->signed_policy_labels)
		apply_policy_labels(u, (__u32)sl->policy_slot, sl->root_fd);

	pr_audit("upatch load: %s loaded, %u program%s, keyring %d",
		 sl->upatch_name, u->hdr.nr_progs,
		 u->hdr.nr_progs == 1 ? "" : "s", (int)sl->serial);
	if (sl->rep)
		sl->rep->loader_return = (__s32)sl->retval;
	return 0;
}

static void signed_load_release(struct signed_load *sl)
{
	prog_specs_free(sl->prog_specs, sl->u->hdr.nr_progs);
	xfree(sl->vlog, VERIFIER_LOG_MAX);
	loader_release(sl);
	if (sl->base_map_fd >= 0)
		close(sl->base_map_fd);
}

static int java_verify(const struct upatch *u, const char *label,
		       struct op_report *rep)
{
	int ret = java_upatch_verify(u);

	if (!ret)
		return 0;
	pr_err("upatch: %s: the Java upatch %s (%s)", label,
	       ret == -EKEYREJECTED ? "is not signed by an enrolled key" :
	       ret == -EBADMSG ? "is malformed or its payload digest differs" :
	       "cannot be verified", strerror(-ret));
	rep_fail(rep, "java_verify",
		 ret == -EKEYREJECTED ? "signature_rejected" :
		 ret == -EBADMSG ? "parser_rejected" : "unknown", -ret,
		 "Java upatch verification failed");
	return 1;
}

/*
 * build signs a jar of the version it knows, so one of another version is
 * of a later build and is not the plain agent this shirudo would install
 * it as. A jar that names no version was signed before there was one.
 */
static int java_version_taken(const struct upatch *u, const char *label, struct op_report *rep)
{
	__u32 len, version;
	const void *jar;
	int ret;

	jar = upatch_signed_jar(u, &len);
	ret = jar_agent_version(jar, len, &version);
	if (ret == -ENOENT || (!ret && version == JAR_AGENT_VERSION))
		return 0;
	if (ret)
		pr_err("upatch: %s: the Shirudo-Agent-Version of the jar cannot be read (%s)",
		       label, strerror(-ret));
	else
		pr_err("upatch: %s: the jar is of Shirudo-Agent-Version %u, this shirudo takes version %u",
		       label, version, JAR_AGENT_VERSION);
	rep_fail(rep, "java_verify", "parser_rejected", ret ? -ret : ENOTSUP,
		 "Java agent version not taken");
	return 1;
}

/*
 * A Java upatch has no loader for the kernel to verify: its signature
 * is checked here, against the keys the .bpf keyring holds, and a load
 * installs its jar, sealed, from the bytes checked.
 */
static int java_apply(const struct upatch *u, const char *label,
		      bool verify_only, struct op_report *rep)
{
	char name[UPATCH_NAME_MAX + 1];
	const void *jar;
	int ret, slot;
	__u32 len;

	if (!verify_only && upatch_is_unload(u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       label);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		return 1;
	}
	upatch_header_name(u, name);
	if (!upatch_name_valid(name)) {
		pr_err("upatch: %s: refusing unsafe upatch name '%s'", label,
		       name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		return 1;
	}
	if (java_verify(u, label, rep) ||
	    signer_scope_check(u, name, &slot, rep))
		return 1;
	if (!upatch_is_unload(u) && java_version_taken(u, label, rep))
		return 1;
	if (verify_only)
		return 0;
	jar = upatch_signed_jar(u, &len);
	ret = java_agent_install(name, jar, len);
	if (ret) {
		pr_err("upatch load: cannot install the jar of %s: %s", name,
		       strerror(-ret));
		rep_fail(rep, "java_install", "unknown", -ret,
			 "cannot install the jar");
		return 1;
	}
	pr_audit("upatch load: %s installed, Java agent %u bytes", name, len);
	return 0;
}

/* Shared by `upatch load` and boot restore: one signature-verified path. */
/*
 * Load and run the signed loader of u, which the caller read once and
 * closes: the name the signature covers, the loader the kernel verifies
 * and what the caller then measures and archives are all those bytes.
 * label names them in messages. A Java upatch takes java_apply().
 */
static int upatch_apply(struct upatch *u, const char *label, bool verify_only,
			struct op_report *rep, int root_fd,
			struct upatch_target_err *target_err)
{
	struct signed_load sl = {
		.u				= u,
		.label				= label,
		.rep				= rep,
		.verify_only			= verify_only,
		.root_fd			= root_fd,
		.target_err			= target_err,
		.map_fd				= -1,
		.policy_slot			= -ENOENT,
		.prog_fd			= -1,
		.slot_map_fd			= { -1, -1, -1 },
		.slot_map_idx			= { UPATCH_MAPS_MAX,
						    UPATCH_MAPS_MAX,
						    UPATCH_MAPS_MAX },
		.base_map_fd			= -1,
	};
	int ret;

	if (u->hdr.type == UPATCH_TYPE_JAVA)
		return java_apply(u, label, verify_only, rep);
	ret = signed_load_run(&sl);
	signed_load_release(&sl);
	return ret;
}

int upatch_restore(const char *path, int root_fd,
		   struct upatch_target_err *target)
{
	struct upatch u;
	int ret;

	ret = upatch_open(path, &u);
	if (ret) {
		pr_err("upatch: cannot open %s: %s",
		       path, strerror(-ret));
		return 1;
	}
	ret = upatch_apply(&u, path, false, NULL, root_fd, target);
	upatch_close(&u);
	return ret;
}

int upatch_verify(struct upatch *u, const char *label)
{
	return upatch_apply(u, label, true, NULL, -1, NULL);
}

static int preflight_lsm_pin_failed(const char *op, int err,
				    struct op_report *rep)
{
	const char *cat = cat_from_pin_errno(err);

	pr_err("%s: pre-flight refused (category: %s%s): open %s: %s", op, cat,
	       err == ENOENT ? ", message: lsm_detached" : "", LSM_LINK_PIN,
	       strerror(err));
	rep_fail(rep, "pre_flight", cat, err, "cannot open the LSM link pin");
	return -1;
}

/*
 * The tamper gate before any BPF_PROG_LOAD: a concurrent operator who
 * advanced the register, a detached LSM or a missing anchor surface
 * here, without touching kernel state.
 */
static int upatch_preflight(const char *op, const char *expect_chain,
			    struct op_report *rep)
{
	__u8 want[CHAIN_DIGEST_LEN], have[CHAIN_DIGEST_LEN];
	char have_hex[2 * CHAIN_DIGEST_LEN + 1];
	char abi_detail[KERNEL_ABI_DETAIL_MAX];
	key_serial_t keyring, serial;
	int fd, ret;

	ret = kernel_abi_check(abi_detail, sizeof(abi_detail));
	if (ret) {
		pr_err("%s: pre-flight refused (category: kernel_abi_unsupported, message: %s)",
		       op, abi_detail);
		rep_fail(rep, "pre_flight", "kernel_abi_unsupported",
			 EOPNOTSUPP, abi_detail);
		return ret;
	}

	if (trust_anchor_keyring(&keyring, &serial, rep))
		return -1;

	fd = bpf_obj_get(LSM_LINK_PIN);
	if (fd < 0)
		return preflight_lsm_pin_failed(op, errno, rep);
	close(fd);

	if (!expect_chain)
		return 0;

	/* The option parser took only this many hex digits. */
	if (hex_decode(expect_chain, want, sizeof(want)))
		return -EINVAL;
	ret = chain_read(have);
	if (ret) {
		pr_err("%s: pre-flight refused (category: tpm_error): cannot read the register to compare it with --expect-chain: %s",
		       op, strerror(-ret));
		rep_fail(rep, "pre_flight", "tpm_error", -ret,
			 "cannot read the register");
		return -1;
	}
	if (memneq_explicit(want, have, sizeof(want))) {
		hex_encode(have, sizeof(have), have_hex);
		pr_err("%s: pre-flight refused (category: tampered, message: chain_drift): live register %s is not the expected one",
		       op, have_hex);
		rep_fail(rep, "pre_flight", "tampered", EPERM, "chain_drift");
		return -1;
	}
	return 0;
}

/*
 * The register and the log advance together, so an extend that could
 * not be logged must not happen: refuse before any state changes.
 */
static int eventlog_room(struct op_report *rep, const char *op)
{
	struct config cfg __cleanup(config_clear);
	int ret;

	ret = config_load(&cfg);
	if (ret) {
		pr_err("upatch %s: configuration unreadable: %s; refused, nothing loaded or extended",
		       op, strerror(-ret));
		rep_fail(rep, "pre_flight", "unknown", -ret,
			 "configuration unreadable");
		return -1;
	}
	if (eventlog_would_exceed(cfg.eventlog_max_bytes)) {
		pr_err("upatch %s: eventlog %s would exceed eventlog.max_bytes %llu; refused, nothing loaded or extended",
		       op, eventlog_path(), cfg.eventlog_max_bytes);
		rep_fail(rep, "pre_flight", "eventlog_full", ENOSPC,
			 "eventlog would exceed eventlog.max_bytes");
		return -1;
	}
	return 0;
}

/*
 * A caller built from other sources than this target makes every later
 * comparison meaningless, so the version check runs first.
 */
static int version_gate(const char *expect_version_id, struct op_report *rep,
			const char *op)
{
	if (!expect_version_id)
		return 0;
	if (strcmp(expect_version_id, shirudo_version_id) != 0) {
		pr_err("upatch %s: version mismatch, the operator expects %s and the target is %s; deploy a matching shirudo",
		       op, expect_version_id, shirudo_version_id);
		rep_fail(rep, "pre_flight", "version_mismatch", EPERM,
			 "SHIRUDO_VERSION_ID mismatch (operator vs target)");
		return -1;
	}
	return 0;
}

/* Eventlog entry ("upatch_load" / "upatch_unload") mirroring an extend. */
static int format_upatch_event(const char *type, const char *name,
			       const __u8 payload[32],
			       const __u8 event[32], const char *reason,
			       char *buf, size_t size)
{
	struct json_emit e = { .buf = buf, .cap = size };
	char payload_hex[65];

	hex_encode(payload, 32, payload_hex);
	eventlog_record_open(&e, type, event);
	json_obj_open_key(&e, "upatch");
	json_kv_string(&e, "name", name);
	json_kv_string(&e, "payload_sha256", payload_hex);
	json_obj_close(&e);
	if (reason)
		json_kv_string(&e, "reason", reason);
	json_obj_close(&e);

	if (e.err) {
		pr_err("eventlog: %s entry encode failed: %s", type,
		       strerror(-e.err));
		return e.err;
	}
	return 0;
}

/*
 * Each operator operation is its own register event, where boot restore
 * coalesces into one. A missing TPM or register is an error, never an
 * unmeasured success: init guarantees the register exists. *measured
 * tells a failure after the register moved from one before it.
 */
static int upatch_chain_event_locked(__u32 payload_type, bool load,
				     const char *op, const char *name,
				     const __u8 payload[32],
				     const char *reason, char out_chain[65],
				     bool *measured)
{
	const char *type = eventlog_upatch_record(payload_type, load);
	char record[4096], chain_hex[65];
	__u8 event[32], chain[32];
	int ret;

	if (out_chain)
		out_chain[0] = '\0';
	if (measured)
		*measured = false;
	ret = chain_upatch_event(chain_upatch_tag(payload_type, load), name,
				 payload, event);
	if (ret) {
		pr_err("upatch %s: cannot hash the event (category: tpm_error)",
		       op);
		return ret;
	}
	/*
	 * The record is written out before the extend, which nothing takes
	 * back: one that cannot be encoded then stops the event unmeasured,
	 * where after the extend it would leave the register ahead of the
	 * log.
	 */
	ret = format_upatch_event(type, name, payload, event, reason, record,
				  sizeof(record));
	if (ret)
		return ret;

	ret = chain_extend(event, chain);
	if (ret == -ENODEV) {
		pr_err("upatch %s: TPM register unavailable (category: tpm_error): not measured; shirudo needs the register init bound this boot",
		       op);
		return ret;
	}
	if (ret == -EACCES) {
		pr_err("upatch %s: register is not the one init bound (category: tampered): not measured",
		       op);
		return ret;
	}
	/* A lost answer or a failed read back: the register may have moved. */
	if (ret) {
		pr_err("upatch %s: register extend failed (category: tpm_error): the TPM may have taken the event without its record",
		       op);
		return ret;
	}
	if (measured)
		*measured = true;
	ret = eventlog_append(record);
	if (ret) {
		pr_err("upatch %s: eventlog append failed after the extend: register and log disagree",
		       op);
		return ret;
	}
	hex_encode(chain, 32, chain_hex);
	if (out_chain)
		memcpy(out_chain, chain_hex, sizeof(chain_hex));
	pr_audit("upatch %s: %s measured, register %s", op, name, chain_hex);
	return 0;
}

/* A register other than the one init set up is a verdict, not a TPM fault. */
static const char *chain_event_category(int ret, bool measured)
{
	return !measured && ret == -EACCES ? "tampered" : "tpm_error";
}

static int append_json_record(const char *path, const char *json, size_t len)
{
	struct stat st;
	char last;
	off_t original_size;
	int fd, ret = 0;

	if (!path || !path[0] || !json)
		return -EINVAL;
	fd = seal_output_open(path, O_RDWR | O_CREAT | O_APPEND, 0644);
	if (fd < 0)
		return fd;
	ret = lock_exclusive(fd);
	if (ret)
		goto out;
	if (fstat(fd, &st) != 0) {
		ret = -errno;
		goto out_unlock;
	}
	if (!S_ISREG(st.st_mode)) {
		ret = -EINVAL;
		goto out_unlock;
	}
	original_size = st.st_size;
	if (original_size > 0) {
		ssize_t n = pread(fd, &last, 1, original_size - 1);

		if (n != 1) {
			ret = n < 0 ? -errno : -EIO;
			goto out_unlock;
		}
		if (last != '\n')
			ret = write_complete(fd, "\n", 1);
	}
	if (!ret)
		ret = write_complete(fd, json, len);
	if (!ret)
		ret = write_complete(fd, "\n", 1);
	if (!ret && fsync(fd) != 0)
		ret = -errno;
	if (ret && ftruncate(fd, original_size) != 0)
		pr_warn("upatch map: could not roll back partial JSON append to %s: %s",
			path, strerror(errno));
out_unlock:
	flock(fd, LOCK_UN);
out:
	if (close(fd) != 0 && !ret)
		ret = -errno;
	return ret;
}

static int print_json_record(const char *json, size_t len)
{
	int ret;

	ret = write_complete(STDOUT_FILENO, json, len);
	if (!ret)
		ret = write_complete(STDOUT_FILENO, "\n", 1);
	return ret;
}

static int emit_json_record(const char *path, const char *json, size_t len)
{
	return path ? append_json_record(path, json, len) :
		print_json_record(json, len);
}

/*
 * The key that the maps of the confidential upatch name are sealed to. On
 * a failure it has said why cmd refuses to show them.
 */
static int records_key(const char *cmd, const char *name,
		       __u8 key[HPKE_KEY_LEN])
{
	int ret = sealed_map_key(key);

	if (ret == -ENOENT)
		pr_err("%s: %s is confidential, and the config image has no etc/shirudo/records.pub to seal its maps to",
		       cmd, name);
	else if (ret == -EINVAL)
		pr_err("%s: %s is confidential, and etc/shirudo/records.pub of the config image is no ML-KEM-1024 and P-384 key",
		       cmd, name);
	else if (ret)
		pr_err("%s: %s is confidential, and etc/shirudo/records.pub of the config image cannot be read: %s",
		       cmd, name, strerror(-ret));
	return ret;
}

static int persist_upatch(const __u8 *buf, size_t len, const char *name)
{
	char entry[NAME_MAX + 1];
	int dir, ret;

	ret = upatch_archive_entry(entry, sizeof(entry), name, false);
	if (ret)
		return ret;
	dir = upatch_archives_open(true);
	if (dir < 0) {
		pr_err("upatch: cannot open %s: %s", UPATCHES_DIR, strerror(-dir));
		return dir;
	}
	ret = seal_write_file_at(dir, entry, buf, len, 0644);
	close(dir);
	return ret;
}

static int upatch_get_show(const char *cmd, const char *want, bool json,
			   bool show_full, bool source,
			   struct seal_output *out);

struct op_args {
	const char	*file;
	const char	*expect_chain;
	const char	*expect_version_id;
	const char	*report;
	const char	*get;
	bool		skip_preflight;
	bool		no_java_attach;
	bool		loaded_is_done;
	const char	*tree;	/* the tree a sync applies the file for */
};

/*
 * The directory path names its file in, and the name in it: "." for a
 * bare name. 0, or -1 for a directory that cannot be read.
 */
static int file_parent(const char *path, struct stat *dir, const char **name)
{
	char parent[PATH_MAX];
	const char *slash = strrchr(path, '/');
	size_t len;

	if (!slash) {
		*name = path;
		return stat(".", dir);
	}
	*name = slash + 1;
	len = slash > path ? (size_t)(slash - path) : 1;
	if (len >= sizeof(parent))
		return -1;
	memcpy(parent, path, len);
	parent[len] = '\0';
	return stat(parent, dir);
}

/*
 * Whether two paths of the command line name one file: the same string,
 * standard output twice included, the same inode where both exist, or
 * the same name in the same directory where they do not yet.
 */
static bool same_file(const char *a, const char *b)
{
	struct stat sa, sb;
	const char *na, *nb;

	if (!strcmp(a, "-") || !strcmp(b, "-") || !strcmp(a, b))
		return !strcmp(a, b);
	if (!stat(a, &sa) && !stat(b, &sb))
		return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
	return !file_parent(a, &sa, &na) && !file_parent(b, &sb, &nb) &&
	       sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino &&
	       !strcmp(na, nb);
}

/*
 * The options and the file of a load or an unload from p, which the caller
 * initialized, into args, which it zeroed: 0 to go on, or the status to
 * exit with, 0 after help.
 */
static int parse_op_args(struct opt_parser *p, struct op_args *args)
{
	__u8 want[CHAIN_DIGEST_LEN];
	int opt;

	for (opt = opt_next(p); opt != OPT_END; opt = opt_next(p)) {
		switch (opt) {
		case UPATCH_OP_EXPECT_CHAIN:
			if (hex_decode(p->value, want, sizeof(want))) {
				opt_usage(p, "--expect-chain must be %d hexadecimal characters",
					  2 * CHAIN_DIGEST_LEN);
				return EXIT_USAGE;
			}
			args->expect_chain = p->value;
			break;
		case UPATCH_OP_EXPECT_VERSION_ID:
			args->expect_version_id = p->value;
			break;
		case UPATCH_OP_REPORT:
			args->report = p->value;
			break;
		case UPATCH_OP_NO_JAVA_ATTACH:
			args->no_java_attach = true;
			break;
		case UPATCH_OP_GET:
			args->get = p->value;
			break;
		case OPT_ARG:
			if (args->file) {
				opt_usage(p, "unexpected argument '%s'",
					  p->value);
				return EXIT_USAGE;
			}
			args->file = p->value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (!args->file) {
		opt_usage(p, "takes %s", p->help == &upatch_load_help ?
			  "<file>" : "<directive>");
		return EXIT_USAGE;
	}
	if (args->get && args->report && same_file(args->get, args->report)) {
		opt_usage(p, "--report and --get name the same file");
		return EXIT_USAGE;
	}
	if (args->get && same_file(args->get, args->file)) {
		opt_usage(p, "--get names the upatch it loads");
		return EXIT_USAGE;
	}
	return 0;
}

static int wipe_dir_flat(const char *dir)
{
	struct dirent *e;
	int dfd, ret = 0;
	DIR *d;

	d = opendir(dir);
	if (!d)
		return -errno;
	dfd = dirfd(d);
	if (dfd < 0) {
		ret = -errno;
		closedir(d);
		return ret;
	}
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (unlinkat(dfd, e->d_name, 0) != 0 && errno != ENOENT) {
			ret = -errno;
			break;
		}
	}
	closedir(d);
	if (ret)
		return ret;
	if (rmdir(dir) != 0 && errno != ENOENT)
		return -errno;
	return 0;
}

/* Unlinking the link pin drops its last reference, which detaches. */
static int remove_pin_dir(const char *name)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], maps_dir[PATH_MAX + 8];
	char serializers_dir[PATH_MAX + 16];
	struct stat st;
	int ret;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (strsprintf(maps_dir, sizeof(maps_dir), "%s/maps", dir) < 0)
		return -ENAMETOOLONG;
	if (strsprintf(serializers_dir, sizeof(serializers_dir),
		       "%s/serializers", dir) < 0)
		return -ENAMETOOLONG;
	/* The slot holds the config's map past its pin. */
	ret = config_slot_clear(name);
	if (ret)
		return ret;
	grant = pin_grant_open(name);
	if (grant < 0)
		return grant;
	if (stat(maps_dir, &st) == 0) {
		ret = wipe_dir_flat(maps_dir);
		if (ret)
			return ret;
	}
	if (stat(serializers_dir, &st) == 0) {
		ret = wipe_dir_flat(serializers_dir);
		if (ret)
			return ret;
	}
	return wipe_dir_flat(dir);
}

/*
 * The operator's file is read once, into memory: the name and payload
 * measured, the program loaded and the copy archived all come from that
 * one read. A copy on disk, under a name another command can take, or a
 * file read again, could set them apart.
 */
static int read_upatch(const char *src, int fd, __u8 **buf, size_t *len,
		       struct upatch *u)
{
	int ret;

	*buf = NULL;
	*len = 0;
	ret = fd < 0 ? read_file(src, UPATCH_FILE_MAX, buf, len) :
		       read_fd(fd, src, UPATCH_FILE_MAX, buf, len);
	if (ret)
		return ret;
	ret = upatch_open_memory(*buf, *len, u);
	if (ret) {
		xfree(*buf, *len + 1);
		*buf = NULL;
		*len = 0;
	}
	return ret;
}

/*
 * A failure here leaves the jars or the options a JVM started next reads
 * out of step with the agents loaded, which the next upatch command and
 * init bring back in line. It refuses nothing: a jar it keeps by mistake
 * belongs to no archive, and one it cannot account for it keeps.
 */
static void java_options_sync(const char *op)
{
	int ret = java_agents_sync();

	if (ret)
		pr_warn("upatch %s: cannot update %s: %s; JVMs started now do not see the change",
			op, JAVA_ENV_PATH, strerror(-ret));
}

/*
 * Take a load the register did not record back out: pins or jar, then
 * archive. A Java upatch has no pins and a BPF one no jar.
 */
static int undo_load(const char *name, __u32 type)
{
	char entry[NAME_MAX + 1];
	int dir, ret;

	ret = type == UPATCH_TYPE_JAVA ? java_agent_retire(name) :
					 remove_pin_dir(name);
	if (!ret)
		ret = upatch_archive_entry(entry, sizeof(entry), name, false);
	dir = ret ? -1 : upatch_archives_open(false);
	if (!ret && dir < 0 && dir != -ENOENT)
		ret = dir;
	if (dir >= 0) {
		if (unlinkat(dir, entry, 0) && errno != ENOENT)
			ret = -errno;
		close(dir);
	}
	return ret;
}

static void unload_unmeasured(const char *name, __u32 type)
{
	int ret = undo_load(name, type);

	if (ret)
		pr_err("upatch load: %s is loaded but not measured and could not be undone: %s",
		       name, strerror(-ret));
	else
		pr_err("upatch load: %s was not measured; the load was undone",
		       name);
}

/* The rest are still undone when one fails; *ctx keeps the first error. */
static int undo_unmeasured_pin(const char *name, void *ctx)
{
	int *failed = ctx, ret = undo_load(name, UPATCH_TYPE_SIGNED_BPF);

	if (ret) {
		pr_err("upatch: %s is pinned without a record of this boot and could not be undone: %s",
		       name, strerror(-ret));
		if (!*failed)
			*failed = ret;
	} else {
		pr_audit("upatch: %s was pinned without a record of this boot; the load was undone",
			 name);
	}
	return 0;
}

static int undo_unmeasured_archive(const char *name, const char *path,
				   void *ctx)
{
	int *failed = ctx, ret = 0;

	if (unlink(path) != 0 && errno != ENOENT)
		ret = -errno;
	if (ret) {
		pr_err("upatch: %s is archived without a record of its load and could not be removed: %s",
		       name, strerror(-ret));
		if (!*failed)
			*failed = ret;
	} else {
		pr_audit("upatch: %s was archived without a record of its load; the archive was removed",
			 name);
	}
	return 0;
}

/*
 * A load that a signal stopped between its pins and its extend, or an
 * unload stopped between its append and its detach, left pins the
 * register does not cover, and an archive root brought back after its
 * unload is one the records do not cover either; status reports both
 * meanwhile. Every upatch command undoes them before it acts, under the
 * register lock a load holds from before its pins to its append, so that
 * the scan never takes a load in flight for one that was stopped. A
 * command whose pass cannot read the records or take out what they do
 * not cover refuses: a load beside such pins could share their directory
 * under one name, and its own record would not tell the two apart. The
 * records count only as the register vouches for them: the eventlog and
 * the boot ID are paths root can bind over in a namespace of its own.
 *
 * A load names the upatch it is about to record, and is refused when the
 * records hold as many names as their readers take: one more would fail
 * this pass for every later load and unload, and boot restore with it.
 */
static int undo_unmeasured(struct op_report *rep, const char *op,
			   const char *load)
{
	struct measured_set *set;
	int failed = 0, ret;
	bool full;

	ret = measured_set_boot(&set);
	if (ret == -EBADMSG) {
		pr_err("upatch %s: this boot's eventlog records do not fold to the measurement register; refused, nothing changed",
		       op);
		rep_fail(rep, "tpm_extend", "tampered", -ret,
			 "this boot's records do not fold to the register");
		return ret;
	}
	if (ret) {
		pr_err("upatch %s: cannot read this boot's records: %s; refused, nothing changed",
		       op, strerror(-ret));
		rep_fail(rep, "tpm_extend", "tpm_error", ret,
			 "cannot read this boot's records");
		return ret;
	}
	ret = measured_unmeasured_pins(set, undo_unmeasured_pin, &failed);
	if (ret >= 0)
		ret = measured_unmeasured_archives(set, undo_unmeasured_archive,
						   &failed);
	full = load && !measured_room(set, load);
	measured_set_free(set);
	if (ret >= 0)
		ret = failed;
	if (!ret && full) {
		pr_err("upatch %s: %d upatches are loaded, the most a target holds; refused, nothing loaded or extended",
		       op, MEASURED_MAX);
		rep_fail(rep, "pre_flight", "upatches_full", ENOSPC,
			 "the most upatches a target holds are loaded");
		return -ENOSPC;
	}
	if (!ret) {
		java_options_sync(op);
		return 0;
	}
	pr_err("upatch %s: cannot undo what this boot's records do not cover: %s; refused",
	       op, strerror(-ret));
	rep_fail(rep, "tpm_extend", "tpm_error", ret,
		 "cannot undo what this boot's records do not cover");
	return ret;
}

struct jvms_attached {
	const char			*name;
	struct java_attach_counts	counts;
};

static void jvm_unreached(const struct jvms_attached *a, const struct java_attach_event *ev,
			  const char *why)
{
	pr_warn("upatch load: %s: JVM %d runs without the agent until it restarts: %s",
		a->name, ev->pid, why);
}

/* What the JVM answered is its user's to write: it is printed cut and sanitized. */
static void jvm_refused(const struct jvms_attached *a, const struct java_attach_event *ev)
{
	char text[256];

	if (span_to_str(text, sizeof(text), ev->text, min(ev->text_len, sizeof(text) - 1)))
		text[0] = '\0';
	text_sanitize(text, strlen(text), false);
	pr_warn("upatch load: %s: JVM %d runs without the agent until it restarts: it refused the load (%lld)%s%s",
		a->name, ev->pid, ev->code, *text ? ": " : "", text);
}

static void jvm_attached(const struct java_attach_event *ev, void *ctx)
{
	struct jvms_attached *a = ctx;
	char why[64];

	if (ev->result == JAVA_ATTACH_RESULT_PRESENT) {
		a->counts.present++;
		return;
	}
	if (ev->result == JAVA_ATTACH_RESULT_OLDER) {
		a->counts.unreached++;
		pr_warn("upatch load: %s: JVM %d runs an earlier agent of this name until it restarts",
			a->name, ev->pid);
		return;
	}
	if (ev->result == JAVA_ATTACH_RESULT_LOADED) {
		a->counts.attached++;
		pr_audit("upatch load: %s: agent loaded into running JVM %d", a->name, ev->pid);
		return;
	}
	a->counts.unreached++;
	switch (ev->result) {
	case JAVA_ATTACH_RESULT_JAR_UNSEEN:
		jvm_unreached(a, ev, "it does not see the jar, as in a container");
		break;
	case JAVA_ATTACH_RESULT_NO_LISTENER:
		jvm_unreached(a, ev, "it starts no attach listener");
		break;
	case JAVA_ATTACH_RESULT_REFUSED:
		jvm_refused(a, ev);
		break;
	case JAVA_ATTACH_RESULT_AGENT_FAILED:
		if (strsprintf(why, sizeof(why), "the agent failed in it (%lld)", ev->code) < 0)
			why[0] = '\0';
		jvm_unreached(a, ev, why);
		break;
	default:
		jvm_unreached(a, ev, strerror(ev->err));
		break;
	}
}

/*
 * A -javaagent option reaches a JVM that starts. The JVMs already
 * running are asked to load the agent now, which they do for a jar that
 * names an Agent-Class. The load is measured and stands whatever they
 * answer: what a JVM answers is no state of the target's.
 */
static void java_attach_loaded(const struct upatch *u, const char *name, bool no_java_attach,
			       struct op_report *rep)
{
	struct jvms_attached a = { .name = name };
	char property[JAVA_AGENT_PROPERTY_MAX];
	char path[PATH_MAX];
	const void *jar;
	__u32 len;
	int ret;

	jar = upatch_signed_jar(u, &len);
	if (jar_agent_class(jar, len)) {
		pr_info("upatch load: %s names no Agent-Class; JVMs already running keep running without it",
			name);
		return;
	}
	if (no_java_attach) {
		pr_info("upatch load: %s: --no-java-attach was given; JVMs already running keep running without the agent",
			name);
		return;
	}
	ret = java_agent_path(name, path, sizeof(path));
	if (!ret)
		ret = java_agent_property(name, u->hdr.payload_sha256, property, sizeof(property));
	if (!ret)
		ret = java_attach_running(path, property, jvm_attached, &a);
	if (ret)
		pr_warn("upatch load: %s: cannot ask the running JVMs to load the agent: %s",
			name, strerror(-ret));
	if (a.counts.attached || a.counts.present || a.counts.unreached)
		pr_info("upatch load: %s: agent loaded into %zu running JVMs, %zu had it, %zu not reached",
			name, a.counts.attached, a.counts.present, a.counts.unreached);
	rep->java_attach = &rep->java_attach_counts;
	*rep->java_attach = a.counts;
}

/* A tree ID is a package name, shorter than BPM_MAX_NAME. */
#define TREE_ID_MAX	128

static int fd_tree(int fd, char tree[TREE_ID_MAX])
{
	ssize_t n;

	n = fgetxattr(fd, XATTR_TREE, tree, TREE_ID_MAX - 1);
	if (n < 0)
		return -errno;
	return span_to_str(tree, TREE_ID_MAX, tree, (size_t)n);
}

int upatch_archive_tree(int dir, const char *name, bool held,
			char tree[TREE_ID_MAX])
{
	int fd, ret;

	fd = upatch_archive_open_at(dir, name, held);
	if (fd < 0)
		return fd;
	ret = fd_tree(fd, tree);
	close(fd);
	return ret;
}

/*
 * The tree of name's archive, or with held also of the archive boot
 * restore holds: -ENOENT only when the sealed archive directory holds
 * neither.
 */
static int recorded_tree(const char *name, bool held, char tree[TREE_ID_MAX])
{
	int dir, ret;

	dir = upatch_archives_open(false);
	if (dir < 0)
		return dir;
	ret = upatch_archive_tree(dir, name, false, tree);
	if (ret == -ENOENT && held)
		ret = upatch_archive_tree(dir, name, true, tree);
	close(dir);
	return ret;
}

static int archive_tree_record(const char *name, const char *tree)
{
	int dir, fd, ret;

	dir = upatch_archives_open(false);
	if (dir < 0)
		return dir;
	fd = upatch_archive_open_at(dir, name, false);
	close(dir);
	if (fd < 0)
		return fd;
	ret = fsetxattr(fd, XATTR_TREE, tree, strlen(tree), 0) ? -errno : 0;
	close(fd);
	return ret;
}

/*
 * A tree's add of the payload already loaded takes the upatch over, so
 * that one root loaded by hand before the sync does not stay outside the
 * tree. One another tree loaded stays that tree's.
 */
static int tree_take_loaded(const char *name, const char *tree,
			    struct op_report *rep)
{
	char recorded[TREE_ID_MAX];
	int err;

	err = recorded_tree(name, false, recorded);
	if (!err && !strcmp(recorded, tree))
		return 0;
	if (!err) {
		pr_err("upatch load: %s is loaded by the tree %s, not %s; refused",
		       name, recorded, tree);
		rep_fail(rep, "pin", "already_loaded", EEXIST,
			 "upatch loaded by another tree");
		return -EEXIST;
	}
	if (err == -ENODATA)
		err = archive_tree_record(name, tree);
	if (err) {
		pr_err("upatch load: cannot record the tree %s on the archive of %s: %s",
		       tree, name, strerror(-err));
		rep_fail(rep, "persist", "unknown", -err,
			 "cannot record the tree");
	}
	return err;
}

/*
 * A directive is bound to no tree, and the delete of one tree is the
 * same file as that of another tree with the same payload: a upatch a
 * tree loaded is unloaded only by a sync of that tree, which passes its
 * ID. 0 to go on, 1 refused.
 */
static int tree_unload_allowed(const char *name, const char *tree,
			       struct op_report *rep)
{
	char recorded[TREE_ID_MAX];
	int err;

	err = recorded_tree(name, true, recorded);
	if (err == -ENODATA || err == -ENOENT)
		return 0;
	if (err) {
		pr_err("upatch unload: cannot read the tree recorded for %s: %s; refused",
		       name, strerror(-err));
		rep_fail(rep, "pin", "tree_bound", -err,
			 "tree record unreadable");
		return 1;
	}
	if (tree && !strcmp(recorded, tree))
		return 0;
	pr_err("upatch unload: tree_bound, %s was loaded by the tree %s and only a delete of that tree unloads it; refused",
	       name, recorded);
	rep_fail(rep, "pin", "tree_bound", EPERM, "loaded by a tree");
	return 1;
}

/*
 * A load writes the archive anew, without the record of the tree whose
 * add loaded it: over the archive boot restore holds, it would hand that
 * upatch to whoever unloads the new one. Only the same tree's add loads
 * it again. 0 to go on, 1 refused.
 */
static int tree_load_allowed(const char *name, const char *tree,
			     struct op_report *rep)
{
	char recorded[TREE_ID_MAX];
	int err;

	err = recorded_tree(name, true, recorded);
	if (err == -ENODATA || err == -ENOENT)
		return 0;
	if (err) {
		pr_err("upatch load: cannot read the tree recorded for %s: %s; refused",
		       name, strerror(-err));
		rep_fail(rep, "pin", "tree_bound", -err,
			 "tree record unreadable");
		return 1;
	}
	if (tree && !strcmp(recorded, tree))
		return 0;
	if (tree) {
		pr_err("upatch load: %s is the tree %s's, not %s; refused",
		       name, recorded, tree);
		rep_fail(rep, "pin", "already_loaded", EEXIST,
			 "upatch loaded by another tree");
		return 1;
	}
	pr_err("upatch load: tree_bound, the archive of %s records the tree %s and only that tree loads it; refused",
	       name, recorded);
	rep_fail(rep, "pin", "tree_bound", EPERM, "archived for a tree");
	return 1;
}

/* Where the archive of name, or the held one, is, for a message. */
static const char *archive_shown(char out[PATH_MAX], const char *name,
				 bool held)
{
	char entry[NAME_MAX + 1];

	if (upatch_archive_entry(entry, sizeof(entry), name, held) ||
	    strsprintf(out, PATH_MAX, "%s/%s", UPATCHES_DIR, entry) < 0)
		return name;
	return out;
}

/*
 * The archive directory, for an unload to remove the files of name: -1
 * when it holds none, -2 refused, as the files of a upatch must be
 * looked up where they are, not where a mount leads, and a delete
 * reports itself applied only once they are gone.
 */
static int archives_for_unload(struct op_report *rep)
{
	int dir = upatch_archives_open(false);

	if (dir >= 0 || dir == -ENOENT)
		return dir >= 0 ? dir : -1;
	pr_err("upatch unload: detach_failed, cannot open %s: %s; repeat the unload",
	       UPATCHES_DIR, strerror(-dir));
	rep_fail(rep, "pin", "detach_failed", -dir,
		 "archive directory unreachable");
	return -2;
}

/*
 * Whether name has no archive in dir, which is -1 without an archive
 * directory: an entry that cannot be opened, foreign or under a mount,
 * is one that is there.
 */
static bool archive_absent(int dir, const char *name)
{
	int fd;

	if (dir < 0)
		return true;
	fd = upatch_archive_open_at(dir, name, false);
	if (fd >= 0)
		close(fd);
	return fd == -ENOENT;
}

/*
 * The archive of name, or the held one, removed from dir: 0 when it is
 * gone or was never there, 1 with the delete refused and left for the
 * next attempt, for one that stays, under a mount or otherwise.
 */
static int archive_remove(int dir, const char *name, bool held,
			  struct op_report *rep)
{
	char entry[NAME_MAX + 1], shown[PATH_MAX];
	int err;

	if (dir < 0)
		return 0;
	err = upatch_archive_entry(entry, sizeof(entry), name, held);
	if (!err && unlinkat(dir, entry, 0) && errno != ENOENT)
		err = -errno;
	if (!err)
		return 0;
	pr_err("upatch unload: detach_failed, cannot remove %s: %s; repeat the unload",
	       archive_shown(shown, name, held), strerror(-err));
	rep_fail(rep, "pin", "detach_failed", -err, "archive not removed");
	return 1;
}

/*
 * The held archive goes with the delete of the payload it holds, as an
 * archive without pins does: 0 when it is gone or was never there, 1
 * refused for another payload, for an entry that is not shirudo's own or
 * one a mount covers, or for one that stays.
 */
static int held_unload(int dir, const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		       struct op_report *rep)
{
	char shown[PATH_MAX];
	struct upatch u;
	bool same;
	int err, fd;

	if (dir < 0)
		return 0;
	fd = upatch_archive_open_at(dir, name, true);
	if (fd == -ENOENT)
		return 0;
	if (fd < 0) {
		pr_err("upatch unload: detach_failed, cannot open %s: %s; repeat the unload",
		       archive_shown(shown, name, true), strerror(-fd));
		rep_fail(rep, "pin", "detach_failed", -fd,
			 "held archive unreachable");
		return 1;
	}
	err = upatch_open_fd(fd, &u);
	close(fd);
	same = !err && !memneq_explicit(u.hdr.payload_sha256, payload,
					UPATCH_PAYLOAD_HASH_LEN);
	if (!err)
		upatch_close(&u);
	if (!same) {
		pr_err("upatch unload: payload_mismatch, %s is not the upatch the directive expects; it stays",
		       archive_shown(shown, name, true));
		rep_fail(rep, "pin", "payload_mismatch", err ? -err : EPERM,
			 "held payload does not match directive");
		return 1;
	}
	return archive_remove(dir, name, true, rep);
}

/*
 * Once name is loaded again by its tree's add, a held archive left beside
 * it by a restore cut short is stale.
 */
static void held_forget(const char *name)
{
	char entry[NAME_MAX + 1], shown[PATH_MAX];
	int dir, err;

	dir = upatch_archives_open(false);
	err = dir < 0 ? dir :
	      upatch_archive_entry(entry, sizeof(entry), name, true);
	if (!err && unlinkat(dir, entry, 0) && errno != ENOENT)
		err = -errno;
	if (dir >= 0)
		close(dir);
	if (err)
		pr_warn("upatch load: could not remove %s: %s",
			archive_shown(shown, name, true), strerror(-err));
}

/*
 * The mark of a upatch boot restore left out goes once it is loaded
 * again, or once its signer's directive says that it is to stay unloaded.
 */
static void unrestored_forget(const char *op, const char *name)
{
	int ret = upatch_unrestored_clear(name);

	if (ret)
		pr_warn("upatch %s: cannot remove the mark boot restore left for %s: %s",
			op, name, strerror(-ret));
}

/* fd, when it is one, is the file to read; args->file then only names it. */
static int upatch_load(const struct op_args *args, int fd)
{
	const char *file = args->file, *report = args->report;
	char name[UPATCH_NAME_MAX + 1] = {};
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN], live[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report rep = { .op = "upatch_load", .phase = "done" };
	struct seal_output get = { .fd = -1, .dfd = -1 };
	struct stat got, other;
	struct upatch u = {};
	bool measured, java_attach = false;
	int err, lock = -1, ret = 1;
	__u8 *buf = NULL;
	size_t len = 0;

	rep.path = file;

	if (version_gate(args->expect_version_id, &rep, "load") != 0)
		goto done;

	err = read_upatch(file, fd, &buf, &len, &u);
	if (err == -ENOEXEC) {
		pr_err("upatch load: %s is an unsigned BPF object from `shirudo build --bpf`; shirudo loads only signed upatches",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", ENOEXEC,
			 "unsigned BPF object");
		goto done;
	}
	if (err) {
		pr_err("upatch load: read %s: %s", file, strerror(-err));
		rep_fail(&rep, "parse", "parser_rejected", -err,
			 "cannot read .upatch");
		goto done;
	}
	upatch_header_name(&u, name);
	memcpy(payload, u.hdr.payload_sha256, sizeof(payload));
	hex_encode(payload, sizeof(payload), rep.payload_hex);
	rep.name = name;
	if (upatch_is_unload(&u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		goto done;
	}
	if (args->get && u.hdr.type == UPATCH_TYPE_JAVA) {
		pr_err("upatch load: %s is a Java upatch, which has no pins for --get to read back; nothing loaded",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "--get reads back a BPF upatch alone");
		goto done;
	}
	if (!upatch_name_valid(name)) {
		pr_err("upatch load: refusing unsafe upatch name '%s'", name);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		goto done;
	}
	if (args->get && upatch_signed_confidential(&u)) {
		__u8 key[HPKE_KEY_LEN];

		err = records_key("upatch load", name, key);
		if (err) {
			pr_err("upatch load: --get cannot show the maps of %s; nothing loaded",
			       name);
			rep_fail(&rep, "parse", "unknown", -err,
				 "no records key for --get of a confidential upatch");
			goto done;
		}
	}
	/*
	 * The read-back holds every map of the upatch: its file is made
	 * private, and before the load, so that a path it cannot write
	 * leaves nothing loaded.
	 */
	if (args->get && strcmp(args->get, "-")) {
		err = seal_output_create(&get, args->get, 0600);
		if (err) {
			pr_err("upatch load: cannot open %s for --get: %s; nothing loaded",
			       args->get, strerror(-err));
			rep_fail(&rep, "parse", "unknown", -err,
				 "cannot open the --get file");
			get.fd = -1;
			goto done;
		}
		/*
		 * What the command line could not tell apart, the file now
		 * open can: the report must be another file.
		 */
		if (report && strcmp(report, "-") &&
		    !fstat(get.fd, &got) && !stat(report, &other) &&
		    got.st_dev == other.st_dev && got.st_ino == other.st_ino) {
			pr_err("upatch load: --report and --get name the same file; nothing loaded");
			rep_fail(&rep, "parse", "unknown", EINVAL,
				 "--report and --get name the same file");
			report = NULL;
			ret = EXIT_USAGE;
			goto done;
		}
		/* A file that was there keeps its own mode until this. */
		if (fchmod(get.fd, 0600)) {
			err = -errno;
			pr_err("upatch load: cannot make %s private for --get: %s; nothing loaded",
			       args->get, strerror(-err));
			rep_fail(&rep, "parse", "unknown", -err,
				 "cannot make the --get file private");
			goto done;
		}
	}

	if (!args->skip_preflight &&
	    upatch_preflight("upatch load", args->expect_chain, &rep) != 0) {
		if (!rep.category)
			rep_fail(&rep, "pre_flight", "tampered", EPERM,
				 "pre-flight check failed");
		goto done;
	}

	if (eventlog_room(&rep, "load") != 0)
		goto done;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch load: cannot take the register lock: %s (category: tpm_error); nothing loaded",
		       strerror(-lock));
		rep_fail(&rep, "tpm_extend", "tpm_error", -lock,
			 "cannot take the register lock");
		goto done;
	}
	if (undo_unmeasured(&rep, "load", name))
		goto done;
	/*
	 * Past the undo pass a payload on the pins is a load this boot's
	 * records hold, and only an unload removes it. A load over a live
	 * upatch rebinds its serializer pins to maps nothing reads, and an
	 * undo of that load would take the live one's pins and archive with
	 * it. An install of the very payload loaded is done: bpm retries one
	 * that a stop cut off between this load and its own record.
	 */
	err = upatch_loaded_payload(name, live);
	if (!err && args->loaded_is_done &&
	    !memcmp(live, payload, sizeof(live))) {
		if (args->tree && tree_take_loaded(name, args->tree, &rep))
			goto done;
		pr_info("upatch load: %s is already loaded with this payload",
			name);
		rep.ok = true;
		rep.category = "already_loaded";
		/* The stop may have come before the JVMs were asked. */
		java_attach = u.hdr.type == UPATCH_TYPE_JAVA;
		ret = 0;
		goto done;
	}
	if (!err || err == -ESTALE) {
		pr_err("upatch load: %s is already loaded%s; unload it with its signed directive first",
		       name, err ? ", without the jar it archived" : "");
		rep_fail(&rep, "pin", "already_loaded", EEXIST,
			 "upatch already loaded");
		goto done;
	}
	if (err != -ENOENT) {
		pr_err("upatch load: cannot tell whether %s is loaded: %s; nothing loaded",
		       name, strerror(-err));
		rep_fail(&rep, "pin", "unknown", -err,
			 "cannot tell whether the upatch is loaded");
		goto done;
	}
	if (tree_load_allowed(name, args->tree, &rep))
		goto done;

	if (upatch_apply(&u, file, false, &rep, -1, NULL) != 0)
		goto done;

	/*
	 * Persist before measuring: the archive is the intent boot restore
	 * replays, and an event for a upatch that will not survive a reboot
	 * would drift from it. A load whose archive copy fails, a file system
	 * root filled say, or one the register then refuses to take is
	 * undone, pins and archive, so that no upatch runs unmeasured; a
	 * caller who stops this process first gets the same from the next
	 * upatch command, and from the next init, which refuses to restore
	 * what the register does not cover.
	 */
	err = persist_upatch(buf, len, name);
	if (err) {
		pr_err("upatch load: loaded but not archived under %s: %s; not measured",
		       UPATCHES_DIR, strerror(-err));
		unload_unmeasured(name, u.hdr.type);
		rep_fail(&rep, "persist", "unknown", -err,
			 "persist failed; the load was undone");
		goto done;
	}
	if (args->tree) {
		err = archive_tree_record(name, args->tree);
		if (err) {
			pr_err("upatch load: loaded but the tree %s not recorded on its archive: %s; not measured",
			       args->tree, strerror(-err));
			unload_unmeasured(name, u.hdr.type);
			rep_fail(&rep, "persist", "unknown", -err,
				 "tree record failed; the load was undone");
			goto done;
		}
	}

	err = upatch_chain_event_locked(u.hdr.type, true, "load", name,
					payload, NULL, rep.chain_after,
					&measured);
	if (err) {
		if (!measured)
			unload_unmeasured(name, u.hdr.type);
		rep_fail(&rep, "tpm_extend", chain_event_category(err, measured),
			 err, measured ?
			 "eventlog append failed after the extend" :
			 "chain extend failed; the load was undone");
		goto done;
	}
	if (u.hdr.type == UPATCH_TYPE_JAVA)
		java_options_sync("load");
	if (args->tree)
		held_forget(name);
	unrestored_forget("load", name);
	rep.ok = true;
	rep.phase = "done";
	rep.tpm_present = rep.chain_after[0] != '\0';
	java_attach = u.hdr.type == UPATCH_TYPE_JAVA;
	ret = 0;
done:
	eventlog_unlock(lock);
	/* Outside the register lock: a JVM may take its time to answer. */
	if (java_attach)
		java_attach_loaded(&u, name, args->no_java_attach, &rep);
	if (ret == 1 && rep.category) {
		if (!strcmp(rep.category, "attach_target_missing"))
			ret = UPATCH_INSTALL_TARGET_MISSING;
		else if (!strcmp(rep.category, "base_missing"))
			ret = UPATCH_INSTALL_BASE_MISSING;
	}
	upatch_close(&u);
	xfree(buf, len + 1);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	/*
	 * Read back from the pins, as `upatch get` would, so that a caller
	 * that checks what it loaded starts no second command for it.
	 */
	if (!ret && args->get) {
		if (upatch_get_show("upatch load", name, true, true, false,
				    get.fd >= 0 ? &get : NULL))
			ret = 1;
	} else if (get.fd >= 0) {
		seal_output_close(&get);
	}
	return ret;
}

static int cmd_upatch_load(int argc, const char **argv)
{
	struct op_args args = {};
	struct opt_parser p;
	int err;

	OPT_INIT(&p, "upatch load", upatch_load_opts, &upatch_load_help, argc, argv, 1);
	err = parse_op_args(&p, &args);
	if (err)
		return err == OPT_DONE ? 0 : err;
	err = upatch_load(&args, -1);
	/*
	 * Only the tree sync tells a missing target or base apart; 2 is a
	 * usage error.
	 */
	if (err == UPATCH_INSTALL_TARGET_MISSING ||
	    err == UPATCH_INSTALL_BASE_MISSING)
		return 1;
	return err;
}

/*
 * The unload of a Java upatch, under the register lock and past the
 * directive's verification: the archive must be the Java load the
 * directive names, then the event, then the jar and the archive go and
 * the options follow. 0 on success, 1 refused or failed.
 */
static int java_unload_locked(int dir, const char *name,
			      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			      struct op_report *rep)
{
	char shown[PATH_MAX];
	struct upatch archived;
	__u32 type;
	int err;

	err = dir < 0 ? -ESTALE :
	      upatch_archive_verify_at(dir, name, payload, &archived);
	if (err == -ESTALE && archive_absent(dir, name)) {
		pr_info("upatch unload: %s already unloaded (no archive)", name);
		java_options_sync("unload");
		rep->ok = true;
		rep->category = "already_unloaded";
		strscpy_literal(rep->message, "already unloaded");
		return 0;
	}
	if (!err) {
		type = archived.hdr.type;
		upatch_close(&archived);
		if (type != UPATCH_TYPE_JAVA)
			err = -ESTALE;
	}
	if (err) {
		pr_err("upatch unload: refused (category: payload_mismatch): %s is not the Java upatch the directive expects",
		       archive_shown(shown, name, false));
		rep_fail(rep, "pin", "payload_mismatch",
			 err == -ESTALE ? EPERM : -err,
			 "archived payload does not match directive");
		return 1;
	}
	err = upatch_chain_event_locked(UPATCH_TYPE_JAVA, false, "unload",
					name, payload, NULL, rep->chain_after,
					NULL);
	if (err) {
		rep_fail(rep, "tpm_extend", chain_event_category(err, false),
			 err, "chain extend failed; nothing removed");
		return 1;
	}
	err = java_agent_retire(name);
	if (err) {
		pr_err("upatch unload: measured, but failed to remove %s: %s; repeat the unload",
		       name, strerror(-err));
		rep_fail(rep, "pin", "detach_failed", -err,
			 "removal failed after the event was measured");
		return 1;
	}
	if (archive_remove(dir, name, false, rep))
		return 1;
	java_options_sync("unload");
	pr_info("upatch unload: %s removed", name);
	rep->ok = true;
	rep->phase = "done";
	rep->tpm_present = rep->chain_after[0] != '\0';
	return 0;
}

/* A base goes after the config upatches whose slots its map holds. */
static int base_in_use(const char *name, struct op_report *rep)
{
	char first[UPATCH_NAME_MAX];
	int n;

	n = upatch_configs_of(name, first, sizeof(first));
	if (n < 0) {
		pr_err("upatch unload: cannot tell which config upatches %s holds: %s; nothing detached",
		       name, strerror(-n));
		rep_fail(rep, "pin", "unknown", -n,
			 "config upatches unreadable");
		return 1;
	}
	if (!n)
		return 0;
	pr_err("upatch unload: %s holds %d loaded config upatch%s, %s among them; unload those first",
	       name, n, n == 1 ? "" : "es", first);
	rep_fail(rep, "pin", "base_in_use", EBUSY,
		 "config upatches of this base are loaded");
	return 1;
}

/* fd, when it is one, is the file to read; args->file then only names it. */
static int upatch_unload(const struct op_args *args, int fd)
{
	const char *file = args->file, *report = args->report;
	struct op_report rep = { .op = "upatch_unload", .phase = "done" };
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	char name[UPATCH_NAME_MAX + 1] = {};
	int err, dir = -1, lock = -1, pinned, ret = 1;
	char shown[PATH_MAX];
	struct upatch u = {};
	__u8 *buf = NULL;
	size_t len = 0;

	rep.path = file;

	if (version_gate(args->expect_version_id, &rep, "unload") != 0)
		goto done;

	/*
	 * Read once, as a load is: the target and the payload the kernel's
	 * signature check covers must be the bytes acted on after it, and a
	 * file of root's is root's to rewrite between the two.
	 */
	err = read_upatch(file, fd, &buf, &len, &u);
	if (err) {
		pr_err("upatch unload: read %s: %s", file, strerror(-err));
		rep_fail(&rep, "parse", "parser_rejected", -err,
			 "cannot read .upatch");
		goto done;
	}
	if (!upatch_is_unload(&u)) {
		pr_err("upatch unload: %s is a load upatch, not an unload directive; use `shirudo upatch load`",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "is a LOAD upatch");
		goto done;
	}
	/*
	 * The target's name and the payload it is expected to carry are the
	 * directive's signed sections; the header's name must be the same,
	 * since status and the package tooling read it.
	 */
	if (!upatch_name_signed(&u) || !upatch_signed_unload_payload(&u)) {
		pr_err("upatch unload: the target of %s is not signature-covered or differs from the header; rebuild the directive",
		       rep.path);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "directive target not signed");
		goto done;
	}
	upatch_header_name(&u, name);
	memcpy(payload, upatch_signed_unload_payload(&u), sizeof(payload));
	rep.name = name;
	hex_encode(payload, sizeof(payload), rep.payload_hex);

	if (!upatch_name_valid(name)) {
		pr_err("upatch unload: refusing unsafe upatch name '%s'", name);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		goto done;
	}
	if (!args->skip_preflight &&
	    upatch_preflight("upatch unload", args->expect_chain, &rep) != 0) {
		if (!rep.category)
			rep_fail(&rep, "pre_flight", "tampered", EPERM,
				 "pre-flight check failed");
		goto done;
	}

	if (eventlog_room(&rep, "unload") != 0)
		goto done;

	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch unload: cannot take the register lock: %s (category: tpm_error); nothing detached",
		       strerror(-lock));
		rep_fail(&rep, "tpm_extend", "tpm_error", -lock,
			 "cannot take the register lock");
		goto done;
	}
	if (undo_unmeasured(&rep, "unload", NULL))
		goto done;
	/* A bad signature fails here, before anything is removed. */
	if (upatch_apply(&u, file, true, &rep, -1, NULL) != 0) {
		pr_err("upatch unload: signature verification failed; refusing");
		goto done;
	}
	if (tree_unload_allowed(name, args->tree, &rep))
		goto done;
	dir = archives_for_unload(&rep);
	if (dir == -2)
		goto done;
	if (u.hdr.type == UPATCH_TYPE_JAVA) {
		ret = java_unload_locked(dir, name, payload, &rep);
		goto done;
	}

	/*
	 * The live value is the xattr bpf2 guards; the expected one is
	 * signed, so a directive detaches the upatch its signer made it
	 * for and nothing else. A pin whose value cannot be read is refused;
	 * no pin at all is the already-unloaded case below.
	 */
	{
		__u8 live[UPATCH_PAYLOAD_HASH_LEN];
		int xrc;

		xrc = upatch_pin_payload(name, live);
		if (xrc == 0) {
			if (memneq_explicit(live, payload, sizeof(payload))) {
				pr_err("upatch unload: refused (category: payload_mismatch): the upatch loaded under '%s' is not what the directive expects",
				       name);
				rep_fail(&rep, "pin", "payload_mismatch", EPERM,
					 "loaded payload does not match directive");
				goto done;
			}
			pr_info("upatch unload: %s carries the directive's payload",
				name);
		} else if (xrc != -ENOENT) {
			pr_err("upatch unload: cannot read the payload recorded for '%s': %s; refusing",
			       name, strerror(-xrc));
			rep_fail(&rep, "pin", "payload_mismatch", -xrc,
				 "payload xattr unreadable");
			goto done;
		}
	}

	if (base_in_use(name, &rep))
		goto done;

	/*
	 * An archive with no pins is one init could not restore, or one an
	 * interrupted unload left: the directive removes it only when it is
	 * the payload the directive names, as it would its pins.
	 */
	pinned = upatch_pinned(name);
	if (pinned < 0) {
		pr_err("upatch unload: cannot look at the pins of %s: %s; nothing detached",
		       name, strerror(-pinned));
		rep_fail(&rep, "pin", "unknown", -pinned,
			 "pin directory unreadable");
		goto done;
	}
	if (!pinned) {
		struct upatch archived;

		err = dir < 0 ? -ESTALE :
		      upatch_archive_verify_at(dir, name, payload, &archived);
		if (!err) {
			/* Only its own signed directive unloads a Java upatch. */
			if (archived.hdr.type != UPATCH_TYPE_SIGNED_BPF)
				err = -ESTALE;
			upatch_close(&archived);
		}
		if (!err) {
			if (archive_remove(dir, name, false, &rep))
				goto done;
		} else if (err != -ESTALE || !archive_absent(dir, name)) {
			pr_err("upatch unload: refused (category: payload_mismatch): %s is not the upatch the directive expects, and stays",
			       archive_shown(shown, name, false));
			rep_fail(&rep, "pin", "payload_mismatch",
				 err == -ESTALE ? EPERM : -err,
				 "archived payload does not match directive");
			goto done;
		}
		if (held_unload(dir, name, payload, &rep))
			goto done;
		unrestored_forget("unload", name);
		pr_audit("upatch unload: %s already unloaded (no pin)", name);
		rep.ok = true;
		rep.phase = "done";
		rep.category = "already_unloaded";
		strscpy_literal(rep.message, "already unloaded");
		ret = 0;
		goto done;
	}

	/*
	 * Measured before it happens: a detach the register does not know
	 * is what a caller who stops this process, or the TPM's path, at
	 * the right moment would get. The other way round, a detach that
	 * fails after the event leaves a shield the register says is gone,
	 * which the next status reports and the operator can repeat.
	 */
	err = upatch_chain_event_locked(UPATCH_TYPE_SIGNED_BPF, false, "unload",
					name, payload, NULL, rep.chain_after,
					NULL);
	if (err) {
		rep_fail(&rep, "tpm_extend", chain_event_category(err, false),
			 err, "chain extend failed; nothing detached");
		goto done;
	}

	err = remove_pin_dir(name);
	if (err) {
		pr_err("upatch unload: measured, but failed to remove the pin for %s: %s; repeat the unload",
		       name, strerror(-err));
		rep_fail(&rep, "pin", "detach_failed", -err,
			 "pin removal failed after the event was measured");
		goto done;
	}
	pr_info("upatch unload: %s detached and unpinned", name);

	/*
	 * Measured and detached: an attempt after a file that stays finds no
	 * pins and removes the files as above.
	 */
	if (archive_remove(dir, name, false, &rep) ||
	    archive_remove(dir, name, true, &rep))
		goto done;
	rep.ok = true;
	rep.phase = "done";
	rep.tpm_present = rep.chain_after[0] != '\0';
	ret = 0;
done:
	if (dir >= 0)
		close(dir);
	eventlog_unlock(lock);
	if (ret != 0)
		pr_err("upatch unload: %s was not unloaded (phase: %s, category: %s): %s",
		       name[0] ? name : "the directive's upatch",
		       rep.phase ? rep.phase : "?",
		       rep.category ? rep.category : "unknown",
		       rep.message[0] ? rep.message :
		       rep.err ? strerror(rep.err) : "?");
	upatch_close(&u);
	xfree(buf, len + 1);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	return ret;
}

static int cmd_upatch_unload(int argc, const char **argv)
{
	struct op_args args = {};
	struct opt_parser p;
	int err;

	OPT_INIT(&p, "upatch unload", upatch_unload_opts, &upatch_unload_help, argc, argv, 1);
	err = parse_op_args(&p, &args);
	if (err)
		return err == OPT_DONE ? 0 : err;
	return upatch_unload(&args, -1);
}

/*
 * The archive of name in the archive directory dir, open, once it is one
 * a signer can be read from: it parses and its signed name is the one it
 * is filed under. UPATCH_PURGE_NO_ARCHIVE when the name has none, -EXDEV
 * for a mount over it.
 */
static int purge_archive_open(int dir, const char *name, struct upatch *u)
{
	char archive_name[UPATCH_NAME_MAX + 1];
	int fd, ret;

	fd = upatch_archive_open_at(dir, name, false);
	if (fd == -ENOENT)
		return UPATCH_PURGE_NO_ARCHIVE;
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	if (ret)
		return ret;
	upatch_header_name(u, archive_name);
	if (!upatch_name_signed(u) || strcmp(name, archive_name)) {
		upatch_close(u);
		return -EBADMSG;
	}
	return 0;
}

int upatch_purge_check(const char *name)
{
	struct upatch u;
	int dir, lock, ret;

	if (!upatch_name_valid(name))
		return -EINVAL;
	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	/*
	 * Pins a stopped load left record no payload the purge can match to
	 * the archive, and would fail it after the key is gone.
	 */
	ret = undo_unmeasured(NULL, "purge", NULL);
	if (ret) {
		eventlog_unlock(lock);
		return ret;
	}
	dir = upatch_archives_open(false);
	ret = dir < 0 ? dir : purge_archive_open(dir, name, &u);
	if (!ret) {
		ret = cms_check_signers(upatch_signature(&u),
					u.hdr.signature_len);
		upatch_close(&u);
	}
	if (dir >= 0)
		close(dir);
	eventlog_unlock(lock);
	return ret;
}

/*
 * 1 when something may run under a name whose archive does not say what
 * it is: its pin directory, or a jar. A reboot takes both away.
 */
static int purge_name_runs(const char *name)
{
	char jar[PATH_MAX];
	struct stat st;
	int ret;

	ret = upatch_pinned(name);
	if (ret)
		return ret;
	ret = java_agent_path(name, jar, sizeof(jar));
	if (ret)
		return ret;
	if (!lstat(jar, &st))
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

/*
 * An archive no signer can be read from: err, unless nothing runs under
 * its name, which leaves the revocation nothing to unload.
 */
static int purge_no_signer(const char *name, int err)
{
	int runs = purge_name_runs(name);

	if (runs < 0)
		return runs;
	if (runs)
		return err;
	pr_warn("upatch purge: %s.upatch names no signer: %s", name,
		strerror(-err));
	return UPATCH_PURGE_NO_SIGNER;
}

/*
 * The archive directory, opened by the caller before it read anything
 * there, so that a mount over the directory fails before anything is
 * measured or detached.
 */
static int purge_archives_open(const char *op, const char *name)
{
	int dir = upatch_archives_open(false);

	if (dir < 0)
		pr_err("upatch %s: cannot open the archives of %s: %s", op,
		       name, strerror(-dir));
	return dir;
}

/*
 * Take name away under the register lock: detach it when it is loaded,
 * then remove its archive from dir, the archive directory, not from what
 * a path names by the time of the unlink. 1 when it detached something.
 * op names what takes it away in the messages, "purge" or "leave".
 */
static int purge_remove_locked(int dir, const char *op, const char *name,
			       __u32 type, const __u8 *payload, bool loaded,
			       const char *reason)
{
	char entry[NAME_MAX + 1];
	int ret;

	if (loaded && type != UPATCH_TYPE_JAVA) {
		char first[UPATCH_NAME_MAX];
		int n;

		n = upatch_configs_of(name, first, sizeof(first));
		if (n < 0) {
			pr_err("upatch %s: cannot tell which config upatches %s holds: %s; nothing detached",
			       op, name, strerror(-n));
			return n;
		}
		if (n) {
			pr_err("upatch %s: %s holds %d loaded config upatch%s, %s among them; nothing detached",
			       op, name, n, n == 1 ? "" : "es", first);
			return -EBUSY;
		}
	}
	ret = upatch_archive_entry(entry, sizeof(entry), name, false);
	if (ret)
		return ret;
	/* As for unload: the event first, then the detach it describes. */
	if (loaded) {
		ret = upatch_chain_event_locked(type, false, op, name,
						payload, reason, NULL, NULL);
		if (ret)
			return ret;
		ret = type == UPATCH_TYPE_JAVA ? java_agent_retire(name) :
						 remove_pin_dir(name);
		if (ret) {
			pr_err("upatch %s: measured, but failed to remove %s: %s",
			       op, name, strerror(-ret));
			return ret;
		}
	}
	ret = unlinkat(dir, entry, 0) && errno != ENOENT ? -errno : 0;
	if (ret) {
		pr_err("upatch %s: could not remove the archive of %s: %s", op,
		       name, strerror(-ret));
		return ret;
	}
	if (type == UPATCH_TYPE_JAVA)
		java_options_sync(op);
	if (loaded)
		pr_audit("upatch %s: %s detached and its archive removed (reason: %s)",
			 op, name, reason);
	else
		pr_audit("upatch %s: %s archive removed (reason: %s)", op, name,
			 reason);
	return loaded ? 1 : 0;
}

/*
 * 1 when name runs the payload of the archive u, whose signer the purge
 * checked: its pins record that payload, or its jar is the archive's.
 * Pins of another payload or of none have no signer the purge knows, so
 * nothing is detached or removed. A Java jar that is missing or another
 * runs nothing of the archive's, which then goes alone.
 */
static int purge_loaded(const char *name, const struct upatch *u)
{
	int ret;

	if (u->hdr.type == UPATCH_TYPE_JAVA)
		return java_agent_installed(name, u);
	ret = upatch_loaded_as(name, u->hdr.type, u->hdr.payload_sha256);
	if (ret)
		return ret;
	ret = upatch_pinned(name);
	if (ret > 0) {
		pr_err("upatch purge: %s runs another payload than its archive records; nothing detached or removed",
		       name);
		return -ESTALE;
	}
	return ret;
}

static int upatch_purge_locked(int dir, const char *name,
			       const struct cert *signer, const char *reason)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	int loaded, ret;
	struct upatch u;
	__u32 type;

	ret = purge_archive_open(dir, name, &u);
	if (ret < 0)
		return purge_no_signer(name, ret);
	if (ret)
		return ret;
	ret = cms_signed_by(upatch_signature(&u), u.hdr.signature_len, signer);
	loaded = ret == 1 ? purge_loaded(name, &u) : 0;
	memcpy(payload, u.hdr.payload_sha256, sizeof(payload));
	type = u.hdr.type;
	upatch_close(&u);
	if (ret < 0)
		return purge_no_signer(name, ret);
	if (ret != 1)
		return UPATCH_PURGE_OTHER_SIGNER;
	if (loaded < 0)
		return loaded;
	return purge_remove_locked(dir, "purge", name, type, payload, loaded,
				   reason);
}

/*
 * Under the register lock from the archive read to its unlink, as a
 * load and an unload hold it, so that a load of the name that takes the
 * lock after the purge's event is not the one the purge then removes,
 * and with the signer checked on what that read finds. An upgrade may
 * have replaced the archive since the directory scan.
 */
int upatch_purge(const char *name, const struct cert *signer,
		 const char *reason)
{
	int dir, lock, ret;

	if (!upatch_name_valid(name))
		return -EINVAL;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch purge: cannot take the register lock: %s (category: tpm_error); nothing measured or detached",
		       strerror(-lock));
		return lock;
	}
	dir = purge_archives_open("purge", name);
	ret = dir < 0 ? dir : upatch_purge_locked(dir, name, signer, reason);
	if (dir >= 0)
		close(dir);
	eventlog_unlock(lock);
	return ret;
}

/*
 * 1 when the archive of name records the tree with ID tree, 0 when it
 * records another tree or none: root loaded it by hand, or another
 * tree's add did.
 */
static int leave_archive_of(const char *name, const char *tree)
{
	char recorded[TREE_ID_MAX];
	int ret;

	ret = recorded_tree(name, false, recorded);
	if (ret == -ENODATA || ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	return !strcmp(recorded, tree);
}

int upatch_leave(const char *tree, const char *name, __u32 type,
		 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int lock, ret, dir = -1;
	bool loaded = false;

	if (!upatch_name_valid(name))
		return -EINVAL;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch leave: cannot take the register lock: %s (category: tpm_error); nothing measured or detached",
		       strerror(-lock));
		return lock;
	}
	ret = undo_unmeasured(NULL, "leave", NULL);
	if (!ret) {
		ret = upatch_loaded_as(name, type, payload);
		loaded = ret == 1;
	}
	/*
	 * An archive the eventlog records as loaded comes back at the next
	 * boot, on a node that has left the tree by then.
	 */
	if (!ret)
		ret = upatch_archived_as(name, payload);
	if (ret == 1)
		ret = leave_archive_of(name, tree);
	if (ret == 1) {
		dir = purge_archives_open("leave", name);
		ret = dir < 0 ? dir :
		      purge_remove_locked(dir, "leave", name, type, payload,
					  loaded, "tree_leave");
	}
	if (dir >= 0)
		close(dir);
	eventlog_unlock(lock);
	return ret;
}

/*
 * Package installs take the same path as the upatch commands, and take
 * the payload already loaded under the name for one done. A tree sync
 * names its tree, which the load records and the unload checks.
 */
static int install(const char *path, int fd, const char *tree)
{
	const struct op_args args = {
		.file		= path,
		.skip_preflight	= true,
		.loaded_is_done	= true,
		.tree		= tree,
	};

	return upatch_load(&args, fd);
}

int upatch_install(const char *path, const char *tree)
{
	return install(path, -1, tree);
}

/*
 * Read from one file opened below the sealed archive directory, which
 * no mount over the directory or the file leads elsewhere.
 */
static int reload_held(const char *tree, const char *name, const char *shown,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		       bool configs)
{
	char recorded[TREE_ID_MAX], header[UPATCH_NAME_MAX + 1];
	struct upatch_config config;
	bool other_kind = false;
	struct upatch u;
	int dir, fd, ret;

	dir = upatch_archives_open(false);
	if (dir < 0)
		return dir == -ENOENT ? 0 : dir;
	fd = upatch_archive_open_at(dir, name, true);
	close(dir);
	if (fd < 0)
		return fd == -ENOENT ? 0 : fd;
	ret = fd_tree(fd, recorded);
	if (!ret && strcmp(recorded, tree))
		ret = -EPERM;
	if (!ret)
		ret = upatch_open_fd(fd, &u);
	if (!ret) {
		upatch_header_name(&u, header);
		if (strcmp(header, name) ||
		    memneq_explicit(u.hdr.payload_sha256, payload,
				    UPATCH_PAYLOAD_HASH_LEN))
			ret = -ESTALE;
		other_kind = upatch_signed_config(&u, &config) != configs;
		upatch_close(&u);
	}
	if (!ret && !other_kind) {
		if (install(shown, fd, tree)) {
			pr_warn("upatch: %s stays held for the tree %s, its load failed",
				shown, tree);
			ret = -ECANCELED;
		} else {
			pr_audit("upatch: %s is loaded again for the tree %s",
				 shown, tree);
		}
	}
	close(fd);
	return ret;
}

/*
 * A upatch boot restore left out for a reason of its own has told status
 * already, and keeps that. One it deferred had none to tell until the
 * sync that was to load it could not.
 */
static void reload_failed(const char *name, const char *shown)
{
	int ret;

	if (upatch_unrestored_marked(name))
		return;
	ret = upatch_unrestored_note(name, shown,
				     "not loaded by its tree's sync");
	if (ret)
		pr_warn("upatch: cannot mark %s as not loaded: %s", name,
			strerror(-ret));
}

int upatch_reload_held(const char *tree, const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		       bool configs)
{
	const char *shown;
	char buf[PATH_MAX];
	int ret;

	shown = archive_shown(buf, name, true);
	ret = reload_held(tree, name, shown, payload, configs);
	if (ret)
		reload_failed(name, shown);
	/* The load said why it failed, and the sync goes on. */
	return ret == -ECANCELED ? 0 : ret;
}

static int remove_upatch(const char *path, int fd, const char *tree)
{
	const struct op_args args = {
		.file		= path,
		.skip_preflight	= true,
		.tree		= tree,
	};

	return upatch_unload(&args, fd);
}

int upatch_remove(const char *path, const char *tree)
{
	return remove_upatch(path, -1, tree);
}

int upatch_install_fd(const char *path, int fd)
{
	return install(path, fd, NULL);
}

int upatch_remove_fd(const char *path, int fd)
{
	return remove_upatch(path, fd, NULL);
}

/*
 * Source lines from a program's BTF line_info. rec_size is the record
 * stride, since the kernel may grow struct bpf_line_info.
 */
struct li_entry {
	const char	*file;	/* into the BTF string section */
	const char	*src;
	__u32		line;
};

static int li_cmp(const void *a, const void *b)
{
	const struct li_entry *x = a, *y = b;
	int c = strcmp(x->file, y->file);

	if (c)
		return c;
	return (x->line > y->line) - (x->line < y->line);
}

/*
 * line_info is in instruction order, so a source line recurs and lines
 * come out of order; a source view wants unique lines sorted by file.
 */
static __u32 li_collect(const struct btf *btf, const void *recs,
			__u32 rec_size, __u32 n, struct li_entry **out)
{
	struct li_entry *e;
	__u32 i, c = 0, k;

	*out = NULL;
	if (!btf || !recs || n == 0 || rec_size < sizeof(struct bpf_line_info))
		return 0;
	e = xmalloc((size_t)n * sizeof(*e));
	if (!e)
		return 0;
	for (i = 0; i < n; i++) {
		const struct bpf_line_info *li = (const void *)
			((const char *)recs + (size_t)i * rec_size);
		const char *src = btf__name_by_offset(btf, li->line_off);
		const char *file = btf__name_by_offset(btf, li->file_name_off);

		if (src) {
			while (*src == ' ' || *src == '\t')
				src++;
		}
		if (!src || !*src)
			continue;
		e[c].file = (file && *file) ? file : "?";
		e[c].src = src;
		e[c].line = BPF_LINE_INFO_LINE_NUM(li->line_col);
		c++;
	}
	if (c == 0) {
		xfree(e, (size_t)n * sizeof(*e));
		return 0;
	}
	qsort(e, c, sizeof(*e), li_cmp);
	for (i = 0, k = 0; i < c; i++) {
		if (k && e[k - 1].line == e[i].line &&
		    strcmp(e[k - 1].file, e[i].file) == 0)
			continue;	/* same source line, different insns */
		e[k++] = e[i];
	}
	*out = e;
	return k;
}

static void dump_line_info_text(struct li_entry *ents, __u32 k)
{
	const char *last = NULL;
	__u32 i;

	if (k == 0) {
		printf("  (no line info)\n");
		return;
	}
	for (i = 0; i < k; i++) {
		if (!last || strcmp(ents[i].file, last) != 0) {
			printf("  %s:\n", ents[i].file);
			last = ents[i].file;
		}
		printf("    %5u: %s\n", ents[i].line, ents[i].src);
	}
}

static void emit_line_info_json(struct json_emit *e,
				struct li_entry *ents, __u32 k)
{
	__u32 i = 0;

	json_arr_open(e, "files");
	while (i < k) {
		const char *path = ents[i].file;
		__u32 j;

		json_obj_open(e);
		json_kv_string(e, "path", path);
		json_arr_open(e, "lines");
		for (j = i; j < k && strcmp(ents[j].file, path) == 0; j++) {
			json_obj_open(e);
			json_kv_int(e, "line", ents[j].line);
			json_kv_string(e, "src", ents[j].src);
			json_obj_close(e);
		}
		json_arr_close(e);
		json_obj_close(e);
		i = j;
	}
	json_arr_close(e);
}

/*
 * What a map shows, printed or as JSON: what its signed decoder returns,
 * in *doc, or the map as read, *doc NULL, when it has none or raw asks
 * for that.
 */
static int map_decode(const struct map_view *v, bool raw, char **doc,
		      size_t *len, size_t *alloc)
{
	int ret;

	*doc = NULL;
	*len = 0;
	*alloc = 0;
	if (raw)
		return 0;
	ret = upatch_decode_map_json(v, doc, len);
	if (ret == -ENODATA)
		return 0;
	if (ret)
		return ret;
	*alloc = *len + 1;
	while (*len && ((*doc)[*len - 1] == '\n' || (*doc)[*len - 1] == '\r'))
		(*len)--;
	return 0;
}

static int emit_map_json(const char *path, const struct map_view *v,
			 const char *doc, size_t len)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	int ret;

	if (doc)
		return emit_json_record(path, doc, len);
	/* A line of its own says what it is and where it comes from. */
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "upatch", v->upatch);
	upatch_maps_emit_json_fields(&e, v);
	json_obj_close(&e);
	ret = e.err ? e.err : emit_json_record(path, e.buf, e.len);
	xfree(e.buf, e.cap);
	return ret;
}

static int show_one_map(const char *upatch, const char *map,
			const struct map_view *v, bool raw, bool json_output,
			const char *json_path)
{
	size_t len, alloc;
	char *doc;
	int err, ret = 0;

	err = map_decode(v, raw, &doc, &len, &alloc);
	if (err) {
		pr_err("upatch map: cannot decode %s/%s: %s", upatch, map,
		       strerror(-err));
		return 1;
	}
	if (json_output) {
		err = emit_map_json(json_path, v, doc, len);
		if (err && json_path) {
			pr_err("upatch map: append JSON to %s: %s", json_path,
			       strerror(-err));
			ret = 1;
		} else if (err) {
			pr_err("upatch map: print JSON: %s", strerror(-err));
			ret = 1;
		}
	} else {
		if (doc)
			ret = upatch_maps_print_decoded(v, doc, len) ? 1 : 0;
		else
			upatch_maps_print_detail(v);
		if (ferror(stdout))
			ret = 1;
	}
	xfree(doc, alloc);
	return ret;
}

/* How upatch map shows the maps it is asked for, and where. */
struct map_export {
	bool			json;
	const char		*json_path;	/* NULL for standard output */
	bool			json_configured; /* json_path is the config's */
	bool			otel;
	struct otel_opts	otel_opts;
	bool			show_full;
	bool			peek;
	bool			raw;
	/* Of the confidential upatches: their key and, once taken, chain. */
	bool			keyed;
	__u8			key[HPKE_KEY_LEN];
	bool			chained;
	struct records_chain	chain;
};

static void map_export_clear(struct map_export *x)
{
	if (x->chained)
		records_chain_release(&x->chain);
}

/* Whether the map has a pin, so that one that has none opens no interval. */
static bool map_pinned(const char *upatch, const char *map)
{
	char path[PATH_MAX];

	return !upatch_pin_path(path, sizeof(path), upatch, "maps", map, NULL) &&
	       path_exists(path);
}

static int read_one_map(const struct map_export *x, const char *upatch,
			const char *map, __u32 flags, struct map_view *v)
{
	__u32 cap = (x->show_full || x->json || x->otel) ? 0 :
		MAP_ENTRIES_DEFAULT;
	int err;

	err = upatch_maps_read(upatch, map, cap,
			       flags | (x->peek ? MAP_READ_PEEK : 0), v);
	if (err == -ENOENT)
		pr_err("upatch map: %s has no map %s", upatch, map);
	else if (err)
		pr_err("upatch map: cannot read %s/%s: %s", upatch, map,
		       strerror(-err));
	if (err)
		map_view_free(v);
	return err;
}

/*
 * Whether what x shows of a confidential map is an interval of the chain,
 * and drains the map. The receiver of the chain reads the collector or the
 * file the config names. It never sees a file the command line names, nor
 * standard output: an interval that went there alone would read as cut.
 */
static bool opens_interval(const struct map_export *x)
{
	return !x->peek && (x->otel || x->json_configured);
}

static int write_envelope(const char *path, const char *upatch,
			  const char *map, const struct json_emit *line)
{
	int err = emit_json_record(path, line->buf, line->len);

	if (err)
		pr_err("upatch map: write the envelope of %s/%s to %s: %s",
		       upatch, map, path ? path : "standard output",
		       strerror(-err));
	return err;
}

/* To the file the config names and the collector, as far as x asks. */
static int send_envelope(const struct map_export *x, const char *upatch,
			 const char *map, const struct json_emit *line)
{
	int err, ret = 0;

	if (x->json_configured)
		ret = write_envelope(x->json_path, upatch, map, line);
	if (x->otel) {
		err = upatch_maps_otel_send_sealed(&x->otel_opts, upatch,
						   line->buf, line->len);
		if (err) {
			pr_err("upatch map: OTLP export %s/%s: %s", upatch, map,
			       strerror(-err));
			ret = err;
		}
	}
	return ret;
}

/* The chain the intervals of this command go on, taken at the first. */
static int take_chain(struct map_export *x)
{
	int ret;

	if (x->chained)
		return 0;
	ret = state_dir_open(RECORDS_STATE_DIR, true);
	if (ret < 0)
		pr_err("upatch map: open %s/%s: %s", VAR_LIB,
		       RECORDS_STATE_DIR, strerror(-ret));
	else
		ret = records_chain_take(&x->chain, ret);
	x->chained = !ret;
	return ret;
}

/* Read the map into s, and into the line that carries s. */
static int seal_map(const struct map_export *x, const char *upatch,
		    const char *map, struct sealed_map *s,
		    struct json_emit *line)
{
	bool interval = opens_interval(x);
	struct map_view v = {};
	int err;

	err = read_one_map(x, upatch, map, MAP_READ_SEALED |
			   (interval ? 0 : MAP_READ_PEEK), &v);
	if (err)
		return err;
	err = sealed_map_make(&v, x->raw, x->key, interval ? x->chain.seq : 0,
			      interval ? x->chain.before : NULL, s);
	map_view_free(&v);
	if (err) {
		pr_err("upatch map: cannot seal %s/%s: %s", upatch, map,
		       strerror(-err));
		return err;
	}
	line->max = s->text_size + JSON_MAX_BYTES;
	sealed_map_emit(line, upatch, map, s);
	if (line->err)
		pr_err("upatch map: cannot encode the envelope of %s/%s: %s",
		       upatch, map, strerror(-line->err));
	return line->err;
}

/*
 * A map of a confidential upatch leaves in an envelope alone. An interval
 * is opened before the map is drained and sealed once the receiver has the
 * envelope: an export that fails in between leaves an interval that names
 * what was lost. A look leaves the records to the exporter and is outside
 * the chain.
 */
static int export_sealed_map(struct map_export *x, const char *upatch,
			     const char *map)
{
	bool interval = opens_interval(x);
	struct json_emit line = {};
	struct sealed_map s = {};
	int err, ret = 0;
	bool made;

	if (!x->keyed && records_key("upatch map", upatch, x->key))
		return 1;
	x->keyed = true;
	if (interval) {
		if (!map_pinned(upatch, map)) {
			pr_err("upatch map: %s has no map %s", upatch, map);
			return 1;
		}
		err = take_chain(x);
		if (!err)
			err = records_interval_open(&x->chain);
		if (err) {
			pr_err("upatch map: %s/%s is not exported: its interval cannot be opened in the TPM: %s",
			       upatch, map, strerror(-err));
			return 1;
		}
	}
	err = seal_map(x, upatch, map, &s, &line);
	made = !err;
	if (made)
		err = send_envelope(x, upatch, map, &line);
	if (!err && interval)
		err = records_interval_seal(&x->chain, s.envelope, s.len);
	if (err && interval)
		pr_err("upatch map: interval %llu, of %s/%s, stays open in the TPM: a receiver counts it as lost",
		       x->chain.seq, upatch, map);
	/* After the seal: a full disk or a closed pipe here loses no interval. */
	if (made && !x->json_configured && (x->json || !x->otel))
		ret = write_envelope(x->json_path, upatch, map, &line);
	sealed_map_free(&s);
	xfree(line.buf, line.cap);
	return err || ret ? 1 : 0;
}

/* 1 when upatch shows its maps sealed alone, 0 when not, or -errno. */
static int upatch_is_confidential(const char *upatch)
{
	int dir, ret;

	dir = upatch_pins_open(upatch);
	if (dir < 0)
		return dir;
	ret = upatch_pins_confidential(dir);
	close(dir);
	return ret;
}

static int export_one_map(struct map_export *x, const char *upatch,
			  const char *map)
{
	struct map_view v = {};
	int err, ret = 0;

	/* What cannot tell fails the read too, which looks again. */
	if (upatch_is_confidential(upatch) > 0)
		return export_sealed_map(x, upatch, map);
	if (read_one_map(x, upatch, map, 0, &v))
		return 1;
	if (x->json || !x->otel)
		ret = show_one_map(upatch, map, &v, x->raw, x->json,
				   x->json_path);
	if (x->otel) {
		__u32 decoder_signal;

		err = upatch_decode_map_signal(&v, &decoder_signal);
		if (err == -ENODATA)
			err = upatch_maps_otel_send(&v, OTEL_AUTO,
						    &x->otel_opts);
		else if (!err)
			err = upatch_maps_otel_send_decoded(&v, decoder_signal,
							    &x->otel_opts);
		if (err) {
			pr_err("upatch map: OTLP export %s/%s: %s", upatch, map,
			       strerror(-err));
			ret = 1;
		}
	}
	map_view_free(&v);
	return ret;
}

/*
 * An OTLP export takes the map_export settings, and the tenant token
 * when tenant.token_file names one.
 */
static int map_export_settings(const struct config *cfg,
			       char token[TENANT_TOKEN_SIZE],
			       struct otel_opts *opts)
{
	if (cfg->map_export_otel_endpoint[0])
		opts->endpoint = cfg->map_export_otel_endpoint;
	opts->allow_insecure = cfg->map_export_otel_insecure;
	opts->retries = cfg->map_export_otel_retries;
	opts->log_record_max_bytes = cfg->map_export_log_record_max_bytes;
	opts->otlp_max_bytes = cfg->map_export_otlp_max_bytes;
	if (cfg->map_export_s3_uri[0])
		opts->s3_uri = cfg->map_export_s3_uri;
	if (otel_tenant_token_load(cfg, "upatch map", token))
		return 1;
	opts->tenant_token = token[0] ? token : NULL;
	return 0;
}

static int map_export_config_load(struct config *cfg)
{
	int err = config_load(cfg);

	if (err) {
		pr_err("upatch map: load export configuration: %s",
		       strerror(-err));
		return 1;
	}
	if (!cfg->map_export_valid) {
		pr_err("upatch map: invalid map_export configuration");
		return 1;
	}
	return 0;
}

static int cmd_upatch_map(int argc, const char **argv)
{
	struct config export_cfg __cleanup(config_clear) = {};
	char tenant_token[TENANT_TOKEN_SIZE] __sensitive
		__cleanup(otel_tenant_token_wipe) = {};
	struct map_export x __cleanup(map_export_clear) = {
		.otel_opts = {
			.retries = 3,
		},
	};
	const char *upatch = NULL, *map = NULL;
	struct map_summary *list = NULL;
	bool all = false;
	struct opt_parser p;
	int ret = 0, opt;
	size_t n = 0;

	OPT_INIT(&p, "upatch map", upatch_map_opts, &upatch_map_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_MAP_ALL:
			all = true;
			break;
		case UPATCH_MAP_JSON:
			x.json = true;
			x.json_path = p.value;
			break;
		case UPATCH_MAP_SHOW_FULL:
			x.show_full = true;
			break;
		case UPATCH_MAP_PEEK:
			x.peek = true;
			break;
		case UPATCH_MAP_RAW:
			x.raw = true;
			break;
		case UPATCH_MAP_OTEL:
			x.otel = true;
			break;
		case OPT_ARG:
			if (map) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			if (upatch)
				map = p.value;
			else
				upatch = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (all) {
		if (map_export_config_load(&export_cfg))
			return 1;
		if (!x.json && export_cfg.map_export_json_path[0]) {
			x.json_path = export_cfg.map_export_json_path;
			x.json_configured = true;
			x.json = true;
		}
		if (!x.otel && export_cfg.map_export_otel_endpoint[0])
			x.otel = true;
		if (x.otel && map_export_settings(&export_cfg, tenant_token,
						  &x.otel_opts))
			return 1;
	}

	/*
	 * A serializer hands each record to one reader. Only an export takes
	 * them, so that a look at a map leaves them to the export timer.
	 */
	if (!all && !x.json_path && !x.otel)
		x.peek = true;

	if (all && (upatch || map)) {
		opt_usage(&p, "--all does not accept positional arguments");
		return EXIT_USAGE;
	}
	if (x.otel && !all && (!upatch || !map)) {
		opt_usage(&p, "--otel requires <upatch> and <map>");
		return EXIT_USAGE;
	}
	if (x.raw && (!map || x.otel)) {
		opt_usage(&p, "--raw requires <upatch> and <map>, and no --otel");
		return EXIT_USAGE;
	}
	if (upatch) {
		int loaded;

		if (!upatch_name_valid(upatch)) {
			opt_usage(&p, "invalid upatch name '%s'", upatch);
			return EXIT_USAGE;
		}
		/* A Java upatch is loaded with no pins, and has no maps. */
		loaded = upatch_pinned(upatch);
		if (!loaded && java_agent_loaded(upatch))
			loaded = 1;
		if (loaded < 0) {
			pr_err("upatch map: cannot read the pins of %s: %s",
			       upatch, strerror(-loaded));
			return 1;
		}
		if (!loaded) {
			pr_err("upatch map: %s is not loaded", upatch);
			return 1;
		}
	}
	if (upatch && map) {
		/* --all loaded the configuration above; one map loads it here. */
		if (x.otel && (map_export_config_load(&export_cfg) ||
			       map_export_settings(&export_cfg, tenant_token,
						   &x.otel_opts)))
			return 1;
		return export_one_map(&x, upatch, map);
	}

	if (all) {
		size_t k;

		upatch_maps_list_all(&list, &n);
		for (k = 0; k < n; k++) {
			if (export_one_map(&x, list[k].upatch, list[k].name) != 0)
				ret = 1;
		}
		map_summary_free(list, n);
		return ret;
	}

	if (upatch) {
		upatch_maps_list_one(upatch, &list, &n);
	} else {
		upatch_maps_list_all(&list, &n);
	}

	if (x.json) {
		struct json_emit e = { .max = JSON_MAX_BYTES };
		size_t k;

		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_arr_open(&e, "maps");
		for (k = 0; k < n; k++) {
			json_obj_open(&e);
			json_kv_string(&e, "upatch", list[k].upatch);
			json_kv_string(&e, "name", list[k].name);
			json_kv_string(&e, "type",
				       list[k].type_name);
			json_kv_int(&e, "max_entries",
				    list[k].max_entries);
			if (list[k].n_cpus > 1)
				json_kv_int(&e, "n_cpus",
					    list[k].n_cpus);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		json_obj_close(&e);
		if (e.err) {
			pr_err("upatch map: cannot encode the JSON: %s",
			       strerror(-e.err));
			ret = 1;
		} else {
			int err = emit_json_record(x.json_path, e.buf, e.len);

			if (err) {
				if (x.json_path)
					pr_err("upatch map: append JSON to %s: %s",
					       x.json_path, strerror(-err));
				else
					pr_err("upatch map: print JSON: %s",
					       strerror(-err));
				ret = 1;
			}
		}
		xfree(e.buf, e.cap);
	} else {
		upatch_maps_print_summary(list, n);
	}
	map_summary_free(list, n);
	return ret;
}

struct upatch_get_ctx {
	const char	*upatch;
	__u32		prog_id;
	char		location[UPATCH_LOCATION_MAX];
	char		loaded_at[32];
	char		payload[65];
	bool		is_config;
	struct upatch_config config;	/* the slot a config fills */
	int		missed_ret;	/* of upatch_each_link_misses() */
	__u64		missed;		/* the sum over progs */
	__u32		nr_counted;	/* progs that count missed runs */
	struct upatch_link_misses *progs;	/* every link */
	__u32		nr_progs;
	__u32		progs_cap;
	struct li_entry	*ents;	/* sorted unique source lines */
	__u32		n_ents;
	__u32		n_recs;	/* raw line_info record count, for free() */
	struct btf	*btf;
	bool		confidential;	/* its maps are shown sealed to key */
	__u8		key[HPKE_KEY_LEN];
};

static void upatch_get_ctx_free(struct upatch_get_ctx *c)
{
	xfree(c->progs, (size_t)c->progs_cap * sizeof(*c->progs));
	c->progs = NULL;
	c->nr_progs = 0;
	c->progs_cap = 0;
	xfree(c->ents, (size_t)c->n_recs * sizeof(*c->ents));
	btf__free(c->btf);
	c->ents = NULL;
	c->btf = NULL;
}

static int keep_link_misses(const struct upatch_link_misses *m, void *ctx)
{
	struct upatch_get_ctx *c = ctx;
	struct upatch_link_misses *grown;
	__u32 cap;

	if (c->nr_progs == c->progs_cap) {
		cap = c->progs_cap ? 2 * c->progs_cap : 4;
		grown = xreallocarray(c->progs, c->progs_cap, cap, sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		c->progs = grown;
		c->progs_cap = cap;
	}
	c->progs[c->nr_progs++] = *m;
	c->missed += m->missed;
	c->nr_counted += m->counted;
	return 0;
}

/* Missing line_info is not a failure: the rest of the get still renders. */
static int upatch_get_collect(const char *want, struct upatch_get_ctx *c)
{
	struct bpf_prog_info info = {};
	const struct btf *vbtf;
	void *recs = NULL;
	size_t recs_sz = 0;
	__u32 len, nr, rec_size, btf_id;
	int prog_fd = -1, ret = 0;

	c->upatch = want;
	c->ents = NULL;
	c->n_ents = 0;
	c->n_recs = 0;
	c->btf = NULL;
	c->location[0] = '\0';
	c->loaded_at[0] = '\0';
	c->payload[0] = '\0';
	c->prog_id = 0;
	c->missed_ret = 0;
	c->missed = 0;
	c->nr_counted = 0;
	c->progs = NULL;
	c->nr_progs = 0;
	c->progs_cap = 0;

	/* A upatch of serializers alone has no attach program to describe. */
	ret = upatch_first_prog_id(want, &c->prog_id);
	if (ret && ret != -ENOENT)
		return ret;
	upatch_loaded_at(want, c->loaded_at, sizeof(c->loaded_at));
	upatch_payload_sha256(want, c->payload, sizeof(c->payload));
	ret = upatch_pin_config(want, &c->config);
	if (ret && ret != -ENODATA)
		return ret;
	c->is_config = !ret;
	if (c->is_config &&
	    upatch_resolve_location(NULL, want, c->location,
				    sizeof(c->location)))
		strscpy_literal(c->location, "?");

	if (!c->prog_id)
		return 0;
	if (kernel_btf_vmlinux(&vbtf, NULL))
		vbtf = NULL;
	if (upatch_resolve_location(vbtf, want, c->location,
				    sizeof(c->location)))
		strscpy_literal(c->location, "?");
	c->missed_ret = upatch_each_link_misses(vbtf, want, keep_link_misses, c);

	prog_fd = bpf_prog_get_fd_by_id(c->prog_id);
	if (prog_fd < 0)
		return -errno;
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		close(prog_fd);
		return ret;
	}
	nr = info.nr_line_info;
	rec_size = info.line_info_rec_size;
	btf_id = info.btf_id;
	if (nr == 0 || btf_id == 0 || rec_size == 0) {
		close(prog_fd);
		return 0;	/* no source -- still a usable get */
	}
	recs_sz = (size_t)nr * rec_size;
	recs = xmalloc(recs_sz);
	if (!recs) {
		close(prog_fd);
		return -ENOMEM;
	}
	memset(&info, 0, sizeof(info));
	info.nr_line_info = nr;
	info.line_info_rec_size = rec_size;
	info.line_info = ptr_to_u64(recs);
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		xfree(recs, recs_sz);
		close(prog_fd);
		return ret;
	}
	close(prog_fd);
	c->btf = btf__load_from_kernel_by_id(btf_id);
	if (!c->btf) {
		xfree(recs, recs_sz);
		return -errno;
	}
	c->n_recs = nr;
	c->n_ents = li_collect(c->btf, recs, rec_size, nr, &c->ents);
	xfree(recs, recs_sz);
	return 0;
}

/* One map of the upatch and what a peek at it read. */
struct get_map_row {
	const struct map_summary *m;
	int		err;
	bool		counted;	/* read entry by entry */
	struct map_view	v;
	struct sealed_map sealed;	/* in place of v, when confidential */
};

/* An envelope is for a program: the text does not read the map for one. */
static void get_sealed_row(const struct upatch_get_ctx *c, __u32 map_cap,
			   struct get_map_row *r)
{
	r->err = upatch_maps_read(c->upatch, r->m->name, map_cap,
				  MAP_READ_PEEK | MAP_READ_SEALED, &r->v);
	if (!r->err)
		r->err = sealed_map_make(&r->v, true, c->key, 0, NULL,
					 &r->sealed);
	map_view_free(&r->v);
}

static void get_map_rows(const struct upatch_get_ctx *c,
			 const struct map_summary *maps, size_t nm,
			 __u32 map_cap, bool json, struct get_map_row *rows)
{
	size_t k;

	for (k = 0; k < nm; k++) {
		struct get_map_row *r = &rows[k];

		r->m = &maps[k];
		if (c->confidential) {
			if (json)
				get_sealed_row(c, map_cap, r);
			continue;
		}
		r->err = upatch_maps_read(c->upatch, maps[k].name, map_cap,
					  MAP_READ_PEEK, &r->v);
		r->counted = !r->err && !r->v.serialized && !r->v.skipped;
	}
}

static void get_map_rows_free(struct get_map_row *rows, size_t nm)
{
	size_t k;

	for (k = 0; rows && k < nm; k++) {
		map_view_free(&rows[k].v);
		sealed_map_free(&rows[k].sealed);
	}
	xfree(rows, nm * sizeof(*rows));
}

static void render_maps_text(const struct get_map_row *rows, size_t nm,
			     bool confidential)
{
	size_t w_name = NAME_COLUMN_MIN, w_type = strlen("TYPE"), k;
	char entries[16];

	printf("\nMaps (%zu):\n", nm);
	if (!nm) {
		printf("  none\n");
		return;
	}
	for (k = 0; k < nm; k++) {
		w_name = max(w_name, strlen(rows[k].m->name));
		w_type = max(w_type, strlen(rows[k].m->type_name));
	}
	printf("  %-*s  %-*s  %-11s  %s\n", (int)w_name, "NAME", (int)w_type,
	       "TYPE", "MAX ENTRIES", "ENTRIES");
	for (k = 0; k < nm; k++) {
		if (confidential)
			strscpy_literal(entries, "sealed");
		else if (rows[k].err)
			strscpy_literal(entries, "?");
		else if (!rows[k].counted)
			strscpy_literal(entries, "none");
		else if (strsprintf(entries, sizeof(entries), "%u%s",
				    rows[k].v.n_entries,
				    rows[k].v.truncated ? "+" : "") < 0)
			strscpy_literal(entries, "?");
		printf("  %-*s  %-*s  %-11u  %s\n", (int)w_name,
		       rows[k].m->name, (int)w_type, rows[k].m->type_name,
		       rows[k].m->max_entries, entries);
	}
}

static void render_programs_text(const struct upatch_get_ctx *c)
{
	size_t width = NAME_COLUMN_MIN;
	char missed[24];
	__u32 i;

	printf("\nPrograms (%u):\n", c->missed_ret ? 0 : c->nr_progs);
	if (c->missed_ret) {
		printf("  unavailable: %s\n", strerror(-c->missed_ret));
		return;
	}
	if (!c->nr_progs) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < c->nr_progs; i++)
		width = max(width, strlen(c->progs[i].location));
	printf("  %-*s  %-10s  %s\n", (int)width, "LOCATION", "PROGRAM ID",
	       "MISSED");
	for (i = 0; i < c->nr_progs; i++) {
		const struct upatch_link_misses *m = &c->progs[i];

		if (!m->counted)
			strscpy_literal(missed, "none");
		else if (strsprintf(missed, sizeof(missed), "%llu",
				    m->missed) < 0)
			strscpy_literal(missed, "?");
		printf("  %-*s  %-10u  %s\n", (int)width,
		       m->location[0] ? m->location : "?", m->prog_id, missed);
	}
}

static void render_get_text(const struct upatch_get_ctx *c,
			    const struct get_map_row *rows, size_t nm,
			    bool source)
{
	__s64 age = c->loaded_at[0] ? upatch_age_sec(c->loaded_at) : -1;
	char age_s[16];

	printf("%-22s %s\n", "Name:", c->upatch);
	printf("%-22s %s\n", "Location:",
	       c->location[0] ? c->location : "none");
	if (c->prog_id)
		printf("%-22s %u\n", "Program ID:", c->prog_id);
	else
		printf("%-22s none\n", "Program ID:");
	printf("%-22s %s\n", "Loaded at:",
	       c->loaded_at[0] ? c->loaded_at : "?");
	if (age < 0 || format_duration((long)age, age_s, sizeof(age_s)))
		strscpy_literal(age_s, "?");
	printf("%-22s %s\n", "Age:", age_s);
	printf("%-22s %s\n", "Payload sha256:",
	       c->payload[0] ? c->payload : "?");
	if (c->is_config) {
		printf("%-22s %s\n", "Config base:", c->config.base);
		printf("%-22s %s\n", "Config map:", c->config.map);
		printf("%-22s %u\n", "Config key:", c->config.key);
	}
	if (c->missed_ret)
		printf("%-22s ?\n", "Missed runs:");
	else if (!c->nr_counted)
		printf("%-22s none\n", "Missed runs:");
	else
		printf("%-22s %llu\n", "Missed runs:", c->missed);

	render_programs_text(c);
	render_maps_text(rows, nm, c->confidential);
	if (!source)
		return;
	printf("\nSource:\n");
	if (!c->prog_id)
		printf("  none\n");
	else if (c->n_ents == 0)
		printf("  none: built without clang -g\n");
	else
		dump_line_info_text(c->ents, c->n_ents);
}

static void emit_programs_json(struct json_emit *e,
			       const struct upatch_get_ctx *c)
{
	__u32 i;

	if (!c->missed_ret && c->nr_counted)
		json_kv_u64(e, "missed_runs", c->missed);
	else
		json_kv_null(e, "missed_runs");
	json_arr_open(e, "programs");
	for (i = 0; !c->missed_ret && i < c->nr_progs; i++) {
		const struct upatch_link_misses *m = &c->progs[i];

		json_obj_open(e);
		if (m->location[0])
			json_kv_string(e, "location", m->location);
		else
			json_kv_null(e, "location");
		json_kv_int(e, "program_id", m->prog_id);
		if (m->counted)
			json_kv_u64(e, "missed_runs", m->missed);
		else
			json_kv_null(e, "missed_runs");
		json_obj_close(e);
	}
	json_arr_close(e);
}

static int render_get_json(const char *cmd, const struct upatch_get_ctx *c,
			   const struct get_map_row *rows, size_t nm,
			   struct seal_output *out)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	__s64 age = c->loaded_at[0] ? upatch_age_sec(c->loaded_at) : -1;
	size_t k;
	int err, ret = 0;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_obj_open_key(&e, "upatch");
	json_kv_string(&e, "name", c->upatch);
	if (c->location[0])
		json_kv_string(&e, "location", c->location);
	else
		json_kv_null(&e, "location");
	if (c->prog_id)
		json_kv_int(&e, "program_id", c->prog_id);
	else
		json_kv_null(&e, "program_id");
	if (c->loaded_at[0])
		json_kv_string(&e, "loaded_at", c->loaded_at);
	else
		json_kv_null(&e, "loaded_at");
	if (age >= 0)
		json_kv_int(&e, "age_sec", age);
	else
		json_kv_null(&e, "age_sec");
	if (c->payload[0])
		json_kv_string(&e, "payload_sha256", c->payload);
	else
		json_kv_null(&e, "payload_sha256");
	if (c->is_config) {
		json_kv_string(&e, "config_base", c->config.base);
		json_kv_string(&e, "config_map", c->config.map);
		json_kv_u64(&e, "config_key", c->config.key);
	} else {
		json_kv_null(&e, "config_base");
		json_kv_null(&e, "config_map");
		json_kv_null(&e, "config_key");
	}
	emit_programs_json(&e, c);
	json_obj_open_key(&e, "source");
	emit_line_info_json(&e, c->ents, c->n_ents);
	json_obj_close(&e);
	json_arr_open(&e, "maps");
	for (k = 0; k < nm; k++) {
		if (!rows[k].err && !c->confidential) {
			upatch_maps_emit_json_object(&e, &rows[k].v);
			continue;
		}
		json_obj_open(&e);
		json_kv_string(&e, "name", rows[k].m->name);
		json_kv_string(&e, "type", rows[k].m->type_name);
		json_kv_int(&e, "max_entries", rows[k].m->max_entries);
		if (rows[k].err)
			json_kv_string(&e, "error", strerror(-rows[k].err));
		else
			json_kv_string(&e, "envelope", rows[k].sealed.text);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);	/* upatch */
	json_obj_close(&e);	/* root */
	if (e.err) {
		pr_err("%s: cannot encode the JSON: %s", cmd,
		       strerror(-e.err));
		ret = 1;
	} else if (out) {
		err = seal_output_commit(out, e.buf, strlen(e.buf));
		out = NULL;
		if (err) {
			pr_err("%s: write the --get file: %s", cmd,
			       strerror(-err));
			ret = 1;
		}
	} else if (report_write(cmd, "-", e.buf, 0)) {
		ret = 1;
	}
	if (out)
		seal_output_close(out);
	xfree(e.buf, e.cap);
	return ret;
}

/*
 * What `upatch get` prints of want, already checked for a safe name. out,
 * which this closes whatever happens, takes the JSON form, and NULL is
 * standard output.
 */
static int upatch_get_show(const char *cmd, const char *want, bool json,
			   bool show_full, bool source,
			   struct seal_output *out)
{
	struct map_summary *maps = NULL;
	struct upatch_get_ctx ctx = {};
	struct get_map_row *rows;
	size_t nm = 0;
	__u32 map_cap;
	int ret;

	ret = upatch_pinned(want);
	if (ret <= 0) {
		if (ret)
			pr_err("%s: cannot read the pins of %s: %s", cmd,
			       want, strerror(-ret));
		else
			pr_err("%s: %s is not loaded", cmd, want);
		if (out)
			seal_output_close(out);
		return 1;
	}
	ret = upatch_get_collect(want, &ctx);
	if (!ret) {
		ret = upatch_is_confidential(want);
		ctx.confidential = ret > 0;
	}
	if (ret < 0)
		pr_err("%s: cannot read %s: %s", cmd, want, strerror(-ret));
	else if (ctx.confidential)
		ret = records_key(cmd, want, ctx.key);
	if (ret) {
		upatch_get_ctx_free(&ctx);
		if (out)
			seal_output_close(out);
		return 1;
	}
	upatch_maps_list_one(want, &maps, &nm);
	map_cap = show_full ? 0 : MAP_ENTRIES_DEFAULT;
	rows = nm ? xcalloc(nm, sizeof(*rows)) : NULL;
	if (nm && !rows) {
		pr_err("%s: out of memory", cmd);
		ret = 1;
	} else {
		get_map_rows(&ctx, maps, nm, map_cap, json, rows);
		if (json) {
			ret = render_get_json(cmd, &ctx, rows, nm, out);
			out = NULL;
		} else {
			render_get_text(&ctx, rows, nm, source);
			ret = ferror(stdout) ? 1 : 0;
		}
	}
	if (out)
		seal_output_close(out);

	get_map_rows_free(rows, nm);
	map_summary_free(maps, nm);
	upatch_get_ctx_free(&ctx);
	return ret;
}

static int cmd_upatch_get(int argc, const char **argv)
{
	const char *want = NULL;
	bool json = false, show_full = false, source = false;
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "upatch get", upatch_get_opts, &upatch_get_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_GET_JSON:
			json = true;
			break;
		case UPATCH_GET_SHOW_FULL:
			show_full = true;
			break;
		case UPATCH_GET_SOURCE:
			source = true;
			break;
		case OPT_ARG:
			if (want) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			want = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!want) {
		opt_usage(&p, "takes <name>");
		return EXIT_USAGE;
	}
	if (!upatch_name_valid(want)) {
		opt_usage(&p, "invalid name '%s'", want);
		return EXIT_USAGE;
	}
	return upatch_get_show("upatch get", want, json, show_full, source,
			       NULL);
}

enum upatch_reconcile_opt {
	UPATCH_RECONCILE_REPORT,
};

static const struct opt_spec upatch_reconcile_opts[] = {
	[UPATCH_RECONCILE_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report; - for standard output" },
};

static const struct help_section upatch_reconcile_sections[] = {
	HELP_OPTIONS("options:", upatch_reconcile_opts),
};

static const struct help upatch_reconcile_help = {
	.usage   = "shirudo upatch reconcile [--report <path>]",
	.summary = "Attach each loaded XDP and tcx upatch to the devices its "
		   "signed classes\nselect and that it is not attached to yet, "
		   "and remove the pins of devices\nthat are gone. One pass; "
		   "udev and a timer run it (target).",
	.sections   = upatch_reconcile_sections,
	.n_sections = ARRAY_SIZE(upatch_reconcile_sections),
	.footer  =
"Examples:\n"
"  shirudo upatch reconcile\n"
"  shirudo upatch reconcile --report -",
};

struct xdp_work {
	char			name[UPATCH_NAME_MAX + 1];
	__u8			payload[UPATCH_PAYLOAD_HASH_LEN];
	struct upatch		u;
	struct prog_spec	*specs;
};

static void xdp_work_free(struct xdp_work *work, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		prog_specs_free(work[i].specs, work[i].u.hdr.nr_progs);
		upatch_close(&work[i].u);
	}
	xfree(work, size_mul(count, sizeof(*work)));
}

/* Whether this boot's records hold the upatch with the payload pinned now. */
static int pin_is_measured(const char *name, __u8 *payload, bool *held)
{
	struct measured_set *set;
	int ret;

	*held = false;
	ret = measured_set_boot(&set);
	if (ret)
		return ret;
	*held = upatch_pin_measured(set, name, payload);
	measured_set_free(set);
	return 0;
}

static int reconcile_read(struct xdp_work *w)
{
	if (upatch_pin_payload(w->name, w->payload))
		return -ENODATA;
	return upatch_archive_specs(w->name, w->payload, &w->u, &w->specs);
}

static int reconcile_fail_verify(const char *name, int err,
				 struct op_report *rep)
{
	if (err == -ESTALE || err == -ENODATA) {
		pr_err("upatch reconcile: the archive of %s is not what was loaded (tampered)",
		       name);
		rep_fail(rep, "pre_flight", "tampered", 0,
			 "archive differs from the loaded payload");
	} else {
		pr_err("upatch reconcile: cannot check %s: %s", name,
		       strerror(-err));
		rep_fail(rep, "pre_flight", "unknown", err, "archive check failed");
	}
	return 1;
}

static int reconcile_records_failed(int err, struct op_report *rep)
{
	pr_err("upatch reconcile: cannot read this boot's records: %s",
	       strerror(-err));
	rep_fail(rep, "pre_flight", "tpm_error", err,
		 "cannot read this boot's records");
	return 1;
}

/*
 * A load in progress has pins before it has an archive, and one that died
 * leaves pins without a record, which status reports as such. Only the
 * register lock tells those from a upatch the records hold whose archive
 * has changed, which is the one this refuses.
 */
static int reconcile_open(struct xdp_work *w, bool *skip,
			  struct op_report *rep)
{
	bool held;
	int lock, ret;

	*skip = false;
	if (!reconcile_read(w))
		return 0;
	lock = eventlog_lock();
	if (lock < 0) {
		rep_fail(rep, "pre_flight", "tpm_error", lock,
			 "cannot take the register lock");
		return 1;
	}
	ret = pin_is_measured(w->name, w->payload, &held);
	if (ret) {
		eventlog_unlock(lock);
		return reconcile_records_failed(ret, rep);
	}
	if (!held) {
		*skip = true;
		eventlog_unlock(lock);
		return 0;
	}
	ret = reconcile_read(w);
	eventlog_unlock(lock);
	return ret ? reconcile_fail_verify(w->name, ret, rep) : 0;
}

struct xdp_collect {
	struct xdp_work		*work;
	size_t			nr;
	struct op_report	*rep;
};

static int collect_one(const char *name, void *ctx)
{
	struct xdp_collect *c = ctx;
	struct xdp_work *grown, *w;
	struct upatch_pins pins;
	bool skip;
	int ret;

	ret = upatch_pins_read(name, &pins);
	if (ret && ret != -ENOENT) {
		rep_fail(c->rep, "pre_flight", "unknown", -ret,
			 "cannot read the pins of a upatch");
		return 1;
	}
	if (ret || !pins.nr_device_progs)
		return 0;
	grown = xreallocarray(c->work, c->nr, c->nr + 1, sizeof(*c->work));
	if (!grown) {
		rep_fail(c->rep, "pre_flight", "unknown", ENOMEM, "out of memory");
		return 1;
	}
	c->work = grown;
	w = &c->work[c->nr];
	memset(w, 0, sizeof(*w));
	if (strscpy(w->name, name, sizeof(w->name)) < 0) {
		rep_fail(c->rep, "pre_flight", "unknown", ENAMETOOLONG,
			 "upatch name too long");
		return 1;
	}
	ret = reconcile_open(w, &skip, c->rep);
	if (!ret && !skip)
		c->nr++;
	return ret;
}

static int reconcile_collect(struct xdp_work **out, size_t *count,
			     struct op_report *rep)
{
	struct xdp_collect c = { .rep = rep };
	int ret;

	*out = NULL;
	*count = 0;
	ret = upatch_each_pinned(collect_one, &c);
	if (ret < 0) {
		rep_fail(rep, "pre_flight", "unknown", -ret,
			 "cannot read the pin directory");
		ret = 1;
	}
	if (ret) {
		xdp_work_free(c.work, c.nr);
		return ret;
	}
	*out = c.work;
	*count = c.nr;
	return 0;
}

struct link_scan {
	const char	*name;
	__u32	next;
	bool	dead;
	bool	collect;
};

/* The kernel clears a link's ifindex for good when its device goes away. */
static bool device_link_dead(const struct bpf_link_info *info)
{
	if (info->type == BPF_LINK_TYPE_XDP)
		return !info->xdp.ifindex;
	return info->type == BPF_LINK_TYPE_TCX && !info->tcx.ifindex;
}

static int scan_link(__u32 index, const char *pin,
		     const struct bpf_link_info *info, void *ctx)
{
	struct link_scan *scan = ctx;

	if (device_link_dead(info)) {
		scan->dead = true;
		if (scan->collect) {
			int grant __cleanup(pin_grant_close) = -1;

			grant = pin_grant_open(scan->name);

			if (grant < 0)
				return grant;
			if (unlink(pin))
				return -errno;
			pr_info("%s: removed %s, its device is gone",
				info->type == BPF_LINK_TYPE_TCX ? "tcx" : "xdp",
				pin);
			return 0;
		}
	}
	if (index == UINT32_MAX)
		return -EOVERFLOW;
	if (index >= scan->next)
		scan->next = index + 1;
	return 0;
}

static int reconcile_attach(int prog_fd, const char *name,
			    const struct prog_spec *spec,
			    const struct xdp_device *dev, __u32 *next,
			    struct op_report *rep)
{
	char dir[PATH_MAX], pin[PATH_MAX + 32];
	int ret;

	if (*next == UINT32_MAX ||
	    upatch_pin_path(dir, sizeof(dir), name, NULL) ||
	    upatch_link_pin(pin, sizeof(pin), dir, *next)) {
		rep_fail(rep, "link_create", "unknown", ENAMETOOLONG,
			 "no pin name left for the link");
		return 1;
	}
	ret = device_attach_one(prog_fd, spec, dev, pin);
	if (!ret) {
		(*next)++;
		pr_audit("%s: %s attached to %s (ifindex %u, class %u)",
			 kind_is_tcx(spec->kind) ? "tcx" : "xdp", name,
			 dev->name, dev->ifindex, xdp_device_class(dev));
	} else if (ret == -EACCES || ret == -EPERM) {
		rep_fail(rep, "link_create", "lsm_denied", ret,
			 kind_is_tcx(spec->kind) ?
			 "the guards refused the tcx link" :
			 "the guards refused the XDP link");
		return 1;
	} else if (ret == XDP_ERR_LINK_SCOPE) {
		rep_fail(rep, "link_create", "attach_scope_mismatch",
			 xdp_attach_errno(ret), xdp_attach_strerror(ret));
		return 1;
	} else if (ret != XDP_ERR_NO_NATIVE && ret != XDP_ERR_OCCUPIED &&
		   !xdp_attach_skippable(ret, dev)) {
		pr_warn("%s: %s cannot attach to %s (ifindex %u): %s",
			kind_is_tcx(spec->kind) ? "tcx" : "xdp", name,
			dev->name, dev->ifindex, xdp_attach_strerror(ret));
	}
	/* All of this is about this device alone; the next pass looks again. */
	return 0;
}

static int reconcile_prog_failed(const char *name, int err,
				 struct op_report *rep)
{
	pr_err("upatch reconcile: a device program of %s: %s", name,
	       strerror(-err));
	rep_fail(rep, "pre_flight", cat_from_pin_errno(-err), err,
		 "cannot open a device program pin");
	return 1;
}

struct reconcile_pass {
	const char		*name;
	__u32			*next;
	bool			*needed;
	struct op_report	*rep;
};

static int reconcile_device(int prog_fd, const struct prog_spec *spec,
			    const struct xdp_device *dev, __u32 attached,
			    int query_err, void *ctx)
{
	struct reconcile_pass *p = ctx;

	if (attached)
		return 0;
	*p->needed = true;
	if (!p->next)
		return 0;
	/*
	 * Not knowing whether the chain holds the program, a link could put
	 * it there twice: the device is left for the next pass.
	 */
	if (query_err) {
		pr_warn("%s: upatch %s: query %s (ifindex %u): %s",
			device_kind_label(spec->kind), p->name, dev->name,
			dev->ifindex, strerror(-query_err));
		return 0;
	}
	return reconcile_attach(prog_fd, p->name, spec, dev, p->next, p->rep);
}

/*
 * With next NULL only says whether a device needs attaching, or that the
 * pins need a look under the register lock.
 */
static int reconcile_walk(const struct xdp_work *w,
			  const struct xdp_device *devices, size_t count,
			  __u32 *next, bool *needed, struct op_report *rep)
{
	struct reconcile_pass pass = {
		.name = w->name, .next = next, .needed = needed, .rep = rep,
	};
	int ret;

	ret = upatch_device_each_uncovered(w->name, w->specs,
					   w->u.hdr.nr_progs, devices, count,
					   reconcile_device, &pass);
	if (ret >= 0)
		return ret;
	if (!next) {
		*needed = true;
		return 0;
	}
	return reconcile_prog_failed(w->name, ret, rep);
}

static int reconcile_apply(const struct xdp_work *w,
			   const struct xdp_device *devices, size_t count,
			   struct op_report *rep)
{
	struct link_scan scan = { .name = w->name, .collect = true };
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	bool held, needed = false;
	struct upatch again;
	int lock, ret;

	lock = eventlog_lock();
	if (lock < 0) {
		rep_fail(rep, "pre_flight", "tpm_error", lock,
			 "cannot take the register lock");
		return 1;
	}
	ret = pin_is_measured(w->name, payload, &held);
	if (ret) {
		ret = reconcile_records_failed(ret, rep);
		goto out;
	}
	if (!held || memneq_explicit(payload, w->payload, sizeof(payload)))
		goto out;
	ret = upatch_archive_verify(w->name, payload, &again);
	if (ret) {
		ret = reconcile_fail_verify(w->name, ret, rep);
		goto out;
	}
	upatch_close(&again);
	ret = upatch_each_link_info(w->name, scan_link, &scan);
	if (ret) {
		rep_fail(rep, "link_create", ret == -EACCES || ret == -EPERM ?
			 "lsm_denied" : "unknown", ret, "cannot read the links");
		ret = 1;
		goto out;
	}
	ret = reconcile_walk(w, devices, count, &scan.next, &needed, rep);
out:
	eventlog_unlock(lock);
	return ret;
}

static int reconcile_preflight(struct op_report *rep)
{
	key_serial_t keyring, serial;

	if (netns_initial()) {
		rep_fail(rep, "pre_flight", "not_initialized", 0,
			 "not in the initial network namespace");
		return 1;
	}
	if (!path_exists(LSM_LINK_PIN) || path_exists(eventlog_pending_path())) {
		rep_fail(rep, "pre_flight", "not_initialized", 0,
			 "init has not finished on the root file system");
		return 1;
	}
	return trust_anchor_keyring(&keyring, &serial, rep) ? 1 : 0;
}

static int reconcile_upatch(const struct xdp_work *w,
			    const struct xdp_device *devices, size_t count,
			    struct op_report *rep)
{
	struct link_scan scan = {};
	bool needed = false;

	/*
	 * Without the register lock a missing pin may be an unload or an
	 * upgrade, so a failure here only sends the upatch on to
	 * reconcile_apply(), which can tell.
	 */
	if (upatch_each_link_info(w->name, scan_link, &scan))
		needed = true;
	else if (reconcile_walk(w, devices, count, NULL, &needed, rep))
		return 1;
	if (!needed && !scan.dead)
		return 0;
	return reconcile_apply(w, devices, count, rep);
}

/*
 * Every upatch is checked before any is attached: a changed archive stops
 * the pass, so nothing keeps acting on a host in that state.
 */
static int cmd_upatch_reconcile(int argc, const char **argv)
{
	struct op_report rep = { .op = "upatch_reconcile", .phase = "done" };
	size_t nr_work = 0, nr_devices = 0, n;
	struct xdp_device *devices = NULL;
	struct xdp_work *work = NULL;
	const char *report = NULL;
	struct opt_parser p;
	int ret = 1, opt;

	OPT_INIT(&p, "upatch reconcile", upatch_reconcile_opts,
		 &upatch_reconcile_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_RECONCILE_REPORT:
			report = p.value;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (reconcile_preflight(&rep) ||
	    reconcile_collect(&work, &nr_work, &rep))
		goto done;
	if (nr_work) {
		int err = xdp_devices_read(&devices, &nr_devices);

		if (err) {
			rep_fail(&rep, "pre_flight", "unknown", err,
				 "cannot read the interfaces");
			goto done;
		}
		xdp_devices_warn_unclassified(devices, nr_devices);
	}
	for (n = 0; n < nr_work; n++)
		if (reconcile_upatch(&work[n], devices, nr_devices, &rep))
			goto done;
	rep.ok = true;
	ret = 0;
done:
	/* Not every refusal above has a line of its own; this one has all. */
	if (!rep.ok)
		pr_err("upatch reconcile: failed (phase: %s, category: %s): %s",
		       rep.phase ? rep.phase : "?",
		       rep.category ? rep.category : "unknown",
		       rep.message[0] ? rep.message :
		       rep.err ? strerror(rep.err) : "?");
	xfree(devices, size_mul(nr_devices, sizeof(*devices)));
	xdp_work_free(work, nr_work);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	return ret;
}

static const struct help_item upatch_subcmds[] = {
	{ "load",   "load a signed .upatch and measure it (target)" },
	{ "unload", "apply a signed unload directive and measure it (target)" },
	{ "list",   "list the archived and the loaded upatches (target)" },
	{ "info",   "describe a .upatch file, on any host" },
	{ "get",    "describe a loaded upatch (target)" },
	{ "map",    "show or export the maps of loaded upatches (target)" },
	{ "reconcile", "attach loaded XDP and tcx upatches to new devices (target)" },
};

static const struct help_section upatch_help_sections[] = {
	HELP_ITEMS("subcommands:", upatch_subcmds),
};

static const struct help upatch_help = {
	.usage      = "shirudo upatch <subcommand> [<args>...]",
	.summary    = "Load, unload and inspect signed BPF upatches. info reads "
		      "a .upatch file\non any host; the other subcommands act "
		      "on this target's kernel and state.",
	.sections   = upatch_help_sections,
	.n_sections = ARRAY_SIZE(upatch_help_sections),
};

int cmd_upatch(int argc, const char **argv)
{
	const char *canonical;

	if (argc < 2 || is_help(argv[1])) {
		print_help(&upatch_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(upatch_subcmds,
				  ARRAY_SIZE(upatch_subcmds));
		return 0;
	}
	if (is_list_opts(argv[1]))
		return 0;
	canonical = resolve_subcommand("upatch", argv[1],
				       upatch_subcmds,
				       ARRAY_SIZE(upatch_subcmds));
	if (!canonical)
		return EXIT_USAGE;
	if (strcmp(canonical, "info") == 0)
		return cmd_upatch_info(argc - 1, argv + 1);
	if (strcmp(canonical, "load") == 0)
		return cmd_upatch_load(argc - 1, argv + 1);
	if (strcmp(canonical, "unload") == 0)
		return cmd_upatch_unload(argc - 1, argv + 1);
	if (strcmp(canonical, "list") == 0)
		return cmd_upatch_list(argc - 1, argv + 1);
	if (strcmp(canonical, "get") == 0)
		return cmd_upatch_get(argc - 1, argv + 1);
	if (strcmp(canonical, "map") == 0)
		return cmd_upatch_map(argc - 1, argv + 1);
	if (strcmp(canonical, "reconcile") == 0)
		return cmd_upatch_reconcile(argc - 1, argv + 1);
	return EXIT_USAGE;	/* unreachable */
}
