// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-only artifact pipeline: compile, sign, package.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm.h"
#include "compile.h"
#include "harden.h"
#include "help.h"
#include "log.h"
#include "options.h"
#include "hex.h"
#include "image.h"
#include "malloc.h"
#include "package.h"
#include "paths.h"
#include "sign.h"
#include "upatch.h"
#include "uprobe-source.h"
#include "vmlinux.h"

#ifndef VMLINUX_PATH
#define VMLINUX_PATH "/usr/local/share/shirudo/vmlinux.h"
#endif

enum build_opt {
	BUILD_OUTPUT,
	BUILD_NAME,
	BUILD_KEYS_DIR,
	BUILD_KEY,
	BUILD_KEY_FD,
	BUILD_CERT,
	BUILD_VMLINUX,
	BUILD_EXTRA_CFLAGS,
	BUILD_RUST_SYSROOT,
	BUILD_RUST_CORE,
	BUILD_UNLOAD,
	BUILD_PAYLOAD_SHA256,
	BUILD_JAVA,
	BUILD_BPF,
	BUILD_EMIT_ARTIFACTS,
	BUILD_SYSROOT,
	BUILD_UPROBE_FILE,
	BUILD_CONFIG_BASE,
	BUILD_CONFIG_MAP,
	BUILD_CONFIG_KEY,
	BUILD_CONFIDENTIAL,
};

static const struct opt_spec build_opts[] = {
	[BUILD_OUTPUT] = { "--output", 'o', 0, "<path>",
		"where to write the upatch instead of beside the input, or of "
		"<name>.unload.upatch in the current directory" },
	[BUILD_NAME] = { "--name", 0, 0, "<upatch-name>",
		"the upatch's name instead of the one the input gives" },
	[BUILD_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der from <dir>, where "
		KEYS_DIR_ENV " points otherwise" },
	[BUILD_KEY] = { "--key", 0, 0, "<signing_key.pem>",
		"the signing key, over --keys-dir (default "
		SIGNING_KEY_PATH ")" },
	[BUILD_KEY_FD] = { "--key-fd", 0, 0, "<n>",
		"the signing key in PEM on inherited descriptor <n>, over --keys-dir" },
	[BUILD_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the certificate, over --keys-dir (default " CERT_PATH ")" },
	[BUILD_VMLINUX] = { "--vmlinux", 0, 0, "<vmlinux.h>",
		"compile against it instead of ./vmlinux.h, "
		"./vendor/linux/vmlinux.h or " VMLINUX_PATH },
	[BUILD_EXTRA_CFLAGS] = { "--extra-cflags", 0, 0, "'<flags>'",
		"more flags for clang" },
	[BUILD_RUST_SYSROOT] = { "--rust-sysroot", 0, 0, "<dir>",
		"Rust sysroot containing core for bpfel-unknown-none" },
	[BUILD_RUST_CORE] = { "--experimental-rust-core", 0, 0, NULL,
		"generate Rust CO-RE accessors (experimental)" },
	[BUILD_UNLOAD] = { "--unload", 0, 0, "<upatch-name>",
		"sign the UNLOAD directive of the named upatch" },
	[BUILD_PAYLOAD_SHA256] = { "--payload-sha256", 0, 0, "<hex>",
		"with --unload, the payload digest, which the archive "
		"/var/lib/shirudo/upatches/<name>.upatch gives otherwise" },
	[BUILD_JAVA] = { "--java", 0, 0, NULL,
		"with --unload and --payload-sha256, sign the directive of a "
		"Java upatch, which the archive tells otherwise" },
	[BUILD_BPF] = { "--bpf", 0, 0, NULL,
		"embed an unsigned BPF ELF object without a loader" },
	[BUILD_EMIT_ARTIFACTS] = { "--emit-artifacts", 0, 0, NULL,
		"keep the compiled .bpf.o beside the .upatch and print each "
		"path written" },
	[BUILD_SYSROOT] = { "--sysroot", 0, 0, "<dir>",
		"read the binary of each uprobe section inside <dir>, a copy "
		"of the target's root" },
	[BUILD_UPROBE_FILE] = { "--uprobe-file", 0, OPT_REPEAT,
		"<path>=<file>", "read <file> for the uprobe binary <path>, "
		"over --sysroot (repeatable)" },
	[BUILD_CONFIG_BASE] = { "--config-base", 0, 0, "<upatch-name>",
		"build a config upatch of an object without programs, whose "
		".rodata goes into the map of this base upatch" },
	[BUILD_CONFIG_MAP] = { "--config-map", 0, 0, "<map>",
		"with --config-base, the base's outer map that takes the "
		".rodata" },
	[BUILD_CONFIG_KEY] = { "--config-key", 0, 0, "<n>",
		"with --config-base, the key of the slot in that map" },
	[BUILD_CONFIDENTIAL] = { "--confidential", 0, 0, NULL,
		"mark the upatch confidential: the target shows what its maps "
		"hold only sealed to the key of its config image" },
};

static const struct help_section build_sections[] = {
	HELP_OPTIONS("options:", build_opts),
};

static const struct help build_help = {
	.usage	    = "shirudo build <input.bpf.c|.bpf.rs|.bpf.o|.jar> "
		      "[-o <path>] [options]\n"
		      "       shirudo build --unload <upatch-name> "
		      "[-o <path>] [options]",
	.summary    = "Compile a .bpf.c or .bpf.rs, or take a .bpf.o or a Java agent "
		      ".jar, and sign it into a\n.upatch, or sign the UNLOAD "
		      "directive of a loaded upatch.\nprobe.bpf.c becomes "
		      "probe.bpf.upatch, agent.jar agent.upatch. Runs on the\n"
		      "operator host, with the signing key.",
	.sections   = build_sections,
	.n_sections = ARRAY_SIZE(build_sections),
	.footer	    = "Examples:\n"
		      "  shirudo build basic.bpf.c --keys-dir <keys-dir> "
		      "-o basic.upatch\n"
		      "  shirudo build --bpf basic.bpf.o -o basic.upatch\n"
		      "  shirudo build policy.bpf.c --keys-dir <keys-dir> "
		      "--config-base <base-upatch> \\\n"
		      "      --config-map <outer-map> --config-key 0\n"
		      "  shirudo build uprobe.bpf.c --keys-dir <keys-dir> "
		      "--sysroot <target-root>\n"
		      "  shirudo build --unload basic --payload-sha256 "
		      "<hex> \\\n"
		      "      --keys-dir <keys-dir>",
};

/* foo/bar.bpf.c lands at foo/bar.bpf.upatch beside its input. */
static int derive_output(const char *input, char *buf, size_t buf_sz)
{
	size_t stem = strlen(input);

	if (name_has_suffix(input, stem, ".c") ||
	    name_has_suffix(input, stem, ".o"))
		stem -= 2;
	else if (name_has_suffix(input, stem, ".bpf.rs"))
		stem -= 3;
	else if (name_has_suffix(input, stem, ".jar"))
		stem -= 4;

	if (strsprintf(buf, buf_sz, "%.*s.upatch", (int)stem, input) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/* The .bpf.o sits beside the .upatch. */
static int derive_artifact_o(const char *output, char *buf, size_t buf_sz)
{
	size_t stem = strlen(output);

	if (name_has_suffix(output, stem, ".upatch"))
		stem -= 7;

	if (strsprintf(buf, buf_sz, "%.*s.o", (int)stem, output) < 0)
		return -ENAMETOOLONG;
	return 0;
}

static int temp_object_path(char **out_path)
{
	char tmpl[] = "/tmp/shirudo-build-XXXXXX.bpf.o";
	int fd;

	fd = mkstemps(tmpl, strlen(".bpf.o"));
	if (fd < 0)
		return -errno;
	close(fd);

	*out_path = xstrdup(tmpl);
	if (!*out_path) {
		unlink(tmpl);
		return -ENOMEM;
	}
	return 0;
}

int build_key_fd(struct opt_parser *p, int key_opt, const char *value,
		 const char **pkey)
{
	if (opt_given(p, key_opt)) {
		opt_usage(p, "--key and --key-fd name the same key; give one");
		return EXIT_USAGE;
	}
	if (sign_key_read_fd(build_cmd, value))
		return 1;
	*pkey = sign_key_fd;
	return 0;
}

int build_check_keys(const char *pkey, const char *cert)
{
	int fd;

	if (pkey != sign_key_fd && !sign_command()) {
		fd = open_signing_key(build_cmd, pkey);
		if (fd < 0)
			return 1;
		close(fd);
	}
	if (access(cert, R_OK) != 0) {
		pr_err("%s: certificate %s: %s; run `shirudo genkey` or give --cert",
		       build_cmd, cert, strerror(errno));
		return 1;
	}
	return 0;
}

static int compile_rust_source(const char *input, const char *output,
			       const char *sysroot, bool core, const char *vmlinux_h)
{
	struct build_rust_toolchain toolchain = {};
	int ret;

	ret = build_find_rust(&toolchain, sysroot);
	if (!ret && core)
		ret = build_compile_rust_core(input, output, toolchain.rustc,
					      toolchain.sysroot, vmlinux_h);
	else if (!ret)
		ret = build_compile_rust(input, output, &toolchain);
	xstrfree(toolchain.rustc_version);
	xstrfree(toolchain.llc_version);
	return ret;
}

static int build_upatch_main(int argc, const char **args,
			     struct uprobe_source *usrc)
{
	const char *pkey = SIGNING_KEY_PATH;
	const char *key_fd = NULL;
	const char *payload_sha256_hex = NULL;
	struct upatch_config config = {};
	const char *cert = CERT_PATH;
	const char *keys_dir_arg = NULL;
	const char *keys_dir;
	const char *vmlinux_override = NULL;
	const char *extra_cflags = NULL;
	const char *rust_sysroot = NULL;
	bool rust_source, rust_core = false;
	__u8 payload_sha256[32] = {};
	const char *unload_name = NULL;
	const char *output = NULL;
	const char *input = NULL;
	const char *name = NULL;
	const char *emitted_o = NULL;
	char *temp_bpf_o = NULL;
	const char *src_path = NULL;
	char artifact_buf[PATH_MAX];
	char pkey_path[PATH_MAX];
	char cert_path[PATH_MAX];
	char output_buf[PATH_MAX];
	char name_buf[256];
	const char *bpf_o;
	int emit_artifacts = 0;
	bool java = false, bpf = false, confidential = false;
	int pkey_explicit = 0;
	int cert_explicit = 0;
	struct opt_parser p;
	bool is_config;
	__u64 key;
	int ret, opt;

	OPT_INIT(&p, "build", build_opts, &build_help, argc, args, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case BUILD_OUTPUT:
			output = p.value;
			break;
		case BUILD_NAME:
			name = p.value;
			break;
		case BUILD_KEYS_DIR:
			keys_dir_arg = p.value;
			break;
		case BUILD_KEY:
			pkey = p.value;
			pkey_explicit = 1;
			break;
		case BUILD_KEY_FD:
			key_fd = p.value;
			pkey_explicit = 1;
			break;
		case BUILD_CERT:
			cert = p.value;
			cert_explicit = 1;
			break;
		case BUILD_VMLINUX:
			vmlinux_override = p.value;
			break;
		case BUILD_EXTRA_CFLAGS:
			extra_cflags = p.value;
			break;
		case BUILD_RUST_SYSROOT:
			rust_sysroot = p.value;
			break;
		case BUILD_RUST_CORE:
			rust_core = true;
			break;
		case BUILD_UNLOAD:
			unload_name = p.value;
			break;
		case BUILD_PAYLOAD_SHA256:
			payload_sha256_hex = p.value;
			break;
		case BUILD_JAVA:
			java = true;
			break;
		case BUILD_BPF:
			bpf = true;
			break;
		case BUILD_EMIT_ARTIFACTS:
			emit_artifacts = 1;
			break;
		case BUILD_SYSROOT:
			ret = uprobe_source_set_sysroot(usrc, p.value);
			if (ret) {
				pr_err("build: --sysroot %s: %s", p.value,
				       strerror(-ret));
				return 1;
			}
			break;
		case BUILD_UPROBE_FILE:
			ret = uprobe_source_add_file(usrc, p.value);
			if (ret > 0) {
				opt_usage(&p, "--uprobe-file takes <path>=<file>, an absolute <path> once");
				return EXIT_USAGE;
			}
			if (ret) {
				pr_err("build: --uprobe-file %s: %s", p.value,
				       strerror(-ret));
				return 1;
			}
			break;
		case BUILD_CONFIG_BASE:
			if (strscpy(config.base, p.value,
				    sizeof(config.base)) < 0) {
				opt_usage(&p, "--config-base takes a upatch name");
				return EXIT_USAGE;
			}
			break;
		case BUILD_CONFIG_MAP:
			if (strscpy(config.map, p.value, sizeof(config.map)) < 0) {
				opt_usage(&p, "--config-map takes a map name of at most 15 characters");
				return EXIT_USAGE;
			}
			break;
		case BUILD_CONFIG_KEY:
			if (opt_u64(&p, 0, UINT32_MAX, &key))
				return EXIT_USAGE;
			config.key = (__u32)key;
			break;
		case BUILD_CONFIDENTIAL:
			confidential = true;
			break;
		case OPT_ARG:
			if (input) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			input = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (unload_name && input) {
		opt_usage(&p, "--unload takes no input");
		return EXIT_USAGE;
	}
	if (!unload_name && !input) {
		opt_usage(&p, "takes <input.bpf.c|.bpf.rs|.bpf.o|.jar> or --unload <upatch-name>");
		return EXIT_USAGE;
	}
	is_config = opt_given(&p, BUILD_CONFIG_BASE);
	if ((is_config || opt_given(&p, BUILD_CONFIG_MAP) ||
	     opt_given(&p, BUILD_CONFIG_KEY)) &&
	    (!is_config || !opt_given(&p, BUILD_CONFIG_MAP) ||
	     !opt_given(&p, BUILD_CONFIG_KEY) || unload_name || bpf ||
	     name_has_suffix(input, strlen(input), ".jar"))) {
		opt_usage(&p, "--config-base, --config-map and --config-key go together, with a BPF input and without --bpf");
		return EXIT_USAGE;
	}
	if (confidential &&
	    (is_config || unload_name || bpf ||
	     name_has_suffix(input, strlen(input), ".jar"))) {
		opt_usage(&p, "--confidential takes a BPF input, without --bpf or --config-base");
		return EXIT_USAGE;
	}
	if (java && (!unload_name || !payload_sha256_hex)) {
		opt_usage(&p, "--java takes --unload and --payload-sha256");
		return EXIT_USAGE;
	}
	if (bpf && (unload_name ||
		    name_has_suffix(input, strlen(input), ".jar") ||
		    usrc->nr_files || usrc->sysroot ||
		    keys_dir_arg || pkey_explicit || cert_explicit)) {
		opt_usage(&p, "--bpf takes a BPF input without --sysroot, --uprobe-file, --keys-dir, --key or --cert");
		return EXIT_USAGE;
	}
	if ((usrc->nr_files || usrc->sysroot) &&
	    (unload_name || name_has_suffix(input, strlen(input), ".jar"))) {
		opt_usage(&p, "--sysroot and --uprobe-file go with a .bpf.c or .bpf.o input");
		return EXIT_USAGE;
	}
	if (key_fd) {
		ret = build_key_fd(&p, BUILD_KEY, key_fd, &pkey);
		if (ret)
			return ret;
	}

	keys_dir = bpf ? NULL : keys_dir_resolve(keys_dir_arg);
	rust_source = input && name_has_suffix(input, strlen(input), ".bpf.rs");
	if (!rust_source && rust_sysroot) {
		opt_usage(&p, "--rust-sysroot requires a .bpf.rs input");
		return EXIT_USAGE;
	}
	if (rust_core && !rust_source) {
		opt_usage(&p, "--experimental-rust-core requires a .bpf.rs input");
		return EXIT_USAGE;
	}
	if (rust_source && extra_cflags) {
		opt_usage(&p, "--extra-cflags applies to C source");
		return EXIT_USAGE;
	}
	if (rust_source && vmlinux_override && !rust_core) {
		opt_usage(&p, "--vmlinux applies to C source");
		return EXIT_USAGE;
	}

	if (keys_dir) {
		if (!pkey_explicit) {
			ret = format_key_path(pkey_path, sizeof(pkey_path),
					      keys_dir,
					      SIGNING_KEY_FILE);
			if (ret) {
				pr_err("%s: invalid keys dir %s: %s",
				       build_cmd, keys_dir, strerror(-ret));
				return 2;
			}
			pkey = pkey_path;
		}
		if (!cert_explicit) {
			ret = format_key_path(cert_path, sizeof(cert_path),
					      keys_dir, CERT_FILE);
			if (ret) {
				pr_err("%s: invalid keys dir %s: %s",
				       build_cmd, keys_dir, strerror(-ret));
				return 2;
			}
			cert = cert_path;
		}
	}

	if (!bpf && build_check_keys(pkey, cert))
		return 1;

	if (unload_name) {
		if (payload_sha256_hex) {
			if (hex_decode(payload_sha256_hex,
				       payload_sha256, 32)) {
				opt_usage(&p, "--payload-sha256 must be 64 hex characters");
				return EXIT_USAGE;
			}
		} else {
			/*
			 * No explicit digest: take it from the operator's local
			 * archive, since the target refuses a directive whose
			 * digest is not the loaded payload's.
			 */
			char archive[PATH_MAX];
			struct upatch u;

			if (strsprintf(archive, sizeof(archive), "%s/%s.upatch",
				       UPATCHES_DIR, unload_name) < 0) {
				pr_err("%s: archive path too long for '%s'",
				       build_cmd, unload_name);
				return 1;
			}
			if (upatch_open(archive, &u) == 0) {
				memcpy(payload_sha256, u.hdr.payload_sha256,
				       sizeof(payload_sha256));
				java = u.hdr.type == UPATCH_TYPE_JAVA;
				upatch_close(&u);
				pr_info("%s: --payload-sha256 derived from archive %s",
					build_cmd, archive);
			} else {
				pr_err("%s: --payload-sha256 omitted and no archive at %s; pass the digest upatch info shows",
				       build_cmd, archive);
				return 2;
			}
		}

		if (!output) {
			if (strsprintf(output_buf, sizeof(output_buf),
				       "%s.unload.upatch", unload_name) < 0) {
				pr_err("%s: derived output path too long for '%s'",
				       build_cmd, unload_name);
				return 1;
			}
			output = output_buf;
		}

		if (java)
			ret = build_package_java_unload(unload_name,
							payload_sha256, output,
							pkey, cert);
		else
			ret = build_package_unload(unload_name, payload_sha256,
						   output, pkey, cert);
		if (ret == 0 && emit_artifacts) {
			printf("emitted:\n");
			printf("  upatch: %s\n", output);
			printf("  bpf.o:  (none; --unload embeds the prebuilt "
			       "unload program)\n");
		}
		return ret ? 1 : 0;
	}


	/*
	 * Resolve the output path before compiling: --emit-artifacts
	 * derives the .bpf.o location from it so the object lands in the
	 * same directory as the .upatch.
	 */
	if (!output) {
		ret = derive_output(input, output_buf, sizeof(output_buf));
		if (ret) {
			pr_err("%s: cannot derive output path from %s: %s",
			       build_cmd, input, strerror(-ret));
			return 1;
		}
		output = output_buf;
	}

	if (!name) {
		if (build_upatch_name(input, name_buf, sizeof(name_buf))) {
			pr_err("upatch name from %s too long", input);
			return 2;
		}
		name = name_buf;
	}

	if (name_has_suffix(input, strlen(input), ".jar")) {
		ret = build_package_java_load(input, output, name, pkey, cert);
		if (ret == 0 && emit_artifacts)
			printf("emitted:\n  upatch: %s\n", output);
		return ret ? 1 : 0;
	}

	if (rust_source || name_has_suffix(input, strlen(input), ".bpf.c")) {
		const char *vmlinux_h = NULL;

		if (!rust_source || rust_core) {
			vmlinux_h = build_locate_vmlinux(vmlinux_override);
			if (!vmlinux_h) {
				pr_err("%s: vmlinux.h not found (tried %s, ./vmlinux.h, "
				       "./vendor/linux/vmlinux.h, %s)",
				       build_cmd, vmlinux_override ? vmlinux_override
							: "(none)", VMLINUX_PATH);
				return 1;
			}
		}
		if (emit_artifacts) {
			ret = derive_artifact_o(output, artifact_buf, sizeof(artifact_buf));
			if (ret) {
				pr_err("%s: cannot derive .bpf.o path from %s: %s",
				       build_cmd, output, strerror(-ret));
				return 1;
			}
			bpf_o = artifact_buf;
			emitted_o = artifact_buf;
		} else {
			ret = temp_object_path(&temp_bpf_o);
			if (ret) {
				pr_err("%s: create temporary object: %s",
				       build_cmd, strerror(-ret));
				return 1;
			}
			bpf_o = temp_bpf_o;
		}
		if (rust_source)
			ret = compile_rust_source(input, bpf_o, rust_sysroot, rust_core, vmlinux_h);
		else
			ret = build_compile(input, bpf_o, vmlinux_h, extra_cflags);
		if (ret) {
			pr_err("%s: compile %s: %s", build_cmd, input, strerror(-ret));
			if (emitted_o)
				unlink(emitted_o);
			goto out;
		}
		src_path = input;	/* anchors relative decoder paths */
	} else if (name_has_suffix(input, strlen(input), ".o")) {
		bpf_o = input;		/* decoder paths resolve from the cwd */
	} else {
		pr_err("%s: input must be .bpf.c, .bpf.rs, .bpf.o or .jar", build_cmd);
		return 2;
	}

	if (bpf) {
		ret = build_package_bpf_object(bpf_o, output, name);
	} else {
		usrc->one_upatch = true;
		ret = build_package_load(bpf_o, src_path, output, name,
					 NULL, 0, is_config ? &config : NULL,
					 confidential, usrc, pkey, cert);
	}

out:
	if (temp_bpf_o) {
		unlink(temp_bpf_o);
		xstrfree(temp_bpf_o);
	}

	if (ret == 0 && emit_artifacts) {
		printf("emitted:\n");
		printf("  upatch: %s\n", output);
		if (emitted_o)
			printf("  bpf.o:  %s\n", emitted_o);
		else
			printf("  bpf.o:  (none; input was a pre-compiled "
			       "object, not recompiled)\n");
	}
	return ret ? 1 : 0;
}

int main(int argc, char **argv)
{
	/* Nothing writes the arguments; the parsers take them as const. */
	const char **args = (const char **)argv;
	struct uprobe_source usrc;
	int ret;

	harden_stdio();
	log_init();
	if (harden_self())
		return 1;

	if (argc >= 2 && strcmp(args[1], "image") == 0)
		return build_image(argc - 1, args + 1);
	if (argc >= 2 && strcmp(args[1], "bpm") == 0)
		return build_bpm(argc - 1, args + 1);
	if (argc >= 3 && strcmp(args[1], "keys") == 0 &&
	    strcmp(args[2], "vouch") == 0)
		return build_keys_vouch(argc - 2, args + 2);
	if (argc >= 3 && strcmp(args[1], "keys") == 0 &&
	    strcmp(args[2], "check") == 0)
		return build_keys_check(argc - 2, args + 2);
	if (argc >= 3 && strcmp(args[1], "keys") == 0 &&
	    strcmp(args[2], "cert") == 0)
		return build_keys_cert(argc - 2, args + 2);

	uprobe_source_init(&usrc);
	ret = build_upatch_main(argc, args, &usrc);
	uprobe_source_free(&usrc);
	return ret;
}
