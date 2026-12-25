// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `bpm import`: check a publisher's package against the publisher's signed
 * index and certificate, then sign its upatches again with another key.
 * `bpm index list` prints what that index lists, checked the same way.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <curl/curl.h>
#include <linux/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm.h"
#include "bpm_oci.h"
#include "bpm_package.h"
#include "crypto.h"
#include "help.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "log.h"
#include "malloc.h"
#include "options.h"
#include "package.h"
#include "paths.h"
#include "sign.h"
#include "upatch.h"
#include "upatch_rodata.h"

/* A ustar name field, the most a member name of a package takes. */
#define IMPORT_NAME_MAX		100
#define IMPORT_REPORT_MAX	(8u * 1024u * 1024u)
#define IMPORT_FINGERPRINT_LEN	(CRYPTO_SHA256_LEN * 2 + 1)

/*
 * bpm import and bpm index list exit 1 when they refuse what the registry
 * serves and 3 when they fail otherwise, so that a caller tells material
 * that does not verify from a run that did not complete.
 */
#define EXIT_REFUSED		1
#define EXIT_FAILED		3

enum import_opt {
	IMPORT_PACKAGE_DIGEST,
	IMPORT_INDEX_CERT,
	IMPORT_SIGNER_CERT,
	IMPORT_KEYS_DIR,
	IMPORT_KEY_FD,
	IMPORT_OUTPUT,
	IMPORT_REPORT,
};

static const struct opt_spec import_opts[] = {
	[IMPORT_PACKAGE_DIGEST] = { "--package-digest", 0, 0, "<sha256:hex>",
		"the manifest digest the publisher's index lists for it" },
	[IMPORT_INDEX_CERT] = { "--index-cert", 0, 0, "<cert.der>",
		"the certificate of the publisher's repository index" },
	[IMPORT_SIGNER_CERT] = { "--signer-cert", 0, 0, "<cert.der>",
		"the certificate the publisher's upatches are signed with" },
	[IMPORT_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der to sign with from <dir>" },
	[IMPORT_KEY_FD] = { "--key-fd", 0, 0, "<n>",
		"the key to sign with in PEM on inherited descriptor <n>, over --keys-dir" },
	[IMPORT_OUTPUT] = { "--output", 'o', 0, "<package.bee>",
		"where to write the imported package" },
	[IMPORT_REPORT] = { "--report", 0, 0, "<path>",
		"where to write the JSON report, - for standard output" },
};

static const struct help_item exit_statuses[] = {
	{ "0", "success" },
	{ "1", "a refusal of what the registry serves: an index, manifest, "
	       "package or upatch that does not verify or does not match "
	       "what the index pins, or a package archive bpm does not "
	       "extract" },
	{ "2", "a usage error" },
	{ "3", "any other failure: the registry out of reach or without the "
	       "index, a file, the key or a system call" },
};

static const struct help_section import_sections[] = {
	HELP_OPTIONS("options:", import_opts),
	HELP_ITEMS("exit status:", exit_statuses),
};

static const struct help import_help = {
	.usage	    = "shirudo bpm import oci://<host>/<repository>:<version> "
		      "--package-digest <sha256:hex>\n"
		      "                  --index-cert <cert.der> "
		      "--signer-cert <cert.der> -o <package.bee> [options]",
	.summary    = "Check a package another publisher pushed against the "
		      "signed index and the\ncertificate of that publisher, "
		      "then sign its upatches again, unchanged,\nwith "
		      "--keys-dir, " KEYS_DIR_ENV " or " KEYS_DIR ". Nothing "
		      "is signed unless every check passes.",
	.sections   = import_sections,
	.n_sections = ARRAY_SIZE(import_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm import oci://quay.io/namespace/kernel-obs:1.0.0 \\\n"
		      "      --package-digest sha256:<manifest-hex> "
		      "--index-cert publisher-index.der \\\n"
		      "      --signer-cert publisher.der "
		      "--keys-dir /var/lib/shirudo/import-keys \\\n"
		      "      -o kernel-obs-1.0.0.bee --report kernel-obs.json",
};

/* What a member of the imported package is written from. */
enum import_source {
	IMPORT_COPY,
	IMPORT_DIRECTORY,
	IMPORT_LOAD,
	IMPORT_UNLOAD,
	IMPORT_CERT,
	IMPORT_ENVIRONMENT,
};

struct import_member {
	char rel[IMPORT_NAME_MAX];
	enum import_source source;
	__u32 upatch;
};

struct import_upatch {
	char load[IMPORT_NAME_MAX];
	char unload[IMPORT_NAME_MAX];
	char name[UPATCH_NAME_MAX + 1];
	__u32 type;
	__u8 payload_sha256[CRYPTO_SHA256_LEN];
};

struct bpm_import {
	const char *reference;
	const char *package_digest;
	const char *index_cert;
	const char *signer_cert;
	const char *keys_arg;
	const char *output;
	const char *report;
	const char *pkey;
	char pkey_path[PATH_MAX];
	char cert[PATH_MAX];
	char fingerprint[IMPORT_FINGERPRINT_LEN];
	char publisher_fingerprint[IMPORT_FINGERPRINT_LEN];
	struct bpm_index_entry entry;
	char repository[BPM_MAX_ENDPOINT];
	char version[BPM_MAX_NAME];
	char stage[PATH_MAX];
	char package[PATH_MAX];
	char top[IMPORT_NAME_MAX];
	struct import_member *members;
	size_t n_members;
	struct import_upatch *upatches;
	size_t n_upatches;
};

/* The directory that holds the entry path names, and the entry's name. */
static int entry_stat(const char *path, struct stat *dir, const char **base)
{
	const char *slash = strrchr(path, '/');
	char parent[PATH_MAX] = ".";
	size_t len;

	*base = slash ? slash + 1 : path;
	if (slash) {
		len = slash == path ? 1 : (size_t)(slash - path);
		if (len >= sizeof(parent))
			return -ENAMETOOLONG;
		memcpy(parent, path, len);
		parent[len] = '\0';
	}
	return stat(parent, dir) ? -errno : 0;
}

/*
 * Whether a and b name one entry of one directory. The package and the
 * report land by rename(), which replaces the entry itself and follows
 * no symbolic link, so only the same entry reached twice is one file.
 */
static bool same_entry(const char *a, const char *b)
{
	const char *base_a, *base_b;
	struct stat dir_a, dir_b;

	return !entry_stat(a, &dir_a, &base_a) &&
	       !entry_stat(b, &dir_b, &base_b) && !strcmp(base_a, base_b) &&
	       dir_a.st_dev == dir_b.st_dev && dir_a.st_ino == dir_b.st_ino;
}

static int import_parse(struct bpm_import *im, int argc, const char **argv)
{
	struct opt_parser p;
	const char *hex;
	int opt;

	OPT_INIT(&p, "bpm import", import_opts, &import_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case IMPORT_PACKAGE_DIGEST:
			im->package_digest = p.value;
			break;
		case IMPORT_INDEX_CERT:
			im->index_cert = p.value;
			break;
		case IMPORT_SIGNER_CERT:
			im->signer_cert = p.value;
			break;
		case IMPORT_KEYS_DIR:
			im->keys_arg = p.value;
			break;
		case IMPORT_KEY_FD:
			if (sign_key_read_fd(build_cmd, p.value))
				return EXIT_FAILED;
			im->pkey = sign_key_fd;
			break;
		case IMPORT_OUTPUT:
			im->output = p.value;
			break;
		case IMPORT_REPORT:
			im->report = p.value;
			break;
		case OPT_ARG:
			if (im->reference) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			im->reference = p.value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (!im->reference || !im->package_digest || !im->index_cert ||
	    !im->signer_cert || !im->output) {
		opt_usage(&p, "takes oci://<host>/<repository>:<version>, --package-digest, --index-cert, --signer-cert and -o");
		return EXIT_USAGE;
	}
	hex = im->package_digest;
	if (!str_skip_prefix(&hex, "sha256:") || strlen(hex) != 64 ||
	    !hex_is_lower(hex, 64)) {
		opt_usage(&p, "--package-digest %s is not sha256:<64 lowercase hex>",
			  im->package_digest);
		return EXIT_USAGE;
	}
	if (im->report && strcmp(im->report, "-") &&
	    same_entry(im->report, im->output)) {
		opt_usage(&p, "--report %s is the file -o %s names",
			  im->report, im->output);
		return EXIT_USAGE;
	}
	return 0;
}

static int cert_fingerprint(const char *cmd, const char *path,
			    char out[IMPORT_FINGERPRINT_LEN])
{
	__u8 digest[CRYPTO_SHA256_LEN];
	struct cert cert = {};
	int ret;

	if (cert_read_file(path, &cert)) {
		pr_err("%s: cannot read the certificate %s", cmd, path);
		return -ENOENT;
	}
	ret = cert_pubkey_digest(&cert, digest);
	cert_free(&cert);
	if (!ret)
		hex_encode(digest, sizeof(digest), out);
	return ret;
}

static int import_keys(struct bpm_import *im)
{
	char keys_dir[PATH_MAX], keys_abs[PATH_MAX];
	char index_fingerprint[IMPORT_FINGERPRINT_LEN];
	int ret;

	if (!build_resolve_keys_dir(im->keys_arg, keys_dir, sizeof(keys_dir)) ||
	    !realpath(keys_dir, keys_abs)) {
		pr_err("bpm import: keys directory %s is not usable", keys_dir);
		return -ENOENT;
	}
	ret = key_paths(keys_abs, im->pkey_path, sizeof(im->pkey_path),
			im->cert, sizeof(im->cert));
	if (ret)
		return ret;
	if (!im->pkey)
		im->pkey = im->pkey_path;
	if (build_check_keys(im->pkey, im->cert))
		return -EACCES;
	ret = cert_fingerprint("bpm import", im->cert, im->fingerprint);
	if (!ret)
		ret = cert_fingerprint("bpm import", im->signer_cert,
				       im->publisher_fingerprint);
	/* Read as index list reads it, so that its failure is no refusal. */
	if (!ret)
		ret = cert_fingerprint("bpm import", im->index_cert,
				       index_fingerprint);
	return ret;
}

static int import_take_entry(struct bpm_import *im,
			     const struct bpm_index_entry *entries, int n)
{
	const struct bpm_index_entry *e = NULL;

	for (int i = 0; i < n && !e; i++)
		if (!strcmp(entries[i].repository, im->repository) &&
		    !strcmp(entries[i].version, im->version))
			e = &entries[i];
	if (!e) {
		pr_err("bpm import: the repository index lists no %s at version %s",
		       im->repository, im->version);
		return -EKEYREJECTED;
	}
	if (strcmp(e->manifest_digest, im->package_digest)) {
		pr_err("bpm import: the repository index lists manifest %s for %s %s, not %s",
		       e->manifest_digest, im->repository, im->version,
		       im->package_digest);
		return -EKEYREJECTED;
	}
	im->entry = *e;
	return 0;
}

static int import_find_entry(struct bpm_import *im, struct bpm_oci_client *c)
{
	char index_repository[BPM_MAX_ENDPOINT];
	struct bpm_index_entry *entries;
	int n = 0, ret;

	ret = build_index_repository(im->repository, index_repository,
				     sizeof(index_repository));
	if (ret) {
		pr_err("bpm import: %s lies in no namespace that holds a repository index",
		       im->repository);
		return ret;
	}
	entries = xcalloc(BPM_MAX_ENTRIES, sizeof(*entries));
	if (!entries)
		return -ENOMEM;
	ret = build_fetch_index(c, index_repository, im->index_cert,
				"bpm import", entries, &n, NULL);
	if (ret == -ENOENT)
		pr_err("bpm import: %s/%s:%s does not exist", c->registry,
		       index_repository, BPM_INDEX_TAG);
	if (!ret)
		ret = import_take_entry(im, entries, n);
	xfree(entries, BPM_MAX_ENTRIES * sizeof(*entries));
	return ret;
}

/* The package layer of the manifest, the one the index pins, or NULL. */
static const struct bpm_descriptor *
import_pinned_layer(const struct bpm_import *im,
		    const struct bpm_descriptor *layers, int n_layers)
{
	for (int i = 0; i < n_layers; i++) {
		if (strcmp(layers[i].media, BPM_PACKAGE_MEDIA))
			continue;
		if (strcmp(layers[i].digest, im->entry.package_digest) ||
		    layers[i].size != im->entry.package_size) {
			pr_err("bpm import: the package layer of %s is %s of %lld bytes, the repository index pins %s of %lld",
			       im->entry.manifest_digest, layers[i].digest,
			       (long long)layers[i].size,
			       im->entry.package_digest,
			       (long long)im->entry.package_size);
			return NULL;
		}
		return &layers[i];
	}
	pr_err("bpm import: manifest %s has no package layer",
	       im->entry.manifest_digest);
	return NULL;
}

static int import_download_layer(struct bpm_import *im,
				 struct bpm_oci_client *c,
				 const struct bpm_descriptor *layer)
{
	char url[PATH_MAX], hex[CRYPTO_SHA256_LEN * 2 + 1];
	size_t body_len = 0;
	__u8 *body = NULL;
	int fd, ret;

	ret = bpm_oci_url(c, im->repository, "blobs", layer->digest, url,
			  sizeof(url));
	if (ret)
		return ret;
	fd = open(im->package, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	ret = bpm_oci_get_file(c, url, BPM_PACKAGE_MEDIA, fd, layer->size);
	if (close(fd) && !ret)
		ret = -errno;
	if (!ret)
		ret = read_file(im->package, BPM_MAX_PACKAGE_BYTES, &body,
				&body_len);
	if (!ret)
		ret = bpm_sha256_hex(body, body_len, hex, sizeof(hex));
	if (!ret && ((__s64)body_len != layer->size ||
		     !bpm_digest_matches(layer->digest, hex))) {
		pr_err("bpm import: the registry serves sha256:%s of %zu bytes for %s",
		       hex, body_len, layer->digest);
		ret = -EKEYREJECTED;
	}
	xfree(body, body_len + 1);
	return ret;
}

static int import_download(struct bpm_import *im, struct bpm_oci_client *c)
{
	const struct bpm_descriptor *layer;
	struct bpm_descriptor layers[8] = {};
	char url[PATH_MAX], hex[CRYPTO_SHA256_LEN * 2 + 1];
	struct bpm_buffer manifest = {};
	int n_layers = 0, ret;

	ret = bpm_oci_url(c, im->repository, "manifests",
			  im->entry.manifest_digest, url, sizeof(url));
	if (!ret)
		ret = bpm_oci_get_memory(c, url, BPM_MANIFEST_MEDIA, &manifest);
	if (!ret)
		ret = bpm_sha256_hex(manifest.data, manifest.len, hex,
				     sizeof(hex));
	if (!ret && !bpm_digest_matches(im->entry.manifest_digest, hex)) {
		pr_err("bpm import: the registry serves manifest sha256:%s for %s",
		       hex, im->entry.manifest_digest);
		ret = -EKEYREJECTED;
	}
	if (!ret)
		ret = bpm_oci_parse_manifest(manifest.data, manifest.len,
					     layers, ARRAY_SIZE(layers),
					     &n_layers, NULL, 0);
	if (!ret) {
		layer = import_pinned_layer(im, layers, n_layers);
		ret = layer ? import_download_layer(im, c, layer) :
			      -EKEYREJECTED;
	}
	bpm_buffer_free(&manifest);
	return ret;
}

static int import_check_package(const struct bpm_import *im)
{
	struct bpm_package_info info = {};
	int ret;

	ret = bpm_pkg_load_info(im->package, &info);
	if (ret) {
		pr_err("bpm import: %s %s is not a package bpm reads",
		       im->repository, im->version);
		return ret;
	}
	if (strcmp(info.name, im->entry.name) ||
	    strcmp(info.version, im->entry.version)) {
		pr_err("bpm import: the package is %s %s, the repository index lists %s %s",
		       info.name, info.version, im->entry.name,
		       im->entry.version);
		ret = -EKEYREJECTED;
	} else if (strcmp(info.signer, im->publisher_fingerprint)) {
		pr_err("bpm import: the cert.der of the package has fingerprint %s, --signer-cert %s",
		       info.signer, im->publisher_fingerprint);
		ret = -EKEYREJECTED;
	}
	xfree(info.cert, info.cert_len + 1);
	return ret;
}

/* The base name of a file directly in upatches/, or NULL. */
static const char *upatches_member(const char *rel)
{
	const char *base = str_after_prefix(rel, "upatches/");

	return base && *base && !strchr(base, '/') ? base : NULL;
}

static enum import_source member_source(const char *rel, char type)
{
	const char *base = upatches_member(rel);

	if (type == '5')
		return IMPORT_DIRECTORY;
	if (!strcmp(rel, "cert.der"))
		return IMPORT_CERT;
	if (!strcmp(rel, "build-environment.json"))
		return IMPORT_ENVIRONMENT;
	switch (base ? bpm_upatch_member(base, strlen(base)) :
		       BPM_UPATCH_OTHER) {
	case BPM_UPATCH_LOAD:
		return IMPORT_LOAD;
	case BPM_UPATCH_UNLOAD:
		return IMPORT_UNLOAD;
	default:
		return IMPORT_COPY;
	}
}

/* Whether path names an entry below the directory dir. */
static bool path_below(const char *path, const char *dir)
{
	const char *rest = str_after_prefix(path, dir);

	return rest && *rest == '/';
}

/*
 * Whether two members extract to one path: the same name, unless both
 * are directories, or a name below a member that is no directory.
 */
static bool members_collide(const struct import_member *m, const char *rel,
			    bool dir)
{
	bool m_dir = m->source == IMPORT_DIRECTORY;

	if (!strcmp(m->rel, rel))
		return !(m_dir && dir);
	return (!m_dir && path_below(rel, m->rel)) ||
	       (!dir && path_below(m->rel, rel));
}

static int import_take_member(void *ctx, const char *member, char type)
{
	struct bpm_import *im = ctx;
	struct import_member *m;

	if (im->n_members >= BPM_MAX_PACKAGE_ENTRIES)
		return -EFBIG;
	for (__u32 i = 0; i < im->n_members; i++) {
		if (members_collide(&im->members[i], member, type == '5')) {
			pr_err("bpm import: the package members %s and %s extract to one path",
			       im->members[i].rel, member);
			return -EKEYREJECTED;
		}
	}
	m = &im->members[im->n_members++];
	if (strscpy(m->rel, member, sizeof(m->rel)) < 0)
		return -ENAMETOOLONG;
	m->source = member_source(m->rel, type);
	return 0;
}

static int import_extract(struct bpm_import *im)
{
	char dir[PATH_MAX];
	int archive, dest, ret;
	size_t env_len = 0;
	__u8 *env = NULL;

	ret = bpm_pkg_read_member_in(im->package, "build-environment.json",
				     NULL, im->top, sizeof(im->top), &env,
				     &env_len, BPM_MAX_PACKAGE_BYTES);
	xfree(env, env_len + 1);
	if (ret)
		return ret;
	ret = path_join(dir, sizeof(dir), im->stage, "package");
	if (ret)
		return ret;
	if (mkdir(dir, 0700))
		return -errno;
	dest = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dest < 0)
		return -errno;
	archive = open(im->package, O_RDONLY | O_CLOEXEC);
	if (archive < 0) {
		ret = -errno;
		close(dest);
		return ret;
	}
	/*
	 * Every member is read before one is written, so that a member the
	 * publisher's package cannot hold is refused: a type other than a
	 * file or directory, a path out of the package, two members on one
	 * path. The extraction then fails on the archive only for its own
	 * checks, a package directory named without its '/' (EINVAL) and
	 * more members or bytes than a package holds (EFBIG). Any other
	 * failure is a system call's.
	 */
	ret = bpm_pkg_visit_members_fd(archive, im->top, import_take_member,
				       im);
	if (ret && ret != -EKEYREJECTED)
		pr_err("bpm import: the package holds a member bpm does not extract: %s",
		       strerror(-ret));
	if (ret)
		ret = -EKEYREJECTED;
	else if (lseek(archive, 0, SEEK_SET))
		ret = -errno;
	else
		ret = bpm_pkg_extract(archive, dest);
	if (ret == -EINVAL || ret == -EFBIG) {
		pr_err("bpm import: the package is not one bpm extracts: %s",
		       strerror(-ret));
		ret = -EKEYREJECTED;
	}
	close(archive);
	close(dest);
	return ret;
}

static int import_member_path(const struct bpm_import *im, const char *rel,
			      char *out, size_t cap)
{
	return strsprintf(out, cap, "%s/package/%s", im->stage, rel) < 0 ?
	       -ENAMETOOLONG : 0;
}

/*
 * The member beside m that holds its other half, the unload directive of
 * a load or the load of an unload directive, or NULL.
 */
static struct import_member *import_pair(struct bpm_import *im,
					 const struct import_member *m)
{
	enum import_source other = m->source == IMPORT_LOAD ? IMPORT_UNLOAD :
				   IMPORT_LOAD;
	const char *base = upatches_member(m->rel);
	size_t dir_len = (size_t)(base - m->rel);
	char pair[IMPORT_NAME_MAX];

	memcpy(pair, m->rel, dir_len);
	if (bpm_upatch_pair(base, strlen(base), pair + dir_len,
			    sizeof(pair) - dir_len))
		return NULL;
	for (size_t i = 0; i < im->n_members; i++)
		if (im->members[i].source == other &&
		    !strcmp(im->members[i].rel, pair))
			return &im->members[i];
	pr_err("bpm import: %s has no %s beside it", m->rel, pair);
	return NULL;
}

static int import_verify_unload(const struct bpm_import *im,
				const struct import_member *m)
{
	char path[PATH_MAX];
	int ret;

	ret = import_member_path(im, m->rel, path, sizeof(path));
	if (!ret && build_package_verify_unload(path, im->signer_cert)) {
		pr_err("bpm import: %s is not an unload directive signed by --signer-cert %s",
		       m->rel, im->signer_cert);
		ret = -EKEYREJECTED;
	}
	return ret;
}

/*
 * The name and type of the load parsed, taken from the bytes that were
 * verified. A target loads a upatch only when its header names it as its
 * signed sections do, and one package cannot install two upatches of one
 * name, so both are refused here rather than at the first target.
 */
static int import_take_upatch(struct bpm_import *im,
			      const struct import_member *m,
			      const struct upatch *parsed)
{
	struct import_upatch *u = &im->upatches[im->n_upatches];
	__u32 labels = upatch_refused_policy_labels_version(parsed);

	if (!upatch_signed_name(parsed) && labels) {
		pr_err("bpm import: %s carries policy labels of format %u, and this shirudo-build takes %u",
		       m->rel, labels, UPATCH_POLICY_LABELS_VERSION);
		return -EKEYREJECTED;
	}
	if (!upatch_signed_name(parsed)) {
		pr_err("bpm import: %s carries no signed name", m->rel);
		return -EKEYREJECTED;
	}
	if (!upatch_name_signed(parsed)) {
		pr_err("bpm import: the header of %s names another upatch than its signed name",
		       m->rel);
		return -EKEYREJECTED;
	}
	upatch_header_name(parsed, u->name);
	if (!upatch_name_valid(u->name)) {
		pr_err("bpm import: %s carries no valid signed name", m->rel);
		return -EKEYREJECTED;
	}
	for (size_t i = 0; i < im->n_upatches; i++) {
		if (strcmp(im->upatches[i].name, u->name))
			continue;
		pr_err("bpm import: %s and %s both carry the signed name %s",
		       im->upatches[i].load, m->rel, u->name);
		return -EKEYREJECTED;
	}
	memcpy(u->load, m->rel, sizeof(u->load));
	u->type = parsed->hdr.type;
	memcpy(u->payload_sha256, parsed->hdr.payload_sha256,
	       sizeof(u->payload_sha256));
	im->n_upatches++;
	return 0;
}

#define HELPER_NAME(name, id) \
	[id] = "bpf_" #name,
static const char *const helper_names[] = {
	___BPF_FUNC_MAPPER(HELPER_NAME)
};

#undef HELPER_NAME

/* NULL for an id the uapi bpf.h of vendor/libbpf does not name. */
static const char *helper_name(__s32 id)
{
	if (id <= BPF_FUNC_unspec || id >= (__s32)ARRAY_SIZE(helper_names))
		return NULL;
	return helper_names[id];
}

/* What the programs of a load call: helpers by id, each kfunc once. */
struct import_calls {
	const char *rel;
	bool helpers[ARRAY_SIZE(helper_names)];
	const char **kfuncs;
	__u32 nr_kfuncs;
	__u32 kfuncs_cap;
};

static int import_take_call(__s32 helper, const char *kfunc, void *ctx)
{
	struct import_calls *c = ctx;
	const char **grown;
	__u32 cap;

	if (!kfunc && !helper_name(helper)) {
		pr_err("bpm import: %s calls BPF helper %d, which this shirudo-build does not name",
		       c->rel, helper);
		return -EKEYREJECTED;
	}
	if (!kfunc) {
		c->helpers[helper] = true;
		return 0;
	}
	for (__u32 i = 0; i < c->nr_kfuncs; i++)
		if (!strcmp(c->kfuncs[i], kfunc))
			return 0;
	if (c->nr_kfuncs == c->kfuncs_cap) {
		cap = c->kfuncs_cap ? c->kfuncs_cap * 2 : 8;
		grown = xreallocarray(c->kfuncs, c->kfuncs_cap, cap,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		c->kfuncs = grown;
		c->kfuncs_cap = cap;
	}
	c->kfuncs[c->nr_kfuncs++] = kfunc;
	return 0;
}

/*
 * The calls of the programs of the load u, which c->rel names in what
 * the import prints. A call the report could not name refuses the load.
 */
static int import_read_calls(const struct upatch *u, struct import_calls *c)
{
	int ret = upatch_prog_calls(u, import_take_call, c);

	if (ret == -ENOENT)
		pr_err("bpm import: %s calls a kfunc that its loader looks up by no name",
		       c->rel);
	else if (ret == -EINVAL)
		pr_err("bpm import: cannot find the programs the loader of %s loads",
		       c->rel);
	return ret == -ENOENT || ret == -EINVAL ? -EKEYREJECTED : ret;
}

static void import_calls_free(struct import_calls *c)
{
	xfree(c->kfuncs, c->kfuncs_cap * sizeof(*c->kfuncs));
}

static int import_verify_load(struct bpm_import *im,
			      struct import_member *m)
{
	struct upatch parsed = {};
	char path[PATH_MAX];
	bool opened;
	int ret;

	ret = import_member_path(im, m->rel, path, sizeof(path));
	if (ret)
		return ret;
	opened = !upatch_open(path, &parsed);
	if (opened && !build_package_verify_load(&parsed, im->signer_cert)) {
		struct import_calls calls = { .rel = m->rel };

		m->upatch = (__u32)im->n_upatches;
		ret = import_take_upatch(im, m, &parsed);
		if (!ret)
			ret = import_read_calls(&parsed, &calls);
		import_calls_free(&calls);
	} else {
		pr_err("bpm import: %s is not a upatch signed by --signer-cert %s",
		       m->rel, im->signer_cert);
		ret = -EKEYREJECTED;
	}
	if (opened)
		upatch_close(&parsed);
	return ret;
}

/*
 * Each load is verified and numbered first, then each unload directive
 * verified and given the number of its load, whose directive the import
 * signs in its place.
 */
static int import_verify_upatches(struct bpm_import *im)
{
	const struct import_member *load;
	int ret = 0;

	im->upatches = xcalloc(im->n_members, sizeof(*im->upatches));
	if (!im->upatches)
		return -ENOMEM;
	for (size_t i = 0; i < im->n_members && !ret; i++) {
		struct import_member *m = &im->members[i];

		if (m->source != IMPORT_LOAD)
			continue;
		ret = import_pair(im, m) ? import_verify_load(im, m) :
					   -EKEYREJECTED;
	}
	for (size_t i = 0; i < im->n_members && !ret; i++) {
		struct import_member *m = &im->members[i];

		if (m->source != IMPORT_UNLOAD)
			continue;
		load = import_pair(im, m);
		ret = load ? import_verify_unload(im, m) : -EKEYREJECTED;
		if (!ret) {
			m->upatch = load->upatch;
			memcpy(im->upatches[m->upatch].unload, m->rel,
			       sizeof(m->rel));
		}
	}
	return ret;
}

/* Where the upatch i, signed again, and its unload directive go. */
static int import_signed_path(const struct bpm_import *im, __u32 i,
			      bool unload, char *out, size_t cap)
{
	return strsprintf(out, cap, "%s/signed-%u%s", im->stage, i,
			  unload ? ".unload.upatch" : ".upatch") < 0 ?
	       -ENAMETOOLONG : 0;
}

/*
 * The load signed again at path must be the upatch verified: its unload
 * directive and the report name it from what the verification read.
 */
static int import_check_signed(const struct import_upatch *u,
			       const char *path)
{
	char name[UPATCH_NAME_MAX + 1];
	struct upatch signed_load = {};
	int ret;

	ret = upatch_open(path, &signed_load);
	if (ret)
		return ret;
	upatch_header_name(&signed_load, name);
	if (!upatch_name_signed(&signed_load) || strcmp(name, u->name) ||
	    signed_load.hdr.type != u->type ||
	    memcmp(signed_load.hdr.payload_sha256, u->payload_sha256,
		   sizeof(u->payload_sha256))) {
		pr_err("bpm import: %s, signed again, is not the upatch verified",
		       u->load);
		ret = -EBADMSG;
	}
	upatch_close(&signed_load);
	return ret;
}

static int import_sign_upatch(const struct bpm_import *im, __u32 i)
{
	const struct import_upatch *u = &im->upatches[i];
	char input[PATH_MAX], load[PATH_MAX], unload[PATH_MAX];
	int ret;

	ret = import_member_path(im, u->load, input, sizeof(input));
	if (!ret)
		ret = import_signed_path(im, i, false, load, sizeof(load));
	if (!ret)
		ret = import_signed_path(im, i, true, unload, sizeof(unload));
	if (!ret)
		ret = build_package_import(input, im->signer_cert, load,
					   im->pkey, im->cert);
	if (!ret)
		ret = import_check_signed(u, load);
	if (ret)
		return ret;
	if (u->type == UPATCH_TYPE_JAVA)
		ret = build_package_java_unload(u->name, u->payload_sha256,
						unload, im->pkey, im->cert);
	else
		ret = build_package_unload(u->name, u->payload_sha256, unload,
					   im->pkey, im->cert);
	return ret < 0 ? ret : ret ? -EIO : 0;
}

/*
 * The publisher's build-environment.json with the fingerprint of the
 * import key in place of the publisher's. A document that holds the
 * publisher's more than once is refused; one that holds none keeps none,
 * and the check of the written package catches any other spelling.
 */
static int import_environment(const struct bpm_import *im, __u8 **out,
			      size_t *out_len)
{
	char path[PATH_MAX];
	size_t len = 0, rest;
	__u8 *body = NULL;
	__u8 *at, *next;
	int ret;

	ret = import_member_path(im, "build-environment.json", path,
				 sizeof(path));
	if (!ret)
		ret = read_file(path, BPM_MAX_PACKAGE_BYTES, &body, &len);
	if (ret)
		return ret;
	at = span_find(body, len, im->publisher_fingerprint);
	if (at) {
		rest = len - (size_t)(at - body) - 1;
		next = span_find(at + 1, rest, im->publisher_fingerprint);
		if (next) {
			pr_err("bpm import: the build-environment.json of the package names fingerprint %s more than once",
			       im->publisher_fingerprint);
			xfree(body, len + 1);
			return -EINVAL;
		}
		memcpy(at, im->fingerprint, strlen(im->fingerprint));
	}
	*out = body;
	*out_len = len;
	return 0;
}

static int import_member_body(const struct bpm_import *im,
			      const struct import_member *m, __u8 **body,
			      size_t *len)
{
	char path[PATH_MAX];
	int ret;

	switch (m->source) {
	case IMPORT_DIRECTORY:
		*body = NULL;
		*len = 0;
		return 0;
	case IMPORT_ENVIRONMENT:
		return import_environment(im, body, len);
	case IMPORT_CERT:
		return read_file(im->cert, BPM_MAX_PACKAGE_BYTES, body, len);
	case IMPORT_LOAD:
	case IMPORT_UNLOAD:
		ret = import_signed_path(im, m->upatch,
					 m->source == IMPORT_UNLOAD, path,
					 sizeof(path));
		break;
	default:
		ret = import_member_path(im, m->rel, path, sizeof(path));
		break;
	}
	return ret ? ret : read_file(path, BPM_MAX_PACKAGE_BYTES, body, len);
}

static int import_write_member(const struct bpm_import *im,
			       struct bpm_tar *tar,
			       const struct import_member *m)
{
	bool dir = m->source == IMPORT_DIRECTORY;
	char name[IMPORT_NAME_MAX];
	size_t len = 0;
	__u8 *body;
	int ret;

	if (strsprintf(name, sizeof(name), "%s/%s%s", im->top, m->rel,
		       dir ? "/" : "") < 0)
		return -ENAMETOOLONG;
	ret = import_member_body(im, m, &body, &len);
	if (ret)
		return ret;
	ret = tar_entry(tar, name, body, len, dir ? 0755 : 0644,
			dir ? '5' : '0');
	xfree(body, len + 1);
	return ret;
}

static int import_write_archive(const struct bpm_import *im, int fd)
{
	__u8 end[1024] = {};
	struct bpm_tar tar = {};
	char name[IMPORT_NAME_MAX];
	int ret;

	tar.gz = gzdopen(fd, "wb9");
	if (!tar.gz) {
		close(fd);
		return -ENOMEM;
	}
	ret = strsprintf(name, sizeof(name), "%s/", im->top) < 0 ?
	      -ENAMETOOLONG : tar_entry(&tar, name, NULL, 0, 0755, '5');
	for (size_t i = 0; i < im->n_members && !ret; i++)
		ret = import_write_member(im, &tar, &im->members[i]);
	if (!ret)
		ret = tar_write(&tar, end, sizeof(end));
	if (gzclose(tar.gz) != Z_OK && !ret)
		ret = -EIO;
	return ret;
}

/* The package as written must read as one the import key signed. */
static int import_check_written(const struct bpm_import *im,
				const char *path)
{
	struct bpm_package_info info = {};
	int ret;

	ret = bpm_pkg_load_info(path, &info);
	if (!ret && (strcmp(info.signer, im->fingerprint) ||
		     strcmp(info.name, im->entry.name) ||
		     strcmp(info.version, im->entry.version)))
		ret = -EBADMSG;
	xfree(info.cert, info.cert_len + 1);
	if (ret)
		pr_err("bpm import: the package written does not read as %s %s signed by %s",
		       im->entry.name, im->entry.version, im->fingerprint);
	return ret;
}

static void report_attach(struct json_emit *e, const struct prog_spec *spec)
{
	const char *target = spec->target[0] ? spec->target : NULL;

	json_obj_value_open(e);
	json_kv_string(e, "kind", upatch_attach_kind_name(spec->kind));
	if (target)
		json_kv_string_lossy(e, "target", target);
	else
		json_kv_null(e, "target");
	if (spec->uprobe_path)
		json_kv_string_lossy(e, "path", spec->uprobe_path);
	else
		json_kv_null(e, "path");
	json_kv_u64(e, "offset", spec->offset);
	json_arr_open(e, "symbols");
	for (__u32 i = 0; i < spec->nr_kprobe_syms; i++)
		json_str_lossy(e, spec->kprobe_syms[i],
			       strlen(spec->kprobe_syms[i]));
	json_arr_close(e);
	json_kv_u64(e, "device_classes", spec->device_classes);
	json_obj_close(e);
}

/*
 * Every program the signed attach metadata of the load at path names, by
 * role: the attach points, the maps the serializers read, and whether the
 * load runs a test-run program. Then whether the load signs policy
 * labels, which bind shirudo's pinned policy maps into it.
 */
static int report_programs(struct json_emit *e, const char *path)
{
	__u32 metadata_len, labels_len, n;
	struct prog_spec *specs = NULL;
	bool test_run = false;
	struct upatch u = {};
	const void *metadata;
	bool policy_maps;
	int ret;

	ret = upatch_open(path, &u);
	if (ret)
		return ret;
	metadata = upatch_signed_attach(&u, &metadata_len);
	if (metadata)
		ret = prog_specs_parse(metadata, metadata_len, u.hdr.nr_maps,
				       u.hdr.nr_progs, &specs);
	n = specs ? u.hdr.nr_progs : 0;
	json_arr_open(e, "attach");
	for (__u32 i = 0; i < n; i++)
		if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
			report_attach(e, &specs[i]);
	json_arr_close(e);
	json_arr_open(e, "serializers");
	for (__u32 i = 0; i < n; i++) {
		if (specs[i].role != UPATCH_PROG_ROLE_SERIALIZER)
			continue;
		json_obj_value_open(e);
		json_kv_string_lossy(e, "map", specs[i].map);
		json_obj_close(e);
	}
	json_arr_close(e);
	for (__u32 i = 0; i < n; i++)
		test_run |= specs[i].role == UPATCH_PROG_ROLE_TEST_RUN;
	json_kv_bool(e, "test_run", test_run);
	policy_maps = upatch_signed_policy_labels(&u, &labels_len);
	json_kv_bool(e, "policy_maps", policy_maps);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
	return ret;
}

static int compare_names(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/*
 * The helpers and kfuncs the programs of the load at path call, which rel
 * names in what the import prints: each once, in byte order.
 */
static int report_calls(struct json_emit *e, const char *path,
			const char *rel)
{
	const char *helpers[ARRAY_SIZE(helper_names)];
	struct import_calls c = { .rel = rel };
	struct upatch u = {};
	__u32 n = 0;
	int ret;

	ret = upatch_open(path, &u);
	if (ret)
		return ret;
	ret = import_read_calls(&u, &c);
	for (__u32 id = 0; id < ARRAY_SIZE(c.helpers); id++)
		if (c.helpers[id])
			helpers[n++] = helper_names[id];
	qsort(helpers, n, sizeof(*helpers), compare_names);
	if (c.nr_kfuncs)
		qsort(c.kfuncs, c.nr_kfuncs, sizeof(*c.kfuncs), compare_names);
	json_arr_open(e, "helpers");
	for (__u32 i = 0; i < n; i++)
		json_str(e, helpers[i]);
	json_arr_close(e);
	json_arr_open(e, "kfuncs");
	for (__u32 i = 0; i < c.nr_kfuncs; i++)
		json_str_lossy(e, c.kfuncs[i], strlen(c.kfuncs[i]));
	json_arr_close(e);
	import_calls_free(&c);
	upatch_close(&u);
	return ret;
}

static int report_upatch(const struct bpm_import *im, struct json_emit *e,
			 __u32 i)
{
	const struct import_upatch *u = &im->upatches[i];
	char payload[CRYPTO_SHA256_LEN * 2 + 1], path[PATH_MAX];
	int ret;

	ret = import_signed_path(im, i, false, path, sizeof(path));
	if (ret)
		return ret;
	hex_encode(u->payload_sha256, sizeof(u->payload_sha256), payload);
	json_obj_value_open(e);
	json_kv_string(e, "name", u->name);
	json_kv_string(e, "payload_type",
		       u->type == UPATCH_TYPE_JAVA ? "java" : "bpf");
	json_kv_string(e, "payload_sha256", payload);
	json_kv_string(e, "publisher_fingerprint", im->publisher_fingerprint);
	json_kv_string_lossy(e, "load_artifact", u->load);
	json_kv_string_lossy(e, "unload_artifact", u->unload);
	ret = report_programs(e, path);
	if (!ret)
		ret = report_calls(e, path, u->load);
	json_obj_close(e);
	return ret;
}

static int import_report(const struct bpm_import *im, struct json_emit *e)
{
	int ret = 0;

	json_obj_open(e);
	json_kv_int(e, "schema", 1);
	json_kv_string(e, "name", im->entry.name);
	json_kv_string(e, "version", im->entry.version);
	json_kv_string_lossy(e, "reference", im->reference);
	json_kv_string(e, "manifest_digest", im->entry.manifest_digest);
	json_kv_string(e, "package_digest", im->entry.package_digest);
	json_kv_string(e, "publisher_fingerprint", im->publisher_fingerprint);
	json_kv_string(e, "fingerprint", im->fingerprint);
	json_kv_string_lossy(e, "output", im->output);
	json_arr_open(e, "upatches");
	for (__u32 i = 0; i < im->n_upatches && !ret; i++)
		ret = report_upatch(im, e, i);
	json_arr_close(e);
	json_obj_close(e);
	return ret ? ret : e->err;
}

static int write_temp_beside(const char *path, char *tmp, size_t cap,
			     const void *body, size_t len, int *fd_out)
{
	int fd, ret = 0;

	if (strsprintf(tmp, cap, "%s.XXXXXX", path) < 0)
		return -ENAMETOOLONG;
	fd = mkstemp(tmp);
	if (fd < 0)
		return -errno;
	if (fd_out) {
		*fd_out = fd;
		return 0;
	}
	ret = write_complete(fd, body, len);
	if (!ret && fsync(fd))
		ret = -errno;
	if (close(fd) && !ret)
		ret = -errno;
	if (ret)
		unlink(tmp);
	return ret;
}

/*
 * The package and the report land under their names only once both are
 * written in full, so a failure leaves neither behind.
 */
static int import_publish(const struct bpm_import *im)
{
	char package_tmp[PATH_MAX], report_tmp[PATH_MAX] = "";
	struct json_emit e = { .max = IMPORT_REPORT_MAX };
	bool to_stdout = im->report && !strcmp(im->report, "-");
	int fd, ret;

	ret = write_temp_beside(im->output, package_tmp, sizeof(package_tmp),
				NULL, 0, &fd);
	if (ret)
		return ret;
	ret = import_write_archive(im, fd);
	if (!ret)
		ret = import_check_written(im, package_tmp);
	if (!ret)
		ret = import_report(im, &e);
	if (!ret && im->report && !to_stdout)
		ret = write_temp_beside(im->report, report_tmp,
					sizeof(report_tmp), e.buf, e.len,
					NULL);
	if (!ret && rename(package_tmp, im->output))
		ret = -errno;
	if (ret) {
		unlink(package_tmp);
	} else if (report_tmp[0] && rename(report_tmp, im->report)) {
		ret = -errno;
		unlink(im->output);
	}
	if (ret && report_tmp[0])
		unlink(report_tmp);
	if (!ret && to_stdout)
		printf("%.*s\n", (int)e.len, e.buf);
	else if (!ret && !im->report)
		printf("%s\n", im->output);
	xfree(e.buf, e.cap);
	return ret;
}

static int import_stage_open(struct bpm_import *im)
{
	const char *tmpdir = getenv("TMPDIR");

	if (!tmpdir || !tmpdir[0])
		tmpdir = "/tmp";
	if (strsprintf(im->stage, sizeof(im->stage),
		       "%s/shirudo-bpm-import.XXXXXX", tmpdir) < 0)
		return -ENAMETOOLONG;
	if (!mkdtemp(im->stage)) {
		im->stage[0] = '\0';
		return -errno;
	}
	return path_join(im->package, sizeof(im->package), im->stage,
			 "publisher.bee");
}

static int import_fetch(struct bpm_import *im)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	int ret;

	ret = bpm_oci_parse_pull_ref(im->reference, &c, im->repository,
				     sizeof(im->repository), im->version,
				     sizeof(im->version));
	if (ret) {
		pr_err("bpm import: %s is not oci://<host>/<repository>:<version>",
		       im->reference);
		return ret;
	}
	ret = import_find_entry(im, &c);
	if (!ret)
		ret = import_download(im, &c);
	return ret;
}

static int import_run(struct bpm_import *im)
{
	int ret;

	ret = import_keys(im);
	if (!ret)
		ret = import_stage_open(im);
	if (!ret)
		ret = import_fetch(im);
	if (!ret)
		ret = import_check_package(im);
	if (!ret) {
		im->members = xcalloc(BPM_MAX_PACKAGE_ENTRIES,
				      sizeof(*im->members));
		ret = im->members ? import_extract(im) : -ENOMEM;
	}
	if (!ret)
		ret = import_verify_upatches(im);
	for (__u32 i = 0; !ret && i < im->n_upatches; i++)
		ret = import_sign_upatch(im, i);
	if (!ret)
		ret = import_publish(im);
	return ret;
}

static int exit_status(int ret)
{
	if (!ret)
		return 0;
	return ret == -EKEYREJECTED ? EXIT_REFUSED : EXIT_FAILED;
}

int build_bpm_import(int argc, const char **argv)
{
	struct bpm_import *im;
	int ret, stage_ret = 0;

	im = xcalloc(1, sizeof(*im));
	if (!im) {
		pr_err("bpm import: %s", strerror(ENOMEM));
		return EXIT_FAILED;
	}
	ret = import_parse(im, argc, argv);
	if (ret == OPT_DONE) {
		ret = 0;
		goto out;
	}
	if (ret)
		goto out;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
		ret = -EIO;
	} else {
		ret = import_run(im);
		curl_global_cleanup();
	}
	if (ret == -EKEYREJECTED)
		pr_err("bpm import: nothing was imported");
	else if (ret < 0)
		pr_err("bpm import: nothing was imported: %s", strerror(-ret));
	if (im->stage[0])
		stage_ret = build_remove_tree(im->stage);
	if (stage_ret)
		pr_err("bpm import: cannot remove the stage directory %s: %s",
		       im->stage, strerror(-stage_ret));
	xfree(im->members, BPM_MAX_PACKAGE_ENTRIES * sizeof(*im->members));
	xfree(im->upatches, im->n_members * sizeof(*im->upatches));
	ret = exit_status(ret);
out:
	xfree(im, sizeof(*im));
	return ret;
}

/* Room for the generated_at of an index, its NUL included. */
#define INDEX_TIME_MAX		64
#define INDEX_EXAMPLES							\
	"Examples:\n"							\
	"  shirudo bpm index list oci://quay.io/namespace "		\
	"--index-cert publisher-index.der"

enum index_list_opt {
	INDEX_LIST_INDEX_CERT,
};

static const struct opt_spec index_list_opts[] = {
	[INDEX_LIST_INDEX_CERT] = { "--index-cert", 0, 0, "<cert.der>",
		"the certificate of the publisher's repository index" },
};

static const struct help_section index_list_sections[] = {
	HELP_OPTIONS("options:", index_list_opts),
	HELP_ITEMS("exit status:", exit_statuses),
};

static const struct help index_list_help = {
	.usage	    = "shirudo bpm index list oci://<host>/<namespace> "
		      "--index-cert <cert.der>",
	.summary    = "Fetch <namespace>/bpm-index:stable, refuse it unless "
		      "--index-cert signed it,\nas bpm import does, and print "
		      "the packages it lists as one JSON object.\nIt takes no "
		      "key and writes nothing.",
	.sections   = index_list_sections,
	.n_sections = ARRAY_SIZE(index_list_sections),
	.footer	    = INDEX_EXAMPLES,
};

static const struct help_item index_subcmds[] = {
	{ "list", "print the packages another publisher's signed index lists" },
};

static const struct help index_help = {
	.usage	    = "shirudo bpm index list oci://<host>/<namespace> "
		      "--index-cert <cert.der>",
	.summary    = "Read the signed repository index of another publisher.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", index_subcmds),
	},
	.n_sections = 1,
	.footer	    = INDEX_EXAMPLES,
};

/* The repository of the index of oci://<host>/<namespace>, c its client. */
static int index_repository_of(const char *reference,
			       struct bpm_oci_client *c, char *repository,
			       size_t cap)
{
	char index[PATH_MAX];

	if (strsprintf(index, sizeof(index), "%s/%s", reference,
		       BPM_INDEX_REPOSITORY_NAME) < 0 ||
	    bpm_oci_parse_push_repo(index, c, repository, cap) ||
	    !strchr(repository, '/')) {
		pr_err("bpm index list: %s is not oci://<host>/<namespace>",
		       reference);
		return -EINVAL;
	}
	return 0;
}

static void index_listing_entry(struct json_emit *e,
				const struct bpm_index_entry *entry)
{
	json_obj_value_open(e);
	json_kv_string_lossy(e, "name", entry->name);
	json_kv_string_lossy(e, "version", entry->version);
	json_kv_string_lossy(e, "repository", entry->repository);
	json_kv_string_lossy(e, "manifest_digest", entry->manifest_digest);
	json_kv_string_lossy(e, "package_digest", entry->package_digest);
	json_kv_int(e, "package_size", entry->package_size);
	if (entry->signer[0])
		json_kv_string_lossy(e, "signer_fingerprint", entry->signer);
	else
		json_kv_null(e, "signer_fingerprint");
	json_obj_close(e);
}

/*
 * The entries bpm_index_parse() read from document, with the time the
 * document says it was written, which the target does not read.
 */
static int index_listing(struct json_emit *e, const char *fingerprint,
			 const struct bpm_buffer *document,
			 const struct bpm_index_entry *entries, int n)
{
	char generated_at[INDEX_TIME_MAX] = "";
	struct json_field root[] = {
		{ .key = "generated_at", .type = JSON_T_STRING,
		  .dst = generated_at, .dst_cap = sizeof(generated_at) },
	};

	if (json_parse((const char *)document->data, document->len, root,
		       ARRAY_SIZE(root))) {
		pr_err("bpm index list: the generated_at of the repository index is not a string of fewer than %d bytes",
		       INDEX_TIME_MAX);
		return -EKEYREJECTED;
	}
	json_obj_open(e);
	json_kv_int(e, "schema", 1);
	json_kv_string(e, "index_fingerprint", fingerprint);
	if (root[0].seen)
		json_kv_string_lossy(e, "generated_at", generated_at);
	else
		json_kv_null(e, "generated_at");
	json_arr_open(e, "packages");
	for (int i = 0; i < n; i++)
		index_listing_entry(e, &entries[i]);
	json_arr_close(e);
	json_obj_close(e);
	return e->err;
}

static int index_list_print(const char *reference, const char *index_cert)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct json_emit e = { .max = IMPORT_REPORT_MAX };
	char fingerprint[IMPORT_FINGERPRINT_LEN];
	char repository[BPM_MAX_ENDPOINT];
	struct bpm_buffer document = {};
	struct bpm_index_entry *entries;
	int n = 0, ret;

	ret = cert_fingerprint("bpm index list", index_cert, fingerprint);
	if (!ret)
		ret = index_repository_of(reference, &c, repository,
					  sizeof(repository));
	if (ret)
		return ret;
	entries = xcalloc(BPM_MAX_ENTRIES, sizeof(*entries));
	if (!entries)
		return -ENOMEM;
	ret = build_fetch_index(&c, repository, index_cert, "bpm index list",
				entries, &n, &document);
	if (ret == -ENOENT)
		pr_err("bpm index list: %s/%s:%s does not exist", c.registry,
		       repository, BPM_INDEX_TAG);
	if (!ret)
		ret = index_listing(&e, fingerprint, &document, entries, n);
	if (!ret)
		printf("%.*s\n", (int)e.len, e.buf);
	xfree(e.buf, e.cap);
	bpm_buffer_free(&document);
	xfree(entries, BPM_MAX_ENTRIES * sizeof(*entries));
	return ret;
}

static int index_list(int argc, const char **argv)
{
	const char *reference = NULL, *index_cert = NULL;
	struct opt_parser p;
	int opt, ret;

	OPT_INIT(&p, "bpm index list", index_list_opts, &index_list_help,
		 argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case INDEX_LIST_INDEX_CERT:
			index_cert = p.value;
			break;
		case OPT_ARG:
			if (reference) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			reference = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!reference || !index_cert) {
		opt_usage(&p, "takes oci://<host>/<namespace> and --index-cert");
		return EXIT_USAGE;
	}
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return -EIO;
	ret = index_list_print(reference, index_cert);
	curl_global_cleanup();
	return ret;
}

int build_bpm_index(int argc, const char **argv)
{
	int ret;

	if (argc < 2 || is_help(argv[1])) {
		print_help(&index_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(index_subcmds, ARRAY_SIZE(index_subcmds));
		return 0;
	}
	if (strcmp(argv[1], "list")) {
		pr_err("bpm index: '%s' is not a subcommand", argv[1]);
		return EXIT_USAGE;
	}
	ret = index_list(argc - 1, argv + 1);
	if (ret == EXIT_USAGE)
		return EXIT_USAGE;
	if (ret < 0)
		pr_err("bpm index list: %s", strerror(-ret));
	return exit_status(ret);
}
