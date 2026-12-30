// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-only publishing: `bpm push` with the signed repository index
 * and `bpm tree append`. Signing is a direct call into the CMS signer.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <curl/curl.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "bpm.h"
#include "tree-snapshot.h"
#include "tree-merge.h"
#include "bpm_oci.h"
#include "bpm_package.h"
#include "bpm_tree.h"
#include "bpm_tree_overlap.h"
#include "crypto.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "help.h"
#include "log.h"
#include "options.h"
#include "malloc.h"
#include "paths.h"
#include "sign.h"
#include "timefmt.h"
#include "upatch.h"

#define BPM_MANIFEST_CAP	8192u
#define BPM_SIGN_MAX		(64u * 1024u)
#define TREE_SEGMENT_OPS	64

/* One append never splits across segments, so it fits in one. */
BUILD_BUG_ON(BPM_BUILD_MAX_ENTRIES > TREE_MAX_OPS);

enum tree_append_opt {
	TREE_APPEND_KEYS_DIR,
	TREE_APPEND_KEY,
	TREE_APPEND_KEY_FD,
	TREE_APPEND_CERT,
	TREE_APPEND_PREVIOUS_CERT,
	TREE_APPEND_TREE_ID,
	TREE_APPEND_PARENT_DIGEST,
	TREE_APPEND_REFERENCE,
	TREE_APPEND_OP,
	TREE_APPEND_ENTRY,
	TREE_APPEND_SEGMENT_OPS,
	TREE_APPEND_PACKAGE_DIGEST,
	TREE_APPEND_ACCEPT_FROM,
	TREE_APPEND_ACCEPT_NONE,
	TREE_APPEND_NODE,
};

static const struct opt_spec tree_append_opts[] = {
	[TREE_APPEND_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der from <dir>" },
	[TREE_APPEND_KEY] = { "--key", 0, 0, "<signing_key.pem>",
		"the signing key, over --keys-dir" },
	[TREE_APPEND_KEY_FD] = { "--key-fd", 0, 0, "<n>",
		"the signing key in PEM on inherited descriptor <n>, over --keys-dir" },
	[TREE_APPEND_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the certificate, over --keys-dir" },
	[TREE_APPEND_PREVIOUS_CERT] = { "--previous-cert", 0, 0, "<cert.der>",
		"the certificate the tree was signed with so far" },
	[TREE_APPEND_TREE_ID] = { "--tree-id", 0, 0, "<id>",
		"the tree to extend, which an existing tree needs" },
	[TREE_APPEND_PARENT_DIGEST] = { "--parent-digest", 0, 0,
		"sha256:<hex>",
		"the manifest the reference has to hold, for the append to extend it" },
	[TREE_APPEND_REFERENCE] = { "--reference", 0, 0, "<ref>",
		"the tag of the publication (default stable)" },
	[TREE_APPEND_OP] = { "--op", 0, 0, "add|delete",
		"add the entries, or delete them (default add)" },
	[TREE_APPEND_ENTRY] = { "--entry", 0, 0, "<id>",
		"take the [upatches.tree] entry of this id alone (default all)" },
	[TREE_APPEND_SEGMENT_OPS] = { "--segment-ops", 0, 0, "<n>",
		"seal a segment holding n operations and start the next, 1 to "
		__stringify(TREE_MAX_OPS) " (default "
		__stringify(TREE_SEGMENT_OPS) ")" },
	[TREE_APPEND_PACKAGE_DIGEST] = { "--package-digest", 0, 0,
		"sha256:<hex>", "the manifest digest of an oci:// package" },
	[TREE_APPEND_ACCEPT_FROM] = { "--accept-from", 0, OPT_REPEAT,
		"<tree-id>",
		"a tree whose nodes may leave it for this one (repeatable)" },
	[TREE_APPEND_ACCEPT_NONE] = { "--accept-none", 0, 0, NULL,
		"drop the trees accepted so far, before --accept-from" },
	[TREE_APPEND_NODE] = { "--node", 0, 0, "<ak-name>",
		"the one node the tree is for from here on" },
};

static const struct help_section tree_append_sections[] = {
	HELP_OPTIONS("options:", tree_append_opts),
};

static const struct help tree_append_help = {
	.usage	    = "shirudo bpm tree append [<package>] <repository> "
		      "[options]",
	.summary    = "Publish the [upatches.tree] entries of a built package "
		      "as the next\noperations of the signed tree at "
		      "<repository>:<ref>. A package is a .bee\nfile or an "
		      "oci:// reference, which needs --package-digest, the "
		      "digest of\nits manifest. Without one, --node names the "
		      "tree's node in a generation\nthat adds no operation. "
		      "The key defaults to --keys-dir,\n" KEYS_DIR_ENV
		      " or " KEYS_DIR ".\nRuns on the operator host.",
	.sections   = tree_append_sections,
	.n_sections = ARRAY_SIZE(tree_append_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree append ./kernel-obs-1.0.0.bee \\\n"
		      "      oci://quay.io/namespace/upatch-tree "
		      "--keys-dir <keys-dir>\n"
		      "  shirudo bpm tree append "
		      "oci://quay.io/namespace/node-7 \\\n"
		      "      --tree-id node-7 --node <ak-name>",
};

/* Indexed by what each stands for, so that a value names itself. */
static const struct opt_name tree_append_ops[] = {
	[false] = { "add", false },
	[true] = { "delete", true },
};

/* Set once a command has said why it fails; publish_fail() then adds nothing. */
static bool publish_said;

#define publish_err(...)	(pr_err(__VA_ARGS__), publish_said = true)

/*
 * The exit status 1 of a failed command, with the error as its message
 * where the command has not said why it failed.
 */
static int publish_fail(const char *action, int ret)
{
	if (publish_said)
		return 1;
	if (ret < 0)
		pr_err("bpm %s: %s", action, strerror(-ret));
	else
		pr_err("bpm %s failed", action);
	return 1;
}

/*
 * Detached CMS over payload with the operator key, in the same form as
 * a loader signature so the target verifies both with one code path.
 */
static int sign_detached(const void *payload, size_t len,
			 const char *key, const char *cert,
			 __u8 **sig, size_t *sig_len)
{
	struct sign_io io = {
		.insns = payload, .insns_sz = len, .signature_sz = BPM_SIGN_MAX,
	};
	int ret;

	io.signature = xmalloc(io.signature_sz);
	if (!io.signature)
		return -ENOMEM;
	ret = cms_sign(&io, key, cert);
	if (ret) {
		xfree(io.signature, BPM_SIGN_MAX);
		return ret;
	}
	*sig = io.signature;
	*sig_len = io.signature_sz;
	return 0;
}

static void sig_free(__u8 *sig)
{
	xfree(sig, BPM_SIGN_MAX);
}

static int index_entry_compare(const void *left, const void *right)
{
	const struct bpm_index_entry *a = left, *b = right;
	int ret = strcmp(a->name, b->name);

	return ret ? ret : strcmp(a->version, b->version);
}

int build_index_repository(const char *repository, char *out, size_t out_sz)
{
	const char *name = strrchr(repository, '/');
	size_t namespace_len;

	if (!name || name == repository)
		return -EINVAL;
	namespace_len = (size_t)(name - repository);
	if (strsprintf(out, out_sz, "%.*s/%s", (int)namespace_len, repository,
		       BPM_INDEX_REPOSITORY_NAME) < 0)
		return -ENAMETOOLONG;
	return 0;
}

int build_fetch_index(struct bpm_oci_client *c, const char *repository,
		      const char *cert, const char *cmd,
		      struct bpm_index_entry *entries, int *n,
		      struct bpm_buffer *document)
{
	struct bpm_buffer manifest = {}, payload = {}, sig = {};
	struct bpm_descriptor *layers = NULL;
	char url[PATH_MAX], hex[65];
	int nl = 0, ret = 0;

	*n = 0;
	ret = bpm_oci_url(c, repository, "manifests", BPM_INDEX_TAG,
			  url, sizeof(url));
	if (ret)
		return ret;
	ret = bpm_oci_get_memory(c, url, BPM_MANIFEST_MEDIA, &manifest);
	if (ret)
		return ret;
	layers = xcalloc(BPM_MAX_ENTRIES, sizeof(*layers));
	if (!layers) {
		ret = -ENOMEM;
		goto out;
	}
	ret = bpm_oci_parse_manifest(manifest.data, manifest.len, layers,
				     BPM_MAX_ENTRIES, &nl, NULL, 0);
	if (ret)
		goto out;
	for (int i = 0; i < nl; i++) {
		struct bpm_buffer *dst;

		if (!strcmp(layers[i].media, BPM_INDEX_MEDIA))
			dst = &payload;
		else if (!strcmp(layers[i].media, BPM_INDEX_SIG_MEDIA))
			dst = &sig;
		else
			continue;
		if (dst->data)
			goto malformed;
		ret = bpm_oci_url(c, repository, "blobs", layers[i].digest,
				  url, sizeof(url));
		if (ret)
			goto out;
		ret = bpm_oci_get_blob(c, url, layers[i].media, dst);
		if (ret)
			goto out;
		if ((layers[i].size >= 0 && (__s64)dst->len != layers[i].size) ||
		    bpm_sha256_hex(dst->data, dst->len, hex, sizeof(hex)) ||
		    !bpm_digest_matches(layers[i].digest, hex)) {
			ret = -EKEYREJECTED;
			goto out;
		}
	}
	if (!payload.data || !sig.data)
		goto malformed;
	if (bpm_verify_cms(payload.data, payload.len, sig.data, sig.len, cert)) {
		publish_err("%s: the published repository index is not signed by %s",
			    cmd, cert);
		ret = -EKEYREJECTED;
		goto out;
	}
	ret = bpm_index_parse(payload.data, payload.len, entries, n);
	if (ret) {
		pr_err("%s: the repository index %s/%s:%s is not one bpm reads",
		       cmd, c->registry, repository, BPM_INDEX_TAG);
		ret = -EKEYREJECTED;
	}
	if (!ret && document) {
		*document = payload;
		payload = (struct bpm_buffer){};
	}
	goto out;
malformed:
	pr_err("%s: %s/%s:%s does not hold one index document and one signature",
	       cmd, c->registry, repository, BPM_INDEX_TAG);
	ret = -EKEYREJECTED;
out:
	xfree(layers, BPM_MAX_ENTRIES * sizeof(*layers));
	bpm_buffer_free(&manifest);
	bpm_buffer_free(&payload);
	bpm_buffer_free(&sig);
	return ret;
}

/*
 * Add or refresh the package's entry in the signed index beside its
 * repository namespace. A version already listed with different content
 * is refused: published versions are immutable. The operator keeps no
 * state, so only new_index tells a namespace without an index from a
 * registry that hides one: the index pushed then would be signed without
 * every package listed before.
 */
static int push_index(struct bpm_oci_client *c, const char *index_repository,
		      const char *repository,
		      const struct bpm_package_info *info,
		      const char *manifest_digest,
		      const struct bpm_descriptor *layer,
		      const char *key, const char *cert, bool new_index)
{
	struct bpm_descriptor config, payload_layer, sig_layer;
	struct bpm_index_entry *entries, *entry = NULL;
	char *body = NULL, *manifest = NULL;
	struct json_emit e = {};
	char timestamp[32], digest[72];
	char empty_config[] = "{}";
	size_t cap = 0, sig_len = 0;
	time_t now = time(NULL);
	__u8 *sig = NULL;
	int n = 0, ret = 0;

	entries = xcalloc(BPM_MAX_ENTRIES, sizeof(*entries));
	if (!entries)
		return -ENOMEM;
	ret = build_fetch_index(c, index_repository, cert, "bpm push", entries,
				&n, NULL);
	if (ret == -ENOENT && new_index) {
		ret = 0;
	} else if (ret == -ENOENT) {
		publish_err("bpm push: %s has no repository index; pass --new-index to start one, and only for a namespace that never had one",
			    index_repository);
	} else if (!ret && new_index) {
		publish_err("bpm push: %s has a repository index already; --new-index starts one only where there is none",
			    index_repository);
		ret = -EEXIST;
	}
	if (ret)
		goto out;
	for (int i = 0; i < n; i++) {
		if (strcmp(entries[i].name, info->name) ||
		    strcmp(entries[i].version, info->version))
			continue;
		if (strcmp(entries[i].manifest_digest, manifest_digest) ||
		    strcmp(entries[i].package_digest, layer->digest)) {
			publish_err("bpm push: the repository index already lists %s %s with different content",
				    info->name, info->version);
			ret = -EEXIST;
			goto out;
		}
		entry = &entries[i];
	}
	if (!entry) {
		if (n >= BPM_MAX_ENTRIES) {
			ret = -E2BIG;
			goto out;
		}
		entry = &entries[n++];
	}
	*entry = (struct bpm_index_entry){ .package_size = layer->size };
	bpm_copy_string(entry->name, sizeof(entry->name), info->name);
	bpm_copy_string(entry->version, sizeof(entry->version), info->version);
	bpm_copy_string(entry->repository, sizeof(entry->repository), repository);
	bpm_copy_string(entry->manifest_digest, sizeof(entry->manifest_digest),
			manifest_digest);
	bpm_copy_string(entry->package_digest, sizeof(entry->package_digest),
			layer->digest);
	bpm_copy_string(entry->signer, sizeof(entry->signer), info->signer);
	qsort(entries, (size_t)n, sizeof(*entries), index_entry_compare);

	if (iso8601(now, timestamp, sizeof(timestamp))) {
		ret = -EIO;
		goto out;
	}
	cap = 4096 + (size_t)n * 4096;
	body = xmalloc(cap);
	if (!body) {
		ret = -ENOMEM;
		goto out;
	}
	e = (struct json_emit){ .buf = body, .cap = cap };
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "generated_at", timestamp);
	json_arr_open(&e, "packages");
	for (int i = 0; i < n; i++) {
		json_obj_open(&e);
		json_kv_string(&e, "name", entries[i].name);
		json_kv_string(&e, "version", entries[i].version);
		json_kv_string(&e, "repository", entries[i].repository);
		json_kv_string(&e, "manifest_digest", entries[i].manifest_digest);
		json_kv_string(&e, "package_digest", entries[i].package_digest);
		json_kv_int(&e, "package_size", entries[i].package_size);
		json_kv_string(&e, "signer_fingerprint", entries[i].signer);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);
	if (e.err) {
		ret = e.err;
		goto out;
	}
	ret = sign_detached(body, e.len, key, cert, &sig, &sig_len);
	if (ret)
		goto out;
	ret = bpm_oci_push_blob(c, index_repository, empty_config,
				strlen(empty_config), BPM_EMPTY_CONFIG_MEDIA,
				  &config);
	if (ret)
		goto out;
	ret = bpm_oci_push_blob(c, index_repository, body, e.len,
				BPM_INDEX_MEDIA, &payload_layer);
	if (ret)
		goto out;
	ret = bpm_oci_push_blob(c, index_repository, sig, sig_len,
				BPM_INDEX_SIG_MEDIA, &sig_layer);
	if (ret)
		goto out;
	manifest = xmalloc(BPM_MANIFEST_CAP);
	if (!manifest) {
		ret = -ENOMEM;
		goto out;
	}
	e = (struct json_emit){ .buf = manifest, .cap = BPM_MANIFEST_CAP };
	json_obj_open(&e);
	json_kv_int(&e, "schemaVersion", 2);
	json_kv_string(&e, "mediaType", BPM_MANIFEST_MEDIA);
	json_kv_string(&e, "artifactType", BPM_INDEX_ARTIFACT);
	bpm_oci_emit_descriptor(&e, "config", &config, NULL);
	json_arr_open(&e, "layers");
	bpm_oci_emit_descriptor(&e, NULL, &payload_layer, NULL);
	bpm_oci_emit_descriptor(&e, NULL, &sig_layer, NULL);
	json_arr_close(&e);
	json_obj_close(&e);
	if (e.err) {
		ret = e.err;
		goto out;
	}
	ret = bpm_oci_put_manifest(c, index_repository, BPM_INDEX_TAG,
				   (const __u8 *)manifest, e.len, digest,
				sizeof(digest));
out:
	xfree(manifest, BPM_MANIFEST_CAP);
	sig_free(sig);
	xfree(body, cap);
	xfree(entries, BPM_MAX_ENTRIES * sizeof(*entries));
	return ret;
}

static int push_package(const char *package_path, const char *raw_repository,
			const char *index_key, const char *index_cert,
			bool new_index, const char **reference_out)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct bpm_package_info info = {};
	struct bpm_descriptor config, layer, key_config, key_layer, subject;
	struct json_emit e = {};
	__u8 *archive = NULL, *manifest = NULL;
	const char *base;
	char repository[BPM_MAX_ENDPOINT];
	char package_digest[SHA256_DIGEST_STR_SIZE];
	char key_digest[SHA256_DIGEST_STR_SIZE];
	char index_repository[BPM_MAX_ENDPOINT] = {};
	char reference[PATH_MAX];
	char config_body[] = "{\"mediaType\":\"" BPM_CONFIG_MEDIA "\"}";
	char empty_config[] = "{}";
	char package_title[PATH_MAX];
	char *manifest_body;
	char *key_manifest_body = NULL;
	struct stat st;
	size_t archive_len, manifest_len, key_manifest_len;
	size_t index_repo_sz = sizeof(index_repository);
	int ret;

	if (!package_path || !*package_path)
		return -EINVAL;
	if (stat(package_path, &st)) {
		ret = -errno;
		publish_err("bpm push: %s: %s", package_path, strerror(-ret));
		return ret;
	}
	if (!S_ISREG(st.st_mode)) {
		publish_err("bpm push: %s is not a regular file", package_path);
		return -EINVAL;
	}
	ret = read_file(package_path, BPM_MAX_PACKAGE_BYTES, &archive,
			&archive_len);
	if (ret) {
		publish_err("bpm push: %s: %s", package_path, strerror(-ret));
		return ret;
	}
	ret = bpm_pkg_load_info(package_path, &info);
	if (ret) {
		publish_err("bpm push: cannot read the build environment of package %s: %s",
			    package_path, strerror(-ret));
		goto out;
	}
	ret = bpm_oci_parse_push_repo(raw_repository, &c, repository,
				      sizeof(repository));
	if (ret)
		goto out;
	if (index_key && index_cert) {
		ret = build_index_repository(repository, index_repository, index_repo_sz);
		if (ret)
			goto out;
	}
	base = strrchr(package_path, '/');
	base = base ? base + 1 : package_path;
	if (!*base || strlen(base) >= sizeof(package_title)) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	bpm_copy_string(package_title, sizeof(package_title), base);

	ret = bpm_oci_push_blob(&c, repository, config_body, strlen(config_body),
				BPM_CONFIG_MEDIA, &config);
	if (ret)
		goto out;
	ret = bpm_oci_push_blob(&c, repository, archive, archive_len,
				BPM_PACKAGE_MEDIA, &layer);
	if (ret)
		goto out;

	manifest_body = xmalloc(BPM_MANIFEST_CAP);
	if (!manifest_body) {
		ret = -ENOMEM;
		goto out;
	}
	e.buf = manifest_body;
	e.cap = BPM_MANIFEST_CAP;
	json_obj_open(&e);
	json_kv_int(&e, "schemaVersion", 2);
	json_kv_string(&e, "mediaType", "application/vnd.oci.image.manifest.v1+json");
	bpm_oci_emit_descriptor(&e, "config", &config, NULL);
	json_arr_open(&e, "layers");
	bpm_oci_emit_descriptor(&e, NULL, &layer, package_title);
	json_arr_close(&e);
	json_obj_open_key(&e, "annotations");
	json_kv_string(&e, "dev.shirudo.bpm.package.name", info.name);
	json_kv_string(&e, "dev.shirudo.bpm.package.version", info.version);
	json_kv_string(&e, "org.opencontainers.image.title", info.name);
	json_kv_string(&e, "org.opencontainers.image.version", info.version);
	json_obj_close(&e);
	json_obj_close(&e);
	if (e.err) {
		xfree(manifest_body, BPM_MANIFEST_CAP);
		ret = e.err;
		goto out;
	}
	manifest_len = e.len;
	manifest = (__u8 *)manifest_body;
	if (bpm_sha256_digest(manifest, manifest_len, package_digest,
			      sizeof(package_digest))) {
		ret = -EINVAL;
		goto out;
	}
	/*
	 * By digest until the index takes the version, so a refused re-push
	 * leaves the tag on the package already published.
	 */
	ret = bpm_oci_put_manifest(&c, repository, package_digest, manifest,
				   manifest_len, key_digest, sizeof(key_digest));
	if (ret)
		goto out;

	/*
	 * Publish the package certificate as an OCI referrer so `bpm key add`
	 * can fetch it without downloading the package.
	 */
	ret = bpm_oci_push_blob(&c, repository, empty_config,
				strlen(empty_config), BPM_EMPTY_CONFIG_MEDIA,
				&key_config);
	if (ret)
		goto out;
	ret = bpm_oci_push_blob(&c, repository, info.cert, info.cert_len,
				BPM_PUBLIC_KEY_MEDIA, &key_layer);
	if (ret)
		goto out;
	subject = (struct bpm_descriptor){
		.media = "application/vnd.oci.image.manifest.v1+json",
	};
	bpm_copy_string(subject.digest, sizeof(subject.digest), package_digest);
	subject.size = (__s64)manifest_len;
	key_manifest_body = xmalloc(BPM_MANIFEST_CAP);
	if (!key_manifest_body) {
		ret = -ENOMEM;
		goto out;
	}
	e = (struct json_emit){ .buf = key_manifest_body, .cap = BPM_MANIFEST_CAP };
	json_obj_open(&e);
	json_kv_int(&e, "schemaVersion", 2);
	json_kv_string(&e, "mediaType", "application/vnd.oci.image.manifest.v1+json");
	json_kv_string(&e, "artifactType", BPM_PUBLIC_KEY_ARTIFACT);
	bpm_oci_emit_descriptor(&e, "config", &key_config, NULL);
	json_arr_open(&e, "layers");
	bpm_oci_emit_descriptor(&e, NULL, &key_layer, NULL);
	json_arr_close(&e);
	json_obj_open_key(&e, "subject");
	json_kv_string(&e, "mediaType", subject.media);
	json_kv_string(&e, "digest", subject.digest);
	json_kv_int(&e, "size", subject.size);
	json_obj_close(&e);
	json_obj_close(&e);
	if (e.err) {
		ret = e.err;
		goto out;
	}
	key_manifest_len = e.len;
	if (bpm_sha256_digest(key_manifest_body, key_manifest_len, key_digest,
			      sizeof(key_digest))) {
		ret = -EINVAL;
		goto out;
	}
	ret = bpm_oci_put_manifest(&c, repository, key_digest,
				   (const __u8 *)key_manifest_body,
				   key_manifest_len, key_digest,
				   sizeof(key_digest));
	if (ret)
		goto out;
	if (index_key && index_cert) {
		ret = push_index(&c, index_repository, repository, &info,
				 package_digest, &layer, index_key, index_cert,
				 new_index);
		if (ret)
			goto out;
	}
	ret = bpm_oci_put_manifest(&c, repository, info.version, manifest,
				   manifest_len, package_digest,
				   sizeof(package_digest));
	if (ret)
		goto out;
	if (strsprintf(reference, sizeof(reference), "oci://%s/%s:%s %s",
		       c.registry, repository, info.version,
		       package_digest) < 0) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	*reference_out = xstrdup(reference);
	ret = *reference_out ? 0 : -ENOMEM;
out:
	xfree(key_manifest_body, BPM_MANIFEST_CAP);
	xfree(manifest, BPM_MANIFEST_CAP);
	xfree(info.cert, info.cert_len + 1);
	xfree(archive, archive_len + 1);
	return ret;
}

/* Selector lists are sets: sort them so equal Beefiles digest equally. */
static void tree_selector_canonicalize(struct tree_selector *s)
{
	bpm_strings_sort(s->kernel_release_prefix, s->n_kernel_release_prefix);
	bpm_strings_sort(s->kernel_build_id, s->n_kernel_build_id);
	bpm_strings_sort(s->architecture, s->n_architecture);
	for (int i = 0; i < s->n_kconfig; i++)
		bpm_strings_sort(s->kconfig[i].values, s->kconfig[i].n_values);
	for (int i = 0; i < s->n_labels; i++)
		bpm_strings_sort(s->labels[i].values, s->labels[i].n_values);
}

/* An add uploads its load artifact and its unload directive. */
#define TREE_APPEND_MAX_UPLOADS (2 * BPM_BUILD_MAX_ENTRIES)

/* The longest tag the OCI distribution spec allows. */
#define TREE_TAG_MAX	128

/* An artifact that is described for its operation and not uploaded yet. */
struct tree_upload {
	__u8	*body;
	size_t	body_len;
	char	tag[TREE_TAG_MAX + 1];
	char	*manifest;
	size_t	manifest_len;
};

/*
 * The tag of an artifact of upatch id: kind, the name and the first 16
 * hex digits of its payload digest, which payload_hex starts with.
 */
static int tree_artifact_tag(char tag[TREE_TAG_MAX + 1], const char *kind,
			     const char *id, const char *payload_hex)
{
	if (strsprintf(tag, TREE_TAG_MAX + 1, "%s-%s-%.16s", kind, id,
		       payload_hex) < 0)
		return -ENAMETOOLONG;
	return 0;
}

static int tree_describe_blob(const void *body, size_t len, const char *media,
			      struct bpm_descriptor *out)
{
	if (bpm_sha256_digest(body, len, out->digest, sizeof(out->digest)))
		return -EINVAL;
	bpm_copy_string(out->media, sizeof(out->media), media);
	out->size = (__s64)len;
	return 0;
}

static bool tree_fixes_valid(const struct bpm_fixes *fixes)
{
	if (!fixes->n)
		return false;
	for (int i = 0; i < fixes->n; i++) {
		if (!bpm_fix_id_ok(fixes->ids[i]) ||
		    (i && strcmp(fixes->ids[i - 1], fixes->ids[i]) >= 0))
			return false;
	}
	return true;
}

struct tree_fixes_reader {
	const struct tree_publication	*pub;
	struct tree_fixes	**fixes;
	int				n;
	__s64				seq;
	struct bpm_fixes		op;
	char				id[TREE_STRING_MAX];
};

static int tree_fixes_take_id(void *ctx)
{
	struct tree_fixes_reader *r = ctx;

	if (r->op.n >= BPM_BUILD_MAX_FIXES)
		return -E2BIG;
	memcpy(r->op.ids[r->op.n++], r->id, sizeof(r->id));
	return 0;
}

/* The field one document's operations are parsed into, for that parse only. */
struct tree_fixes_operations {
	struct tree_fixes_reader	*r;
	const struct json_field		*fixes_key;
};

static int tree_fixes_take_operation(void *ctx)
{
	struct tree_fixes_operations *o = ctx;
	struct tree_fixes_reader *r = o->r;
	const struct tree_operation *op;
	int ret;

	if (r->n >= r->pub->n_operations)
		return -EINVAL;
	op = &r->pub->operations[r->n];
	if (r->seq != op->seq)
		return -EINVAL;
	if (o->fixes_key->seen &&
	    (strcmp(op->op, "add") || !tree_fixes_valid(&r->op)))
		return -EINVAL;
	ret = tree_fixes_set(&r->fixes[r->n], r->op.ids, r->op.n);
	if (ret)
		return ret;
	r->n++;
	r->seq = 0;
	r->op.n = 0;
	return 0;
}

static int tree_fixes_parse(struct tree_fixes_reader *r,
			    const struct bpm_buffer *document)
{
	struct json_array id_sink = { tree_fixes_take_id, r };
	struct json_field id[] = {
		{ "", JSON_T_STRING, r->id, sizeof(r->id), 0, NULL, 0 },
	};
	struct json_field operation[] = {
		{ "seq", JSON_T_INT, &r->seq, 0, 0, NULL, 0 },
		{ "fixes", JSON_T_ARRAY, &id_sink, 0, 0, id, ARRAY_SIZE(id) },
	};
	struct tree_fixes_operations operations = { r, &operation[1] };
	struct json_array operation_sink = {
		tree_fixes_take_operation, &operations,
	};
	struct json_field root[] = {
		{ "operations", JSON_T_ARRAY, &operation_sink, 0, 0,
		  operation, ARRAY_SIZE(operation) },
	};

	return json_parse((const char *)document->data, document->len, root,
			  ARRAY_SIZE(root));
}

/*
 * tree_parse() is the node's parser and keeps no key a node does not
 * use, so the fixes of the previous publication come from a second read
 * of its bytes. fixes has room for every operation of pub.
 */
static int tree_read_fixes(const struct bpm_buffer *document,
			   const struct tree_publication *pub,
			   struct tree_fixes **fixes)
{
	struct tree_fixes_reader *r;
	int ret;

	r = xcalloc(1, sizeof(*r));
	if (!r)
		return -ENOMEM;
	r->pub = pub;
	r->fixes = fixes;
	ret = tree_fixes_parse(r, document);
	if (!ret && r->n != pub->n_operations)
		ret = -EINVAL;
	xfree(r, sizeof(*r));
	return ret;
}

/*
 * Describe one immutable upatch artifact for the tree, with the manifest
 * its upload will put. The bytes are checked to be the directive the
 * operation claims, same name and load versus unload, so that a target
 * never meets an operation its own tree_verify_upatch() would reject.
 */
static int tree_describe_artifact(const char *raw_repository,
				  const __u8 *body, size_t len,
				  const char *id, bool unload,
				  struct tree_artifact *out,
				  struct tree_upload *up)
{
	char name[UPATCH_NAME_MAX + 1], title[UPATCH_NAME_MAX + 16];
	struct bpm_descriptor layer = {}, config = {};
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct json_emit e;
	char hex[65];
	struct upatch u;
	bool is_unload;
	int ret;

	ret = upatch_open_memory(body, len, &u);
	if (ret) {
		publish_err("bpm tree append: %s is not a valid upatch", id);
		return ret;
	}
	upatch_header_name(&u, name);
	memcpy(payload, u.hdr.payload_sha256, sizeof(payload));
	hex_encode(payload, sizeof(payload), hex);
	is_unload = upatch_is_unload(&u);
	if (strcmp(name, id) || is_unload != unload)
		ret = -EKEYREJECTED;
	upatch_close(&u);
	if (ret) {
		publish_err("bpm tree append: the %s artifact for %s is %s directive named %s",
			    unload ? "unload" : "load", id,
			    is_unload ? "an unload" : "a load", name);
		return ret;
	}
	ret = tree_artifact_tag(up->tag, "upatch", id, hex);
	if (ret)
		return ret;
	if (strsprintf(title, sizeof(title), "%s.upatch", id) < 0)
		return -ENAMETOOLONG;
	ret = tree_describe_blob(body, len, BPM_UPATCH_MEDIA, &layer);
	if (!ret)
		ret = tree_describe_blob("{}", 2, BPM_EMPTY_CONFIG_MEDIA,
					 &config);
	if (ret)
		return ret;
	up->manifest = xmalloc(BPM_MANIFEST_CAP);
	if (!up->manifest)
		return -ENOMEM;
	e = (struct json_emit){ .buf = up->manifest, .cap = BPM_MANIFEST_CAP };
	json_obj_open(&e);
	json_kv_int(&e, "schemaVersion", 2);
	json_kv_string(&e, "mediaType", BPM_MANIFEST_MEDIA);
	json_kv_string(&e, "artifactType", BPM_UPATCH_MEDIA);
	bpm_oci_emit_descriptor(&e, "config", &config, NULL);
	json_arr_open(&e, "layers");
	bpm_oci_emit_descriptor(&e, NULL, &layer, NULL);
	json_arr_close(&e);
	json_obj_open_key(&e, "annotations");
	json_kv_string(&e, "org.opencontainers.image.title", title);
	json_obj_close(&e);
	json_obj_close(&e);
	if (e.err)
		return e.err;
	up->manifest_len = e.len;
	ret = bpm_sha256_digest(up->manifest, e.len, out->manifest_digest,
				sizeof(out->manifest_digest));
	if (ret)
		return ret;
	sha256_digest_encode(payload, out->payload_sha256);
	bpm_copy_string(out->repository, sizeof(out->repository), raw_repository);
	bpm_copy_string(out->layer_digest, sizeof(out->layer_digest), layer.digest);
	return 0;
}

/*
 * 0 when body is the directive that unloads the upatch id whose load
 * artifact has the payload digest payload_sha256, "sha256:" and 64 hex
 * digits, and -EKEYREJECTED for any other upatch.
 */
static int tree_unload_directive_of(const __u8 *body, size_t len,
				    const char *id, const char *payload_sha256)
{
	char name[UPATCH_NAME_MAX + 1];
	__u8 want[UPATCH_PAYLOAD_HASH_LEN];
	const __u8 *unloads;
	struct upatch u;
	int ret;

	if (sha256_digest_decode(payload_sha256, want))
		return -EINVAL;
	ret = upatch_open_memory(body, len, &u);
	if (ret)
		return -EKEYREJECTED;
	upatch_header_name(&u, name);
	unloads = upatch_signed_unload_payload(&u);
	if (!upatch_is_unload(&u) || strcmp(name, id) || !unloads ||
	    memcmp(unloads, want, sizeof(want)))
		ret = -EKEYREJECTED;
	upatch_close(&u);
	return ret;
}

/*
 * The tag a reader of an add finds its unload directive under, in the
 * repository of the add's artifact, by the add's payload digest.
 */
static int tree_unload_tag(const struct tree_operation *add,
			   char tag[TREE_TAG_MAX + 1])
{
	const char *hex = add->artifact.payload_sha256 + strlen("sha256:");

	return tree_artifact_tag(tag, "unload", add->id, hex);
}

static int tree_upload_artifact(struct bpm_oci_client *c, const char *repository,
				const struct tree_upload *up)
{
	struct bpm_descriptor layer, config;
	char empty_config[] = "{}";
	char digest[72];
	int ret;

	ret = bpm_oci_push_blob(c, repository, up->body, up->body_len,
				BPM_UPATCH_MEDIA, &layer);
	if (!ret)
		ret = bpm_oci_push_blob(c, repository, empty_config,
					strlen(empty_config),
					BPM_EMPTY_CONFIG_MEDIA, &config);
	if (!ret)
		ret = bpm_oci_put_manifest(c, repository, up->tag,
					   (const __u8 *)up->manifest,
					   up->manifest_len, digest,
					   sizeof(digest));
	return ret;
}

/*
 * The classes of a load upatch, none for one without an XDP program or
 * one that is not BPF.
 */
static int upatch_xdp_classes(const void *body, size_t len, __u32 *classes)
{
	struct prog_spec *specs = NULL;
	const void *attach;
	__u32 attach_len;
	struct upatch u;
	int ret;

	ret = upatch_open_memory(body, len, &u);
	if (ret)
		return ret;
	if (upatch_signed_type(&u) != UPATCH_TYPE_SIGNED_BPF) {
		*classes = 0;
		upatch_close(&u);
		return 0;
	}
	attach = upatch_signed_attach(&u, &attach_len);
	ret = attach ? prog_specs_parse(attach, attach_len, u.hdr.nr_maps,
					u.hdr.nr_progs, &specs) : -EINVAL;
	if (!ret) {
		*classes = prog_specs_xdp_classes(specs, u.hdr.nr_progs);
		prog_specs_free(specs, u.hdr.nr_progs);
	}
	upatch_close(&u);
	return ret;
}

static int tree_fetch_xdp_classes(struct bpm_oci_client *c,
				  const char *repository, const char *repo_ref,
				  const struct tree_operation *op,
				  __u32 *classes)
{
	struct bpm_oci_client elsewhere __cleanup(bpm_oci_client_clear) = {};
	char other_repository[BPM_MAX_ENDPOINT], url[PATH_MAX], hex[65];
	struct bpm_buffer blob = {};
	__u8 digest[32];
	int ret;

	if (sha256_digest_decode(op->artifact.layer_digest, digest))
		return -EINVAL;
	if (strcmp(op->artifact.repository, repo_ref)) {
		ret = bpm_oci_parse_tree_repo(op->artifact.repository,
					      &elsewhere, other_repository,
					      sizeof(other_repository));
		if (ret)
			return ret;
		c = &elsewhere;
		repository = other_repository;
	}
	ret = bpm_oci_url(c, repository, "blobs", op->artifact.layer_digest,
			  url, sizeof(url));
	if (!ret)
		ret = bpm_oci_get_blob(c, url, BPM_UPATCH_MEDIA, &blob);
	if (!ret && (bpm_sha256_hex(blob.data, blob.len, hex, sizeof(hex)) ||
		     !bpm_digest_matches(op->artifact.layer_digest, hex)))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = upatch_xdp_classes(blob.data, blob.len, classes);
	bpm_buffer_free(&blob);
	return ret;
}

/* A snapshot holds more operations than a publication. */
#define TREE_XDP_OPS TREE_MAX_LIVE_OPS
BUILD_BUG_ON(TREE_XDP_OPS < TREE_MAX_OPS);

/* The classes of a publication's or a snapshot's operations, read once each. */
struct tree_xdp_classes {
	__u32	classes[TREE_XDP_OPS];
	bool	known[TREE_XDP_OPS];
};

/* The deletes of the segments after the one being checked. */
struct tree_later {
	struct tree_operation	*deletes;
	int			n;
	int			cap;
};

static void tree_later_free(struct tree_later *later)
{
	for (int i = 0; i < later->n; i++)
		tree_selector_free(&later->deletes[i].selector);
	xfree(later->deletes, (size_t)later->cap * sizeof(*later->deletes));
	*later = (struct tree_later){};
}

static int tree_later_take(struct tree_later *later,
			   const struct tree_publication *pub)
{
	for (int i = 0; i < pub->n_operations; i++) {
		const struct tree_operation *op = &pub->operations[i];
		struct tree_operation *deletes, *d;
		int cap;

		if (strcmp(op->op, "delete"))
			continue;
		if (later->n == later->cap) {
			if (check_mul_overflow(later->cap ? later->cap : 8, 2,
					       &cap))
				return -E2BIG;
			deletes = xreallocarray(later->deletes,
						(size_t)later->cap, (size_t)cap,
						sizeof(*deletes));
			if (!deletes)
				return -ENOMEM;
			later->deletes = deletes;
			later->cap = cap;
		}
		d = &later->deletes[later->n];
		*d = (struct tree_operation){ .seq = op->seq };
		if (tree_selector_copy(&d->selector, &op->selector))
			return -ENOMEM;
		bpm_copy_string(d->op, sizeof(d->op), op->op);
		bpm_copy_string(d->id, sizeof(d->id), op->id);
		later->n++;
	}
	return 0;
}

/*
 * A device runs one native XDP program. The second of two upatches that
 * select a class fails its load on every node with such a device, and
 * tree sync stops at the first operation that fails. later, NULL for
 * none, holds the deletes published after pub.
 */
static int tree_refuse_shared_xdp_class(struct bpm_oci_client *c,
					const char *repository,
					const char *repo_ref,
					const struct tree_publication *pub,
					const struct tree_later *later,
					struct tree_xdp_classes *seen,
					const struct tree_operation *op,
					__u32 classes)
{
	for (int i = 0; classes && i < pub->n_operations; i++) {
		const struct tree_operation *other = &pub->operations[i];
		int ret;

		if (strcmp(other->op, "add") || !strcmp(other->id, op->id) ||
		    !tree_add_live(pub, i) ||
		    (later && tree_add_withdrawn(other, later->deletes,
						 later->n)) ||
		    tree_selectors_disjoint(&other->selector, &op->selector))
			continue;
		if (!seen->known[i]) {
			ret = tree_fetch_xdp_classes(c, repository, repo_ref,
						     other, &seen->classes[i]);
			if (ret) {
				publish_err("bpm tree append: cannot read the artifact of %s (seq %lld) to compare its XDP device classes",
					    other->id, (long long)other->seq);
				return ret;
			}
			seen->known[i] = true;
		}
		if (!(seen->classes[i] & classes))
			continue;
		publish_err("bpm tree append: %s and %s (seq %lld) both select XDP device classes %u on nodes their selectors share; a device runs one XDP program, so give each class to one upatch or the two selectors that exclude each other",
			    op->id, other->id, (long long)other->seq,
			    seen->classes[i] & classes);
		return -EBUSY;
	}
	return 0;
}

/* The sealed segment succ names, as a node walking back fetches it. */
static int tree_fetch_sealed(struct bpm_oci_client *c, const char *repository,
			     const struct tree_publication *succ,
			     struct tree_publication *pred)
{
	char digest[BPM_MAX_DIGEST];
	int ret;

	ret = build_tree_fetch_sealed(c, repository, succ, pred, digest,
				      sizeof(digest));
	if (ret)
		publish_err("bpm tree append: the sealed segment %s, which ends at seq %lld, does not verify",
			    succ->segment_manifest_digest,
			    (long long)succ->base_seq);
	return ret;
}

/*
 * The shared class check of an add over the operations in effect at the
 * base of cur, which snap holds: an add there stays live until a delete
 * of cur withdraws it.
 */
static int tree_refuse_snapshot_xdp_class(struct bpm_oci_client *c,
					  const char *repository,
					  const char *repo_ref,
					  const struct tree_publication *cur,
					  const struct tree_publication *snap,
					  const struct tree_operation *op,
					  __u32 classes)
{
	struct tree_xdp_classes *seen;
	struct tree_later later = {};
	int ret;

	if (!snap->n_operations)
		return 0;
	seen = xcalloc(1, sizeof(*seen));
	if (!seen)
		return -ENOMEM;
	ret = tree_later_take(&later, cur);
	if (!ret)
		ret = tree_refuse_shared_xdp_class(c, repository, repo_ref,
						   snap, &later, seen, op,
						   classes);
	tree_later_free(&later);
	xfree(seen, sizeof(*seen));
	return ret;
}

/*
 * The same check on a tree whose segments name no snapshot, over the
 * sealed segments before cur, back to seq 0: sealed when this append
 * seals it, the others fetched by digest. An add stays live until a
 * delete of any later segment withdraws it, so the deletes of every
 * segment walked are kept.
 */
static int tree_refuse_sealed_xdp_class(struct bpm_oci_client *c,
					const char *repository,
					const char *repo_ref,
					const struct tree_publication *cur,
					const struct tree_publication *sealed,
					const struct tree_operation *op,
					__u32 classes)
{
	const struct tree_publication *succ = cur, *segment = sealed;
	struct tree_publication fetched[2] = {};
	struct tree_xdp_classes *seen;
	struct tree_later later = {};
	int next = 0, ret;

	ret = tree_walk_within(cur->base_seq, 0);
	if (ret) {
		publish_err("bpm tree append: a joining node walks back %lld operations, past the limit of %d, so the XDP device classes of the sealed segments cannot be checked",
			    (long long)cur->base_seq, TREE_MAX_JOIN_OPS);
		return ret;
	}
	seen = xmalloc(sizeof(*seen));
	if (!seen)
		return -ENOMEM;
	ret = tree_later_take(&later, cur);
	while (!ret) {
		if (!segment) {
			if (!succ->base_seq)
				break;
			tree_publication_free(&fetched[next]);
			ret = tree_fetch_sealed(c, repository, succ,
						&fetched[next]);
			if (ret)
				break;
			segment = &fetched[next];
			next ^= 1;
		}
		memset(seen, 0, sizeof(*seen));
		ret = tree_refuse_shared_xdp_class(c, repository, repo_ref,
						   segment, &later, seen, op,
						   classes);
		if (!ret)
			ret = tree_later_take(&later, segment);
		succ = segment;
		segment = NULL;
	}
	tree_later_free(&later);
	tree_publication_free(&fetched[0]);
	tree_publication_free(&fetched[1]);
	xfree(seen, sizeof(*seen));
	return ret;
}

static int tree_segment_tag(__u64 k, char *tag, size_t tag_sz)
{
	return strsprintf(tag, tag_sz, "segment-%llu", k) < 0 ?
	       -ENAMETOOLONG : 0;
}

/* The digest of the manifest segment-<k> tags, -ENOENT without the tag. */
static int tree_segment_tag_digest(struct bpm_oci_client *c,
				   const char *repository, __u64 k,
				   char digest[72])
{
	struct bpm_buffer manifest = {};
	__u8 sum[CRYPTO_SHA256_LEN];
	char tag[32], url[PATH_MAX];
	int ret;

	ret = tree_segment_tag(k, tag, sizeof(tag));
	if (!ret)
		ret = bpm_oci_url(c, repository, "manifests", tag, url,
				  sizeof(url));
	if (!ret)
		ret = bpm_oci_get_memory(c, url, BPM_MANIFEST_MEDIA, &manifest);
	if (!ret && sha256_buffer(manifest.data, manifest.len, sum))
		ret = -EINVAL;
	if (!ret)
		sha256_digest_encode(sum, digest);
	bpm_buffer_free(&manifest);
	return ret;
}

/*
 * The k of the next segment-<k> tag: doubling, then halving, finds a k
 * without a tag in about 2 log2 k requests, so no tag is ever moved. 0
 * when the last tag already names the sealed manifest, which a run that
 * failed after tagging leaves behind.
 */
static int tree_next_segment_tag(struct bpm_oci_client *c,
				 const char *repository,
				 const char *sealed_digest, __u64 *k)
{
	char digest[BPM_MAX_DIGEST], last[BPM_MAX_DIGEST] = {};
	__u64 present = 0, absent = 1, probe;
	bool doubling = true;
	int ret;

	while (doubling || absent - present > 1) {
		probe = doubling ? absent : present + (absent - present) / 2;
		ret = tree_segment_tag_digest(c, repository, probe, digest);
		if (ret == -ENOENT) {
			absent = probe;
			doubling = false;
			continue;
		}
		if (ret)
			return ret;
		present = probe;
		bpm_copy_string(last, sizeof(last), digest);
		if (doubling && check_mul_overflow(absent, 2, &absent))
			return -EOVERFLOW;
	}
	*k = present && !strcmp(last, sealed_digest) ? 0 : absent;
	return 0;
}

/*
 * Tag the sealed manifest segment-<k> so that registry garbage collection
 * keeps it; nodes walk back to it by digest and never read the tag.
 */
static int tree_tag_sealed(struct bpm_oci_client *c, const char *repository,
			   const char *sealed_digest)
{
	char tag[32] = {}, url[PATH_MAX], digest[BPM_MAX_DIGEST], hex[65];
	struct bpm_buffer manifest = {};
	__u64 k;
	int ret;

	ret = tree_next_segment_tag(c, repository, sealed_digest, &k);
	if (ret || !k)
		goto out;
	ret = tree_segment_tag(k, tag, sizeof(tag));
	if (!ret)
		ret = bpm_oci_url(c, repository, "manifests", sealed_digest,
				  url, sizeof(url));
	if (!ret)
		ret = bpm_oci_get_memory(c, url, BPM_MANIFEST_MEDIA, &manifest);
	if (!ret && (bpm_sha256_hex(manifest.data, manifest.len, hex,
				    sizeof(hex)) ||
		     !bpm_digest_matches(sealed_digest, hex)))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = bpm_oci_put_manifest(c, repository, tag, manifest.data,
					   manifest.len, digest, sizeof(digest));
out:
	bpm_buffer_free(&manifest);
	if (ret)
		publish_err("bpm tree append: cannot tag the sealed segment %s",
			    sealed_digest);
	return ret;
}

/*
 * The segment after sealed, whose manifest is sealed_digest, as it
 * starts: at the sealed head, with the history root there.
 */
static int tree_start_segment(const struct tree_publication *sealed,
			      const char *sealed_digest,
			      struct tree_publication *pub)
{
	__u8 root[32];
	int ret;

	*pub = (struct tree_publication){
		.schema = 1,
		.generation = sealed->generation,
		.base_seq = sealed->head_seq,
		.head_seq = sealed->head_seq,
	};
	bpm_copy_string(pub->tree_id, sizeof(pub->tree_id), sealed->tree_id);
	memcpy(pub->accepts, sealed->accepts, sizeof(pub->accepts));
	pub->n_accepts = sealed->n_accepts;
	bpm_copy_string(pub->node, sizeof(pub->node), sealed->node);
	bpm_copy_string(pub->segment_manifest_digest,
			sizeof(pub->segment_manifest_digest), sealed_digest);
	ret = tree_history_at(sealed, sealed->head_seq, root);
	if (!ret)
		hex_encode(root, sizeof(root), pub->history_root);
	return ret;
}

/*
 * A new tree's id: the one --tree-id gives, else the package's at stable
 * and the package's with the reference elsewhere, so that a canary tree
 * one key publishes beside stable does not take stable's id, which an
 * append checks to tell the two apart.
 */
static int tree_new_id(const char *tree_id, const char *package,
		       const char *reference, char *out, size_t cap)
{
	if (tree_id)
		return strscpy(out, tree_id, cap) < 0 ? -E2BIG : 0;
	if (!strcmp(reference, "stable"))
		return strscpy(out, package, cap) < 0 ? -E2BIG : 0;
	if (strsprintf(out, cap, "%s-%s", package, reference) < 0 ||
	    !bpm_package_name_ok(out)) {
		publish_err("bpm tree append: %s-%s is no tree id; name the tree with --tree-id",
			    package, reference);
		return -EINVAL;
	}
	return 0;
}

#define TREE_APPEND_DOWNLOAD	"/tmp/shirudo-bpm-append-XXXXXX"

/* One bpm tree append or create, filled in by its steps in turn. */
/*
 * A document of the tree ready to push, and the manifest that names it
 * with that manifest's digest, all known before anything is pushed: a
 * publication, with its signature when it is the one at the reference,
 * or a snapshot.
 */
struct tree_document {
	const char	*media;
	char		*doc;
	size_t		doc_len;
	__u8		*sig;
	size_t		sig_len;
	char		*manifest;
	size_t		manifest_len;
	char		digest[BPM_MAX_DIGEST];
};

static void tree_document_free(struct tree_document *d)
{
	sig_free(d->sig);
	xfree(d->doc, d->doc_len);
	xfree(d->manifest, BPM_TREE_MANIFEST_CAP);
	*d = (struct tree_document){};
}

/* The descriptor a registry gives a blob of these bytes. */
static int tree_describe_layer(const void *data, size_t len, const char *media,
			       struct bpm_descriptor *layer)
{
	*layer = (struct bpm_descriptor){ .size = (__s64)len };
	bpm_copy_string(layer->media, sizeof(layer->media), media);
	return bpm_sha256_digest(data, len, layer->digest,
				 sizeof(layer->digest));
}

static int tree_document_digest(struct tree_document *d)
{
	return bpm_sha256_digest(d->manifest, d->manifest_len, d->digest,
				 sizeof(d->digest));
}

/* The manifest of a publication, signed or not, and its digest. */
static int tree_document_publication(struct tree_document *d)
{
	struct bpm_descriptor doc_layer, sig_layer;
	int ret;

	d->media = BPM_TREE_MEDIA;
	d->manifest = xmalloc(BPM_TREE_MANIFEST_CAP);
	if (!d->manifest)
		return -ENOMEM;
	ret = tree_describe_layer(d->doc, d->doc_len, d->media, &doc_layer);
	if (!ret && d->sig)
		ret = tree_describe_layer(d->sig, d->sig_len,
					  BPM_TREE_SIG_MEDIA, &sig_layer);
	if (!ret)
		ret = bpm_tree_manifest(&doc_layer, d->sig ? &sig_layer : NULL,
					d->manifest, BPM_TREE_MANIFEST_CAP,
					&d->manifest_len);
	return ret ? ret : tree_document_digest(d);
}

/* The manifest of a snapshot document and its digest. */
static int tree_document_snapshot(struct tree_document *d)
{
	struct bpm_descriptor doc_layer;
	int ret;

	d->media = BPM_TREE_SNAPSHOT_MEDIA;
	d->manifest = xmalloc(BPM_TREE_MANIFEST_CAP);
	if (!d->manifest)
		return -ENOMEM;
	ret = tree_describe_layer(d->doc, d->doc_len, d->media, &doc_layer);
	if (!ret)
		ret = bpm_tree_snapshot_manifest(&doc_layer, d->manifest,
						 BPM_TREE_MANIFEST_CAP,
						 &d->manifest_len);
	return ret ? ret : tree_document_digest(d);
}

/*
 * Push the layers of d, then its manifest under tag, which must come
 * back with the digest d was described with.
 */
static int tree_document_push(struct bpm_oci_client *c, const char *repository,
			      const struct tree_document *d, const char *tag)
{
	struct bpm_descriptor layer;
	char digest[BPM_MAX_DIGEST];
	int ret;

	ret = bpm_oci_push_blob(c, repository, d->doc, d->doc_len, d->media,
				&layer);
	if (!ret && d->sig)
		ret = bpm_oci_push_blob(c, repository, d->sig, d->sig_len,
					BPM_TREE_SIG_MEDIA, &layer);
	if (!ret)
		ret = bpm_oci_put_manifest(c, repository, tag,
					   (const __u8 *)d->manifest,
					   d->manifest_len, digest,
					   sizeof(digest));
	if (!ret && strcmp(digest, d->digest))
		ret = -EKEYREJECTED;
	return ret;
}

struct tree_append {
	/* The command, as its messages name it. */
	const char		*cmd;
	const char		*package;
	const char		*package_digest;
	const char		*package_file;
	char			download[sizeof(TREE_APPEND_DOWNLOAD)];
	bool			downloaded;
	const char		*raw_repository;
	const char		*keys_dir_arg;
	const char		*key;
	const char		*cert;
	const char		*previous_cert;
	const char		*tree_id;
	const char		*parent_digest;
	const char		*reference;
	const char		*accept_from[TREE_MAX_ACCEPTS];
	int			n_accept_from;
	/* Each <endpoint>#<tree-id> of --merge-from. */
	const char		*merge_from[TREE_MERGE_MAX_SOURCES];
	int			n_merge_from;
	bool			accept_none;
	/* The TPM name of --node, or NULL. */
	const char		*node;
	int			segment_ops;
	bool			unload;
	const char		*entry;
	char			key_path[PATH_MAX];
	char			cert_path[PATH_MAX];
	char			repo_ref[BPM_MAX_ENDPOINT];
	struct bpm_package_info	info;
	__u8			*beefile;
	size_t			beefile_len;
	char			package_dir[101];
	struct bpm_build_spec	*spec;
	size_t			entries;
	struct bpm_oci_client	c;
	char			repository[BPM_MAX_ENDPOINT];
	/*
	 * The publication the reference holds, with its digest and
	 * generation. Where it is a head, previous and pub become the
	 * segment it names, whose digest segment_digest holds.
	 */
	struct bpm_buffer	previous;
	char			parent[BPM_MAX_DIGEST];
	__s64			generation;
	char			segment_digest[BPM_MAX_DIGEST];
	struct tree_publication	pub;
	struct tree_publication	*sealed;
	/*
	 * The tree's snapshot at the base of pub, when have_snapshot: a
	 * tree whose segments name none has none. After a seal, also its
	 * document, to upload.
	 */
	struct tree_publication	snapshot;
	/* The fixes of its operations, TREE_MAX_LIVE_OPS entries. */
	struct tree_fixes	**snapshot_fixes;
	bool			have_snapshot;
	struct tree_document	snapshot_out;
	struct tree_fixes	**fixes;
	size_t			n_fixes;
	/* The trees pub merges, and the copy each of its operations is. */
	struct tree_merge	*merge;
	struct tree_merge_from	*from;
	/* The manifest the run put at the reference. */
	char			pushed[BPM_MAX_DIGEST];
	struct tree_operation	*op;
	struct tree_xdp_classes	*seen;
	struct tree_upload	*uploads;
	int			n_uploads;
	int			appended;
	/* pub, signed by tree create alone, and the head after it. */
	struct tree_document	out;
	struct tree_document	head_out;
};

static bool package_digest_ok(const char *digest)
{
	char canonical[SHA256_DIGEST_STR_SIZE];
	__u8 raw[CRYPTO_SHA256_LEN];

	if (sha256_digest_decode(digest, raw))
		return false;
	sha256_digest_encode(raw, canonical);
	return !strcmp(digest, canonical);
}

/* --tree-id and --accept-from: 0, or EXIT_USAGE, reported. */
static int tree_opt_tree_id(struct opt_parser *p, struct tree_append *ta)
{
	if (!bpm_package_name_ok(p->value)) {
		opt_usage(p, "--tree-id %s is not a package name", p->value);
		return EXIT_USAGE;
	}
	ta->tree_id = p->value;
	return 0;
}

static int tree_opt_accept_from(struct opt_parser *p, struct tree_append *ta)
{
	if (!bpm_package_name_ok(p->value)) {
		opt_usage(p, "--accept-from %s is not a package name", p->value);
		return EXIT_USAGE;
	}
	if (ta->n_accept_from == TREE_MAX_ACCEPTS) {
		opt_usage(p, "at most %d --accept-from", TREE_MAX_ACCEPTS);
		return EXIT_USAGE;
	}
	ta->accept_from[ta->n_accept_from++] = p->value;
	return 0;
}

static int tree_opt_node(struct opt_parser *p, struct tree_append *ta)
{
	if (!tree_node_valid(p->value)) {
		opt_usage(p, "--node %s is not the TPM name of an attestation key, 000b and 64 lowercase hex",
			  p->value);
		return EXIT_USAGE;
	}
	ta->node = p->value;
	return 0;
}

/*
 * The arguments of an append, whose one argument with --node is the
 * repository: 0, or EXIT_USAGE, reported.
 */
static int tree_append_args(struct opt_parser *p, struct tree_append *ta)
{
	if (ta->node && !ta->raw_repository) {
		ta->raw_repository = ta->package;
		ta->package = NULL;
	}
	if (!ta->raw_repository) {
		opt_usage(p, "takes <package> and <repository>, or <repository> alone with --node");
		return EXIT_USAGE;
	}
	if (!ta->package) {
		if (!opt_given(p, TREE_APPEND_OP) &&
		    !opt_given(p, TREE_APPEND_ENTRY) &&
		    !opt_given(p, TREE_APPEND_SEGMENT_OPS) &&
		    !opt_given(p, TREE_APPEND_PACKAGE_DIGEST))
			return 0;
		opt_usage(p, "--op, --entry, --segment-ops and --package-digest need a <package>");
		return EXIT_USAGE;
	}
	if (!!str_has_prefix(ta->package, "oci://") != !!ta->package_digest) {
		opt_usage(p, "--package-digest names the manifest of an oci:// package, and one needs it");
		return EXIT_USAGE;
	}
	return 0;
}

/*
 * 0, or EXIT_USAGE for a usage error, reported, or OPT_DONE where help
 * or the option list was printed.
 */
static int tree_append_parse(struct tree_append *ta, int argc,
			     const char **argv)
{
	int opt, op_delete = false;
	const char *key_fd = NULL;
	struct opt_parser p;
	__u64 n_ops;

	OPT_INIT(&p, "bpm tree append", tree_append_opts, &tree_append_help,
		 argc, argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case TREE_APPEND_KEYS_DIR:
			ta->keys_dir_arg = p.value;
			break;
		case TREE_APPEND_KEY:
			ta->key = p.value;
			break;
		case TREE_APPEND_KEY_FD:
			key_fd = p.value;
			break;
		case TREE_APPEND_CERT:
			ta->cert = p.value;
			break;
		case TREE_APPEND_PREVIOUS_CERT:
			ta->previous_cert = p.value;
			break;
		case TREE_APPEND_TREE_ID:
			if (tree_opt_tree_id(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_APPEND_PARENT_DIGEST:
			if (!package_digest_ok(p.value)) {
				opt_usage(&p, "--parent-digest %s is not sha256:<64 lowercase hex>",
					  p.value);
				return EXIT_USAGE;
			}
			ta->parent_digest = p.value;
			break;
		case TREE_APPEND_REFERENCE:
			ta->reference = p.value;
			break;
		case TREE_APPEND_OP:
			if (OPT_CHOICE(&p, tree_append_ops, &op_delete))
				return EXIT_USAGE;
			break;
		case TREE_APPEND_ENTRY:
			if (!upatch_name_valid(p.value)) {
				opt_usage(&p, "--entry %s is not a upatch name", p.value);
				return EXIT_USAGE;
			}
			ta->entry = p.value;
			break;
		case TREE_APPEND_SEGMENT_OPS:
			if (opt_u64(&p, 1, TREE_MAX_OPS, &n_ops))
				return EXIT_USAGE;
			ta->segment_ops = (int)n_ops;
			break;
		case TREE_APPEND_PACKAGE_DIGEST:
			if (!package_digest_ok(p.value)) {
				opt_usage(&p, "--package-digest %s is not sha256:<64 lowercase hex>",
					  p.value);
				return EXIT_USAGE;
			}
			ta->package_digest = p.value;
			break;
		case TREE_APPEND_ACCEPT_FROM:
			if (tree_opt_accept_from(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_APPEND_ACCEPT_NONE:
			ta->accept_none = true;
			break;
		case TREE_APPEND_NODE:
			if (tree_opt_node(&p, ta))
				return EXIT_USAGE;
			break;
		case OPT_ARG:
			if (ta->raw_repository) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			if (ta->package)
				ta->raw_repository = p.value;
			else
				ta->package = p.value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (tree_append_args(&p, ta))
		return EXIT_USAGE;
	ta->unload = op_delete;
	return key_fd ? build_key_fd(&p, TREE_APPEND_KEY, key_fd, &ta->key) : 0;
}

static int tree_append_signing_keys(struct tree_append *ta)
{
	if (!ta->key || !ta->cert) {
		const char *keys_dir = keys_dir_resolve(ta->keys_dir_arg);

		if (!ta->key) {
			if (format_key_path(ta->key_path, sizeof(ta->key_path),
					    keys_dir, SIGNING_KEY_FILE))
				return -EINVAL;
			ta->key = ta->key_path;
		}
		if (!ta->cert) {
			if (format_key_path(ta->cert_path,
					    sizeof(ta->cert_path), keys_dir,
					    CERT_FILE))
				return -EINVAL;
			ta->cert = ta->cert_path;
		}
	}
	if (build_check_keys(ta->key, ta->cert)) {
		publish_said = true;
		return -EACCES;
	}
	if (!ta->previous_cert)
		ta->previous_cert = ta->cert;
	return 0;
}

static int tree_append_trim_repository(struct tree_append *ta)
{
	if (bpm_trim(ta->raw_repository, ta->repo_ref, sizeof(ta->repo_ref))) {
		publish_err("%s: repository is longer than %zu bytes", ta->cmd,
			    sizeof(ta->repo_ref) - 1);
		return -ENAMETOOLONG;
	}
	return 0;
}

static int tree_append_parse_repository(struct tree_append *ta)
{
	int ret;

	ret = bpm_oci_parse_push_repo(ta->repo_ref, &ta->c, ta->repository,
				      sizeof(ta->repository));
	if (ret)
		publish_err("%s: the repository must be oci://registry/repository",
			    ta->cmd);
	return ret;
}

/*
 * The publication the reference holds, into ta->pub: 0, 1 when the
 * reference holds no manifest, or -errno, reported.
 */
static int tree_append_fetch_head(struct tree_append *ta)
{
	int ret;

	ret = bpm_tree_fetch_document(&ta->c, ta->repository, ta->reference,
				      ta->previous_cert, NULL, &ta->previous,
				      ta->parent, sizeof(ta->parent));
	if (!ret)
		ret = tree_parse((const char *)ta->previous.data,
				 ta->previous.len, &ta->pub);
	ta->generation = ta->pub.generation;
	/*
	 * A registry that serves the manifest and answers 404 for a layer
	 * gives -ENOENT as well, with the manifest's digest in ta->parent:
	 * that reference holds a tree, which a first generation published
	 * there would replace.
	 */
	if (ret == -ENOENT && !ta->parent[0])
		return 1;
	if (ret)
		publish_err("%s: cannot read the publication at %s:%s", ta->cmd,
			    ta->repo_ref, ta->reference);
	return ret;
}

static int tree_append_fetch_package(struct tree_append *ta)
{
	int ret;

	ta->package_file = ta->package;
	if (!ta->package_digest)
		return 0;
	memcpy(ta->download, TREE_APPEND_DOWNLOAD, sizeof(ta->download));
	ret = build_download_package("bpm tree append", ta->package,
				     ta->package_digest, ta->download);
	if (ret)
		return ret;
	ta->downloaded = true;
	ta->package_file = ta->download;
	return 0;
}

/* Whether the append takes the upatch: each tree entry, or the one of --entry. */
static bool tree_append_takes(const struct tree_append *ta,
			      const struct bpm_build_upatch *u)
{
	return u->tree.present && (!ta->entry || !strcmp(u->tree.id, ta->entry));
}

static int tree_append_read_package(struct tree_append *ta)
{
	int ret;

	ret = bpm_pkg_load_info(ta->package_file, &ta->info);
	if (ret) {
		publish_err("bpm tree append: cannot read the build environment of package %s: %s",
			    ta->package, strerror(-ret));
		return ret;
	}
	ret = bpm_pkg_read_member_in(ta->package_file, "Beefile", NULL,
				     ta->package_dir, sizeof(ta->package_dir),
				     &ta->beefile, &ta->beefile_len,
				     4u * 1024u * 1024u);
	if (ret) {
		publish_err("bpm tree append: package %s does not include Beefile",
			    ta->package);
		return ret;
	}
	ta->spec = xmalloc(sizeof(*ta->spec));
	if (!ta->spec)
		return -ENOMEM;
	ret = bpm_build_parse_beefile(ta->beefile, ta->beefile_len, ta->spec);
	if (ret) {
		publish_err("bpm tree append: cannot parse the Beefile of %s",
			    ta->package);
		return ret;
	}
	for (size_t i = 0; i < ta->spec->n_upatches; i++)
		ta->entries += tree_append_takes(ta, &ta->spec->upatches[i]);
	return 0;
}

/*
 * The tree's snapshot at the base of segment, into ta->snapshot: empty
 * at base 0, and the one segment names past it. A segment past the first
 * that names none leaves the tree without one from there on.
 */
static int tree_append_base_snapshot(struct tree_append *ta,
				     const struct tree_publication *segment)
{
	struct bpm_buffer document = {};
	int ret;

	ta->snapshot_fixes = xcalloc(TREE_MAX_LIVE_OPS,
				     sizeof(*ta->snapshot_fixes));
	if (!ta->snapshot_fixes)
		return -ENOMEM;
	if (!segment->base_seq) {
		ta->snapshot = (struct tree_publication){ .schema = 1 };
		bpm_copy_string(ta->snapshot.tree_id,
				sizeof(ta->snapshot.tree_id), segment->tree_id);
		ta->have_snapshot = true;
		return 0;
	}
	if (!segment->snapshot_manifest_digest[0])
		return 0;
	ret = bpm_tree_fetch_snapshot_document(&ta->c, ta->repository, segment,
					       &ta->snapshot, &document);
	if (!ret) {
		ret = tree_read_fixes(&document, &ta->snapshot,
				      ta->snapshot_fixes);
		bpm_buffer_free(&document);
		if (ret)
			tree_publication_free(&ta->snapshot);
	}
	if (ret) {
		publish_err("%s: the snapshot %s of tree %s at seq %lld cannot be read or is not the one its segment names",
			    ta->cmd, segment->snapshot_manifest_digest,
			    segment->tree_id, (long long)segment->base_seq);
		return ret;
	}
	ta->have_snapshot = true;
	return 0;
}

/* The document and manifest of ta->snapshot, into out, named in pub. */
static int tree_append_describe_snapshot(struct tree_append *ta,
					 struct tree_document *out,
					 struct tree_publication *pub)
{
	int ret;

	ret = tree_snapshot_emit_fixes(&ta->snapshot, ta->snapshot_fixes,
				       &out->doc, &out->doc_len);
	if (ret == -E2BIG)
		publish_err("%s: the snapshot of tree %s at seq %lld is longer than %u bytes, so the publication after it cannot name one",
			    ta->cmd, ta->snapshot.tree_id,
			    (long long)ta->snapshot.base_seq, JSON_MAX_BYTES);
	if (!ret)
		ret = tree_document_snapshot(out);
	if (ret)
		return ret;
	pub->snapshot_operations = ta->snapshot.n_operations;
	bpm_copy_string(pub->snapshot_manifest_digest,
			sizeof(pub->snapshot_manifest_digest), out->digest);
	return 0;
}

/* The snapshot at the head of the segment the run seals. */
static int tree_append_advance_snapshot(struct tree_append *ta)
{
	struct tree_fixes **fixes;
	int ret;

	fixes = xcalloc(TREE_MAX_OPS, sizeof(*fixes));
	if (!fixes)
		return -ENOMEM;
	ret = tree_read_fixes(&ta->previous, ta->sealed, fixes);
	if (ret)
		publish_err("%s: the publication at %s:%s has a fixes list bpm tree append would not write, so the snapshot cannot keep it",
			    ta->cmd, ta->repo_ref, ta->reference);
	else
		ret = tree_snapshot_advance(&ta->snapshot, ta->snapshot_fixes,
					    ta->sealed, fixes);
	tree_fixes_free(fixes, TREE_MAX_OPS);
	return ret;
}

/* The segment after the full one, with the tree's snapshot at its base. */
static int tree_append_seal(struct tree_append *ta)
{
	int ret;

	ta->sealed = xmalloc(sizeof(*ta->sealed));
	if (!ta->sealed)
		return -ENOMEM;
	*ta->sealed = ta->pub;
	ta->pub = (struct tree_publication){};
	ret = tree_append_base_snapshot(ta, ta->sealed);
	if (!ret)
		ret = tree_start_segment(ta->sealed, ta->segment_digest,
					 &ta->pub);
	if (ret || !ta->have_snapshot)
		return ret;
	ret = tree_append_advance_snapshot(ta);
	if (ret == -E2BIG)
		publish_err("%s: tree %s has more than %d operations in effect at seq %lld, so the segment after it cannot name a snapshot",
			    ta->cmd, ta->sealed->tree_id, TREE_MAX_LIVE_OPS,
			    (long long)ta->sealed->head_seq);
	return ret ? ret : tree_append_describe_snapshot(ta, &ta->snapshot_out,
							 &ta->pub);
}

/*
 * The merge keys of the publication the reference holds, into ta->merge
 * and ta->from, which has room for a whole segment.
 */
static int tree_append_read_merge(struct tree_append *ta)
{
	int ret;

	ta->merge = xcalloc(1, sizeof(*ta->merge));
	ta->from = xcalloc(TREE_MAX_OPS, sizeof(*ta->from));
	if (!ta->merge || !ta->from)
		return -ENOMEM;
	ret = tree_merge_parse((const char *)ta->previous.data,
			       ta->previous.len, &ta->pub, ta->merge,
			       ta->from);
	if (ret)
		publish_err("%s: the publication at %s:%s has malformed merge or from keys",
			    ta->cmd, ta->repo_ref, ta->reference);
	return ret;
}

/*
 * A head names the segment it ends, which holds the operations, fixes
 * and merge copies the run extends or seals. A publication with
 * operations, or the first one, is its own segment.
 */
static int tree_append_open_segment(struct tree_append *ta)
{
	struct tree_publication segment = {};
	struct bpm_buffer document = {};
	int ret;

	bpm_copy_string(ta->segment_digest, sizeof(ta->segment_digest),
			ta->parent);
	if (ta->pub.n_operations || !ta->pub.base_seq)
		return 0;
	ret = build_tree_fetch_named(&ta->c, ta->repository,
				     ta->pub.segment_manifest_digest, &document,
				     &segment, ta->segment_digest,
				     sizeof(ta->segment_digest));
	if (!ret)
		ret = tree_segment_precedes(&segment, ta->segment_digest,
					    &ta->pub);
	if (ret) {
		publish_err("%s: the segment %s the publication at %s:%s names cannot be fetched or does not verify",
			    ta->cmd, ta->pub.segment_manifest_digest,
			    ta->repo_ref, ta->reference);
		tree_publication_free(&segment);
		bpm_buffer_free(&document);
		return ret;
	}
	tree_publication_free(&ta->pub);
	bpm_buffer_free(&ta->previous);
	ta->pub = segment;
	ta->previous = document;
	return 0;
}

/*
 * The publication the reference holds is the tree the operator named and
 * verifies under the key about to extend it; the merge keys of its
 * segment are read.
 */
static int tree_append_own_head(struct tree_append *ta)
{
	int ret;

	if (strcmp(ta->pub.tree_id, ta->tree_id)) {
		publish_err("%s: %s:%s holds tree %s, not %s; refusing to extend another tree",
			    ta->cmd, ta->repo_ref, ta->reference, ta->pub.tree_id,
			    ta->tree_id);
		return -EINVAL;
	}
	ret = tree_publication_verify(&ta->pub, NULL);
	if (ret) {
		publish_err("%s: the publication at %s:%s does not verify",
			    ta->cmd, ta->repo_ref, ta->reference);
		return ret;
	}
	ret = tree_append_open_segment(ta);
	return ret ? ret : tree_append_read_merge(ta);
}

/* The generation after the one the reference holds; the head takes the next. */
static int tree_append_next_generation(struct tree_append *ta)
{
	__s64 head;

	if (check_add_overflow(ta->generation, 2, &head) || head == INT64_MAX) {
		publish_err("%s: the tree's generation is exhausted", ta->cmd);
		return -EOVERFLOW;
	}
	ta->pub.generation = ta->generation + 1;
	return 0;
}

static int tree_append_seal_if_full(struct tree_append *ta)
{
	if (ta->pub.n_operations >= ta->segment_ops ||
	    (size_t)ta->pub.n_operations + ta->entries > TREE_MAX_OPS)
		return tree_append_seal(ta);
	return tree_append_base_snapshot(ta, &ta->pub);
}

/*
 * A snapshot holds TREE_MAX_LIVE_OPS operations in a document of
 * JSON_MAX_BYTES, and every segment after this one names one: the
 * generation about to be written leaves the tree with a snapshot within
 * both. A tree past either could seal no segment again.
 */
static int tree_append_within_live(const struct tree_append *ta)
{
	int n, ret;

	if (!ta->have_snapshot)
		return 0;
	n = tree_snapshot_count(&ta->snapshot, &ta->pub);
	if (n < 0)
		return n;
	if (n > TREE_MAX_LIVE_OPS) {
		publish_err("%s: tree %s would have %d operations in effect, past the limit of %d; delete upatches it no longer needs from every node they reach first",
			    ta->cmd, ta->pub.tree_id, n, TREE_MAX_LIVE_OPS);
		return -E2BIG;
	}
	ret = tree_snapshot_fits(&ta->snapshot, ta->snapshot_fixes, &ta->pub,
				 ta->fixes);
	if (ret == -E2BIG)
		publish_err("%s: tree %s would have a snapshot longer than %u bytes; delete upatches it no longer needs from every node they reach first",
			    ta->cmd, ta->pub.tree_id, JSON_MAX_BYTES);
	return ret;
}

static int tree_append_extend(struct tree_append *ta)
{
	int ret;

	/*
	 * The registry chooses what the reference holds, another tree
	 * the key signs among it: only the operator can say which tree
	 * the signature it is about to make belongs to.
	 */
	if (!ta->tree_id) {
		publish_err("bpm tree append: %s:%s holds tree %s; name the tree to extend with --tree-id",
			    ta->repo_ref, ta->reference, ta->pub.tree_id);
		return -EINVAL;
	}
	ret = tree_append_own_head(ta);
	if (ret)
		return ret;
	/* The open segment stays open, with the operations it has. */
	if (!ta->package)
		return tree_append_next_generation(ta);
	if (ta->merge->n_sources) {
		publish_err("bpm tree append: %s is a merged tree, which takes its operations from the trees it merges; append to one of them",
			    ta->pub.tree_id);
		return -EINVAL;
	}
	ret = tree_append_seal_if_full(ta);
	return ret ? ret : tree_append_next_generation(ta);
}

/*
 * The nodes the new generation is for: the one --node names, or the one
 * the last generation named, if any. And the trees it accepts nodes from:
 * the ones the last generation named, unless --accept-none drops them,
 * and the ones --accept-from adds.
 */
static int tree_append_audience(struct tree_append *ta)
{
	int i, ret;

	if (ta->node)
		bpm_copy_string(ta->pub.node, sizeof(ta->pub.node), ta->node);
	if (ta->accept_none) {
		memset(ta->pub.accepts, 0, sizeof(ta->pub.accepts));
		ta->pub.n_accepts = 0;
	}
	for (i = 0; i < ta->n_accept_from; i++) {
		ret = tree_accepts_add(&ta->pub, ta->accept_from[i]);
		if (ret == -E2BIG)
			publish_err("%s: tree %s would accept nodes from more than %d trees",
				    ta->cmd, ta->pub.tree_id, TREE_MAX_ACCEPTS);
		else if (ret)
			publish_err("%s: tree %s cannot accept nodes from itself",
				    ta->cmd, ta->pub.tree_id);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * The registry chooses what the reference holds, an older generation of
 * the tree among what the key signed. --parent-digest names the one the
 * caller builds on, so that the head the run signs follows no other.
 */
static int tree_append_expect_parent(const struct tree_append *ta, bool held)
{
	if (!ta->parent_digest)
		return 0;
	if (!held) {
		publish_err("%s: %s:%s holds no publication, not %s", ta->cmd,
			    ta->repo_ref, ta->reference, ta->parent_digest);
		return -EINVAL;
	}
	if (strcmp(ta->parent, ta->parent_digest)) {
		publish_err("%s: %s:%s holds publication %s, not %s; refusing to extend another generation",
			    ta->cmd, ta->repo_ref, ta->reference, ta->parent,
			    ta->parent_digest);
		return -EINVAL;
	}
	return 0;
}

/* A new tree's first generation, where the reference holds none. */
static int tree_append_first(struct tree_append *ta)
{
	int ret;

	if (!ta->package) {
		publish_err("%s: %s:%s holds no publication; bpm tree create makes a tree without operations",
			    ta->cmd, ta->repo_ref, ta->reference);
		return -ENOENT;
	}
	ta->pub = (struct tree_publication){ .schema = 1, .generation = 1 };
	ret = tree_new_id(ta->tree_id, ta->info.name, ta->reference,
			  ta->pub.tree_id, sizeof(ta->pub.tree_id));
	return ret ? ret : tree_append_base_snapshot(ta, &ta->pub);
}

/* The next generation of the tree at the reference, or a new tree's first. */
static int tree_append_head(struct tree_append *ta)
{
	bool held;
	int ret;

	ret = tree_append_parse_repository(ta);
	if (ret)
		return ret;
	ret = tree_append_fetch_head(ta);
	if (ret < 0)
		return ret;
	held = !ret;
	ret = tree_append_expect_parent(ta, held);
	if (ret)
		return ret;
	ret = held ? tree_append_extend(ta) : tree_append_first(ta);
	if (ret)
		return ret;
	ta->pub.schema = 1;
	bpm_copy_string(ta->pub.parent_manifest_digest,
			sizeof(ta->pub.parent_manifest_digest), ta->parent);
	return tree_append_audience(ta);
}

/*
 * The fixes of the operations the segment holds, with room for incoming
 * more.
 */
static int tree_append_carry_fixes(struct tree_append *ta, size_t incoming)
{
	size_t room = TREE_MAX_OPS;

	ta->n_fixes = min(ta->pub.n_operations + incoming, room);
	ta->n_fixes = max(ta->n_fixes, 1U);
	ta->fixes = xcalloc(ta->n_fixes, sizeof(*ta->fixes));
	if (!ta->fixes)
		return -ENOMEM;
	if (ta->previous.data && !ta->sealed &&
	    tree_read_fixes(&ta->previous, &ta->pub, ta->fixes)) {
		publish_err("bpm tree append: the publication at %s:%s has a fixes list bpm tree append would not write, so it cannot carry it into the next generation",
			    ta->repo_ref, ta->reference);
		return -EINVAL;
	}
	return 0;
}

static int tree_operation_start(struct tree_append *ta,
				const struct bpm_build_upatch *u, __s64 seq)
{
	struct tree_operation *op = ta->op;
	int ret;

	tree_selector_free(&op->selector);
	*op = (struct tree_operation){ .seq = seq };
	bpm_copy_string(op->op, sizeof(op->op),
			tree_append_ops[ta->unload].name);
	bpm_copy_string(op->id, sizeof(op->id), u->tree.id);
	if (u->tree.selector) {
		ret = tree_selector_copy(&op->selector, u->tree.selector);
		if (ret)
			return ret;
	}
	tree_selector_canonicalize(&op->selector);
	return 0;
}

/*
 * Refuse ta->op, an add of a upatch with these classes, where an add
 * the tree holds shares one on a node both reach.
 */
static int tree_refuse_xdp_classes(struct tree_append *ta, __u32 classes)
{
	int ret;

	ret = tree_refuse_shared_xdp_class(&ta->c, ta->repository,
					   ta->repo_ref, &ta->pub, NULL,
					   ta->seen, ta->op, classes);
	if (ret || !classes)
		return ret;
	if (ta->have_snapshot)
		return tree_refuse_snapshot_xdp_class(&ta->c, ta->repository,
						      ta->repo_ref, &ta->pub,
						      &ta->snapshot, ta->op,
						      classes);
	return tree_refuse_sealed_xdp_class(&ta->c, ta->repository,
					    ta->repo_ref, &ta->pub, ta->sealed,
					    ta->op, classes);
}

static int tree_refuse_body_xdp_classes(struct tree_append *ta,
					const char *id, const __u8 *body,
					size_t body_len, __u32 *classes)
{
	int ret;

	ret = upatch_xdp_classes(body, body_len, classes);
	if (ret) {
		publish_err("bpm tree append: %s is not a valid upatch", id);
		return ret;
	}
	return tree_refuse_xdp_classes(ta, *classes);
}

struct tree_fix_ids {
	const char (*ids)[TREE_STRING_MAX];
	int n;
};

/*
 * Append ta->op, which origin filled, "the tree entry" of a package or
 * "the copy" of another tree's operation, with its digest: an add of a
 * upatch with these classes that fixes these advisories.
 */
static int tree_append_commit(struct tree_append *ta, const char *origin,
			      struct tree_fix_ids fixes, __u32 classes)
{
	struct tree_publication *pub = &ta->pub;
	struct tree_operation *op = ta->op;
	int ret;

	ret = tree_operation_digest(op, op->operation_digest);
	if (!ret)
		ret = tree_operation_validate(op);
	if (ret) {
		publish_err("%s: %s of %s makes an operation no target takes",
			    ta->cmd, origin, op->id);
		return ret;
	}
	if ((size_t)pub->n_operations >= ta->n_fixes)
		return -E2BIG;
	ret = tree_fixes_set(&ta->fixes[pub->n_operations], fixes.ids, fixes.n);
	if (ret)
		return ret;
	ret = tree_publication_append(pub, op);
	if (ret) {
		tree_fixes_clear(&ta->fixes[pub->n_operations], 1);
		return ret;
	}
	ta->seen->classes[pub->n_operations - 1] = classes;
	ta->seen->known[pub->n_operations - 1] = true;
	pub->head_seq = op->seq;
	ta->appended++;
	return 0;
}

/* The seq of the operation after the tree's last. */
static int tree_append_next_seq(const struct tree_append *ta, __s64 *seq)
{
	if (check_add_overflow(ta->pub.head_seq, 1, seq) ||
	    *seq == INT64_MAX) {
		publish_err("%s: the tree's sequence is exhausted", ta->cmd);
		return -EOVERFLOW;
	}
	return 0;
}

/*
 * Queues the unload directive the package carries for the add in
 * ta->op, under the tag tree_unload_tag() gives, so that whoever holds
 * the add can publish its delete without the package.
 */
static int tree_append_unload_of(struct tree_append *ta,
				 const struct bpm_build_upatch *u)
{
	struct tree_upload *up = &ta->uploads[ta->n_uploads];
	const struct tree_operation *add = ta->op;
	struct tree_artifact directive;
	__u8 *body = NULL;
	size_t body_len;
	int ret;

	ret = bpm_pkg_read_member_in(ta->package_file, u->tree.unload_artifact,
				     ta->package_dir, NULL, 0, &body,
				     &body_len, UPATCH_FILE_MAX);
	if (ret) {
		publish_err("bpm tree append: package entry %s not found",
			    u->tree.unload_artifact);
		return ret;
	}
	up->body = body;
	up->body_len = body_len;
	ta->n_uploads++;
	ret = tree_unload_directive_of(body, body_len, add->id,
				       add->artifact.payload_sha256);
	if (ret) {
		publish_err("bpm tree append: package entry %s is not the directive that unloads %s as the package loads it",
			    u->tree.unload_artifact, add->id);
		return ret;
	}
	ret = tree_describe_artifact(ta->repo_ref, body, body_len, add->id,
				     true, &directive, up);
	if (!ret)
		ret = tree_unload_tag(add, up->tag);
	return ret;
}

static int tree_append_entry(struct tree_append *ta,
			     const struct bpm_build_upatch *u)
{
	struct tree_upload *up = &ta->uploads[ta->n_uploads];
	const char *member;
	__u8 *body = NULL;
	__u32 classes = 0;
	size_t body_len;
	__s64 seq;
	int ret;

	ret = tree_append_next_seq(ta, &seq);
	if (ret)
		return ret;
	member = ta->unload ? u->tree.unload_artifact : u->tree.load_artifact;
	ret = bpm_pkg_read_member_in(ta->package_file, member, ta->package_dir,
				     NULL, 0, &body, &body_len,
				     UPATCH_FILE_MAX);
	if (ret) {
		publish_err("bpm tree append: package entry %s not found", member);
		return ret;
	}
	ret = tree_operation_start(ta, u, seq);
	if (!ret && !ta->unload)
		ret = tree_refuse_body_xdp_classes(ta, u->tree.id, body,
						   body_len, &classes);
	if (!ret)
		ret = tree_describe_artifact(ta->repo_ref, body, body_len,
					     u->tree.id, ta->unload,
					     &ta->op->artifact, up);
	if (ret) {
		xfree(body, body_len + 1);
		return ret;
	}
	up->body = body;
	up->body_len = body_len;
	ta->n_uploads++;
	if (!ta->unload) {
		ret = tree_append_unload_of(ta, u);
		if (ret)
			return ret;
	}
	return tree_append_commit(ta, "the tree entry",
				  (struct tree_fix_ids){
				      u->tree.fixes.ids,
				      ta->unload ? 0 : u->tree.fixes.n,
				  }, classes);
}

/* What the operations about to be appended are built in. */
static int tree_append_scratch(struct tree_append *ta)
{
	ta->op = xmalloc(sizeof(*ta->op));
	ta->seen = xcalloc(1, sizeof(*ta->seen));
	ta->uploads = xcalloc(TREE_APPEND_MAX_UPLOADS, sizeof(*ta->uploads));
	return ta->op && ta->seen && ta->uploads ? 0 : -ENOMEM;
}

static int tree_append_group(struct tree_append *ta, bool configs)
{
	const struct bpm_build_upatch *u;
	int ret;

	for (size_t i = 0; i < ta->spec->n_upatches; i++) {
		u = &ta->spec->upatches[i];
		if (!tree_append_takes(ta, u) || u->config_present != configs)
			continue;
		ret = tree_append_entry(ta, u);
		if (ret)
			return ret;
	}
	return 0;
}

static int tree_append_operations(struct tree_append *ta)
{
	int ret;

	ret = tree_append_scratch(ta);
	if (ret)
		return ret;
	/*
	 * A target applies the operations in seq order and refuses a config
	 * upatch whose base is not loaded and a base whose config is: the
	 * configs are added after the package's other upatches and deleted
	 * before them.
	 */
	ret = tree_append_group(ta, ta->unload);
	if (!ret)
		ret = tree_append_group(ta, !ta->unload);
	if (ret)
		return ret;
	if (!ta->appended && ta->entry) {
		publish_err("bpm tree append: %s has no [upatches.tree] entry %s",
			    ta->package, ta->entry);
		return -ENOENT;
	}
	if (!ta->appended) {
		publish_err("bpm tree append: %s has no [upatches.tree] entries",
			    ta->package);
		return -ENOENT;
	}
	return 0;
}

/* The keys of an operation that its digest does not cover. */
static int tree_emit_operation_extra(struct json_emit *e, int index,
				     void *ctx)
{
	const struct tree_append *ta = ctx;

	if (ta->fixes)
		tree_emit_fixes(e, ta->fixes[index]);
	if (ta->from)
		tree_merge_emit_from(e, &ta->from[index]);
	return 0;
}

static int tree_emit_publication_extra(struct json_emit *e, void *ctx)
{
	const struct tree_append *ta = ctx;

	if (ta->merge)
		tree_merge_emit(e, ta->merge);
	return 0;
}

/*
 * The document of pub and its manifest into out, signed when sign is set.
 * Only the publication at the reference is signed: a node checks a
 * signature only there and reaches the segment a head names by its
 * digest.
 */
static int tree_write_publication(struct tree_append *ta,
				  const struct tree_publication *pub,
				  bool sign, struct tree_document *out)
{
	struct tree_emit_extra extra = {
		.operation = tree_emit_operation_extra, .ctx = ta,
		.publication = tree_emit_publication_extra,
	};
	int ret;

	/* What is signed reads back. */
	if (ta->merge && tree_merge_check(pub, ta->merge, ta->from)) {
		publish_err("%s: the sources and copies of tree %s do not agree",
			    ta->cmd, pub->tree_id);
		return -EINVAL;
	}
	ret = tree_emit_publication(pub, &extra, &out->doc, &out->doc_len);
	if (!ret && sign)
		ret = sign_detached(out->doc, out->doc_len, ta->key, ta->cert,
				    &out->sig, &out->sig_len);
	return ret ? ret : tree_document_publication(out);
}

/*
 * The publication of the run: signed where no head follows it, and left
 * unsigned where the run signs the head after it.
 */
static int tree_append_write(struct tree_append *ta, bool sign)
{
	int ret;

	ret = tree_append_within_live(ta);
	return ret ? ret : tree_write_publication(ta, &ta->pub, sign,
						  &ta->out);
}

/*
 * The head after the segment: no operations, at the seq where the
 * segment ends, naming it as its segment and its parent. It names no
 * snapshot: the segment names the one at its base, written once when the
 * segment started, and a node joins there and applies the segment's
 * operations.
 */
static int tree_append_sign_head(struct tree_append *ta)
{
	struct tree_publication head = {};
	int ret;

	ret = tree_start_segment(&ta->pub, ta->out.digest, &head);
	if (!ret) {
		head.generation = ta->pub.generation + 1;
		bpm_copy_string(head.parent_manifest_digest,
				sizeof(head.parent_manifest_digest),
				ta->out.digest);
		ret = tree_write_publication(ta, &head, true, &ta->head_out);
	}
	tree_publication_free(&head);
	return ret;
}

static int tree_upload_artifacts(struct tree_append *ta)
{
	int ret;

	for (int i = 0; i < ta->n_uploads; i++) {
		ret = tree_upload_artifact(&ta->c, ta->repository,
					   &ta->uploads[i]);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Put d under <prefix>-<hex>, the hex digits of its digest, so that
 * registry garbage collection keeps it while no tag ever moves; nodes
 * fetch it by digest. A tag named for a seq would move: two trees of one
 * repository reach the same seq. The manifest names the empty config,
 * which tree_push_document() pushes before it calls this.
 */
static int tree_push_by_digest(struct tree_append *ta,
			       const struct tree_document *d,
			       const char *prefix)
{
	char tag[sizeof("snapshot-") + SHA256_DIGEST_STR_SIZE];
	const char *hex = d->digest;
	int ret;

	if (!str_skip_prefix(&hex, "sha256:"))
		return -EINVAL;
	ret = strsprintf(tag, sizeof(tag), "%s-%s", prefix, hex);
	if (ret < 0)
		return ret;
	return tree_document_push(&ta->c, ta->repository, d, tag);
}

/* The snapshot at seq that the new segment or the head names. */
static int tree_push_snapshot(struct tree_append *ta,
			      const struct tree_document *snapshot, __s64 seq)
{
	int ret;

	if (!snapshot->manifest)
		return 0;
	ret = tree_push_by_digest(ta, snapshot, "snapshot");
	if (ret)
		publish_err("%s: cannot put the snapshot of tree %s at seq %lld",
			    ta->cmd, ta->pub.tree_id, (long long)seq);
	return ret;
}

/* The segment the head names, which only the head reaches. */
static int tree_push_segment(struct tree_append *ta)
{
	int ret;

	ret = tree_push_by_digest(ta, &ta->out, "segment");
	if (ret)
		publish_err("%s: cannot put the segment of tree %s that ends at seq %lld",
			    ta->cmd, ta->pub.tree_id,
			    (long long)ta->pub.head_seq);
	return ret;
}

/*
 * Everything the publication at the reference names is in the registry
 * before the reference moves to it: a node never reads one that names
 * what it cannot fetch.
 */
static int tree_push_document(struct tree_append *ta)
{
	const struct tree_document *head = &ta->out;
	struct bpm_descriptor config;
	char empty_config[] = "{}";
	int ret;

	ret = bpm_oci_push_blob(&ta->c, ta->repository, empty_config,
				strlen(empty_config), BPM_EMPTY_CONFIG_MEDIA,
				&config);
	if (!ret && ta->sealed)
		ret = tree_tag_sealed(&ta->c, ta->repository,
				      ta->segment_digest);
	if (!ret)
		ret = tree_push_snapshot(ta, &ta->snapshot_out,
					 ta->pub.base_seq);
	if (!ret && ta->head_out.manifest) {
		head = &ta->head_out;
		ret = tree_push_segment(ta);
	}
	if (!ret)
		ret = tree_document_push(&ta->c, ta->repository, head,
					 ta->reference);
	if (ret)
		return ret;
	printf("oci://%s/%s:%s %s\n", ta->c.registry, ta->repository,
	       ta->reference, head->digest);
	bpm_copy_string(ta->pushed, sizeof(ta->pushed), head->digest);
	return 0;
}

static int tree_append_publish(struct tree_append *ta)
{
	/* A tree without operations has no segment for a head to name. */
	bool head = ta->pub.head_seq > 0;
	int ret;

	ret = tree_append_write(ta, !head);
	if (!ret && head)
		ret = tree_append_sign_head(ta);
	if (ret)
		return ret;
	/* Nothing is uploaded before all of it is known to be publishable. */
	ret = tree_upload_artifacts(ta);
	if (ret)
		return ret;
	return tree_push_document(ta);
}

static int tree_append_run(struct tree_append *ta)
{
	int ret;

	ret = tree_append_signing_keys(ta);
	if (!ret)
		ret = tree_append_trim_repository(ta);
	if (!ret && ta->package)
		ret = tree_append_fetch_package(ta);
	if (!ret && ta->package)
		ret = tree_append_read_package(ta);
	if (!ret)
		ret = tree_append_head(ta);
	if (!ret)
		ret = tree_append_carry_fixes(ta, ta->package ?
					      ta->spec->n_upatches : 0);
	if (!ret && ta->package)
		ret = tree_append_operations(ta);
	if (!ret)
		ret = tree_append_publish(ta);
	return ret;
}

static void tree_append_free(struct tree_append *ta)
{
	tree_document_free(&ta->out);
	tree_document_free(&ta->head_out);
	if (ta->op)
		tree_selector_free(&ta->op->selector);
	xfree(ta->op, sizeof(*ta->op));
	xfree(ta->seen, sizeof(*ta->seen));
	for (size_t i = 0; ta->uploads && i < TREE_APPEND_MAX_UPLOADS; i++) {
		xfree(ta->uploads[i].manifest, BPM_MANIFEST_CAP);
		xfree(ta->uploads[i].body, ta->uploads[i].body_len + 1);
	}
	xfree(ta->uploads, TREE_APPEND_MAX_UPLOADS * sizeof(*ta->uploads));
	tree_fixes_free(ta->fixes, ta->n_fixes);
	xfree(ta->merge, sizeof(*ta->merge));
	xfree(ta->from, TREE_MAX_OPS * sizeof(*ta->from));
	bpm_buffer_free(&ta->previous);
	tree_publication_free(&ta->pub);
	tree_publication_free(&ta->snapshot);
	tree_fixes_free(ta->snapshot_fixes, TREE_MAX_LIVE_OPS);
	tree_document_free(&ta->snapshot_out);
	tree_publication_free(ta->sealed);
	xfree(ta->sealed, sizeof(*ta->sealed));
	bpm_build_spec_free(ta->spec);
	xfree(ta->beefile, ta->beefile_len + 1);
	xfree(ta->info.cert, ta->info.cert_len + 1);
	bpm_oci_client_clear(&ta->c);
	if (ta->downloaded)
		unlink(ta->download);
}

static int cmd_bpm_tree_append(int argc, const char **argv)
{
	struct tree_append ta = {
		.cmd = "bpm tree append",
		.reference = "stable",
		.segment_ops = TREE_SEGMENT_OPS,
	};
	int ret;

	ret = tree_append_parse(&ta, argc, argv);
	/* OPT_DONE is -ESRCH, an error a later step can return. */
	if (ret)
		return ret == OPT_DONE ? 0 : ret;
	ret = tree_append_run(&ta);
	tree_append_free(&ta);
	return ret;
}

enum tree_create_opt {
	TREE_CREATE_KEYS_DIR,
	TREE_CREATE_KEY,
	TREE_CREATE_CERT,
	TREE_CREATE_TREE_ID,
	TREE_CREATE_REFERENCE,
	TREE_CREATE_ACCEPT_FROM,
	TREE_CREATE_MERGE_FROM,
	TREE_CREATE_NODE,
};

static const struct opt_spec tree_create_opts[] = {
	[TREE_CREATE_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der from <dir>" },
	[TREE_CREATE_KEY] = { "--key", 0, 0, "<signing_key.pem>",
		"the signing key, over --keys-dir" },
	[TREE_CREATE_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the certificate, over --keys-dir" },
	[TREE_CREATE_TREE_ID] = { "--tree-id", 0, 0, "<id>",
		"the tree's ID" },
	[TREE_CREATE_REFERENCE] = { "--reference", 0, 0, "<ref>",
		"the tag of the publication (default stable)" },
	[TREE_CREATE_ACCEPT_FROM] = { "--accept-from", 0, OPT_REPEAT,
		"<tree-id>",
		"a tree whose nodes may leave it for this one (repeatable)" },
	[TREE_CREATE_MERGE_FROM] = { "--merge-from", 0, OPT_REPEAT,
		"<repository>#<tree-id>",
		"a tree whose operations this one takes (repeatable)" },
	[TREE_CREATE_NODE] = { "--node", 0, 0, "<ak-name>",
		"the one node the tree is for" },
};

static const struct help_section tree_create_sections[] = {
	HELP_OPTIONS("options:", tree_create_opts),
};

static const struct help tree_create_help = {
	.usage	    = "shirudo bpm tree create <repository> --tree-id <id> "
		      "[options]",
	.summary    = "Publish the first generation of a signed tree at "
		      "<repository>:<ref>,\nwithout operations: a target "
		      "that follows it loads no upatch until bpm\ntree "
		      "append adds an operation. A reference that holds a "
		      "publication is\nrefused. The key defaults to "
		      "--keys-dir, " KEYS_DIR_ENV " or\n" KEYS_DIR ". With "
		      "--merge-from the tree is a merged tree: it\ntakes its "
		      "operations from the trees named, each read at <ref> "
		      "and signed\nby the same key, and bpm tree append "
		      "refuses it.\nRuns on the operator host.",
	.sections   = tree_create_sections,
	.n_sections = ARRAY_SIZE(tree_create_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree create "
		      "oci://quay.io/namespace/fleet-base \\\n"
		      "      --tree-id fleet-base\n"
		      "  shirudo bpm tree create "
		      "oci://quay.io/namespace/fleet-canary \\\n"
		      "      --tree-id fleet-canary --accept-from fleet-base\n"
		      "  shirudo bpm tree create "
		      "oci://quay.io/namespace/fleet-all \\\n"
		      "      --tree-id fleet-all \\\n"
		      "      --merge-from oci://quay.io/namespace/fleet-base"
		      "#fleet-base \\\n"
		      "      --merge-from oci://quay.io/namespace/fleet-net"
		      "#fleet-net",
};

/* --merge-from <repository>#<tree-id>: 0, or EXIT_USAGE, reported. */
static int tree_opt_merge_from(struct opt_parser *p, struct tree_append *ta)
{
	const char *id = strrchr(p->value, '#');

	if (!id || id == p->value || !bpm_package_name_ok(id + 1)) {
		opt_usage(p, "--merge-from %s is not <repository>#<tree-id>",
			  p->value);
		return EXIT_USAGE;
	}
	if (ta->n_merge_from == TREE_MERGE_MAX_SOURCES) {
		opt_usage(p, "at most %d --merge-from",
			  TREE_MERGE_MAX_SOURCES);
		return EXIT_USAGE;
	}
	ta->merge_from[ta->n_merge_from++] = p->value;
	return 0;
}

/*
 * 0, or EXIT_USAGE for a usage error, reported, or OPT_DONE where help
 * or the option list was printed.
 */
static int tree_create_parse(struct tree_append *ta, int argc,
			     const char **argv)
{
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "bpm tree create", tree_create_opts, &tree_create_help,
		 argc, argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case TREE_CREATE_KEYS_DIR:
			ta->keys_dir_arg = p.value;
			break;
		case TREE_CREATE_KEY:
			ta->key = p.value;
			break;
		case TREE_CREATE_CERT:
			ta->cert = p.value;
			break;
		case TREE_CREATE_TREE_ID:
			if (tree_opt_tree_id(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_CREATE_REFERENCE:
			ta->reference = p.value;
			break;
		case TREE_CREATE_ACCEPT_FROM:
			if (tree_opt_accept_from(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_CREATE_MERGE_FROM:
			if (tree_opt_merge_from(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_CREATE_NODE:
			if (tree_opt_node(&p, ta))
				return EXIT_USAGE;
			break;
		case OPT_ARG:
			if (ta->raw_repository) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			ta->raw_repository = p.value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (!ta->raw_repository || !ta->tree_id) {
		opt_usage(&p, "takes <repository> and --tree-id <id>");
		return EXIT_USAGE;
	}
	return 0;
}

/* How deep a merged tree may merge merged trees. */
#define TREE_MERGE_MAX_DEPTH	8

/*
 * The publication tree tree_id holds at endpoint and the tree's
 * reference, checked with the tree's certificate as a node of the merged
 * tree checks what is copied from it, with its document: 0 or -errno,
 * reported.
 */
static int tree_merge_fetch_head(const struct tree_append *ta,
				 const char *endpoint, const char *tree_id,
				 struct bpm_buffer *document,
				 struct tree_publication *pub, char *digest)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	char repository[BPM_MAX_ENDPOINT];
	int ret;

	ret = bpm_oci_parse_tree_repo(endpoint, &c, repository,
				      sizeof(repository));
	if (!ret)
		ret = build_tree_fetch_signed(&c, repository, ta->reference,
					      ta->previous_cert, NULL,
					      document, pub, digest,
					      BPM_MAX_DIGEST);
	/* A source read by the merged tree's own run names that tree. */
	if (ret) {
		publish_err("%s: cannot read tree %s at %s:%s with the certificate of tree %s",
			    ta->cmd, tree_id, endpoint, ta->reference, ta->tree_id);
		return ret;
	}
	if (!strcmp(pub->tree_id, tree_id))
		return 0;
	publish_err("%s: %s:%s holds tree %s, not %s", ta->cmd, endpoint,
		    ta->reference, pub->tree_id, tree_id);
	tree_publication_free(pub);
	bpm_buffer_free(document);
	return -EINVAL;
}

/*
 * Refuse a source that merges the tree itself, at any depth: its
 * operations would come back to it as copies of copies without end.
 */
static int tree_merge_refuse_cycle(const struct tree_append *ta,
				   const char *endpoint, const char *tree_id,
				   int depth)
{
	struct tree_merge_from *from = NULL;
	struct tree_publication pub = {};
	struct bpm_buffer document = {};
	char digest[BPM_MAX_DIGEST];
	struct tree_merge *merge;
	size_t n;
	int ret;

	if (depth > TREE_MERGE_MAX_DEPTH) {
		publish_err("%s: tree %s merges trees more than %d deep", ta->cmd,
			    ta->tree_id, TREE_MERGE_MAX_DEPTH);
		return -ELOOP;
	}
	ret = tree_merge_fetch_head(ta, endpoint, tree_id, &document, &pub,
				    digest);
	if (ret)
		return ret;
	n = (size_t)pub.n_operations + 1;
	merge = xcalloc(1, sizeof(*merge));
	from = xcalloc(n, sizeof(*from));
	ret = merge && from ? tree_merge_parse((const char *)document.data,
					       document.len, &pub, merge,
					       from) : -ENOMEM;
	if (ret == -EINVAL)
		publish_err("%s: tree %s at %s has malformed merge or from keys",
			    ta->cmd, tree_id, endpoint);
	for (int i = 0; !ret && i < merge->n_sources; i++) {
		const struct tree_merge_source *s = &merge->sources[i];

		if (strcmp(s->tree_id, ta->tree_id)) {
			ret = tree_merge_refuse_cycle(ta, s->endpoint,
						      s->tree_id, depth + 1);
			continue;
		}
		publish_err("%s: tree %s merges tree %s, which would merge it in turn",
			    ta->cmd, tree_id, ta->tree_id);
		ret = -ELOOP;
	}
	xfree(from, n * sizeof(*from));
	xfree(merge, sizeof(*merge));
	tree_publication_free(&pub);
	bpm_buffer_free(&document);
	return ret;
}

static int tree_create_add_source(struct tree_append *ta, const char *spec)
{
	const char *id = strrchr(spec, '#') + 1;
	char endpoint[TREE_MERGE_ENDPOINT_MAX];
	size_t len = (size_t)(id - 1 - spec);
	int ret;

	if (len >= sizeof(endpoint)) {
		publish_err("bpm tree create: the repository of --merge-from %s is longer than %zu bytes",
			    spec, sizeof(endpoint) - 1);
		return -ENAMETOOLONG;
	}
	memcpy(endpoint, spec, len);
	endpoint[len] = '\0';
	if (!strcmp(id, ta->tree_id)) {
		publish_err("bpm tree create: tree %s cannot merge itself", id);
		return -EINVAL;
	}
	ret = tree_merge_add_source(ta->merge, endpoint, id);
	if (ret == -EEXIST)
		publish_err("bpm tree create: --merge-from names tree %s twice",
			    id);
	else if (ret)
		publish_err("bpm tree create: the repository of --merge-from %s must be oci://registry/repository",
			    spec);
	if (ret)
		return ret;
	return tree_merge_refuse_cycle(ta, endpoint, id, 1);
}

/* The trees --merge-from names, each one that exists and merges no cycle. */
static int tree_create_sources(struct tree_append *ta)
{
	int ret;

	if (!ta->n_merge_from)
		return 0;
	ta->merge = xcalloc(1, sizeof(*ta->merge));
	if (!ta->merge)
		return -ENOMEM;
	for (int i = 0; i < ta->n_merge_from; i++) {
		ret = tree_create_add_source(ta, ta->merge_from[i]);
		if (ret)
			return ret;
	}
	return 0;
}

/* A first generation without operations, where the reference holds none. */
static int tree_create_head(struct tree_append *ta)
{
	int ret;

	ret = tree_append_fetch_head(ta);
	if (!ret) {
		publish_err("bpm tree create: %s:%s already holds tree %s",
			    ta->repo_ref, ta->reference, ta->pub.tree_id);
		return -EEXIST;
	}
	if (ret != 1)
		return ret;
	ta->pub = (struct tree_publication){ .schema = 1, .generation = 1 };
	if (strscpy(ta->pub.tree_id, ta->tree_id, sizeof(ta->pub.tree_id)) < 0)
		return -E2BIG;
	ret = tree_append_audience(ta);
	if (ret)
		return ret;
	return tree_create_sources(ta);
}

static int tree_create_run(struct tree_append *ta)
{
	int ret;

	ret = tree_append_signing_keys(ta);
	if (!ret)
		ret = tree_append_trim_repository(ta);
	if (!ret)
		ret = tree_append_parse_repository(ta);
	if (!ret)
		ret = tree_create_head(ta);
	if (!ret)
		ret = tree_append_write(ta, true);
	if (!ret)
		ret = tree_push_document(ta);
	return ret;
}

static int cmd_bpm_tree_create(int argc, const char **argv)
{
	struct tree_append ta = {
		.cmd = "bpm tree create",
		.reference = "stable",
	};
	int ret;

	ret = tree_create_parse(&ta, argc, argv);
	if (ret)
		return ret == OPT_DONE ? 0 : ret;
	ret = tree_create_run(&ta);
	tree_append_free(&ta);
	return ret;
}

enum push_opt {
	PUSH_KEYS_DIR,
	PUSH_INDEX_CERT,
	PUSH_INDEX_KEY,
	PUSH_NEW_INDEX,
};

static const struct opt_spec push_opts[] = {
	[PUSH_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"sign the index entry with signing_key.pem and cert.der there" },
	[PUSH_INDEX_CERT] = { "--index-cert", 0, 0, "<cert.der>",
		"the index certificate, with --index-key" },
	[PUSH_INDEX_KEY] = { "--index-key", 0, 0, "<signing_key.pem>",
		"the index key, with --index-cert" },
	[PUSH_NEW_INDEX] = { "--new-index", 0, 0, NULL,
		"start the index of a namespace that has none" },
};

static const struct help_section push_sections[] = {
	HELP_OPTIONS("options:", push_opts),
};

static const struct help push_help = {
	.usage	    = "shirudo bpm push <file.bee> <repository> [options]",
	.summary    = "Publish a package to an oci:// repository without a tag. "
		      "With signing\nmaterial, the signed index at "
		      "<namespace>/bpm-index:stable gains the\npackage's "
		      "entry; without it, only the package is published. A "
		      "namespace\nwithout an index is refused unless "
		      "--new-index starts one, which is\nrefused where an "
		      "index exists. Runs on the operator host.",
	.sections   = push_sections,
	.n_sections = ARRAY_SIZE(push_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm push ./kernel-obs-1.0.0.bee "
		      "oci://quay.io/namespace/kernel-obs\n"
		      "  shirudo bpm push ./kernel-obs-1.0.0.bee "
		      "oci://quay.io/namespace/kernel-obs \\\n"
		      "      --keys-dir <keys-dir>",
};

int build_bpm_push(int argc, const char **argv)
{
	const char *package = NULL, *repository = NULL, *reference = NULL;
	const char *keys_dir_arg = NULL, *index_cert = NULL, *index_key = NULL;
	char cert_path[PATH_MAX], key_path[PATH_MAX];
	bool new_index = false;
	struct opt_parser p;
	int ret, opt;

	OPT_INIT(&p, "bpm push", push_opts, &push_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case PUSH_KEYS_DIR:
			keys_dir_arg = p.value;
			break;
		case PUSH_INDEX_CERT:
			index_cert = p.value;
			break;
		case PUSH_INDEX_KEY:
			index_key = p.value;
			break;
		case PUSH_NEW_INDEX:
			new_index = true;
			break;
		case OPT_ARG:
			if (repository) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			if (package)
				repository = p.value;
			else
				package = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!package || !repository) {
		opt_usage(&p, "takes <file.bee> and <repository>");
		return EXIT_USAGE;
	}
	if (keys_dir_arg) {
		if ((!index_cert &&
		     format_key_path(cert_path, sizeof(cert_path),
				     keys_dir_arg, CERT_FILE)) ||
		    (!index_key &&
		     format_key_path(key_path, sizeof(key_path),
				     keys_dir_arg, SIGNING_KEY_FILE)))
			return publish_fail("push", -EINVAL);
		if (!index_cert)
			index_cert = cert_path;
		if (!index_key)
			index_key = key_path;
	}
	if (!index_cert != !index_key) {
		opt_usage(&p, "--index-cert and --index-key must be supplied together");
		return EXIT_USAGE;
	}
	if (new_index && !index_key) {
		opt_usage(&p, "--new-index needs --keys-dir, or --index-cert and --index-key");
		return EXIT_USAGE;
	}
	if (index_key && build_check_keys(index_key, index_cert))
		return 1;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return publish_fail("initialize curl", -EIO);
	ret = push_package(package, repository, index_key, index_cert,
			   new_index, &reference);
	curl_global_cleanup();
	if (ret)
		return publish_fail("push", ret);
	printf("%s\n", reference);
	xstrfree((char *)reference);
	return 0;
}

enum tree_merge_opt {
	TREE_MERGE_KEYS_DIR,
	TREE_MERGE_KEY,
	TREE_MERGE_CERT,
	TREE_MERGE_PREVIOUS_CERT,
	TREE_MERGE_TREE_ID,
	TREE_MERGE_PARENT_DIGEST,
	TREE_MERGE_REFERENCE,
	TREE_MERGE_SEGMENT_OPS,
};

static const struct opt_spec tree_merge_opts[] = {
	[TREE_MERGE_KEYS_DIR] = { "--keys-dir", 0, 0, "<dir>",
		"read signing_key.pem and cert.der from <dir>" },
	[TREE_MERGE_KEY] = { "--key", 0, 0, "<signing_key.pem>",
		"the signing key, over --keys-dir" },
	[TREE_MERGE_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the certificate, over --keys-dir" },
	[TREE_MERGE_PREVIOUS_CERT] = { "--previous-cert", 0, 0, "<cert.der>",
		"the certificate the trees were signed with so far" },
	[TREE_MERGE_TREE_ID] = { "--tree-id", 0, 0, "<id>",
		"the merged tree's ID" },
	[TREE_MERGE_PARENT_DIGEST] = { "--parent-digest", 0, 0,
		"sha256:<hex>",
		"the manifest the reference has to hold, for the merge to extend it" },
	[TREE_MERGE_REFERENCE] = { "--reference", 0, 0, "<ref>",
		"the tag of the publication (default stable)" },
	[TREE_MERGE_SEGMENT_OPS] = { "--segment-ops", 0, 0, "<n>",
		"seal a segment holding n operations and start the next, 1 to "
		__stringify(TREE_MAX_OPS) " (default "
		__stringify(TREE_SEGMENT_OPS) ")" },
};

static const struct help_section tree_merge_sections[] = {
	HELP_OPTIONS("options:", tree_merge_opts),
};

static const struct help tree_merge_help = {
	.usage	    = "shirudo bpm tree merge <repository> --tree-id <id> "
		      "[options]",
	.summary    = "Bring the merged tree at <repository>:<ref> to the "
		      "union of what its\nsources hold, and sign the next "
		      "generation. The run fails before it\npublishes a "
		      "generation when two sources hold a upatch for a node "
		      "both\nselect, and not the same operations of it. When "
		      "the tree already holds\nthe union, the run publishes "
		      "no generation. The key defaults to\n--keys-dir, "
		      KEYS_DIR_ENV " or " KEYS_DIR ".\nRuns on the operator "
		      "host.",
	.sections   = tree_merge_sections,
	.n_sections = ARRAY_SIZE(tree_merge_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree merge "
		      "oci://quay.io/namespace/fleet-all \\\n"
		      "      --tree-id fleet-all",
};

/*
 * 0, or EXIT_USAGE for a usage error, reported, or OPT_DONE where help
 * or the option list was printed.
 */
static int tree_merge_parse_opts(struct tree_append *ta, int argc,
				 const char **argv)
{
	struct opt_parser p;
	__u64 n_ops;
	int opt;

	OPT_INIT(&p, "bpm tree merge", tree_merge_opts, &tree_merge_help,
		 argc, argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case TREE_MERGE_KEYS_DIR:
			ta->keys_dir_arg = p.value;
			break;
		case TREE_MERGE_KEY:
			ta->key = p.value;
			break;
		case TREE_MERGE_CERT:
			ta->cert = p.value;
			break;
		case TREE_MERGE_PREVIOUS_CERT:
			ta->previous_cert = p.value;
			break;
		case TREE_MERGE_TREE_ID:
			if (tree_opt_tree_id(&p, ta))
				return EXIT_USAGE;
			break;
		case TREE_MERGE_PARENT_DIGEST:
			if (!package_digest_ok(p.value)) {
				opt_usage(&p, "--parent-digest %s is not sha256:<64 lowercase hex>",
					  p.value);
				return EXIT_USAGE;
			}
			ta->parent_digest = p.value;
			break;
		case TREE_MERGE_REFERENCE:
			ta->reference = p.value;
			break;
		case TREE_MERGE_SEGMENT_OPS:
			if (opt_u64(&p, 1, TREE_MAX_OPS, &n_ops))
				return EXIT_USAGE;
			ta->segment_ops = (int)n_ops;
			break;
		case OPT_ARG:
			if (ta->raw_repository) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			ta->raw_repository = p.value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (!ta->raw_repository || !ta->tree_id) {
		opt_usage(&p, "takes <repository> and --tree-id <id>");
		return EXIT_USAGE;
	}
	return 0;
}

/* A source as a merge run reads it: its head and what is in effect there. */
struct tree_source {
	struct bpm_oci_client	c;
	char			repository[BPM_MAX_ENDPOINT];
	/* The manifest of the publication the reference holds. */
	char			head[BPM_MAX_DIGEST];
	__s64			head_seq;
	char			history_root[65];
	/* The segment being read, with the fixes of its operations. */
	struct tree_publication	segment;
	struct tree_fixes	**segment_fixes;
	/* The fixes of the operations in effect, as states[] holds them. */
	struct tree_fixes	**fixes;
};

/* What one run reads before it appends anything. */
struct tree_merge_read {
	struct tree_source	sources[TREE_MERGE_MAX_SOURCES];
	struct tree_publication	states[TREE_MERGE_MAX_SOURCES];
	struct tree_publication	held;
	struct tree_union_plan	plan;
};

static void tree_source_free(struct tree_source *r)
{
	tree_publication_free(&r->segment);
	tree_fixes_free(r->segment_fixes, TREE_MAX_OPS);
	tree_fixes_free(r->fixes, TREE_MAX_LIVE_OPS);
	bpm_oci_client_clear(&r->c);
}

static void tree_merge_read_free(struct tree_merge_read *rd)
{
	for (int k = 0; k < TREE_MERGE_MAX_SOURCES; k++) {
		tree_source_free(&rd->sources[k]);
		tree_publication_free(&rd->states[k]);
	}
	tree_publication_free(&rd->held);
	tree_union_plan_free(&rd->plan);
	xfree(rd, sizeof(*rd));
}

/*
 * A publication of the source with its fixes, into r->segment: the one at
 * the tag, checked with the merged tree's certificate, or one it names,
 * by its digest.
 */
static int tree_source_read_segment(const struct tree_append *ta,
				    struct tree_source *r, bool at_tag,
				    const char *reference, char *digest)
{
	struct bpm_buffer document = {};
	int ret;

	tree_publication_free(&r->segment);
	if (at_tag)
		ret = build_tree_fetch_signed(&r->c, r->repository, reference,
					      ta->previous_cert, NULL,
					      &document, &r->segment, digest,
					      BPM_MAX_DIGEST);
	else
		ret = build_tree_fetch_named(&r->c, r->repository, reference,
					     &document, &r->segment, digest,
					     BPM_MAX_DIGEST);
	if (ret)
		return ret;
	tree_fixes_clear(r->segment_fixes, TREE_MAX_OPS);
	ret = tree_read_fixes(&document, &r->segment, r->segment_fixes);
	bpm_buffer_free(&document);
	if (ret)
		tree_publication_free(&r->segment);
	return ret;
}

/* The segment before r->segment, into r->segment. */
static int tree_source_step_back(const struct tree_append *ta,
				 struct tree_source *r, char *digest)
{
	struct tree_publication succ = r->segment;
	int ret;

	r->segment = (struct tree_publication){};
	ret = tree_source_read_segment(ta, r, false,
				       succ.segment_manifest_digest, digest);
	if (!ret)
		ret = tree_segment_precedes(&r->segment, digest, &succ);
	tree_publication_free(&succ);
	return ret;
}

/* The head of the source, into r->segment, and what the tree holds of it. */
static int tree_source_head(const struct tree_append *ta,
			    const struct tree_merge_source *s,
			    struct tree_source *r)
{
	__u8 root[32];
	int ret;

	ret = tree_source_read_segment(ta, r, true, ta->reference, r->head);
	if (ret) {
		publish_err("bpm tree merge: cannot read tree %s at %s:%s with the certificate of tree %s",
			    s->tree_id, s->endpoint, ta->reference, ta->tree_id);
		return ret;
	}
	if (strcmp(r->segment.tree_id, s->tree_id)) {
		publish_err("bpm tree merge: %s:%s holds tree %s, not %s",
			    s->endpoint, ta->reference, r->segment.tree_id,
			    s->tree_id);
		return -EINVAL;
	}
	r->head_seq = r->segment.head_seq;
	if (r->head_seq < s->seq) {
		publish_err("bpm tree merge: tree %s ends at seq %lld, before seq %lld where tree %s read it: the source was replaced",
			    s->tree_id, (long long)r->head_seq, (long long)s->seq,
			    ta->tree_id);
		return -EKEYREJECTED;
	}
	if (!r->head_seq)
		return 0;
	ret = tree_history_at(&r->segment, r->head_seq, root);
	if (ret) {
		publish_err("bpm tree merge: cannot compute the history of tree %s at seq %lld: %s",
			    s->tree_id, (long long)r->head_seq, strerror(-ret));
		return ret;
	}
	hex_encode(root, sizeof(root), r->history_root);
	return 0;
}

/*
 * The source still holds the history the tree read before: a source
 * rewritten below its cursor is another tree under the same ID.
 * r->segment is the head on entry and any segment on return.
 */
static int tree_source_same_history(const struct tree_append *ta,
				    const struct tree_merge_source *s,
				    struct tree_source *r)
{
	__u8 root[32], read_before[32];
	char digest[BPM_MAX_DIGEST];
	int ret;

	if (!s->seq || !strcmp(s->manifest_digest, r->head))
		return 0;
	ret = tree_walk_within(r->segment.base_seq, s->seq);
	while (!ret && r->segment.base_seq > s->seq)
		ret = tree_source_step_back(ta, r, digest);
	if (ret) {
		publish_err("bpm tree merge: cannot walk tree %s back to seq %lld, where tree %s read it",
			    s->tree_id, (long long)s->seq, ta->tree_id);
		return ret;
	}
	if (!tree_history_at(&r->segment, s->seq, root) &&
	    !hex_decode(s->history_root, read_before, sizeof(read_before)) &&
	    !memcmp(root, read_before, sizeof(root)))
		return 0;
	publish_err("bpm tree merge: tree %s has another history at seq %lld than the one tree %s read: the source was rewritten",
		    s->tree_id, (long long)s->seq, ta->tree_id);
	return -EKEYREJECTED;
}

/* The snapshot r->segment starts at, which is empty at seq 0. */
static int tree_source_snapshot(struct tree_source *r,
				struct tree_publication *state)
{
	struct bpm_buffer document = {};
	int ret;

	if (!r->segment.base_seq) {
		*state = (struct tree_publication){ .schema = 1 };
		bpm_copy_string(state->tree_id, sizeof(state->tree_id),
				r->segment.tree_id);
		return 0;
	}
	ret = bpm_tree_fetch_snapshot_document(&r->c, r->repository,
					       &r->segment, state, &document);
	if (ret)
		return ret;
	ret = tree_read_fixes(&document, state, r->fixes);
	bpm_buffer_free(&document);
	if (ret)
		tree_publication_free(state);
	return ret;
}

/*
 * What is in effect at the head of the source: the snapshot of the last
 * segment that names one, or the empty one of seq 0, and every segment
 * after it. A tree that names its snapshots is read from its head
 * segment alone.
 */
static int tree_source_state(const struct tree_append *ta,
			     struct tree_source *r,
			     struct tree_publication *state)
{
	char (*back)[BPM_MAX_DIGEST], digest[BPM_MAX_DIGEST];
	size_t n = 0, cap = 16;
	int ret;

	back = xcalloc(cap, sizeof(*back));
	if (!back)
		return -ENOMEM;
	ret = tree_source_read_segment(ta, r, false, r->head, back[0]);
	while (!ret && r->segment.base_seq &&
	       !r->segment.snapshot_manifest_digest[0]) {
		if (++n == cap) {
			void *more = xreallocarray(back, cap, 2 * cap,
						   sizeof(*back));

			if (!more) {
				ret = -ENOMEM;
				break;
			}
			back = more;
			cap *= 2;
		}
		ret = tree_source_step_back(ta, r, back[n]);
	}
	if (!ret)
		ret = tree_source_snapshot(r, state);
	while (!ret) {
		ret = tree_snapshot_advance(state, r->fixes, &r->segment,
					    r->segment_fixes);
		if (ret || !n)
			break;
		n--;
		ret = tree_source_read_segment(ta, r, false, back[n], digest);
	}
	xfree(back, cap * sizeof(*back));
	return ret;
}

static int tree_merge_read_source(const struct tree_append *ta,
				  const struct tree_merge_source *s,
				  struct tree_source *r,
				  struct tree_publication *state)
{
	int ret;

	r->segment_fixes = xcalloc(TREE_MAX_OPS, sizeof(*r->segment_fixes));
	r->fixes = xcalloc(TREE_MAX_LIVE_OPS, sizeof(*r->fixes));
	if (!r->segment_fixes || !r->fixes)
		return -ENOMEM;
	ret = bpm_oci_parse_tree_repo(s->endpoint, &r->c, r->repository,
				      sizeof(r->repository));
	if (!ret)
		ret = tree_source_head(ta, s, r);
	if (!ret)
		ret = tree_source_same_history(ta, s, r);
	if (ret)
		return ret;
	ret = tree_source_state(ta, r, state);
	if (ret == -E2BIG)
		publish_err("bpm tree merge: tree %s has more than %d operations in effect, past what a merge reads",
			    s->tree_id, TREE_MAX_LIVE_OPS);
	else if (ret)
		publish_err("bpm tree merge: cannot read what is in effect in tree %s at seq %lld from its snapshot and segments: %s",
			    s->tree_id, (long long)r->head_seq, strerror(-ret));
	return ret;
}

/* What is in effect in the merged tree itself, before the run appends. */
static int tree_merge_read_held(const struct tree_append *ta,
				struct tree_publication *held)
{
	int ret;

	if (!ta->have_snapshot) {
		publish_err("bpm tree merge: tree %s names no snapshot, so what it holds cannot be compared with its sources",
			    ta->pub.tree_id);
		return -EINVAL;
	}
	ret = tree_snapshot_copy(held, &ta->snapshot);
	if (!ret)
		ret = tree_snapshot_advance(held, NULL, &ta->pub, NULL);
	return ret;
}

static void tree_merge_report_clash(const struct tree_append *ta,
				    const struct tree_merge_read *rd,
				    const struct tree_union_clash *clash)
{
	const struct tree_operation *a, *b;

	a = &rd->states[clash->source_a].operations[clash->index_a];
	if (clash->source_b < 0) {
		publish_err("bpm tree merge: the union reaches its limit of %llu comparisons at %s; nothing is published",
			    TREE_UNION_MAX_WORK, a->id);
		return;
	}
	b = &rd->states[clash->source_b].operations[clash->index_b];
	publish_err("bpm tree merge: tree %s at seq %lld and tree %s at seq %lld both hold %s for a node both select, and not the same operations of it; nothing is published",
		    ta->merge->sources[clash->source_a].tree_id, (long long)a->seq,
		    ta->merge->sources[clash->source_b].tree_id, (long long)b->seq,
		    a->id);
}

/* Every source, what the tree holds, and the steps from one to the other. */
static int tree_merge_read_all(const struct tree_append *ta,
			       struct tree_merge_read *rd)
{
	struct tree_union_clash clash;
	int ret = 0;

	for (int k = 0; !ret && k < ta->merge->n_sources; k++)
		ret = tree_merge_read_source(ta, &ta->merge->sources[k],
					     &rd->sources[k], &rd->states[k]);
	if (!ret)
		ret = tree_merge_read_held(ta, &rd->held);
	if (ret)
		return ret;
	ret = tree_union_plan(ta->merge, rd->states, &rd->held, &rd->plan,
			      &clash);
	if (ret == -EEXIST || ret == -E2BIG)
		tree_merge_report_clash(ta, rd, &clash);
	if (!ret && rd->plan.limit_at)
		pr_warn("bpm tree merge: finding the parts of the union that tree %s holds in place reaches the limit of %llu comparisons at %s; every part still to compare is deleted and taken again, and its nodes unload the upatch and load the same build",
			ta->tree_id, TREE_UNION_MAX_WORK, rd->plan.limit_at->id);
	return ret;
}

/* The tree's next operation, of the kind and name of src, under its selector. */
static int tree_merge_start(struct tree_append *ta, const char *kind,
			    const struct tree_operation *src)
{
	struct tree_operation *op = ta->op;
	__s64 seq;
	int ret;

	ret = tree_append_next_seq(ta, &seq);
	if (ret)
		return ret;
	tree_selector_free(&op->selector);
	*op = (struct tree_operation){ .seq = seq };
	bpm_copy_string(op->op, sizeof(op->op), kind);
	bpm_copy_string(op->id, sizeof(op->id), src->id);
	return tree_selector_copy(&op->selector, &src->selector);
}

/* The copy of the source's operation src, as the tree's next. */
static int tree_merge_copy(struct tree_append *ta, int source,
			   const struct tree_operation *src,
			   const struct tree_fixes *fixes)
{
	const struct tree_merge_source *s = &ta->merge->sources[source];
	struct tree_merge_from *from = &ta->from[ta->pub.n_operations];
	bool add = !strcmp(src->op, "add");
	struct tree_operation *op = ta->op;
	__u32 classes = 0;
	int ret;

	ret = tree_merge_start(ta, src->op, src);
	if (!ret) {
		op->artifact = src->artifact;
		if (add)
			ret = tree_fetch_xdp_classes(&ta->c, ta->repository,
						     ta->repo_ref, op,
						     &classes);
	}
	if (!ret && add)
		ret = tree_refuse_xdp_classes(ta, classes);
	if (!ret)
		ret = tree_append_commit(ta, "the copy",
					 (struct tree_fix_ids){
					     fixes ? fixes->ids : NULL,
					     add && fixes ? fixes->n : 0,
					 }, classes);
	if (ret) {
		publish_err("bpm tree merge: cannot copy the %s of %s at seq %lld of tree %s, by the checks bpm tree append makes of an operation",
			    src->op, src->id, (long long)src->seq, s->tree_id);
		return ret;
	}
	*from = (struct tree_merge_from){ .seq = src->seq };
	bpm_copy_string(from->tree_id, sizeof(from->tree_id), s->tree_id);
	bpm_copy_string(from->operation_digest, sizeof(from->operation_digest),
			src->operation_digest);
	return 0;
}

/*
 * The directive that unloads what add loads, which bpm tree append
 * published with it under the tag tree_unload_tag() gives, as the
 * artifact of a delete.
 */
static int tree_merge_unload_artifact(struct tree_append *ta,
				      const struct tree_operation *add,
				      struct tree_artifact *out)
{
	struct bpm_oci_client elsewhere __cleanup(bpm_oci_client_clear) = {};
	char repository[BPM_MAX_ENDPOINT], url[PATH_MAX], hex[65];
	struct bpm_buffer manifest = {}, blob = {};
	struct bpm_oci_client *c = &ta->c;
	struct bpm_descriptor layers[2];
	char tag[TREE_TAG_MAX + 1];
	struct upatch u;
	int nl = 0, ret;

	bpm_copy_string(repository, sizeof(repository), ta->repository);
	ret = tree_unload_tag(add, tag);
	if (!ret && strcmp(add->artifact.repository, ta->repo_ref)) {
		ret = bpm_oci_parse_tree_repo(add->artifact.repository,
					      &elsewhere, repository,
					      sizeof(repository));
		c = &elsewhere;
	}
	if (!ret)
		ret = bpm_oci_url(c, repository, "manifests", tag, url,
				  sizeof(url));
	if (!ret)
		ret = bpm_oci_get_memory(c, url, BPM_MANIFEST_MEDIA, &manifest);
	if (!ret)
		ret = bpm_oci_parse_manifest(manifest.data, manifest.len,
					     layers, ARRAY_SIZE(layers), &nl,
					     NULL, 0);
	if (!ret && (nl != 1 || strcmp(layers[0].media, BPM_UPATCH_MEDIA)))
		ret = -EBADMSG;
	if (!ret)
		ret = bpm_oci_url(c, repository, "blobs", layers[0].digest,
				  url, sizeof(url));
	if (!ret)
		ret = bpm_oci_get_blob(c, url, BPM_UPATCH_MEDIA, &blob);
	if (!ret && (bpm_sha256_hex(blob.data, blob.len, hex, sizeof(hex)) ||
		     !bpm_digest_matches(layers[0].digest, hex)))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = tree_unload_directive_of(blob.data, blob.len, add->id,
					       add->artifact.payload_sha256);
	if (!ret)
		ret = upatch_open_memory(blob.data, blob.len, &u);
	if (!ret) {
		*out = (struct tree_artifact){};
		sha256_digest_encode(u.hdr.payload_sha256, out->payload_sha256);
		upatch_close(&u);
		bpm_copy_string(out->repository, sizeof(out->repository),
				add->artifact.repository);
		bpm_copy_string(out->layer_digest, sizeof(out->layer_digest),
				layers[0].digest);
		ret = bpm_sha256_digest(manifest.data, manifest.len,
					out->manifest_digest,
					sizeof(out->manifest_digest));
	}
	bpm_buffer_free(&manifest);
	bpm_buffer_free(&blob);
	if (ret)
		publish_err("bpm tree merge: %s:%s is not the directive that unloads %s as tree %s holds it at seq %lld; `shirudo bpm tree append` publishes it with the add",
			    add->artifact.repository, tag, add->id, ta->pub.tree_id,
			    (long long)add->seq);
	return ret;
}

/* A delete of the add the tree holds, which no source holds any more. */
static int tree_merge_delete(struct tree_append *ta,
			     const struct tree_operation *add)
{
	struct tree_merge_from *from = &ta->from[ta->pub.n_operations];
	int ret;

	ret = tree_merge_start(ta, "delete", add);
	if (!ret)
		ret = tree_merge_unload_artifact(ta, add, &ta->op->artifact);
	if (!ret)
		ret = tree_append_commit(ta, "the delete",
					 (struct tree_fix_ids){}, 0);
	if (!ret)
		*from = (struct tree_merge_from){};
	return ret;
}

static int tree_merge_step(struct tree_append *ta,
			   const struct tree_merge_read *rd,
			   const struct tree_union_step *step)
{
	int k = step->source, i = step->index;

	if (k < 0)
		return tree_merge_delete(ta, &rd->held.operations[i]);
	return tree_merge_copy(ta, k, &rd->states[k].operations[i],
			       rd->sources[k].fixes[i]);
}

/*
 * The steps of the plan the tree's segment has room for, every delete
 * the merge makes before any copy: a source may have given the XDP
 * class of a upatch it deleted to one of another name, and the copy of
 * that add is checked against what the tree still holds. *more is set
 * when steps are left: the next run plans again from what the tree then
 * holds. A run that appends nothing and sets it found the first name's
 * steps too many for the room a started segment has left.
 */
static int tree_merge_apply(struct tree_append *ta,
			    const struct tree_merge_read *rd, bool *more)
{
	size_t room = (size_t)(TREE_MAX_OPS - ta->pub.n_operations);
	const struct tree_union_plan *plan = &rd->plan;
	size_t n = tree_union_plan_fits(plan, room);
	int ret = 0;

	/* A name with more steps than a whole segment holds is parted. */
	if (!n && !ta->pub.n_operations)
		n = min(room, plan->n_steps);
	*more = n < plan->n_steps;
	for (size_t i = 0; !ret && i < n; i++) {
		if (plan->steps[i].source < 0)
			ret = tree_merge_step(ta, rd, &plan->steps[i]);
	}
	for (size_t i = 0; !ret && i < n; i++) {
		if (plan->steps[i].source >= 0)
			ret = tree_merge_step(ta, rd, &plan->steps[i]);
	}
	return ret;
}

/* Each source's cursor at the head the run read it at. */
static void tree_merge_move_cursors(struct tree_append *ta,
				    const struct tree_merge_read *rd)
{
	for (int k = 0; k < ta->merge->n_sources; k++) {
		struct tree_merge_source *s = &ta->merge->sources[k];
		const struct tree_source *r = &rd->sources[k];

		if (!r->head_seq)
			continue;
		s->seq = r->head_seq;
		bpm_copy_string(s->history_root, sizeof(s->history_root),
				r->history_root);
		bpm_copy_string(s->manifest_digest, sizeof(s->manifest_digest),
				r->head);
	}
}

/*
 * The tree at the union of its sources: everything is read and every
 * refusal of the union made before the first operation is appended.
 */
static int tree_merge_union(struct tree_append *ta, bool *more)
{
	struct tree_merge_read *rd;
	int ret;

	rd = xcalloc(1, sizeof(*rd));
	if (!rd)
		return -ENOMEM;
	ret = tree_merge_read_all(ta, rd);
	if (!ret)
		ret = tree_merge_apply(ta, rd, more);
	if (!ret)
		tree_merge_move_cursors(ta, rd);
	tree_merge_read_free(rd);
	return ret;
}

/* The merged tree at the reference, ready for its next generation. */
static int tree_merge_head(struct tree_append *ta)
{
	int ret;

	ret = tree_append_parse_repository(ta);
	if (ret)
		return ret;
	ret = tree_append_fetch_head(ta);
	if (ret < 0)
		return ret;
	if (ret) {
		publish_err("bpm tree merge: %s:%s holds no publication; `shirudo bpm tree create --merge-from` makes a merged tree",
			    ta->repo_ref, ta->reference);
		return -ENOENT;
	}
	ret = tree_append_expect_parent(ta, true);
	if (ret)
		return ret;
	ret = tree_append_own_head(ta);
	if (ret)
		return ret;
	if (!ta->merge->n_sources) {
		publish_err("bpm tree merge: %s merges no tree; `shirudo bpm tree append` extends it",
			    ta->pub.tree_id);
		return -EINVAL;
	}
	return 0;
}

/* Seal a full segment, and start the generation the copies go into. */
static int tree_merge_next_generation(struct tree_append *ta)
{
	int ret;

	ret = tree_append_seal_if_full(ta);
	if (ret)
		return ret;
	if (ta->sealed)
		memset(ta->from, 0,
		       (size_t)ta->sealed->n_operations * sizeof(*ta->from));
	ret = tree_append_next_generation(ta);
	if (ret)
		return ret;
	ta->pub.schema = 1;
	bpm_copy_string(ta->pub.parent_manifest_digest,
			sizeof(ta->pub.parent_manifest_digest), ta->parent);
	return 0;
}

/* One generation: every operation it holds is checked before it is written. */
static int tree_merge_run(struct tree_append *ta, bool *more)
{
	int ret;

	ret = tree_append_signing_keys(ta);
	if (!ret)
		ret = tree_append_trim_repository(ta);
	if (!ret)
		ret = tree_merge_head(ta);
	if (!ret)
		ret = tree_merge_next_generation(ta);
	if (!ret)
		ret = tree_append_carry_fixes(ta, TREE_MAX_OPS);
	if (!ret)
		ret = tree_append_scratch(ta);
	if (!ret)
		ret = tree_merge_union(ta, more);
	if (!ret && ta->appended)
		ret = tree_append_publish(ta);
	return ret;
}

static int cmd_bpm_tree_merge(int argc, const char **argv)
{
	struct tree_append opts = {
		.cmd = "bpm tree merge",
		.reference = "stable",
		.segment_ops = TREE_SEGMENT_OPS,
	};
	bool more = true, seal = false;
	char parent[BPM_MAX_DIGEST];
	struct tree_append *ta;
	int segment_ops, ret;

	ret = tree_merge_parse_opts(&opts, argc, argv);
	if (ret)
		return ret == OPT_DONE ? 0 : ret;
	ta = xmalloc(sizeof(*ta));
	if (!ta)
		return -ENOMEM;
	segment_ops = opts.segment_ops;
	/* A generation holds one segment: more of them take more runs. */
	while (!ret && more) {
		more = false;
		*ta = opts;
		ret = tree_merge_run(ta, &more);
		if (ta->appended) {
			bpm_copy_string(parent, sizeof(parent), ta->pushed);
			opts.parent_digest = parent;
		}
		/*
		 * Steps that did not fit beside what the segment holds get
		 * a segment of their own: the next run seals this one. A
		 * sealing run that appends nothing would do so for ever.
		 */
		more = more && (ta->appended || !seal);
		seal = more && !ta->appended;
		opts.segment_ops = seal ? 1 : segment_ops;
		tree_append_free(ta);
	}
	xfree(ta, sizeof(*ta));
	return ret;
}

int build_bpm_tree(int argc, const char **argv)
{
	bool create, merge;
	int ret;

	if (argc >= 2 && !strcmp(argv[1], "show"))
		return build_bpm_tree_show(argc - 1, argv + 1);
	create = argc >= 2 && !strcmp(argv[1], "create");
	merge = argc >= 2 && !strcmp(argv[1], "merge");
	if (argc < 2 || (!create && !merge && strcmp(argv[1], "append"))) {
		print_help(&tree_append_help);
		return argc >= 2 && is_help(argv[1]) ? 0 : EXIT_USAGE;
	}
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return publish_fail("initialize curl", -EIO);
	if (create)
		ret = cmd_bpm_tree_create(argc, argv);
	else if (merge)
		ret = cmd_bpm_tree_merge(argc, argv);
	else
		ret = cmd_bpm_tree_append(argc, argv);
	curl_global_cleanup();
	if (ret == EXIT_USAGE)
		return EXIT_USAGE;
	if (ret)
		return publish_fail(create ? "tree create" :
				    merge ? "tree merge" : "tree append", ret);
	return 0;
}
