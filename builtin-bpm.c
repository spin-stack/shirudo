// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The target's package manager; build, push and tree append are the
 * operator's and are dispatched to shirudo-build.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <zlib.h>

#include <curl/curl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/bpm_cleanup.h"
#include "util/bpm_install.h"
#include "util/bpm_oci.h"
#include "util/bpm_package.h"
#include "util/bpm_state.h"
#include "util/bpm_tree.h"
#include "util/bpm_source_config.h"
#include "util/chain.h"
#include "util/config.h"
#include "util/crypto.h"
#include "util/eventlog.h"
#include "util/format.h"
#include "util/help.h"
#include "util/hex.h"
#include "util/http.h"
#include "util/io.h"
#include "util/identity.h"
#include "util/initrd.h"
#include "util/java_agent.h"
#include "util/image_config.h"
#include "util/image_keys.h"
#include "util/keys.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"
#include "util/malloc.h"
#include "util/measured.h"
#include "util/paths.h"
#include "util/seal.h"
#include "util/tenant.h"
#include "util/tpm.h"
#include "util/tree_service.h"
#include "util/upatch.h"
#include "util/upatch_pins.h"
#include "util/upatch_rodata.h"
#include "util/upatch_verify.h"

struct bpm_source {
	char name[BPM_MAX_NAME];
	char endpoint[BPM_MAX_ENDPOINT];
	char index_repository[BPM_MAX_ENDPOINT];
	char key_file[BPM_MAX_KEY];
};

static int sha256_fd_hex(int fd, char *hex, size_t hex_sz);
/*
 * -ENODEV, not -ENOENT, without the identity init pins: callers take
 * -ENOENT for a package or a version that is not there.
 */
static int package_store_open(void)
{
	int state, bpm, packages;

	state = state_root_open();
	if (state < 0)
		return state == -ENOENT ? -ENODEV : state;
	bpm = seal_open_child(state, "bpm", O_RDONLY | O_DIRECTORY);
	close(state);
	if (bpm < 0)
		return bpm;
	packages = seal_open_child(bpm, "packages", O_RDONLY | O_DIRECTORY);
	close(bpm);
	return packages;
}

static int prepare_direct_install(const char *raw, struct bpm_source *source,
				  struct bpm_index_entry *entry)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct bpm_descriptor layers[8];
	struct bpm_buffer manifest = {};
	char repository[BPM_MAX_ENDPOINT], tag[BPM_MAX_NAME];
	char package_name[BPM_MAX_NAME] = {};
	char endpoint[BPM_MAX_ENDPOINT];
	char url[PATH_MAX];
	int n_layers, ret;

	ret = bpm_oci_parse_pull_ref(raw, &c, repository, sizeof(repository), tag,
				     sizeof(tag));
	if (ret)
		return ret;
	ret = bpm_oci_url(&c, repository, "manifests", tag, url, sizeof(url));
	if (ret)
		return ret;
	ret = bpm_oci_get_memory(&c, url,
				 "application/vnd.oci.image.manifest.v1+json",
				 &manifest);
	if (ret)
		goto out;
	ret = bpm_oci_parse_manifest(manifest.data, manifest.len, layers,
				     ARRAY_SIZE(layers), &n_layers, package_name,
				     sizeof(package_name));
	if (ret)
		goto out;
	if (!package_name[0]) {
		const char *base = strrchr(repository, '/');

		bpm_copy_string(package_name, sizeof(package_name),
				base ? base + 1 : repository);
	}
	if (!bpm_package_name_ok(package_name)) {
		ret = -EINVAL;
		goto out;
	}
	if (strsprintf(endpoint, sizeof(endpoint), "oci://%s", c.registry) < 0) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	memset(source, 0, sizeof(*source));
	bpm_copy_string(source->name, sizeof(source->name), "direct");
	bpm_copy_string(source->endpoint, sizeof(source->endpoint), endpoint);
	memset(entry, 0, sizeof(*entry));
	bpm_copy_string(entry->name, sizeof(entry->name), package_name);
	bpm_copy_string(entry->version, sizeof(entry->version), tag);
	bpm_copy_string(entry->repository, sizeof(entry->repository), repository);
	/* package_install treats a non-digest reference as a tag. */
	bpm_copy_string(entry->manifest_digest, sizeof(entry->manifest_digest), tag);
	entry->package_size = -1;
	ret = 0;
out:
	bpm_buffer_free(&manifest);
	return ret;
}

/*
 * The registry names the layer without a signature, so its title names
 * the file only when it is a package name ending in .bee: never a path,
 * a hidden file, an option or a terminal control sequence.
 */
static bool bee_title_ok(const char *title)
{
	size_t n = strlen(title);

	return bpm_package_name_ok(title) && name_has_suffix(title, n, ".bee");
}

/*
 * Into the file open on fd at destination, or, without one, a new file
 * in the working directory named after the package. The registry picks
 * that name, so it is created, never an existing file replaced, and
 * opened as output root may ask for: never a sealed file nor one
 * reached through a link.
 */
/* The layer's title, else <package>-<tag>.bee. */
static int pull_filename(const char *repository, const char *tag,
			 const char *package_name, const char *title,
			 char *filename, size_t cap)
{
	const char *base = strrchr(repository, '/');

	if (bee_title_ok(title)) {
		bpm_copy_string(filename, cap, title);
		return 0;
	}
	base = base ? base + 1 : repository;
	if (package_name[0])
		base = package_name;
	if (!bpm_package_name_ok(base))
		return -EINVAL;
	if (strsprintf(filename, cap, "%s-%s.bee", base, tag) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/* Set once a command has said why it fails; bpm_fail() then adds nothing. */
static bool bpm_said;

/*
 * An expression, not a do-while block: CBMC takes each such block for a
 * loop, and those on the tree sync path put its proofs past their object
 * limit.
 */
#define bpm_err(...)	(pr_err(__VA_ARGS__), bpm_said = true)

/*
 * Download the package raw names into fd, or with fd -1 into a file of
 * the working directory, and check what was written there, read back
 * from the descriptor that wrote it.
 */
static int download_package(const char *cmd, const char *raw, int fd)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct seal_output staged;
	struct bpm_descriptor layers[8];
	struct bpm_buffer manifest = {};
	char repository[BPM_MAX_ENDPOINT], tag[BPM_MAX_NAME];
	char url[PATH_MAX], filename[PATH_MAX], title[PATH_MAX];
	char digest[65], package_name[BPM_MAX_NAME] = {};
	int n_layers = 0, out = fd, ret;

	ret = bpm_oci_parse_pull_ref(raw, &c, repository, sizeof(repository),
				     tag, sizeof(tag));
	if (ret) {
		bpm_err("%s: %s is not a package reference such as oci://quay.io/namespace/package:tag",
			cmd, raw);
		return ret;
	}
	ret = bpm_oci_url(&c, repository, "manifests", tag, url, sizeof(url));
	if (ret)
		return ret;
	ret = bpm_oci_get_memory(&c, url,
				 "application/vnd.oci.image.manifest.v1+json",
				 &manifest);
	if (ret)
		goto out;
	ret = bpm_oci_parse_manifest(manifest.data, manifest.len, layers,
				     ARRAY_SIZE(layers), &n_layers, package_name,
				     sizeof(package_name));
	if (ret)
		goto out;
	bpm_trim(package_name, package_name, sizeof(package_name));
	for (int i = 0; i < n_layers; i++) {
		if (strcmp(layers[i].media, BPM_PACKAGE_MEDIA))
			continue;
		ret = bpm_oci_url(&c, repository, "blobs", layers[i].digest,
				  url, sizeof(url));
		if (ret)
			goto out;
		/* A cut title would name another file; fall back to the package name. */
		if (bpm_trim(layers[i].title, title, sizeof(title)))
			title[0] = '\0';
		if (fd < 0) {
			ret = pull_filename(repository, tag, package_name, title,
					    filename, sizeof(filename));
			if (ret)
				goto out;
			ret = seal_output_stage(&staged, filename, 0644);
			if (ret)
				goto out;
			out = staged.fd;
		}
		ret = bpm_oci_get_file(&c, url, BPM_PACKAGE_MEDIA, out,
				       layers[i].size);
		if (!ret && (sha256_fd_hex(out, digest, sizeof(digest)) ||
			     !bpm_digest_matches(layers[i].digest, digest)))
			ret = -EKEYREJECTED;
		if (!ret && layers[i].size >= 0) {
			struct stat st;

			if (fstat(out, &st) || st.st_size != layers[i].size)
				ret = -EKEYREJECTED;
		}
		if (ret == -EKEYREJECTED)
			bpm_err("%s: the package %s does not match the digest or size its manifest gives",
				cmd, raw);
		if (fd < 0) {
			if (!ret) {
				int active = enforcement_active();

				ret = active < 0 ? active :
				      seal_output_publish(&staged, !active);
			}
			seal_output_close(&staged);
			if (!ret)
				puts(filename);
		}
		goto out;
	}
	bpm_err("%s: the manifest of %s has no package layer", cmd, raw);
	ret = -EINVAL;
out:
	bpm_buffer_free(&manifest);
	return ret;
}

static int pull_package(const char *raw)
{
	return download_package("bpm pull", raw, -1);
}

static int source_path(const char *name, char *out, size_t out_sz)
{
	if (!bpm_name_ok(name))
		return -EINVAL;
	if (strsprintf(out, out_sz, "%s/%s.conf", BPM_REGISTRIES_DIR, name) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/*
 * A stream on fd, or NULL with errno set. What comes from the config
 * image is authenticated content, and the host path it is named by in
 * messages is not where it was read from; only a host file has an owner
 * and mode to check, which open_trusted() does.
 */
static FILE *source_stream(int fd)
{
	if (fd < 0) {
		errno = -fd;
		return NULL;
	}
	return fdopen(fd, "r");
}

/* A source's file, from the config image's root when one is active. */
static FILE *source_open(const char *path)
{
	return source_stream(image_config_active() ?
			     image_open_relative(path + 1, O_RDONLY) :
			     open_trusted(path, O_RDONLY));
}

static DIR *registries_opendir(void)
{
	int fd;

	if (!image_config_active())
		return opendir(BPM_REGISTRIES_DIR);
	fd = image_open(IMAGE_REGISTRIES,
			O_RDONLY | O_DIRECTORY);
	if (fd < 0) {
		errno = -fd;
		return NULL;
	}
	return fdopendir(fd);
}

static int source_index_repository_valid(const char *endpoint,
					 const char *repository)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	char raw[PATH_MAX], parsed[BPM_MAX_ENDPOINT];
	const char *name = strrchr(repository, '/');
	int rc;

	if (!name || name == repository ||
	    strcmp(name + 1, BPM_INDEX_REPOSITORY_NAME))
		return -EINVAL;
	if (strsprintf(raw, sizeof(raw), "%s/%s", endpoint, repository) < 0)
		return -ENAMETOOLONG;
	rc = bpm_oci_parse_push_repo(raw, &c, parsed, sizeof(parsed));
	if (rc)
		return rc;
	return strcmp(parsed, repository) ? -EINVAL : 0;
}

static FILE *tree_conf_open(void)
{
	return source_stream(image_config_active() ?
			     image_open(IMAGE_TREE_CONF, O_RDONLY) :
			     open_trusted(BPM_TREE_ETC_PATH, O_RDONLY));
}

static int load_source(const char *name, struct bpm_source *s)
{
	char path[PATH_MAX], *line = NULL;
	size_t capacity = 0;
	int got, ret = 0;
	FILE *fp;

	memset(s, 0, sizeof(*s));
	ret = source_path(name, path, sizeof(path));
	if (ret)
		return ret;
	fp = source_open(path);
	if (!fp)
		return -errno;
	if (strscpy(s->name, name, sizeof(s->name)) < 0)
		ret = -ENAMETOOLONG;
	while (!ret && (got = read_text_line(fp, &line, &capacity,
					     PATH_MAX - 1)) != 0) {
		ret = got < 0 ? got :
		     bpm_parse_source_line(line,
					   s->endpoint, sizeof(s->endpoint),
					   s->index_repository,
					   sizeof(s->index_repository),
					   s->key_file, sizeof(s->key_file));
	}
	libc_free(line);
	fclose(fp);
	if (ret)
		return ret;
	if (!s->endpoint[0] || !s->key_file[0])
		return -EINVAL;
	if (!s->index_repository[0] &&
	    strsprintf(s->index_repository, sizeof(s->index_repository),
		       "%s/%s", s->name, BPM_INDEX_REPOSITORY_NAME) < 0)
		return -E2BIG;
	ret = source_index_repository_valid(s->endpoint,
					    s->index_repository);
	if (ret)
		return ret;
	/* With a config image the key file is the image's, named from its root. */
	if (image_config_active()) {
		if (str_has_prefix(s->key_file, "/etc/shirudo/bpm/keys/"))
			memmove(s->key_file, s->key_file + 1,
				strlen(s->key_file));
		if (s->key_file[0] == '/' || str_contains(s->key_file, ".."))
			return -EINVAL;
	}
	return 0;
}

static int verify_with_source_key(const struct bpm_source *s,
				  const __u8 *data, size_t len,
				  const __u8 *sig, size_t sig_len)
{
	int fd, ret;

	if (!image_config_active())
		return bpm_verify_cms(data, len, sig, sig_len, s->key_file);
	fd = image_open_relative(s->key_file, O_RDONLY);
	if (fd < 0)
		return fd;
	ret = bpm_verify_cms_fd(data, len, sig, sig_len, fd);
	close(fd);
	return ret;
}

static int save_source(const struct bpm_source *s)
{
	char path[PATH_MAX], data[PATH_MAX * 2];
	int ret = source_path(s->name, path, sizeof(path));

	if (ret)
		return ret;
	if (strsprintf(data, sizeof(data),
		       "endpoint = %s\nindex_repository = %s\nkey_file = %s\n",
		       s->endpoint, s->index_repository, s->key_file) < 0)
		return -E2BIG;
	return seal_write_file(path, data, strlen(data), 0644);
}

static int with_bpm_lock(void)
{
	int fd, ret;

	ret = enforcement_active();
	if (ret < 0)
		return ret;
	if (!ret) {
		ret = seal_mkdir_p(LOCKS_DIR, 0700);
		return ret ? ret : seal_lock(BPM_LOCK_PATH);
	}
	fd = state_root_open();
	if (fd < 0)
		return fd;
	ret = lock_exclusive(fd);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

/*
 * The exit status 1 of a failed command, with the error as its message
 * where the command has not said why it failed.
 */
static int bpm_fail(const char *action, int ret)
{
	if (bpm_said)
		return 1;
	if (ret < 0)
		pr_err("bpm %s: %s", action, strerror(-ret));
	else
		pr_err("bpm %s failed", action);
	return 1;
}

static int cache_path(const char *source, char *out, size_t sz)
{
	if (!bpm_name_ok(source))
		return -EINVAL;
	if (strsprintf(out, sz, "%s/%s/index.json", BPM_REPOS_DIR, source) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/* The digest of fd's bytes from its start, whatever its offset. */
static int sha256_fd_hex(int fd, char *hex, size_t hex_sz)
{
	__u8 digest[CRYPTO_SHA256_LEN];
	struct sha256_ctx ctx;
	__u8 buf[65536];
	off_t at = 0;
	ssize_t nr;
	int ret = -EIO;

	if (hex_sz < 65 || sha256_init(&ctx) != 0)
		return -EINVAL;
	while ((nr = pread(fd, buf, sizeof(buf), at)) > 0) {
		if (sha256_update(&ctx, buf, (size_t)nr) != 0)
			goto done;
		at += nr;
	}
	if (nr < 0 || sha256_final(&ctx, digest) != 0)
		goto done;
	hex_encode(digest, sizeof(digest), hex);
	ret = 0;
done:
	sha256_free(&ctx);
	return ret;
}

/*
 * A package the operator names, open for reading: the local file, or
 * the download in memory. Never a file of /tmp, which root can bind to a
 * sealed directory for shirudo to create a labeled file in.
 */
static int package_source_open(const char *cmd, const char *source)
{
	int fd, ret;

	if (!str_has_prefix(source, "oci://")) {
		fd = open(source, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			ret = -errno;
			bpm_err("%s: %s: %s", cmd, source, strerror(-ret));
			return ret;
		}
		return fd;
	}
	fd = memfd_create("shirudo-bpm-package", MFD_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = download_package(cmd, source, fd);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static int print_package_readme(const char *source)
{
	size_t beefile_len = 0, readme_len = 0;
	__u8 *beefile = NULL, *readme = NULL;
	char package_dir[101];
	int fd, ret;

	fd = package_source_open("bpm info", source);
	if (fd < 0)
		return fd;
	ret = bpm_pkg_read_member_fd(fd, "Beefile", NULL, package_dir,
				     sizeof(package_dir), &beefile, &beefile_len,
				     4u * 1024u * 1024u);
	if (ret) {
		if (ret == -ENOENT)
			bpm_err("bpm info: package %s does not include Beefile", source);
		goto out;
	}
	ret = bpm_pkg_read_member_fd(fd, "README.md", package_dir, NULL, 0,
				     &readme, &readme_len, 4u * 1024u * 1024u);
	if (ret) {
		if (ret == -ENOENT)
			bpm_err("bpm info: package %s does not include README.md", source);
		goto out;
	}
	text_sanitize((char *)readme, readme_len, true);
	ret = write_complete(STDOUT_FILENO, readme, readme_len);
out:
	xfree(beefile, beefile_len + 1);
	xfree(readme, readme_len + 1);
	close(fd);
	return ret;
}

struct bpm_upatches_ctx {
	bool all;
	char *list;
	size_t len;
	size_t cap;
};

static int print_upatch_member(void *ctx, const char *member, char type)
{
	struct bpm_upatches_ctx *opts = ctx;
	size_t len = strlen(member), need, cap;
	enum bpm_upatch_member kind;
	const char *base = member;
	char *next;

	if (type != '0' || !str_skip_prefix(&base, "upatches/"))
		return 0;
	if (strchr(base, '/'))
		return 0;
	kind = bpm_upatch_member(base, strlen(base));
	if (kind == BPM_UPATCH_OTHER ||
	    (!opts->all && kind == BPM_UPATCH_UNLOAD))
		return 0;
	if (check_add_overflow(opts->len, len, &need) ||
	    check_add_overflow(need, 1, &need))
		return -EOVERFLOW;
	if (need > opts->cap) {
		cap = opts->cap ? opts->cap : 4096;
		while (cap < need) {
			if (cap > JSON_MAX_BYTES / 2) {
				cap = JSON_MAX_BYTES;
				break;
			}
			cap *= 2;
		}
		if (cap < need)
			return -E2BIG;
		next = xreallocarray(opts->list, opts->cap, cap, 1);
		if (!next)
			return -ENOMEM;
		opts->list = next;
		opts->cap = cap;
	}
	memcpy(opts->list + opts->len, member, len);
	text_sanitize(opts->list + opts->len, len, false);
	opts->list[opts->len + len] = '\n';
	opts->len = need;
	return 0;
}

static int print_package_upatches(const char *source, bool all)
{
	struct bpm_upatches_ctx ctx = { .all = all };
	size_t beefile_len = 0;
	__u8 *beefile = NULL;
	char package_dir[101];
	int fd, ret;

	fd = package_source_open("bpm info upatches", source);
	if (fd < 0)
		return fd;
	ret = bpm_pkg_read_member_fd(fd, "Beefile", NULL, package_dir,
				     sizeof(package_dir), &beefile, &beefile_len,
				     4u * 1024u * 1024u);
	if (!ret)
		ret = bpm_pkg_visit_members_fd(fd, package_dir,
					       print_upatch_member, &ctx);
	if (!ret && ctx.len)
		ret = write_complete(STDOUT_FILENO, ctx.list, ctx.len);
	if (ret == -ENOENT)
		bpm_err("bpm info upatches: package %s does not include Beefile",
			source);
	xfree(beefile, beefile_len + 1);
	xfree(ctx.list, ctx.cap);
	close(fd);
	return ret;
}

static int print_package_upatch_data(const char *source, const char *member,
				     bool json)
{
	size_t beefile_len = 0, upatch_len = 0;
	__u8 *beefile = NULL, *bytes = NULL;
	const char *base = member;
	char package_dir[101];
	struct upatch u = {};
	int fd, ret;

	if (!bpm_archive_rel_ok(member) ||
	    !str_skip_prefix(&base, "upatches/") || strchr(base, '/') ||
	    bpm_upatch_member(base, strlen(base)) == BPM_UPATCH_OTHER) {
		bpm_err("bpm info data: %s is not a member upatches/<name>.upatch",
			member);
		return -EINVAL;
	}
	fd = package_source_open("bpm info data", source);
	if (fd < 0)
		return fd;
	ret = bpm_pkg_read_member_fd(fd, "Beefile", NULL, package_dir,
				     sizeof(package_dir), &beefile, &beefile_len,
				     4u * 1024u * 1024u);
	if (ret) {
		if (ret == -ENOENT)
			bpm_err("bpm info data: package %s does not include Beefile",
				source);
		goto out;
	}
	ret = bpm_pkg_read_member_fd(fd, member, package_dir, NULL, 0,
				     &bytes, &upatch_len,
				     UPATCH_FILE_MAX);
	if (ret) {
		if (ret == -ENOENT)
			bpm_err("bpm info data: package %s has no member %s",
				source, member);
		goto out;
	}
	ret = upatch_open_memory(bytes, upatch_len, &u);
	if (ret) {
		bpm_err("bpm info data: %s is not a valid upatch", member);
		goto out;
	}
	if (upatch_is_unload(&u)) {
		bpm_err("bpm info data: %s is an unload directive", member);
		ret = -EINVAL;
		goto out;
	}
	ret = upatch_rodata_print(&u, member, json);
	if (ret == -ENODATA)
		bpm_err("bpm info data: %s has no loader .rodata map data", member);
	else if (ret == -ENOENT || ret == -EOPNOTSUPP)
		bpm_err("bpm info data: %s has no supported BTF .rodata data", member);
	else if (ret == -EINVAL)
		bpm_err("bpm info data: cannot decode .rodata in %s", member);
out:
	upatch_close(&u);
	xfree(beefile, beefile_len + 1);
	xfree(bytes, upatch_len + 1);
	close(fd);
	return ret;
}

/* 0 when the certificate has the public key of the active cert.der. */
static int cert_matches_active(const __u8 *der, size_t len)
{
	struct cert a = {}, b = {};
	__u8 da[CRYPTO_SHA256_LEN], db[CRYPTO_SHA256_LEN];
	int ret = -EINVAL;

	if (!cert_read_memory(der, len, &a) &&
	    !cert_read_file(CERT_PATH, &b) &&
	    !cert_pubkey_digest(&a, da) &&
	    !cert_pubkey_digest(&b, db) &&
	    !memcmp(da, db, sizeof(da)))
		ret = 0;
	cert_free(&a);
	cert_free(&b);
	return ret;
}

static int key_fingerprint(const __u8 *der, size_t len, char hex[65])
{
	__u8 digest[CRYPTO_SHA256_LEN];
	struct cert cert = {};
	int ret;

	ret = cert_read_memory(der, len, &cert);
	if (!ret)
		ret = cert_pubkey_digest(&cert, digest);
	cert_free(&cert);
	if (ret)
		return ret;
	hex_encode(digest, sizeof(digest), hex);
	return 0;
}

static int key_file_fingerprint(const char *path, char hex[65])
{
	size_t len = 0;
	__u8 *der;
	int ret;

	ret = keys_read_der(path, &der, &len);
	if (ret)
		return ret;
	ret = key_fingerprint(der, len, hex);
	xfree(der, len);
	return ret;
}

static int write_key(const char *dst, const __u8 *der, size_t len)
{
	int fd, ret;

	fd = seal_open(dst, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0)
		return fd;
	ret = write_complete(fd, der, len);
	if (!ret && fsync(fd))
		ret = -errno;
	if (close(fd) && !ret)
		ret = -errno;
	if (ret)
		unlink(dst);
	return ret;
}

static int install_key(const __u8 *der, size_t len)
{
	char hex[65], dst[PATH_MAX];
	bool active, made = false;
	struct stat st;
	int ret;

	ret = key_fingerprint(der, len, hex);
	if (ret)
		return ret;
	ret = seal_mkdir_p(KEYS_DIR, 0700);
	if (ret)
		return ret;
	active = lstat(CERT_PATH, &st) == 0;
	if (!active && errno != ENOENT)
		return -errno;
	if (active && cert_matches_active(der, len))
		return -EPERM;
	if (strsprintf(dst, sizeof(dst), "%s/%s.der", KEYS_DIR,
		       hex) < 0)
		return -ENAMETOOLONG;
	if (lstat(dst, &st) == 0) {
		char existing[65];

		if (!S_ISREG(st.st_mode) || key_file_fingerprint(dst, existing) ||
		    strcmp(existing, hex))
			return -EKEYREJECTED;
	} else {
		if (errno != ENOENT)
			return -errno;
		ret = write_key(dst, der, len);
		if (ret)
			return ret;
		made = true;
	}
	if (active)
		return 0;
	if (symlink(dst, CERT_PATH)) {
		if (errno != EEXIST) {
			ret = -errno;
			goto undo;
		}
		ret = cert_matches_active(der, len) ? -EPERM : 0;
		goto undo;
	}
	ret = seal_inherit_path(CERT_PATH);
undo:
	if (ret && made)
		unlink(dst);
	return ret;
}

/*
 * The DER certificate a key command takes, read once so that the key
 * installed is the one fingerprinted: the file named, or the cert.der of
 * a package, a download read in memory. *cap is what xfree() takes.
 */
static int key_source_read(const char *cmd, const char *source, __u8 **der,
			   size_t *len, size_t *cap)
{
	size_t n = strlen(source);
	int fd, ret;

	if (!str_has_prefix(source, "oci://") &&
	    !name_has_suffix(source, n, ".bee")) {
		ret = keys_read_der(source, der, len);
		*cap = *len;
		return ret;
	}
	fd = package_source_open(cmd, source);
	if (fd < 0)
		return fd;
	ret = bpm_pkg_read_member_fd(fd, "cert.der", NULL, NULL, 0, der, len,
				     KEYS_DER_MAX);
	close(fd);
	*cap = *len + 1;
	return ret;
}

static int string_compare(const void *a, const void *b)
{
	return strcmp(*(char * const *)a, *(char * const *)b);
}

static void strings_free(char **strings, size_t count, size_t cap)
{
	for (size_t i = 0; i < count; i++)
		xstrfree(strings[i]);
	xfree(strings, cap * sizeof(*strings));
}

/* Appends a copy of s to *strings, which holds *count of *cap. */
static int strings_add(char ***strings, size_t *count, size_t *cap,
		       const char *s)
{
	char **next;

	if (*count == *cap) {
		next = xreallocarray(*strings, *cap, *cap * 2 + 8,
				     sizeof(*next));
		if (!next)
			return -ENOMEM;
		*strings = next;
		*cap = *cap * 2 + 8;
	}
	(*strings)[*count] = xstrdup(s);
	if (!(*strings)[*count])
		return -ENOMEM;
	(*count)++;
	return 0;
}

static int list_keys(bool json)
{
	char **fingerprints = NULL;
	size_t count = 0, cap = 0;
	struct dirent *entry;
	DIR *dir;
	int ret = 0;

	dir = opendir(KEYS_DIR);
	if (!dir && errno != ENOENT)
		return -errno;
	while (dir) {
		char path[PATH_MAX], hex[65];
		struct stat st;
		bool valid = true;

		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			ret = -errno;
			break;
		}
		if (strlen(entry->d_name) != 68 ||
		    !str_equals_nocase(entry->d_name + 64, ".der"))
			continue;
		for (size_t i = 0; i < 64; i++) {
			if (!isxdigit((__u8)entry->d_name[i]))
				valid = false;
		}
		if (!valid || strsprintf(path, sizeof(path), "%s/%s",
					 KEYS_DIR, entry->d_name) < 0)
			continue;
		if (lstat(path, &st) || !S_ISREG(st.st_mode) ||
		    key_file_fingerprint(path, hex) ||
		    !str_after_prefix_nocase(entry->d_name, hex))
			continue;
		ret = strings_add(&fingerprints, &count, &cap, hex);
		if (ret)
			break;
	}
	if (dir)
		closedir(dir);
	if (!ret && count)
		qsort(fingerprints, count, sizeof(*fingerprints),
		      string_compare);
	if (!ret && json) {
		struct json_emit e = { .max = JSON_MAX_BYTES };

		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_arr_open(&e, "certificates");
		for (size_t i = 0; i < count; i++) {
			json_obj_open(&e);
			json_kv_string(&e, "fingerprint", fingerprints[i]);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		json_obj_close(&e);
		if (e.err)
			ret = e.err;
		else
			puts(e.buf);
		xfree(e.buf, e.cap);
	} else if (!ret) {
		printf("Package certificates (%zu):\n", count);
		if (!count)
			printf("  none\n");
		for (size_t i = 0; i < count; i++)
			printf("  %s\n", fingerprints[i]);
	}
	strings_free(fingerprints, count, cap);
	return ret;
}

static int load_cached_index(const char *source, struct bpm_index_entry *entries, int *n)
{
	char path[PATH_MAX];
	__u8 *body;
	size_t len;
	int ret;

	ret = cache_path(source, path, sizeof(path));
	if (ret)
		return ret;
	ret = read_file(path, 64u * 1024u * 1024u, &body, &len);
	if (ret)
		return ret;
	ret = bpm_index_parse(body, len, entries, n);
	xfree(body, len + 1);
	return ret;
}

static int repo_update_one(const char *name)
{
	struct bpm_source s;
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct bpm_descriptor layers[8];
	int nl = 0;
	struct bpm_buffer manifest = {}, index = {}, sig = {};
	char url[PATH_MAX], cache[PATH_MAX], dir[PATH_MAX];
	int ret = 0;

	ret = load_source(name, &s);
	if (ret == -ENOENT || ret == -EINVAL)
		bpm_err("bpm repo update: %s is not a registered source", name);
	if (ret)
		return ret;
	ret = bpm_oci_parse_endpoint(s.endpoint, &c);
	if (ret)
		return ret;
	ret = bpm_oci_url(&c, s.index_repository, "manifests", BPM_INDEX_TAG,
			  url, sizeof(url));
	if (ret)
		return ret;
	ret = bpm_oci_get_memory(&c, url, "application/vnd.oci.image.manifest.v1+json", &manifest);
	if (ret)
		goto out;
	ret = bpm_oci_parse_manifest(manifest.data, manifest.len, layers,
				     ARRAY_SIZE(layers), &nl, NULL, 0);
	if (ret)
		goto out;
	if (nl < 2) {
		ret = -EINVAL;
		goto out;
	}
	for (int i = 0; i < nl; i++) {
		if (!strcmp(layers[i].media, BPM_INDEX_MEDIA)) {
			char layer_hex[65];

			ret = bpm_oci_url(&c, s.index_repository, "blobs",
					  layers[i].digest, url, sizeof(url));
			if (ret)
				goto out;
			ret = bpm_oci_get_blob(&c, url, BPM_INDEX_MEDIA, &index);
			if (!ret)
				ret = bpm_sha256_hex(index.data, index.len, layer_hex,
						     sizeof(layer_hex));
			if (!ret && !bpm_digest_matches(layers[i].digest, layer_hex))
				ret = -EKEYREJECTED;
			break;
		}
	}
	if (ret)
		goto out;
	for (int i = 0; i < nl; i++) {
		if (!strcmp(layers[i].media, BPM_INDEX_SIG_MEDIA)) {
			char sig_hex[65];

			ret = bpm_oci_url(&c, s.index_repository, "blobs",
					  layers[i].digest, url, sizeof(url));
			if (ret)
				goto out;
			ret = bpm_oci_get_blob(&c, url, BPM_INDEX_SIG_MEDIA, &sig);
			if (!ret)
				ret = bpm_sha256_hex(sig.data, sig.len, sig_hex,
						     sizeof(sig_hex));
			if (!ret && !bpm_digest_matches(layers[i].digest, sig_hex))
				ret = -EKEYREJECTED;
			break;
		}
	}
	if (!ret && !sig.data)
		ret = -EINVAL;
	if (ret)
		goto out;
	if (verify_with_source_key(&s, index.data, index.len, sig.data,
				   sig.len)) {
		ret = -EKEYREJECTED;
		goto out;
	}
	{
		struct bpm_index_entry *checked;
		int checked_n = 0;

		checked = xcalloc(BPM_MAX_ENTRIES, sizeof(*checked));
		if (!checked) {
			ret = -ENOMEM;
			goto out;
		}
		ret = bpm_index_parse(index.data, index.len, checked,
				      &checked_n) ? -EINVAL : 0;
		xfree(checked, BPM_MAX_ENTRIES * sizeof(*checked));
		if (ret)
			goto out;
	}
	if (strsprintf(dir, sizeof(dir), "%s/%s", BPM_REPOS_DIR, name) < 0) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	ret = seal_mkdir_p(dir, 0700);
	if (ret)
		goto out;
	ret = cache_path(name, cache, sizeof(cache));
	if (ret)
		goto out;
	ret = seal_write_file(cache, index.data, index.len, 0600);
out:
	bpm_buffer_free(&manifest);
	bpm_buffer_free(&index);
	bpm_buffer_free(&sig);
	return ret;
}

static int find_entry(const struct bpm_index_entry *e, int n, const char *name,
		      const char *version, struct bpm_index_entry *out)
{
	int found = -1;

	for (int i = 0; i < n; i++) {
		if (strcmp(e[i].name, name))
			continue;
		if (version && strcmp(e[i].version, version))
			continue;
		if (found < 0 ||
		    (!version && bpm_semver_compare(e[found].version,
						    e[i].version) < 0))
			found = i;
	}
	if (found < 0)
		return -ENOENT;
	*out = e[found];
	return 0;
}

/* 0 when the certificate the extracted version ships is the active one. */
static int install_cert_matches_active(const struct bpm_install *in)
{
	size_t len = 0;
	__u8 *der;
	int fd, ret;

	fd = bpm_install_member(in, "cert.der");
	if (fd < 0)
		return fd;
	ret = keys_read_der_fd(fd, &der, &len);
	close(fd);
	if (ret)
		return ret;
	ret = cert_matches_active(der, len);
	xfree(der, len + 1);
	return ret;
}

/*
 * One package layer: staged, checked against its digest, extracted,
 * loaded and kept, through directories opened once below the state root
 * init recorded. The digest is of the bytes the extraction then reads,
 * taken from the descriptor that wrote them.
 */
static int install_layer(struct bpm_oci_client *c, const char *url,
			 const struct bpm_descriptor *layer,
			 const struct bpm_state_entry *entry)
{
	struct bpm_install in;
	char digest[65];
	int root, ret;

	root = state_root_open();
	if (root < 0)
		return root == -ENOENT ? -ENODEV : root;
	ret = bpm_install_open(&in, root, entry->name, entry->version);
	close(root);
	if (!ret)
		ret = bpm_install_version_absent(&in);
	if (!ret)
		ret = bpm_pending_write(entry, BPM_PENDING_PREPARE);
	if (!ret)
		ret = bpm_oci_get_file(c, url, BPM_PACKAGE_MEDIA, in.archive,
				       layer->size);
	if (!ret && (sha256_fd_hex(in.archive, digest, sizeof(digest)) ||
		     !bpm_digest_matches(layer->digest, digest)))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = bpm_install_extract(&in);
	if (!ret && install_cert_matches_active(&in))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = bpm_install_publish(&in);
	if (!ret)
		ret = bpm_pending_advance(BPM_PENDING_PREPARE, BPM_PENDING_UNLOAD);
	/* The pending record keeps the files if the phase change was ambiguous. */
	in.extracted = false;
	return bpm_install_close(&in, ret);
}

static int package_install(const struct bpm_source *s, const struct bpm_index_entry *entry,
			   const struct bpm_state_entry *next)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	struct bpm_descriptor layers[8];
	struct bpm_buffer manifest = {};
	char url[PATH_MAX];
	int nl = 0, ret;

	ret = bpm_oci_parse_endpoint(s->endpoint, &c);
	if (ret)
		goto out;
	ret = bpm_oci_url(&c, entry->repository[0] ? entry->repository : entry->name,
			  "manifests", entry->manifest_digest, url, sizeof(url));
	if (ret)
		goto out;
	ret = bpm_oci_get_memory(&c, url, "application/vnd.oci.image.manifest.v1+json", &manifest);
	if (ret)
		goto out;
	/*
	 * Repository indexes carry a sha256 manifest digest; direct OCI
	 * references carry the tag in this field and cannot be digest-checked.
	 */
	if (str_has_prefix(entry->manifest_digest, "sha256:")) {
		char manifest_hex[65];

		if (bpm_sha256_hex(manifest.data, manifest.len, manifest_hex,
				   sizeof(manifest_hex)) ||
		    !bpm_digest_matches(entry->manifest_digest, manifest_hex)) {
			ret = -EKEYREJECTED;
			goto out;
		}
	}
	ret = bpm_oci_parse_manifest(manifest.data, manifest.len, layers,
				     ARRAY_SIZE(layers), &nl, NULL, 0);
	if (ret)
		goto out;
	for (int i = 0; i < nl; i++) {
		if (strcmp(layers[i].media, BPM_PACKAGE_MEDIA))
			continue;
		if (entry->package_digest[0] && strcmp(entry->package_digest, layers[i].digest)) {
			ret = -EKEYREJECTED;
			goto out;
		}
		if (entry->package_size > 0 && entry->package_size != layers[i].size) {
			ret = -EKEYREJECTED;
			goto out;
		}
		ret = bpm_oci_url(&c, entry->repository[0] ? entry->repository : entry->name,
				  "blobs", layers[i].digest, url, sizeof(url));
		if (!ret)
			ret = install_layer(&c, url, &layers[i], next);
		goto out;
	}
	ret = -EINVAL;
out:
	bpm_buffer_free(&manifest);
	return ret;
}

static int parse_package_ref(const char *raw, char *source, size_t ssz,
			     char *name, size_t nsz, char *version, size_t vsz)
{
	const char *slash, *at;

	if (!raw)
		return -EINVAL;
	slash = strchr(raw, '/');
	if (!slash || slash == raw)
		return -EINVAL;
	if ((size_t)(slash - raw) >= ssz)
		return -ENAMETOOLONG;
	memcpy(source, raw, slash - raw);
	source[slash - raw] = 0;
	at = strchr(slash + 1, '@');
	if (!at) {
		if (strscpy(name, slash + 1, nsz) < 0)
			return -ENAMETOOLONG;
		version[0] = 0;
	} else {
		if ((size_t)(at - slash - 1) >= nsz)
			return -ENAMETOOLONG;
		memcpy(name, slash + 1, at - slash - 1);
		name[at - slash - 1] = 0;
		if (strscpy(version, at + 1, vsz) < 0)
			return -ENAMETOOLONG;
	}
	return bpm_name_ok(source) && bpm_name_ok(name) &&
		(!version[0] || bpm_version_ok(version)) ? 0 : -EINVAL;
}

/* A usage error's status, or 0 where help or the option list was printed. */
static int bpm_exit(int ret)
{
	return ret == OPT_DONE ? 0 : EXIT_USAGE;
}

/*
 * The words of a bpm subcommand, from min to max of them into args, with
 * the value of each option given into values where there is one: OPT_END
 * to act, or OPT_DONE or OPT_USAGE to stop with. want names the words a
 * command short of min lacks.
 */
static int bpm_args(struct opt_parser *p, const char **values,
		    const char **args, size_t min, size_t max,
		    const char *want, size_t *n)
{
	int opt;

	*n = 0;
	for (opt = opt_next(p); opt != OPT_END; opt = opt_next(p)) {
		if (opt == OPT_DONE || opt == OPT_USAGE)
			return opt;
		if (opt != OPT_ARG) {
			if (values)
				values[opt] = p->value;
			continue;
		}
		if (*n == max) {
			opt_usage(p, "unexpected argument '%s'", p->value);
			return OPT_USAGE;
		}
		args[(*n)++] = p->value;
	}
	if (*n < min) {
		opt_usage(p, "takes %s", want);
		return OPT_USAGE;
	}
	return OPT_END;
}

enum bpm_register_add_opt {
	REGISTER_ADD_CERT,
	REGISTER_ADD_INDEX_REPOSITORY,
};

static const struct opt_spec bpm_register_add_opts[] = {
	[REGISTER_ADD_CERT] = { "--cert", 0, 0, "<cert.der>",
		"the certificate the source's index and packages are signed for" },
	[REGISTER_ADD_INDEX_REPOSITORY] = { "--index-repository", 0, 0,
		"<repository>", "the repository of the signed index "
		"(default <source>/" BPM_INDEX_REPOSITORY_NAME ")" },
};

enum bpm_register_list_opt {
	REGISTER_LIST_JSON,
};

static const struct opt_spec bpm_register_list_opts[] = {
	[REGISTER_LIST_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_item bpm_config_subcmds[] = {
	{ "register", "add, list and remove OCI repositories (target)" },
	{ "update", "build a config update package (operator)" },
};

/* What a host without the helper lists, as bpm_target_subcmds. */
static const struct help_item bpm_config_target_subcmds[] = {
	{ "register", "add, list and remove OCI repositories" },
};

static const struct help bpm_config_help = {
	.usage	    = "shirudo bpm config <subcommand> [<args>...]",
	.summary    = "Register the OCI repositories packages come from, or "
		      "build the next\nversion of a config package.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_config_subcmds),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register list\n"
		      "  shirudo bpm config update --version 1.0.1 \\\n"
		      "      --base-package ./site-config-1.0.0.bee",
};

static const struct help bpm_config_target_help = {
	.usage	    = "shirudo bpm config <subcommand> [<args>...]",
	.summary    = "Register the OCI repositories packages come from.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_config_target_subcmds),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register list",
};

static const struct help_item bpm_register_actions[] = {
	{ "add", "register a source and its certificate" },
	{ "list", "list the registered sources" },
	{ "remove", "remove a source and its certificate; rm for short" },
};

static const struct help bpm_register_help = {
	.usage	    = "shirudo bpm config register <action> [<args>...]",
	.summary    = "Add, list and remove the OCI repositories packages "
		      "come from. A target\nwith a config image takes them "
		      "from the image, and refuses add and\nremove.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("actions:", bpm_register_actions),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register add upstream oci://quay.io "
		      "--cert upstream.der\n"
		      "  shirudo bpm config register list",
};

static const struct help bpm_register_add_help = {
	.usage	    = "shirudo bpm config register add <source> oci://<registry>\n"
		      "           --cert <cert.der> "
		      "[--index-repository <repository>]",
	.summary    = "Register a source: the registry its packages come from "
		      "and the\ncertificate its signed index and packages "
		      "verify under. Runs on a target.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", bpm_register_add_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register add upstream oci://quay.io "
		      "--cert upstream.der",
};

static const struct help bpm_register_list_help = {
	.usage	    = "shirudo bpm config register list [--json]",
	.summary    = "List the registered sources.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", bpm_register_list_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register list\n"
		      "  shirudo bpm config register list --json",
};

static const struct help bpm_register_remove_help = {
	.usage	    = "shirudo bpm config register remove <source>",
	.summary    = "Remove a source and its certificate. rm is the same "
		      "action. Runs on a\ntarget.",
	.footer	    = "Examples:\n"
		      "  shirudo bpm config register remove upstream",
};

/* A source whose file does not load shows ? in text and null in JSON. */
static void register_list_source(struct json_emit *je, const char *name,
				 size_t width)
{
	char cert[PATH_MAX + 1];
	struct bpm_source s;
	bool ok = !load_source(name, &s);

	/* load_source() names a config image's file from the image's root. */
	if (ok && strsprintf(cert, sizeof(cert), "%s%s",
			     s.key_file[0] == '/' ? "" : "/", s.key_file) < 0)
		ok = false;
	if (!je) {
		printf("  %-*s  %-24s  %s\n", (int)width, name,
		       ok ? s.endpoint : "?", ok ? s.index_repository : "?");
		return;
	}
	json_obj_open(je);
	json_kv_string(je, "name", name);
	if (ok) {
		json_kv_string(je, "registry", s.endpoint);
		json_kv_string(je, "index_repository", s.index_repository);
		json_kv_string(je, "certificate", cert);
	} else {
		json_kv_null(je, "registry");
		json_kv_null(je, "index_repository");
		json_kv_null(je, "certificate");
	}
	json_obj_close(je);
}

static int bpm_register_list(int argc, const char **argv)
{
	struct json_emit je = { .max = JSON_MAX_BYTES };
	size_t count = 0, cap = 0, width = NAME_COLUMN_MIN, n;
	char **names = NULL;
	struct opt_parser p;
	struct dirent *e;
	bool json;
	DIR *d;
	int ret;

	OPT_INIT(&p, "bpm config register list", bpm_register_list_opts,
		 &bpm_register_list_help, argc, argv, 3);
	ret = bpm_args(&p, NULL, NULL, 0, 0, NULL, &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	json = opt_given(&p, REGISTER_LIST_JSON);
	d = registries_opendir();
	ret = 0;
	while (!ret && d && (e = readdir(d))) {
		size_t len = strlen(e->d_name);
		char name[NAME_MAX + 1];

		if (!name_has_suffix(e->d_name, len, ".conf") ||
		    strsprintf(name, sizeof(name), "%.*s",
			       (int)(len - 5), e->d_name) < 0)
			continue;
		ret = strings_add(&names, &count, &cap, name);
		width = max(width, strlen(name));
	}
	if (d)
		closedir(d);
	if (ret) {
		strings_free(names, count, cap);
		return bpm_fail("config register list", ret);
	}
	if (count)
		qsort(names, count, sizeof(*names), string_compare);
	if (json) {
		json_obj_open(&je);
		json_kv_int(&je, "schema", 1);
		json_arr_open(&je, "sources");
	} else {
		printf("Registered sources (%zu):\n", count);
		if (count)
			printf("  %-*s  %-24s  %s\n", (int)width, "NAME",
			       "REGISTRY", "INDEX");
		else
			printf("  none\n");
	}
	for (size_t i = 0; i < count; i++)
		register_list_source(json ? &je : NULL, names[i], width);
	strings_free(names, count, cap);
	if (!json)
		return 0;
	json_arr_close(&je);
	json_obj_close(&je);
	if (!je.err)
		puts(je.buf);
	ret = je.err;
	xfree(je.buf, je.cap);
	return ret ? bpm_fail("config register list", ret) : 0;
}

static int bpm_register_remove(int argc, const char **argv,
			       const char *command)
{
	char p_conf[PATH_MAX], key[PATH_MAX];
	struct bpm_source s;
	struct opt_parser p;
	const char *name;
	size_t n;
	int ret;

	opt_init(&p, command, NULL, 0, &bpm_register_remove_help, argc, argv,
		 3);
	ret = bpm_args(&p, NULL, &name, 1, 1, "<source>", &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (image_config_active()) {
		bpm_err("%s: in image mode the sources come from the signed config image; change them there, then run `shirudo image update`",
			command);
		return 1;
	}
	if (source_path(name, p_conf, sizeof(p_conf))) {
		bpm_err("%s: %s is not a source name", command, name);
		return EXIT_USAGE;
	}
	if (load_source(name, &s) == 0 && s.key_file[0])
		unlink(s.key_file);
	if (unlink(p_conf)) {
		if (errno == ENOENT)
			bpm_err("%s: %s is not a registered source", command,
				name);
		else
			bpm_err("%s: remove %s: %s", command, p_conf,
				strerror(errno));
		return 1;
	}
	if (strsprintf(key, sizeof(key), "%s/%s.der", BPM_KEYS_DIR, name) >= 0)
		unlink(key);
	pr_audit("%s: source %s removed", command, name);
	return 0;
}

/* The certificate under the source's name, then the file that names it. */
static int source_install(struct bpm_source *s, const __u8 *der, size_t len)
{
	char managed[PATH_MAX];
	int ret;

	ret = seal_mkdir_p(BPM_REGISTRIES_DIR, 0700);
	if (!ret)
		ret = seal_mkdir_p(BPM_KEYS_DIR, 0700);
	if (ret)
		return ret;
	if (strsprintf(managed, sizeof(managed), "%s/%s.der", BPM_KEYS_DIR,
		       s->name) < 0 ||
	    strlen(managed) >= sizeof(s->key_file))
		return -ENAMETOOLONG;
	ret = seal_write_file(managed, der, len, 0644);
	if (ret)
		return ret;
	bpm_copy_string(s->key_file, sizeof(s->key_file), managed);
	return save_source(s);
}

static int bpm_register_add(int argc, const char **argv)
{
	struct bpm_oci_client probe __cleanup(bpm_oci_client_clear) = {};
	const char *values[ARRAY_SIZE(bpm_register_add_opts)] = {};
	struct bpm_source s = {};
	const char *args[2], *key;
	struct opt_parser p;
	size_t len = 0, n;
	__u8 *der = NULL;
	int ret;

	OPT_INIT(&p, "bpm config register add", bpm_register_add_opts,
		 &bpm_register_add_help, argc, argv, 3);
	ret = bpm_args(&p, values, args, 2, 2, "<source> and oci://<registry>",
		       &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (image_config_active()) {
		bpm_err("bpm config register add: in image mode the sources come from the signed config image; change them there, then run `shirudo image update`");
		return 1;
	}
	key = values[REGISTER_ADD_CERT];
	if (!key) {
		opt_usage(&p, "takes --cert <certificate>");
		return EXIT_USAGE;
	}
	if (strscpy(s.name, args[0], sizeof(s.name)) < 0 ||
	    strscpy(s.endpoint, args[1], sizeof(s.endpoint)) < 0) {
		opt_usage(&p, "name or endpoint too long");
		return EXIT_USAGE;
	}
	if (values[REGISTER_ADD_INDEX_REPOSITORY]) {
		if (strscpy(s.index_repository,
			    values[REGISTER_ADD_INDEX_REPOSITORY],
			    sizeof(s.index_repository)) < 0)
			return EXIT_USAGE;
	} else if (strsprintf(s.index_repository, sizeof(s.index_repository),
			      "%s/%s", s.name, BPM_INDEX_REPOSITORY_NAME) < 0) {
		return EXIT_USAGE;
	}
	if (!bpm_name_ok(s.name) ||
	    bpm_oci_parse_endpoint(s.endpoint, &probe) ||
	    source_index_repository_valid(s.endpoint, s.index_repository) ||
	    keys_read_der(key, &der, &len)) {
		bpm_err("bpm config register add: takes a source name, an oci:// endpoint with an index repository, and a --cert certificate that reads");
		return EXIT_USAGE;
	}
	/*
	 * Read once, so the bytes installed are the ones checked. A config
	 * image's reader takes DER alone, and an index verifies under an
	 * ML-DSA-87 key alone.
	 */
	ret = keys_require_mldsa87(der, len, key);
	if (!ret) {
		ret = source_install(&s, der, len);
		if (ret)
			bpm_err("bpm config register add: install source %s: %s",
				s.name, strerror(-ret));
	}
	xfree(der, len);
	if (ret)
		return 1;
	pr_audit("bpm config register add: source %s registered, %s %s, certificate %s",
		 s.name, s.endpoint, s.index_repository, key);
	return 0;
}

static int cmd_bpm_config(int argc, const char **argv)
{
	const char *action = argc > 2 ? argv[2] : NULL;

	if (argc < 2 || is_help(argv[1])) {
		print_help(build_available() ? &bpm_config_help :
			   &bpm_config_target_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		if (build_available())
			print_subcmd_list(bpm_config_subcmds,
					  ARRAY_SIZE(bpm_config_subcmds));
		else
			print_subcmd_list(bpm_config_target_subcmds,
					  ARRAY_SIZE(bpm_config_target_subcmds));
		return 0;
	}
	if (is_list_opts(argv[1]))
		return 0;
	if (strcmp(argv[1], "register") &&
	    !resolve_subcommand("bpm config", argv[1], bpm_config_subcmds,
				ARRAY_SIZE(bpm_config_subcmds)))
		return EXIT_USAGE;
	if (!action || is_help(action)) {
		print_help(&bpm_register_help);
		return action ? 0 : EXIT_USAGE;
	}
	if (is_list_cmds(action)) {
		print_subcmd_list(bpm_register_actions,
				  ARRAY_SIZE(bpm_register_actions));
		return 0;
	}
	if (is_list_opts(action))
		return 0;
	action = resolve_subcommand("bpm config register", action,
				    bpm_register_actions,
				    ARRAY_SIZE(bpm_register_actions));
	if (!action)
		return EXIT_USAGE;
	if (!strcmp(action, "list"))
		return bpm_register_list(argc, argv);
	if (!strcmp(action, "add"))
		return bpm_register_add(argc, argv);
	return bpm_register_remove(argc, argv, "bpm config register remove");
}

/* What the tree service of a subscription answered. */
enum tree_answer {
	/* The subscription names a repository, or nothing asked yet. */
	TREE_NOT_ASKED,
	TREE_UNASSIGNED,
	TREE_ASSIGNED,
};

struct bpm_tree_config {
	char endpoint[BPM_MAX_ENDPOINT];
	char reference[BPM_MAX_DIGEST];
	/* The one tree the node takes publications of, or "" for any. */
	char tree_id[BPM_MAX_NAME];
	/* The authority of the tree service an endpoint names, or "". */
	char ca_file[PATH_MAX];
	/*
	 * A tree service that assigned the tree named it where the signed
	 * config did not: the node leaves its tree for it only if that
	 * tree accepts it.
	 */
	enum tree_answer answer;
};

/*
 * A subscription names a repository, a reference and maybe the tree, or
 * a tree service, which names all three, and maybe its authority.
 */
static int tree_config_check(const struct bpm_tree_config *cfg)
{
	char url[TREE_SERVICE_URL_MAX];
	const char *ca = cfg->ca_file;

	if (!tree_service_named(cfg->endpoint)) {
		if (!cfg->endpoint[0] || !cfg->reference[0] || ca[0])
			return -EINVAL;
		if (cfg->tree_id[0] && !bpm_package_name_ok(cfg->tree_id))
			return -EINVAL;
		return 0;
	}
	if (cfg->reference[0] || cfg->tree_id[0] ||
	    tree_service_url(cfg->endpoint, url, sizeof(url)))
		return -EINVAL;
	if (ca[0] && ca[0] != '/') {
		bpm_err("bpm tree sync: ca_file %s is not an absolute path", ca);
		return -EINVAL;
	}
	return 0;
}

static int load_tree_config(struct bpm_tree_config *cfg)
{
	const struct bpm_conf_key keys[] = {
		{ "endpoint", cfg->endpoint, sizeof(cfg->endpoint) },
		{ "reference", cfg->reference, sizeof(cfg->reference) },
		{ "tree_id", cfg->tree_id, sizeof(cfg->tree_id) },
		{ "ca_file", cfg->ca_file, sizeof(cfg->ca_file) },
	};
	size_t capacity = 0;
	char *line = NULL;
	int got, ret = 0;
	FILE *fp;

	*cfg = (struct bpm_tree_config){};
	fp = tree_conf_open();
	if (!fp)
		return -errno;
	while (!ret && (got = read_text_line(fp, &line, &capacity,
					     PATH_MAX - 1)) != 0) {
		if (got < 0 ||
		    bpm_parse_tree_line(line, keys, ARRAY_SIZE(keys)))
			ret = -EINVAL;
	}
	libc_free(line);
	fclose(fp);
	if (ret)
		return ret;
	return tree_config_check(cfg);
}

static bool tree_digest_valid(const char *digest)
{
	__u8 raw[32];

	return !sha256_digest_decode(digest, raw);
}

struct tree_source {
	struct bpm_oci_client c;
	char repository[BPM_MAX_ENDPOINT];
	struct trusted_set *trusted;
};

static void tree_source_clear(struct tree_source *src)
{
	bpm_oci_client_clear(&src->c);
	xfree(src->trusted, sizeof(*src->trusted));
	src->trusted = NULL;
}

/* The signing set is loaded once, for every segment a walk fetches. */
static int tree_source_open(const char *endpoint, struct tree_source *src)
{
	int ret;

	ret = bpm_oci_parse_tree_repo(endpoint, &src->c, src->repository,
				      sizeof(src->repository));
	if (ret || !image_config_active())
		return ret;
	src->trusted = xcalloc(1, sizeof(*src->trusted));
	if (!src->trusted)
		return -ENOMEM;
	ret = keys_load_image_root(get_cert_path(), image_config_root_fd(),
				   true, src->trusted);
	if (!ret && (!src->trusted->n || src->trusted->n_unvouched))
		ret = -EKEYREJECTED;
	if (!ret)
		ret = keys_check_image_set(src->trusted);
	return ret;
}

static int tree_verify_upatch(const char *path, const char *expected,
			      const char *id, bool unload)
{
	struct upatch u;
	char name[UPATCH_NAME_MAX + 1];
	char actual[65];
	int ret = upatch_open(path, &u);

	if (ret)
		return ret;
	upatch_header_name(&u, name);
	hex_encode(u.hdr.payload_sha256, 32, actual);
	if (!bpm_digest_matches(expected, actual) ||
	    (id && strcmp(name, id)) ||
	    upatch_is_unload(&u) != unload)
		ret = -EKEYREJECTED;
	upatch_close(&u);
	return ret;
}

/*
 * Whether the cache holds at path the artifact whose layer digest is hex,
 * as it was fetched. One that cannot be read, or is no longer the bytes
 * its name addresses, is no artifact to load and is fetched again: the
 * registry's copy is held to the same digest, and the write replaces the
 * file.
 */
static bool tree_artifact_cached(const char *path, const char *hex)
{
	char actual[65];
	bool intact;
	size_t len;
	__u8 *blob;
	int ret;

	ret = read_file(path, BPM_MAX_PACKAGE_BYTES, &blob, &len);
	if (ret == -ENOENT)
		return false;
	intact = !ret && !bpm_sha256_hex(blob, len, actual, sizeof(actual)) &&
		 !strcmp(actual, hex);
	if (!ret)
		xfree(blob, len + 1);
	if (!intact)
		pr_warn("bpm tree sync: cached artifact %s is not what was fetched under its name; fetching it again",
			path);
	return intact;
}

/*
 * Where the cache holds the artifact a names. The cache holds the blob
 * exactly as fetched, so its content address names it. The payload digest
 * would not: equally built upatches published under different names share
 * it.
 */
static int tree_artifact_path(const struct tree_artifact *a, char *path,
			      size_t path_sz, const char **layer)
{
	if (!tree_digest_valid(a->layer_digest))
		return -EINVAL;
	*layer = a->layer_digest + strlen("sha256:");
	if (strsprintf(path, path_sz, "%s/%s.upatch", BPM_TREE_ARTIFACTS_DIR,
		       *layer) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/*
 * Fetch the artifact a names from its repository into the cache, as the
 * bytes its layer digest addresses, over what the cache holds at path.
 */
static int tree_artifact_fetch(const struct tree_artifact *a, const char *path)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	char repository[BPM_MAX_ENDPOINT], url[PATH_MAX];
	struct bpm_buffer manifest = {}, blob = {};
	struct bpm_descriptor *layers = NULL;
	char hex[65];
	int nl = 0, ret;

	ret = bpm_oci_parse_tree_repo(a->repository, &c, repository,
				      sizeof(repository));
	if (ret)
		return ret;
	ret = bpm_oci_url(&c, repository, "manifests", a->manifest_digest, url,
			  sizeof(url));
	if (ret)
		return ret;
	ret = bpm_oci_get_memory(&c, url,
				 "application/vnd.oci.image.manifest.v1+json", &manifest);
	if (ret)
		goto out;
	if (bpm_sha256_hex(manifest.data, manifest.len, hex, sizeof(hex)) ||
	    !bpm_digest_matches(a->manifest_digest, hex)) {
		ret = -EKEYREJECTED;
		goto out;
	}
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
		if (strcmp(layers[i].digest, a->layer_digest) ||
		    strcmp(layers[i].media, BPM_UPATCH_MEDIA))
			continue;
		ret = bpm_oci_url(&c, repository, "blobs", layers[i].digest,
				  url, sizeof(url));
		if (ret)
			goto out;
		ret = bpm_oci_get_blob(&c, url, layers[i].media, &blob);
		if (ret)
			goto out;
		if (bpm_sha256_hex(blob.data, blob.len, hex, sizeof(hex)) ||
		    !bpm_digest_matches(layers[i].digest, hex) ||
		    (layers[i].size >= 0 && (__s64)blob.len != layers[i].size))
			ret = -EKEYREJECTED;
		if (ret)
			goto out;
		ret = seal_mkdir_p(BPM_TREE_ARTIFACTS_DIR, 0700);
		if (ret)
			goto out;
		ret = seal_write_file(path, blob.data, blob.len, 0600);
		goto out;
	}
	ret = -ENOENT;
out:
	xfree(layers, BPM_MAX_ENTRIES * sizeof(*layers));
	bpm_buffer_free(&manifest);
	bpm_buffer_free(&blob);
	return ret;
}

static int tree_pull_artifact(const struct tree_operation *op,
			      char *path, size_t path_sz)
{
	char cache[PATH_MAX];
	const char *layer;
	int ret;

	ret = tree_artifact_path(&op->artifact, cache, sizeof(cache), &layer);
	if (!ret && !tree_artifact_cached(cache, layer))
		ret = tree_artifact_fetch(&op->artifact, cache);
	if (ret)
		return ret;
	bpm_copy_string(path, path_sz, cache);
	return tree_verify_upatch(path, op->artifact.payload_sha256, op->id,
				  !strcmp(op->op, "delete"));
}

static int tree_status_write(const char *id, const char *status)
{
	char path[PATH_MAX];
	int ret;

	if (!id || !upatch_name_valid(id) || !status || !status[0])
		return -EINVAL;
	ret = seal_mkdir_p(BPM_TREE_STATUS_DIR, 0700);
	if (ret)
		return ret;
	if (strsprintf(path, sizeof(path), "%s/%s",
		       BPM_TREE_STATUS_DIR, id) < 0)
		return -ENAMETOOLONG;
	return seal_write_file(path, status, strlen(status), 0600);
}

static int tree_status_clear(const char *id)
{
	char path[PATH_MAX];

	if (!id || !upatch_name_valid(id) ||
	    strsprintf(path, sizeof(path), "%s/%s",
		       BPM_TREE_STATUS_DIR, id) < 0)
		return -EINVAL;
	return unlink(path) && errno != ENOENT ? -errno : 0;
}

/* Why the tree left upatch id not loaded, or NULL to clear it. */
static int tree_status_update(const char *id, const char *skipped)
{
	if (!skipped)
		return tree_status_clear(id);
	return tree_status_write(id, skipped);
}

/*
 * Whether the config upatch of artifact names a base that this node
 * skipped, which a tree status file records under the base's tree id,
 * its upatch name.
 */
static int tree_base_skipped(const char *artifact)
{
	struct upatch_config config;
	char path[PATH_MAX];
	struct upatch u;
	bool config_ok;
	int fd, ret;

	fd = seal_open_read(artifact);
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, &u);
	close(fd);
	if (ret)
		return ret;
	config_ok = upatch_signed_config(&u, &config);
	upatch_close(&u);
	if (!config_ok)
		return 0;
	if (strsprintf(path, sizeof(path), "%s/%s", BPM_TREE_STATUS_DIR,
		       config.base) < 0)
		return -ENAMETOOLONG;
	fd = seal_open_read(path);
	if (fd < 0)
		return fd == -ENOENT ? 0 : fd;
	close(fd);
	return 1;
}

/* Why the add of op went past as skipped, its base or its module. */
static int tree_skip_reason(const struct tree_operation *op,
			    const char **reason)
{
	char cache[PATH_MAX];
	const char *layer;
	int ret;

	ret = tree_artifact_path(&op->artifact, cache, sizeof(cache), &layer);
	if (ret)
		return ret;
	ret = tree_base_skipped(cache);
	if (ret < 0)
		return ret;
	*reason = ret ? "skipped: base not loaded" : "skipped: module not loaded";
	return 0;
}

/*
 * event = SHA256("shirudo-tree\0" || seq || operation_digest). The
 * tree's own projection stays a file chain; the register is what an
 * operator attests.
 */
/* The record of a tree operation up to the register value that ends it. */
static void tree_record_open(struct json_emit *e,
			     const struct tree_operation *op,
			     const __u8 event[32])
{
	eventlog_record_open(e, "tree_op", event);
	json_obj_open_key(e, "tree");
	json_kv_int(e, "seq", op->seq);
	json_kv_string(e, "op", op->op);
	json_kv_string(e, "id", op->id);
	json_kv_string(e, "operation_digest", op->operation_digest);
	json_obj_close(e);
}

/* On a copy of the emitter, whose buffer is fixed, to end the record twice. */
static int tree_record_close(struct json_emit e, const __u8 chain[32])
{
	char chain_hex[65];

	hex_encode(chain, 32, chain_hex);
	json_kv_string(&e, "chain", chain_hex);
	json_obj_close(&e);
	return e.err;
}

/*
 * Extend the register with event and append the record e holds, open at
 * its end, to the eventlog. The record is written out before the extend,
 * which nothing takes back, though it ends in the value the extend gives:
 * ended here with a value of the same length, it ends with the real one
 * the same way. A record that could fail after the extend would leave the
 * register ahead of the log.
 */
static int tree_record_measure(const struct json_emit *e,
			       const __u8 event[32])
{
	__u8 chain[32] = {};
	int ret;

	ret = tree_record_close(*e, chain);
	if (!ret)
		ret = chain_extend(event, chain);
	if (ret)
		return ret;
	ret = tree_record_close(*e, chain);
	return ret ? ret : eventlog_append(e->buf);
}

static int tree_measure_locked(const struct tree_operation *op,
			       const __u8 operation_digest[32])
{
	struct json_emit e;
	char line[4096];
	__u8 event[32];
	int ret;

	ret = chain_tree_event(op->seq, operation_digest, event);
	if (ret)
		return ret;
	e = (struct json_emit){ .buf = line, .cap = sizeof(line) };
	tree_record_open(&e, op, event);
	return tree_record_measure(&e, event);
}

static int tree_measure_operation(const struct tree_operation *op,
				  const __u8 operation_digest[32])
{
	int lock, ret;

	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = tree_measure_locked(op, operation_digest);
	eventlog_unlock(lock);
	return ret;
}

/*
 * With joining, the operation is one of the snapshot the node joins
 * through: it is no step of the node's history, which starts where the
 * snapshot ends, and its line has no history root.
 */
static int tree_outcome_record(__s64 seq, const __u8 operation_digest[32],
			       enum tree_outcome outcome,
			       const __u8 projection_root[32],
			       __u8 history_root[32], bool joining)
{
	int ret;

	if (joining)
		return tree_outcome_append_snapshot(seq, outcome,
						    projection_root);
	ret = chain_history_step(history_root, operation_digest, history_root);
	if (ret)
		return ret;
	return tree_outcome_append(seq, outcome, projection_root, history_root);
}

static int tree_outcome_unmatched(const struct tree_operation *op,
				  const __u8 projection_root[32],
				  __u8 history_root[32], bool joining)
{
	__u8 digest[32];

	if (sha256_digest_decode(op->operation_digest, digest))
		return -EINVAL;
	return tree_outcome_record(op->seq, digest, TREE_OUTCOME_UNMATCHED,
				   projection_root, history_root, joining);
}

/*
 * The operations between the cursor and the pending one had no match in
 * the sync that stopped: it would have committed the cursor at one that
 * had.
 */
static int tree_outcomes_passed(const struct tree_publication *pub,
				__s64 cursor, __s64 pending_seq,
				const __u8 projection_root[32],
				__u8 history_root[32], bool joining)
{
	int ret;

	for (int i = 0; i < pub->n_operations; i++) {
		const struct tree_operation *op = &pub->operations[i];

		if (op->seq >= pending_seq)
			break;
		if (op->seq <= cursor)
			continue;
		ret = tree_outcome_unmatched(op, projection_root, history_root,
					     joining);
		if (ret)
			return ret;
	}
	return 0;
}

/* Whether st records a join through a snapshot that is not finished. */
static bool tree_state_joining(const struct tree_state *st)
{
	return st->join_seq && st->last_seq < st->join_seq;
}

/*
 * Complete the only non-idempotent window: the process may have
 * measured the operation, or appended its tree event too, before the
 * sealed cursor was committed. Applying it again would extend the
 * register with it a second time this boot. The install's answer went
 * with the process, so an add whose upatch is not loaded is one whose
 * module was absent.
 *
 * With joining, pub is the snapshot the node joins through: the cursor
 * is the one within it, and the lines are those of its operations.
 */
static int tree_recover_pending(const struct tree_publication *pub,
				struct tree_state *state,
				struct tree_adds *adds,
				__u8 history_root[32], bool joining)
{
	__s64 *cursor = joining ? &state->join_cursor : &state->last_seq;
	struct tree_pending pending;
	const struct tree_operation *op = NULL;
	__u8 digest[32], previous[32], next[32], replay[32];
	bool applied = false, event_present = false;
	const char *skipped = NULL;
	int ret;

	ret = tree_pending_read(&pending);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	/*
	 * The cursor was committed past it, whatever came of it: the
	 * publication may since have moved on to a segment that no longer
	 * holds it.
	 */
	if (pending.seq <= *cursor) {
		unlink(BPM_TREE_PENDING_PATH);
		return 0;
	}
	for (int i = 0; i < pub->n_operations; i++) {
		if (pub->operations[i].seq == pending.seq &&
		    !strcmp(pub->operations[i].id, pending.id) &&
		    !strcmp(pub->operations[i].operation_digest,
			    pending.operation_digest)) {
			op = &pub->operations[i];
			break;
		}
	}
	if (!op)
		return -ERANGE;
	if (sha256_digest_decode(pending.operation_digest, digest) ||
	    hex_decode(state->projection_root, previous, 32))
		return -EINVAL;
	ret = sha256_2(previous, sizeof(previous), digest, sizeof(digest),
		       next);
	if (ret)
		return ret;

	ret = tree_event_replay(replay);
	if (!ret) {
		if (!memneq_explicit(replay, next, sizeof(replay))) {
			applied = true;
			event_present = true;
		} else if (memneq_explicit(replay, previous, sizeof(replay))) {
			return -EKEYREJECTED;
		}
	} else if (ret == -EINVAL) {
		return -EKEYREJECTED;
	} else if (ret != -ENOENT) {
		/* Not read, as under a mount: refused there, not judged. */
		return ret;
	}
	if (!applied) {
		ret = eventlog_tree_op_measured(op->seq, op->operation_digest);
		if (ret < 0)
			return -EKEYREJECTED;
		/* Still pre-operation; retry normally. */
		if (!ret)
			return 0;
	}
	if (!event_present) {
		ret = tree_event_append(op->seq, op->operation_digest, next);
		if (ret)
			return ret;
	}
	ret = tree_outcomes_passed(pub, *cursor, op->seq, previous,
				   history_root, joining);
	if (ret)
		return ret;
	if (!strcmp(op->op, "add")) {
		ret = upatch_loaded_pins(op->id);
		if (ret < 0)
			return ret;
		if (!ret && !java_agent_loaded(op->id)) {
			ret = tree_skip_reason(op, &skipped);
			if (ret)
				return ret;
		}
	}
	ret = tree_outcome_record(op->seq, digest,
				  skipped ? TREE_OUTCOME_MODULE_ABSENT :
					    TREE_OUTCOME_APPLIED,
				  next, history_root, joining);
	if (ret)
		return ret;
	hex_encode(next, sizeof(next), state->projection_root);
	hex_encode(next, sizeof(next), state->projection_root_tpm);
	*cursor = op->seq;
	ret = tree_status_update(op->id, skipped);
	if (!ret && !skipped)
		ret = tree_adds_apply(adds, op);
	if (!ret)
		ret = tree_state_write(state, adds);
	if (ret)
		return ret;
	unlink(BPM_TREE_PENDING_PATH);
	return 0;
}

/* Where a sync failed, for its message and its report. */
static struct tree_failure_rec {
	const char *phase;
	bool have_op;
	__s64 seq;
	char id[TREE_STRING_MAX];
	/* An errno, or the exit status of the upatch command. */
	int err;
	bool status;
} tree_failure;

/*
 * Records where the sync failed; cmd_bpm_tree_sync() says it once, as
 * every failure ends the sync, in the words the report carries.
 */
static void tree_sync_report_error(const char *phase,
				   const struct tree_operation *op, int ret)
{
	tree_failure.phase = phase;
	tree_failure.have_op = op;
	tree_failure.status = ret > 0;
	tree_failure.err = ret < 0 ? -ret : ret;
	if (op) {
		tree_failure.seq = op->seq;
		bpm_copy_string(tree_failure.id, sizeof(tree_failure.id),
				op->id);
	}
}

/* In the words tree_failure_message() writes to the report. */
static void tree_sync_log_failure(void)
{
	const struct tree_failure_rec *f = &tree_failure;

	if (f->have_op && f->status)
		bpm_err("bpm tree sync: %s failed at seq %lld, operation %s: the upatch command exited with status %d",
			f->phase, (__s64)f->seq, f->id, f->err);
	else if (f->have_op)
		bpm_err("bpm tree sync: %s failed at seq %lld, operation %s: %s",
			f->phase, (__s64)f->seq, f->id, strerror(f->err));
	else if (f->status)
		bpm_err("bpm tree sync: %s failed: the upatch command exited with status %d",
			f->phase, f->err);
	else
		bpm_err("bpm tree sync: %s failed: %s", f->phase,
			strerror(f->err));
}

/* The failure tree_sync_report_error() logged, for the report. */
static void tree_failure_message(char *buf, size_t size)
{
	char at[TREE_STRING_MAX + 48] = "";
	char why[64];

	if (tree_failure.have_op &&
	    strsprintf(at, sizeof(at), " at seq %lld, operation %s",
		       (__s64)tree_failure.seq, tree_failure.id) < 0)
		at[0] = '\0';
	if (!tree_failure.status)
		bpm_copy_string(why, sizeof(why), strerror(tree_failure.err));
	else if (strsprintf(why, sizeof(why),
			    "the upatch command exited with status %d",
			    tree_failure.err) < 0)
		why[0] = '\0';
	if (strsprintf(buf, size, "%s failed%s: %s", tree_failure.phase, at,
		       why) < 0)
		bpm_copy_string(buf, size, tree_failure.phase);
}

static int tree_publication_checked(struct tree_publication *pub)
{
	int bad_op, ret;

	ret = tree_publication_verify(pub, &bad_op);
	if (ret && bad_op >= 0)
		tree_sync_report_error("operation_validate",
				       &pub->operations[bad_op], ret);
	return ret;
}

/*
 * The publication at reference, where a chain of publications starts: the
 * one whose signature the node checks, with what tree sync checks before
 * it applies anything.
 */
static int tree_fetch_signed(struct tree_source *src, const char *reference,
			     struct tree_publication *pub,
			     char *manifest_digest, size_t digest_sz)
{
	int ret;

	ret = bpm_tree_fetch_publication(&src->c, src->repository, reference,
					 get_cert_path(), src->trusted, pub,
					 manifest_digest, digest_sz);
	return ret ? ret : tree_publication_checked(pub);
}

/*
 * A publication of the chain past its start, by the digest a publication
 * of the chain names: held to that digest, not to a signature.
 */
static int tree_fetch_named(struct tree_source *src, const char *named,
			    struct tree_publication *pub,
			    char *manifest_digest, size_t digest_sz)
{
	int ret;

	ret = bpm_tree_fetch_named(&src->c, src->repository, named, pub,
				   manifest_digest, digest_sz);
	return ret ? ret : tree_publication_checked(pub);
}

/*
 * A segment the walk back passed: the forward pass fetches it again by
 * its manifest digest, which names the same bytes, so only this is kept
 * and not the document.
 */
struct tree_segment {
	__u8 manifest_digest[32];
	__s64 base_seq;
	__s64 head_seq;
	__s64 generation;
};

/* The segments of a walk, newest first. */
struct tree_walk {
	struct tree_segment *segments;
	size_t n;
	size_t cap;
};

static void tree_walk_free(struct tree_walk *w)
{
	xfree(w->segments, w->cap * sizeof(*w->segments));
	*w = (struct tree_walk){};
}

static int tree_walk_add(struct tree_walk *w, const struct tree_publication *pub,
			 const char *manifest_digest)
{
	struct tree_segment *seg;

	if (w->n == w->cap) {
		size_t cap = w->cap ? 2 * w->cap : 8;

		seg = xreallocarray(w->segments, w->cap, cap, sizeof(*seg));
		if (!seg)
			return -ENOMEM;
		w->segments = seg;
		w->cap = cap;
	}
	seg = &w->segments[w->n];
	if (sha256_digest_decode(manifest_digest, seg->manifest_digest))
		return -EINVAL;
	seg->base_seq = pub->base_seq;
	seg->head_seq = pub->head_seq;
	seg->generation = pub->generation;
	w->n++;
	return 0;
}

/*
 * Back from the publication the tag names to the segment the cursor
 * last_seq lies in, each segment fetched by the digest its successor
 * names and checked as the one it names. Nothing is applied
 * before the whole chain is known, and a gap, a fork or a walk past its
 * limit refuses the sync. The limit counts the operations past
 * limit_from: seq 0 for a sync, and for a repair of the cache the seq the
 * node joined its tree at, where that walk ends.
 */
static int tree_walk_back(struct tree_source *src,
			  const struct tree_publication *tag,
			  const char *tag_digest, __s64 last_seq,
			  __s64 limit_from, struct tree_walk *w)
{
	const struct tree_publication *succ = tag;
	struct tree_publication fetched[2] = {};
	char digest[BPM_MAX_DIGEST];
	int next = 0, ret;

	ret = tree_walk_add(w, tag, tag_digest);
	while (!ret && succ->base_seq > last_seq) {
		ret = tree_walk_within(succ->base_seq - limit_from,
				       last_seq - limit_from);
		if (ret) {
			bpm_err("bpm tree sync: the publication that starts after seq %lld is more than %d operations past seq %lld, where this node is",
				succ->base_seq,
				last_seq > limit_from ? TREE_MAX_WALK_OPS :
							TREE_MAX_JOIN_OPS,
				last_seq);
			tree_sync_report_error("segment_walk", NULL, ret);
			break;
		}
		tree_publication_free(&fetched[next]);
		ret = tree_fetch_named(src, succ->segment_manifest_digest,
				       &fetched[next], digest, sizeof(digest));
		if (ret) {
			bpm_err("bpm tree sync: the segment %s, which ends at seq %lld, cannot be fetched or does not verify",
				succ->segment_manifest_digest, succ->base_seq);
			tree_sync_report_error("segment_fetch", NULL, ret);
			break;
		}
		ret = tree_segment_precedes(&fetched[next], digest, succ);
		if (ret) {
			bpm_err("bpm tree sync: the segment %s is not the one before the publication that starts after seq %lld",
				succ->segment_manifest_digest, succ->base_seq);
			tree_sync_report_error("segment_chain", NULL, ret);
			break;
		}
		ret = tree_walk_add(w, &fetched[next], digest);
		succ = &fetched[next];
		next ^= 1;
	}
	tree_publication_free(&fetched[0]);
	tree_publication_free(&fetched[1]);
	return ret;
}

struct tree_sync {
	struct tree_state state;
	struct tree_adds adds;
	bool have_state;
	/* The history root at state.last_seq. */
	__u8 history_root[32];
	/*
	 * The operations being applied are a snapshot's: the cursor is
	 * state.join_cursor, and their outcomes are no step of the
	 * history.
	 */
	bool joining;
	bool dry_run;
	/* The cursor a dry run reports, which it moves in memory alone. */
	__s64 dry_seq;
	int selected, skipped, applied, module_skipped;
};

/* Acceptance step 4: the segment starts where this node's history was. */
static int tree_history_base_check(const struct tree_publication *pub,
				   const struct tree_sync *sync)
{
	__u8 projection_root[32], node[32], doc[32];
	int ret = 0;

	if (pub->base_seq == sync->state.last_seq)
		memcpy(node, sync->history_root, sizeof(node));
	else
		ret = tree_outcomes_read(pub->base_seq, pub->base_seq, NULL,
					 projection_root, node);
	if (!ret)
		ret = tree_history_at(pub, pub->base_seq, doc);
	if (!ret && memcmp(node, doc, sizeof(doc)))
		ret = -EKEYREJECTED;
	if (ret) {
		bpm_err("bpm tree sync: the segment that starts after seq %lld does not start from this node's history there",
			pub->base_seq);
		tree_sync_report_error("history_base", NULL, ret);
	}
	return ret;
}

/*
 * Acceptance steps 4 and 5: the segment starts where this node's history
 * was at its base, and its operations up to the cursor are the ones the
 * node processed, so a registry that serves another history than the one
 * the node went through is refused, inside a segment as at its base.
 *
 * A node that joined through a snapshot has no root before the seq it
 * joined at, and the snapshot of a head lies inside the open segment.
 * For a segment that starts before that seq, step 5 alone holds it to
 * the root the node joined with: its base root and its operations up to
 * the cursor fold to that root only when they are the tree's.
 */
static int tree_history_check(const struct tree_publication *pub,
			      const struct tree_sync *sync)
{
	__s64 last_seq = sync->state.last_seq;
	__u8 doc[32];
	int ret = 0;

	if (pub->base_seq >= sync->state.join_seq)
		ret = tree_history_base_check(pub, sync);
	if (ret)
		return ret;
	ret = tree_history_at(pub, last_seq, doc);
	if (!ret && memcmp(sync->history_root, doc, sizeof(doc)))
		ret = -EKEYREJECTED;
	if (ret) {
		bpm_err("bpm tree sync: the operations of the publication up to seq %lld are not the ones this node processed",
			last_seq);
		tree_sync_report_error("history_prefix", NULL, ret);
	}
	return ret;
}

/*
 * Recorded before its first operation is processed, so that a sync that
 * stops among them leaves the cursor within the publication the state
 * names.
 */
static int tree_record(struct tree_sync *sync,
		       const struct tree_publication *pub,
		       const char *manifest_digest)
{
	struct tree_state *st = &sync->state;
	int ret;

	st->generation = pub->generation;
	bpm_copy_string(st->manifest_digest, sizeof(st->manifest_digest),
			manifest_digest);
	st->head_seq = pub->head_seq;
	st->segment_base_seq = pub->base_seq;
	sync->have_state = true;
	if (sync->dry_run)
		return 0;
	ret = tree_state_write(st, &sync->adds);
	if (ret)
		tree_sync_report_error("tree_state_commit_accept", NULL, ret);
	return ret;
}

/* A dry run moves its cursor in memory alone, for a walk to go on. */
static int tree_dry_pass(struct tree_sync *sync,
			 const struct tree_operation *op)
{
	__u8 digest[32];

	if (sha256_digest_decode(op->operation_digest, digest))
		return -EINVAL;
	sync->state.last_seq = op->seq;
	return chain_history_step(sync->history_root, digest,
				  sync->history_root);
}

static int tree_apply_operations(struct tree_sync *sync,
				 struct tree_publication *pub)
{
	struct tree_state *st = &sync->state;
	__u8 root[32];
	int ret;

	if (hex_decode(st->projection_root, root, sizeof(root))) {
		tree_sync_report_error("projection_root_decode", NULL, -EINVAL);
		return -EINVAL;
	}
	for (int i = 0; i < pub->n_operations; i++) {
		struct tree_operation *op = &pub->operations[i];
		__u8 digest[32], next[32];
		char artifact[PATH_MAX];
		const char *skipped = NULL;

		if (op->seq <= (sync->joining ? st->join_cursor : st->last_seq))
			continue;
		ret = tree_selector_matches(&op->selector);
		if (ret < 0) {
			tree_sync_report_error("selector_evaluate", op, ret);
			return ret;
		}
		if (ret)
			sync->selected++;
		else
			sync->skipped++;
		if (sync->dry_run) {
			ret = sync->joining ? 0 : tree_dry_pass(sync, op);
			if (ret)
				return ret;
			continue;
		}
		if (!ret) {
			ret = tree_outcome_unmatched(op, root,
						     sync->history_root,
						     sync->joining);
			if (ret) {
				tree_sync_report_error("tree_outcome_append", op, ret);
				return ret;
			}
			if (sync->joining)
				st->join_cursor = op->seq;
			else
				st->last_seq = op->seq;
			continue;
		}
		ret = sha256_digest_decode(op->operation_digest, digest);
		if (ret) {
			tree_sync_report_error("operation_digest_parse", op, ret);
			return -EINVAL;
		}
		ret = tree_pending_write(op);
		if (ret) {
			tree_sync_report_error("pending_write", op, ret);
			return ret;
		}
		ret = tree_pull_artifact(op, artifact, sizeof(artifact));
		if (ret) {
			tree_sync_report_error("artifact_fetch_or_verify", op, ret);
			return ret;
		}
		if (!strcmp(op->op, "add"))
			ret = upatch_install(artifact, st->tree_id);
		else if (!strcmp(op->op, "delete"))
			ret = upatch_remove(artifact, st->tree_id);
		else
			return -EINVAL;
		if (ret == UPATCH_INSTALL_TARGET_MISSING &&
		    !strcmp(op->op, "add")) {
			skipped = "skipped: module not loaded";
			ret = 0;
			sync->module_skipped++;
			pr_warn("bpm tree sync: skipped %s: its module is not loaded",
				op->id);
		} else if (ret == UPATCH_INSTALL_BASE_MISSING &&
			   !strcmp(op->op, "add")) {
			int base = tree_base_skipped(artifact);

			if (base < 0) {
				ret = base;
			} else if (base) {
				skipped = "skipped: base not loaded";
				ret = 0;
				sync->module_skipped++;
				pr_warn("bpm tree sync: skipped %s: the tree skipped its base upatch",
					op->id);
			}
		}
		/* upatch load exits 1 where upatch_install() tells these apart. */
		if (ret == UPATCH_INSTALL_TARGET_MISSING ||
		    ret == UPATCH_INSTALL_BASE_MISSING)
			ret = 1;
		if (ret) {
			tree_sync_report_error("upatch_install", op, ret);
			return ret;
		}
		ret = sha256_2(root, 32, digest, 32, next);
		if (ret) {
			tree_sync_report_error("projection_root_hash", op, ret);
			return ret;
		}
		ret = tree_measure_operation(op, digest);
		if (ret) {
			tree_sync_report_error("register_extend", op, ret);
			return ret;
		}
		memcpy(root, next, sizeof(root));
		hex_encode(next, 32, st->projection_root);
		hex_encode(next, 32, st->projection_root_tpm);
		ret = tree_event_append(op->seq, op->operation_digest, next);
		if (ret) {
			tree_sync_report_error("tree_event_append", op, ret);
			return ret;
		}
		ret = tree_outcome_record(op->seq, digest,
					  skipped ?
					  TREE_OUTCOME_MODULE_ABSENT :
					  TREE_OUTCOME_APPLIED,
					  next, sync->history_root,
					  sync->joining);
		if (ret) {
			tree_sync_report_error("tree_outcome_append", op, ret);
			return ret;
		}
		if (sync->joining)
			st->join_cursor = op->seq;
		else
			st->last_seq = op->seq;
		sync->applied++;
		ret = tree_status_update(op->id, skipped);
		if (ret) {
			tree_sync_report_error("tree_status_write", op, ret);
			return ret;
		}
		if (!skipped) {
			ret = tree_adds_apply(&sync->adds, op);
			if (ret) {
				tree_sync_report_error("tree_adds_update", op, ret);
				return ret;
			}
		}
		ret = tree_state_write(st, &sync->adds);
		if (ret) {
			tree_sync_report_error("tree_state_commit", op, ret);
			return ret;
		}
		unlink(BPM_TREE_PENDING_PATH);
	}
	return 0;
}

/*
 * Acceptance steps 4 to 6 and the operations of one segment, the oldest
 * of a walk first, or of the one publication without a walk. Only the
 * oldest has an operation left pending: the node records a segment
 * before it processes any, so the state names the segment that operation
 * is in, and the walk starts from that one.
 */
static int tree_apply_segment(struct tree_sync *sync,
			      struct tree_publication *pub,
			      const char *manifest_digest, bool oldest)
{
	int ret;

	ret = tree_publication_follows(pub, sync->have_state ?
					    &sync->state : NULL,
				       manifest_digest);
	if (ret) {
		ret = ret < 0 ? ret : -ERANGE;
		bpm_err("bpm tree sync: the segment %s does not follow seq %lld, where this node is",
			manifest_digest, sync->state.last_seq);
		tree_sync_report_error("segment_chain", NULL, ret);
		return ret;
	}
	ret = tree_history_check(pub, sync);
	if (ret)
		return ret;
	if (oldest) {
		ret = tree_recover_pending(pub, &sync->state, &sync->adds,
					   sync->history_root, false);
		if (ret) {
			tree_sync_report_error("pending_recovery", NULL, ret);
			return ret;
		}
		sync->dry_seq = sync->state.last_seq;
	}
	ret = tree_record(sync, pub, manifest_digest);
	if (ret)
		return ret;
	return tree_apply_operations(sync, pub);
}

/*
 * The walk forwards, oldest segment first: each sealed one fetched again
 * by its digest and checked as before, and the tag's document, which the
 * walk holds, last.
 */
/* The sealed segment seg that the walk back passed, fetched again. */
static int tree_walk_segment(struct tree_source *src,
			     const struct tree_segment *seg,
			     struct tree_publication *pub, char *digest,
			     size_t digest_sz)
{
	char want[BPM_MAX_DIGEST];
	__u8 got[32];
	int ret;

	sha256_digest_encode(seg->manifest_digest, want);
	ret = tree_fetch_named(src, want, pub, digest, digest_sz);
	if (!ret && (sha256_digest_decode(digest, got) ||
		     memcmp(got, seg->manifest_digest, sizeof(got))))
		ret = -ERANGE;
	if (ret) {
		bpm_err("bpm tree sync: the segment %s, which ends at seq %lld, cannot be fetched again or has changed",
			want, seg->head_seq);
		tree_sync_report_error("segment_fetch", NULL, ret);
	}
	return ret;
}

static int tree_walk_forward(struct tree_source *src, struct tree_sync *sync,
			     const struct tree_walk *w,
			     struct tree_publication *tag,
			     const char *tag_digest)
{
	char digest[BPM_MAX_DIGEST];
	int ret;

	for (size_t i = w->n; i-- > 1;) {
		struct tree_publication seg = {};

		ret = tree_walk_segment(src, &w->segments[i], &seg, digest,
					sizeof(digest));
		if (!ret)
			ret = tree_apply_segment(sync, &seg, digest,
						 i == w->n - 1);
		tree_publication_free(&seg);
		if (ret)
			return ret;
	}
	return tree_apply_segment(sync, tag, tag_digest, w->n == 1);
}

static int tree_left_load(struct tree_left **out)
{
	struct tree_left *left = xcalloc(1, sizeof(*left));
	int ret;

	if (!left)
		return -ENOMEM;
	ret = tree_left_read(left);
	if (ret) {
		xfree(left, sizeof(*left));
		return ret;
	}
	*out = left;
	return 0;
}

/* The publication is of the tree the subscription names, if it names one. */
static int tree_expected_check(const struct tree_publication *pub,
			       const struct bpm_tree_config *cfg)
{
	int ret = tree_publication_expected(pub, cfg->tree_id);

	if (ret)
		bpm_err("bpm tree sync: the publication is of tree %s, the subscription names %s",
			pub->tree_id, cfg->tree_id);
	return ret;
}

/*
 * A node that joins a tree again takes it from its first operation, or
 * from the snapshot its newest segment names when it has no state.
 * Until it is back where it left, its state holds nothing to refuse an
 * older publication with: none at first, then the first segment a leave
 * wrote, then each sealed segment of the walk in turn, all of a lower
 * generation than the one it left at. The record of the leave refuses a
 * publication from before it, at every sync: past the leave it refuses
 * nothing the state would take.
 */
static int tree_rejoin_check(const struct tree_publication *pub)
{
	struct tree_left *left;
	int ret;

	ret = tree_left_load(&left);
	if (ret)
		return ret;
	ret = tree_left_allows(left, pub);
	xfree(left, sizeof(*left));
	return ret;
}

/* A node that has applied nothing of pub's tree joins at pub's snapshot. */
static bool tree_names_snapshot(const struct tree_publication *pub)
{
	return pub->base_seq && pub->snapshot_manifest_digest[0];
}

/*
 * Where a node that has applied nothing of a tree joins it: back from
 * the publication at the tag, each segment fetched by the digest its
 * successor names, to the first that names a snapshot, or to the one
 * that starts the tree. A head without operations names no snapshot of
 * its own, and the segment it names holds the snapshot at its base.
 * Every publication it passes goes into w, newest first, so that the
 * walk from the join fetches none of them again. Without a snapshot the
 * node walks the tree from seq 0, refused here past its limit.
 * Returns 1 with the tag itself, 0 with the segment in *found and its
 * manifest digest in digest, which the caller frees.
 */
static int tree_join_find(struct tree_source *src,
			  const struct tree_publication *tag,
			  const char *tag_digest, struct tree_walk *w,
			  struct tree_publication *found, char *digest,
			  size_t digest_sz)
{
	const struct tree_publication *succ = tag;
	struct tree_publication fetched[2] = {};
	int next = 0, ret;

	*found = (struct tree_publication){};
	ret = tree_walk_add(w, tag, tag_digest);
	while (!ret && !tree_names_snapshot(succ) && succ->base_seq > 0) {
		ret = tree_walk_within(tag->base_seq - succ->base_seq, 0);
		if (ret) {
			bpm_err("bpm tree sync: no segment within %d operations before seq %lld names a snapshot to join at",
				TREE_MAX_JOIN_OPS, tag->base_seq);
			tree_sync_report_error("segment_walk", NULL, ret);
			break;
		}
		tree_publication_free(&fetched[next]);
		ret = tree_fetch_named(src, succ->segment_manifest_digest,
				       &fetched[next], digest, digest_sz);
		if (ret) {
			bpm_err("bpm tree sync: the segment %s, which ends at seq %lld, cannot be fetched or does not verify",
				succ->segment_manifest_digest, succ->base_seq);
			tree_sync_report_error("segment_fetch", NULL, ret);
			break;
		}
		ret = tree_segment_precedes(&fetched[next], digest, succ);
		if (ret) {
			bpm_err("bpm tree sync: the segment %s is not the one before the publication that starts after seq %lld",
				succ->segment_manifest_digest, succ->base_seq);
			tree_sync_report_error("segment_chain", NULL, ret);
			break;
		}
		ret = tree_walk_add(w, &fetched[next], digest);
		succ = &fetched[next];
		next ^= 1;
	}
	if (!ret && !tree_names_snapshot(succ)) {
		ret = tree_walk_within(tag->base_seq, 0);
		if (ret) {
			bpm_err("bpm tree sync: the publication that starts after seq %lld is more than %d operations past seq 0, where this node is",
				tag->base_seq, TREE_MAX_JOIN_OPS);
			tree_sync_report_error("segment_walk", NULL, ret);
		}
	}
	if (!ret && succ != tag) {
		/* succ is fetched[next ^ 1], the last one fetched. */
		*found = fetched[next ^ 1];
		fetched[next ^ 1] = (struct tree_publication){};
	}
	tree_publication_free(&fetched[0]);
	tree_publication_free(&fetched[1]);
	if (ret)
		return ret;
	return succ == tag ? 1 : 0;
}

/*
 * A node without a state joins through the snapshot the publication
 * names, and one whose state records a join it did not finish goes on
 * with that snapshot, whatever the tree has published since. A leave
 * records such a join as the state of the tree it joins.
 */
static bool tree_join_due(const struct tree_sync *sync,
			  const struct tree_publication *pub)
{
	const struct tree_state *st = &sync->state;

	if (sync->have_state)
		return tree_state_joining(st);
	return tree_names_snapshot(pub);
}

static void tree_snapshot_refused(const char *manifest_digest,
				  const char *tree_id, __s64 seq)
{
	bpm_err("bpm tree sync: the snapshot %s of tree %s at seq %lld cannot be fetched or is not the one its publication names",
		manifest_digest, tree_id, seq);
	bpm_err("bpm tree sync: the node joins through no other snapshot; the next sync fetches this one again");
}

/* The snapshot pub names, held to all pub says of it. */
static int tree_snapshot_fetch(struct tree_source *src,
			       const struct tree_publication *pub,
			       struct tree_publication *snap)
{
	int ret;

	ret = bpm_tree_fetch_snapshot(&src->c, src->repository, pub, snap);
	if (ret)
		tree_snapshot_refused(pub->snapshot_manifest_digest,
				      pub->tree_id, pub->base_seq);
	return ret;
}

/*
 * The snapshot pub names, held to all pub says of it, and named in the
 * state for the syncs that go on with it.
 */
static int tree_join_start(struct tree_source *src, struct tree_state *st,
			   const struct tree_publication *pub,
			   struct tree_publication *snap)
{
	st->join_seq = pub->base_seq;
	bpm_copy_string(st->join_history_root, sizeof(st->join_history_root),
			pub->history_root);
	bpm_copy_string(st->join_manifest_digest,
			sizeof(st->join_manifest_digest),
			pub->snapshot_manifest_digest);
	return bpm_tree_fetch_snapshot(&src->c, src->repository, pub, snap);
}

/*
 * The snapshot the state names, held to what the state says of it: the
 * signed publication gave those values, and the digest is that of the
 * manifest, which names the document's. The state keeps no count of its
 * operations: the sync that named the snapshot there held it to the
 * publication's, and the digest allows no other document.
 */
static int tree_join_fetch(struct tree_source *src,
			   const struct tree_state *st,
			   struct tree_publication *snap)
{
	int ret;

	ret = bpm_tree_fetch_snapshot_named(&src->c, src->repository,
					    st->join_manifest_digest, snap);
	if (ret)
		return ret;
	ret = tree_snapshot_at(snap, st->tree_id, st->join_seq,
			       st->join_history_root);
	if (ret)
		tree_publication_free(snap);
	return ret;
}

/*
 * The node's records from the snapshot on: the line of the join follows
 * those of the snapshot's operations with the roots there, where the
 * node's history starts, and the cursor moves to the snapshot's seq,
 * from where a sync goes on as on any node.
 */
static int tree_join_done(struct tree_sync *sync)
{
	struct tree_state *st = &sync->state;
	__u8 projection[32];
	int ret;

	if (hex_decode(st->projection_root, projection, sizeof(projection)) ||
	    hex_decode(st->join_history_root, sync->history_root,
		       sizeof(sync->history_root)))
		return -EINVAL;
	st->join_cursor = st->join_seq;
	st->last_seq = st->join_seq;
	if (sync->dry_run)
		return 0;
	ret = tree_outcomes_join(st->join_seq, projection, sync->history_root);
	if (!ret)
		ret = tree_state_write(st, &sync->adds);
	return ret;
}

/*
 * Join through a snapshot: its operations in place of every segment
 * before the one that names it, applied and measured as a segment's
 * are. The state names the snapshot before the first of them, so a join
 * that stops goes on with the same one, from the outcomes its cursor
 * covers: the lines past them are those of operations the state did not
 * commit, which are processed again. A dry run that starts a join has
 * no state and writes none, so it leaves the outcomes alone.
 */
static int tree_join(struct tree_source *src, struct tree_sync *sync,
		     const struct tree_publication *pub,
		     const char *manifest_digest)
{
	struct tree_state *st = &sync->state;
	struct tree_publication snap = {};
	int ret;

	if (sync->have_state)
		ret = tree_join_fetch(src, st, &snap);
	else
		ret = tree_join_start(src, st, pub, &snap);
	if (ret) {
		tree_snapshot_refused(st->join_manifest_digest, st->tree_id,
				      st->join_seq);
		tree_sync_report_error("snapshot_fetch", NULL, ret);
		return ret;
	}
	sync->joining = true;
	if (sync->have_state || !sync->dry_run) {
		ret = tree_outcomes_join_resume(st->join_cursor);
		if (ret) {
			tree_sync_report_error("outcomes_check", NULL, ret);
			goto out;
		}
	}
	ret = tree_recover_pending(&snap, st, &sync->adds,
				   sync->history_root, true);
	if (ret) {
		tree_sync_report_error("pending_recovery", NULL, ret);
		goto out;
	}
	if (!sync->have_state) {
		ret = tree_record(sync, pub, manifest_digest);
		if (ret)
			goto out;
	}
	ret = tree_apply_operations(sync, &snap);
	if (ret)
		goto out;
	ret = tree_join_done(sync);
	if (ret)
		tree_sync_report_error("tree_state_commit_join", NULL, ret);
out:
	sync->joining = false;
	tree_publication_free(&snap);
	return ret;
}

/* The state of a node that follows tree_id and has applied nothing of it. */
static void tree_state_start(struct tree_state *st, const char *tree_id)
{
	*st = (struct tree_state){ .schema = 1 };
	bpm_copy_string(st->tree_id, sizeof(st->tree_id), tree_id);
	memset(st->projection_root, '0', 64);
	memset(st->projection_root_tpm, '0', 64);
}

/*
 * The report of sync, to path, or to standard output for none or "-", as
 * upatch load writes its own: result, op, phase, errno and category first,
 * then the counts and the cursor, which are null where the sync failed
 * before it read the node's state. leaving is the leave a dry run found to
 * make, or NULL.
 */
static int tree_write_report(const char *path, const struct tree_sync *sync,
			     int ret, enum tree_answer answer,
			     const struct tree_leaving *leaving)
{
	const struct tree_state *s = &sync->state;
	struct json_emit e = { .max = JSON_MAX_BYTES };
	bool tpm_available = chain_bound();
	char message[TREE_STRING_MAX + 160];
	const char *errname;
	int err = 0;

	if (ret && tree_failure.phase)
		tree_failure_message(message, sizeof(message));
	if (ret && !tree_failure.status)
		err = tree_failure.phase ? tree_failure.err : -ret;
	errname = err ? strerrorname_np(err) : NULL;
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "result", ret ? "failed" : "ok");
	json_kv_string(&e, "op", "tree_sync");
	json_kv_string(&e, "phase", !ret ? "done" :
		       tree_failure.phase ? tree_failure.phase : "unknown");
	if (err)
		json_kv_int(&e, "errno", err);
	else
		json_kv_null(&e, "errno");
	if (errname)
		json_kv_string(&e, "errno_name", errname);
	else
		json_kv_null(&e, "errno_name");
	json_kv_string(&e, "category", ret ? "unknown" : "ok");
	if (ret)
		json_kv_string(&e, "message", tree_failure.phase ?
			       message : strerror(-ret));
	else
		json_kv_null(&e, "message");
	if (ret && tree_failure.have_op) {
		json_kv_int(&e, "seq", tree_failure.seq);
		json_kv_string(&e, "id", tree_failure.id);
	} else {
		json_kv_null(&e, "seq");
		json_kv_null(&e, "id");
	}
	if (ret && tree_failure.status)
		json_kv_int(&e, "upatch_status", tree_failure.err);
	else
		json_kv_null(&e, "upatch_status");
	json_kv_bool(&e, "dry_run", sync->dry_run);
	json_kv_int(&e, "selected", sync->selected);
	json_kv_int(&e, "skipped", sync->skipped);
	json_kv_int(&e, "applied", sync->applied);
	json_kv_int(&e, "module_skipped", sync->module_skipped);
	json_kv_bool(&e, "tpm_available", tpm_available);
	if (sync->have_state || !ret)
		json_kv_int(&e, "last_seq", s->last_seq);
	else
		json_kv_null(&e, "last_seq");
	if (tpm_available && (sync->have_state || !ret))
		json_kv_string(&e, "projection_root_tpm",
			       s->projection_root_tpm);
	else
		json_kv_null(&e, "projection_root_tpm");
	if (answer == TREE_NOT_ASKED)
		json_kv_null(&e, "assigned");
	else
		json_kv_bool(&e, "assigned", answer == TREE_ASSIGNED);
	if (leaving)
		tree_leaving_emit(&e, leaving);
	else
		json_kv_null(&e, "leaving");
	json_obj_close(&e);
	err = e.err;
	if (!err && path && path[0] && strcmp(path, "-")) {
		struct seal_output out;

		err = seal_output_create(&out, path, 0600);
		if (!err)
			err = seal_output_commit(&out, e.buf, e.len);
	} else if (!err) {
		printf("%s\n", e.buf);
	}
	xfree(e.buf, e.cap);
	return err;
}

/*
 * The end of every run that has a tree to follow: say once why it failed,
 * then write its report, failed or not. A report that cannot be written
 * fails a run that did not.
 */
static int tree_sync_end(const char *path, const struct tree_sync *sync,
			 int ret, enum tree_answer answer,
			 const struct tree_leaving *leaving)
{
	int err;

	if (ret && tree_failure.phase)
		tree_sync_log_failure();
	err = tree_write_report(path, sync, ret, answer, leaving);
	if (err)
		bpm_err("bpm tree sync: write the report: %s", strerror(-err));
	return ret ? ret : err;
}

/*
 * The report of a run that syncs no tree, as the tree service assigns the
 * node none or a dry run found a leave to make: it counts no operation
 * and gives the cursor the node is at.
 */
static int tree_report_idle(const char *path, bool dry_run,
			    enum tree_answer answer,
			    const struct tree_leaving *leaving)
{
	struct tree_sync sync = { .dry_run = dry_run };
	int ret;

	ret = tree_state_read(&sync.state);
	if (!ret) {
		sync.have_state = true;
	} else if (ret == -ENOENT) {
		tree_state_start(&sync.state, "");
		ret = 0;
	} else {
		tree_sync_report_error("tree_state_read", NULL, ret);
	}
	return tree_sync_end(path, &sync, ret, answer, leaving);
}

/* The end of a run that failed before it synced a tree. */
static int tree_follow_failed(const char *path, bool dry_run,
			      enum tree_answer answer, int ret)
{
	struct tree_sync sync = { .dry_run = dry_run };

	return tree_sync_end(path, &sync, ret, answer, NULL);
}

static void tree_reload_held_kind(const struct tree_sync *sync, bool configs)
{
	const struct tree_add *a;
	int ret;

	for (size_t i = 0; i < sync->adds.n; i++) {
		a = &sync->adds.v[i];
		ret = upatch_reload_held(sync->state.tree_id, a->id,
					 a->payload, configs);
		if (ret)
			pr_warn("bpm tree sync: cannot load the held archive of %s again for the tree %s: %s",
				a->id, sync->state.tree_id, strerror(-ret));
	}
}

/*
 * Boot restore held the archive of an add the state still holds, as it
 * did not find a uprobe target as built, its own or its base's; the add
 * stays applied, so no publication brings it back, and the registry
 * need not answer. The delete that drops an add from the state ends its
 * reload with it.
 */
static void tree_reload_held(const struct tree_sync *sync)
{
	/* A config fills a slot of its base, which has to be loaded. */
	tree_reload_held_kind(sync, false);
	tree_reload_held_kind(sync, true);
}

static int cmd_bpm_tree_sync(const struct bpm_tree_config *cfg, bool dry_run,
			     const char *report_path)
{
	struct tree_source src = {};
	struct tree_walk walk = {};
	struct tree_publication pub = {}, join_pub = {};
	struct tree_sync sync = { .dry_run = dry_run };
	char manifest_digest[BPM_MAX_DIGEST];
	char join_digest[BPM_MAX_DIGEST];
	bool joined = false, have_join_pub = false, walked = false;
	int ret;

	ret = tree_state_read(&sync.state);
	if (!ret) {
		sync.have_state = true;
	} else if (ret != -ENOENT) {
		tree_sync_report_error("tree_state_read", NULL, ret);
		goto out;
	}
	ret = tree_adds_read(&sync.adds);
	if (ret) {
		tree_sync_report_error("tree_state_read", NULL, ret);
		goto out;
	}
	if (!dry_run)
		tree_reload_held(&sync);
	ret = tree_source_open(cfg->endpoint, &src);
	if (!ret) {
		ret = tree_fetch_signed(&src, cfg->reference, &pub,
					manifest_digest,
					sizeof(manifest_digest));
		/*
		 * A 404 for the manifest at the reference is a tree that has
		 * not published yet, as `bpm tree append` takes it, and there
		 * is nothing to apply; a 404 for a layer that manifest names
		 * is taken the same way. A node that has processed an
		 * operation was shown a publication there, so for it either
		 * 404 fails the sync.
		 */
		if (ret == -ENOENT && !sync.have_state) {
			tree_state_start(&sync.state, "");
			ret = 0;
			goto out;
		}
	}
	if (ret) {
		if (!tree_failure.phase)
			tree_sync_report_error("publication_fetch", NULL, ret);
		goto out;
	}
	ret = tree_expected_check(&pub, cfg);
	if (ret) {
		tree_sync_report_error("tree_identity", NULL, ret);
		goto out;
	}
	ret = tree_publication_follows(&pub, sync.have_state ?
					     &sync.state : NULL,
				       manifest_digest);
	if (ret < 0) {
		tree_sync_report_error("publication_fetch", NULL, ret);
		goto out;
	}
	if (!sync.have_state)
		tree_state_start(&sync.state, pub.tree_id);
	bpm_copy_string(sync.state.endpoint, sizeof(sync.state.endpoint),
			cfg->endpoint);
	bpm_copy_string(sync.state.reference, sizeof(sync.state.reference),
			cfg->reference);
	ret = tree_rejoin_check(&pub);
	if (ret) {
		bpm_err("bpm tree sync: the node left tree %s at a later generation or cursor than this publication holds",
			pub.tree_id);
		tree_sync_report_error("tree_rejoin", NULL, ret);
		goto out;
	}
	if (!sync.have_state) {
		ret = tree_join_find(&src, &pub, manifest_digest, &walk,
				     &join_pub, join_digest,
				     sizeof(join_digest));
		if (ret < 0)
			goto out;
		have_join_pub = !ret;
		walked = true;
		ret = 0;
	}
	if (tree_join_due(&sync, have_join_pub ? &join_pub : &pub)) {
		ret = tree_join(&src, &sync,
				have_join_pub ? &join_pub : &pub,
				have_join_pub ? join_digest : manifest_digest);
		if (ret)
			goto out;
		joined = true;
	}
	/* A dry run that joined wrote no record to resume from. */
	if (!(joined && sync.dry_run))
		ret = tree_outcomes_resume(sync.state.last_seq,
					   sync.history_root);
	if (ret) {
		tree_sync_report_error("outcomes_check", NULL, ret);
		goto out;
	}
	/* A node without a state has its walk from tree_join_find(). */
	if (!walked)
		ret = tree_walk_back(&src, &pub, manifest_digest,
				     sync.state.last_seq, 0, &walk);
	if (ret) {
		if (!tree_failure.phase)
			tree_sync_report_error("segment_walk", NULL, ret);
		goto out;
	}
	ret = tree_walk_forward(&src, &sync, &walk, &pub, manifest_digest);
	if (ret) {
		if (!tree_failure.phase)
			tree_sync_report_error("operation_apply", NULL, ret);
		goto out;
	}
	/* A run of operations without a match at the end moved the cursor. */
	if (!sync.dry_run) {
		ret = tree_state_write(&sync.state, &sync.adds);
		if (ret) {
			tree_sync_report_error("tree_state_commit_final", NULL, ret);
			goto out;
		}
	} else {
		/* A join is due only to a node that has processed nothing. */
		sync.state.last_seq = joined ? 0 : sync.dry_seq;
	}
out:
	ret = tree_sync_end(report_path, &sync, ret, cfg->answer, NULL);
	tree_adds_free(&sync.adds);
	tree_walk_free(&walk);
	tree_publication_free(&join_pub);
	tree_publication_free(&pub);
	tree_source_clear(&src);
	return ret;
}

static int package_uninstall(const struct bpm_state_entry *st)
{
	int store, ret;

	store = package_store_open();
	/* As for a package directory that is gone: nothing left to unload. */
	if (store == -ENOENT)
		return 0;
	if (store < 0)
		return store;
	ret = bpm_uninstall_at(store, st);
	close(store);
	return ret;
}

static int package_apply(const struct bpm_state_entry *entry,
			 enum bpm_member_action action)
{
	int store, ret;

	store = package_store_open();
	if (store < 0)
		return store;
	ret = bpm_install_apply(store, entry, action);
	close(store);
	return ret;
}

static int package_discard(const struct bpm_state_entry *entry)
{
	int root, ret;

	root = state_root_open();
	if (root < 0)
		return root;
	ret = bpm_install_discard(root, entry);
	close(root);
	return ret;
}

static int package_state_index(const struct bpm_state_entry *state, int n,
			       const char *name)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(state[i].name, name))
			return i;
	}
	return n;
}

static int package_resume_rollback(const struct bpm_state_entry *old,
				   const struct bpm_state_entry *next,
				   enum bpm_pending_phase phase)
{
	int ret = 0;

	if (phase == BPM_PENDING_UNDO) {
		ret = package_apply(next, BPM_MEMBER_UNDO);
		if (!ret)
			ret = bpm_pending_advance(phase, BPM_PENDING_RESTORE);
		if (ret)
			return ret;
	}
	if (old)
		ret = package_apply(old, BPM_MEMBER_LOAD);
	if (!ret)
		ret = bpm_pending_advance(BPM_PENDING_RESTORE, BPM_PENDING_PREPARE);
	if (!ret)
		ret = package_discard(next);
	return ret ? ret : bpm_pending_clear(BPM_PENDING_PREPARE);
}

static int package_rollback(const struct bpm_state_entry *old,
			    const struct bpm_state_entry *next,
			    enum bpm_pending_phase phase, int error)
{
	enum bpm_pending_phase undo = phase == BPM_PENDING_UNLOAD ?
		BPM_PENDING_RESTORE : BPM_PENDING_UNDO;
	int ret;

	ret = bpm_pending_advance(phase, undo);
	if (!ret)
		ret = package_resume_rollback(old, next, undo);
	if (ret)
		bpm_err("bpm: rollback of %s %s is pending: %s",
			next->name, next->version, strerror(-ret));
	return error;
}

/*
 * An unload directive only accepts its own payload. Commit the phase
 * boundary before loading any replacement that could share its name.
 */
static int package_resume_install(struct bpm_state_entry *state, int *n,
				  const struct bpm_state_entry *next,
				  enum bpm_pending_phase phase, int i)
{
	const struct bpm_state_entry *old = i < *n ? &state[i] : NULL;
	int ret;

	if (old && !strcmp(old->version, next->version))
		return bpm_pending_clear(phase);
	if (i == BPM_MAX_STATE)
		return -E2BIG;
	if (phase == BPM_PENDING_UNLOAD) {
		ret = old ? package_apply(old, BPM_MEMBER_UNLOAD) : 0;
		if (ret)
			return package_rollback(old, next, phase, ret);
		ret = bpm_pending_advance(phase, BPM_PENDING_LOAD);
		if (ret)
			return ret;
	}
	ret = package_apply(next, BPM_MEMBER_LOAD);
	if (ret)
		return package_rollback(old, next, BPM_PENDING_LOAD, ret);
	state[i] = *next;
	*n += i == *n;
	ret = bpm_state_write(state, *n);
	return ret ? ret : bpm_pending_clear(BPM_PENDING_LOAD);
}

static int package_resume_remove(struct bpm_state_entry *state, int *n,
				 const struct bpm_state_entry *entry, int i)
{
	int ret;

	if (i == *n)
		return bpm_pending_clear(BPM_PENDING_REMOVE);
	if (strcmp(state[i].version, entry->version))
		return -ESTALE;
	ret = package_uninstall(entry);
	if (ret)
		return ret;
	memmove(&state[i], &state[i + 1], (size_t)(*n - i - 1) * sizeof(*state));
	--*n;
	ret = bpm_state_write(state, *n);
	return ret ? ret : bpm_pending_clear(BPM_PENDING_REMOVE);
}

static int package_resume(struct bpm_state_entry *state, int *n,
			  const char *uninstall)
{
	enum bpm_pending_phase phase;
	struct bpm_state_entry next;
	int i, ret;

	ret = bpm_pending_read(&next, &phase);
	if (ret <= 0)
		return ret;
	i = package_state_index(state, *n, next.name);
	if (phase == BPM_PENDING_PREPARE) {
		if (i < *n && !strcmp(state[i].version, next.version))
			return -ESTALE;
		ret = package_discard(&next);
		return ret ? ret : bpm_pending_clear(phase);
	}
	if (phase == BPM_PENDING_REMOVE) {
		ret = package_resume_remove(state, n, &next, i);
		return ret ? ret : uninstall && !strcmp(next.name, uninstall);
	}
	if (phase == BPM_PENDING_UNDO || phase == BPM_PENDING_RESTORE)
		return package_resume_rollback(i < *n ? &state[i] : NULL,
					       &next, phase);
	return package_resume_install(state, n, &next, phase, i);
}

static const struct help_item bpm_subcmds[] = {
	{ "config", "register OCI repositories (target); build a config update (operator)" },
	{ "repo", "refresh the signed indexes of the registered sources (target)" },
	{ "tree", "sync the signed upatch tree (target); publish and show it (operator)" },
	{ "key", "add, fingerprint and list package certificates" },
	{ "pull", "download a package into the current directory" },
	{ "info", "print a package's README, upatches or initial data" },
	{ "push", "publish a package and its signed index entry (operator)" },
	{ "import", "check another publisher's package and sign it again (operator)" },
	{ "index", "list the packages of another publisher's signed index (operator)" },
	{ "build", "build a signed package from a Beefile (operator)" },
	{ "install", "download and activate a package (target)" },
	{ "upgrade", "activate the newer versions the cached indexes offer (target)" },
	{ "list", "list the installed packages (target)" },
	{ "uninstall", "unload and remove an installed package (target)" },
};

static const struct help_item bpm_target_subcmds[] = {
	{ "config", "register OCI repositories" },
	{ "repo", "refresh the signed indexes of the registered sources" },
	{ "tree", "sync the signed upatch tree" },
	{ "key", "add, fingerprint and list package certificates" },
	{ "pull", "download a package into the current directory" },
	{ "info", "print a package's README, upatches or initial data" },
	{ "install", "download and activate a package" },
	{ "upgrade", "activate the newer versions the cached indexes offer" },
	{ "list", "list the installed packages" },
	{ "uninstall", "unload and remove an installed package" },
};

/*
 * Operator-only subcommands live in shirudo-build; hand the bpm argument
 * vector over unchanged so the helper parses it itself.
 */
static int bpm_exec_operator(const char *sub, int argc, const char **argv)
{
	char label[64];

	if (strsprintf(label, sizeof(label), "bpm %s", sub) < 0)
		return bpm_fail(sub, -E2BIG);
	return build_forward(label, (const char *const[]){ "bpm", sub, NULL },
			     argc - 2, argv + 2);
}

#define BPM_EXAMPLES							\
	"Examples:\n"							\
	"  shirudo bpm install upstream/kernel-obs\n"			\
	"  shirudo bpm list --json\n"					\
	"  shirudo help bpm install"

static const struct help bpm_target_help = {
	.usage = "shirudo bpm <subcommand> [<args>...]",
	.summary = "Install, upgrade and remove signed packages of upatches "
		   "from OCI\nregistries.",
	.sections = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_target_subcmds),
	},
	.n_sections = 1,
	.footer = BPM_EXAMPLES,
};

static const struct help bpm_operator_help = {
	.usage = "shirudo bpm <subcommand> [<args>...]",
	.summary = "Install, upgrade and remove signed packages of upatches "
		   "from OCI\nregistries on a target, and build and publish "
		   "them on the operator host.",
	.sections = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_subcmds),
	},
	.n_sections = 1,
	.footer = BPM_EXAMPLES,
};

/*
 * A package is installed, upgraded and removed on an enforcing target
 * only. 0 there, else the exit status, after the message.
 */
static int bpm_needs_enforcement(const char *action)
{
	int ret = enforcement_active();

	if (ret > 0)
		return 0;
	if (ret < 0)
		return bpm_fail(action, ret);
	bpm_err("bpm %s: enforcement is not active; run `shirudo init` first",
		action);
	return 1;
}

static int bpm_finish(int lock, int ret, const char *action)
{
	if (lock >= 0) {
		flock(lock, LOCK_UN);
		close(lock);
	}
	curl_global_cleanup();
	return ret ? bpm_fail(action, ret) : 0;
}

static const struct help_item bpm_key_subcmds[] = {
	{ "add", "trust a package certificate and print its fingerprint (target)" },
	{ "fingerprint", "print the SHA-256 fingerprint of a certificate's SPKI" },
	{ "list", "list the fingerprints of the trusted package certificates" },
};

enum bpm_key_list_opt {
	KEY_LIST_JSON,
};

static const struct opt_spec bpm_key_list_opts[] = {
	[KEY_LIST_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help bpm_key_help = {
	.usage = "shirudo bpm key <subcommand> [<args>...]",
	.summary = "Trust, fingerprint and list the certificates packages "
		   "are signed under.",
	.sections = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_key_subcmds),
	},
	.n_sections = 1,
	.footer = "Examples:\n"
		  "  shirudo bpm key fingerprint ./kernel-obs-1.0.0.bee\n"
		  "  shirudo bpm key list",
};

static const struct help bpm_key_add_help = {
	.usage = "shirudo bpm key add <cert.der|package>",
	.summary = "Trust the certificate a file holds, or the one a package "
		   "carries, for\npackages, and print its fingerprint. A "
		   "package is a local .bee file or an\noci:// reference. "
		   "The certificate goes into /var/lib/shirudo/keys. Runs on\n"
		   "a target.",
	.footer = "Examples:\n"
		  "  shirudo bpm key add upstream.der\n"
		  "  shirudo bpm key add oci://quay.io/namespace/kernel-obs:1.0.0",
};

static const struct help bpm_key_fingerprint_help = {
	.usage = "shirudo bpm key fingerprint <cert.der|package>",
	.summary = "Print the SHA-256 fingerprint of a certificate's SPKI: "
		   "of the certificate\na file holds, or of the one a "
		   "package carries. A package is a local .bee\nfile or an "
		   "oci:// reference.",
	.footer = "Examples:\n"
		  "  shirudo bpm key fingerprint ./kernel-obs-1.0.0.bee",
};

static const struct help bpm_key_list_help = {
	.usage = "shirudo bpm key list [--json]",
	.summary = "List the fingerprints of the package certificates in "
		   "/var/lib/shirudo/keys.",
	.sections = (const struct help_section[]) {
		HELP_OPTIONS("options:", bpm_key_list_opts),
	},
	.n_sections = 1,
	.footer = "Examples:\n"
		  "  shirudo bpm key list --json",
};

static int cmd_bpm_key(int argc, const char **argv)
{
	size_t len = 0, cap = 0, n;
	const char *sub, *source;
	struct opt_parser p;
	__u8 *der = NULL;
	char hex[65], label[32];
	int ret;

	if (argc < 2 || is_help(argv[1])) {
		print_help(&bpm_key_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(bpm_key_subcmds,
				  ARRAY_SIZE(bpm_key_subcmds));
		return 0;
	}
	if (is_list_opts(argv[1]))
		return 0;
	sub = resolve_subcommand("bpm key", argv[1], bpm_key_subcmds,
				 ARRAY_SIZE(bpm_key_subcmds));
	if (!sub)
		return EXIT_USAGE;
	if (!strcmp(sub, "list")) {
		OPT_INIT(&p, "bpm key list", bpm_key_list_opts,
			 &bpm_key_list_help, argc, argv, 2);
		ret = bpm_args(&p, NULL, NULL, 0, 0, NULL, &n);
		if (ret != OPT_END)
			return bpm_exit(ret);
		ret = list_keys(opt_given(&p, KEY_LIST_JSON));
		return ret ? bpm_fail("key list", ret) : 0;
	}
	if (!strcmp(sub, "add"))
		opt_init(&p, "bpm key add", NULL, 0, &bpm_key_add_help, argc,
			 argv, 2);
	else
		opt_init(&p, "bpm key fingerprint", NULL, 0,
			 &bpm_key_fingerprint_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, &source, 1, 1,
		       "a certificate, a .bee package or an oci:// reference",
		       &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (!strcmp(sub, "add") && image_config_active()) {
		bpm_err("bpm key add: in image mode, add vouched BPF signers to the signed config selected for boot, then reboot to enroll them");
		return 1;
	}
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	if (strsprintf(label, sizeof(label), "bpm key %s", sub) < 0)
		return bpm_fail("key", -ENAMETOOLONG);
	ret = key_source_read(label, source, &der, &len, &cap);
	if (!ret) {
		/*
		 * add installs what a trusted set takes: a DER certificate
		 * with an ML-DSA-87 key. fingerprint reads any certificate.
		 */
		if (!strcmp(sub, "add"))
			ret = keys_require_mldsa87(der, len, source);
		if (!ret)
			ret = key_fingerprint(der, len, hex);
		if (!ret && !strcmp(sub, "add")) {
			ret = install_key(der, len);
			if (!ret)
				pr_audit("bpm key add: package certificate %s trusted, from %s",
					 hex, source);
		}
		if (!ret)
			puts(hex);
		xfree(der, cap);
	}
	return bpm_finish(-1, ret, !strcmp(sub, "add") ?
			  "key add" : "key fingerprint");
}

/* The package index and the state take over a MiB between them. */
struct bpm_tables {
	struct bpm_index_entry	entries[BPM_MAX_ENTRIES];
	struct bpm_state_entry	state[BPM_MAX_STATE];
};

static int with_tables(int (*fn)(const char *, struct bpm_tables *),
		       const char *arg, const char *what)
{
	struct bpm_tables *t;
	int ret;

	t = xcalloc(1, sizeof(*t));
	if (!t)
		return bpm_fail(what, -ENOMEM);
	ret = fn(arg, t);
	xfree(t, sizeof(*t));
	return ret;
}

static int package_next(struct bpm_state_entry *next, const char *source,
			const struct bpm_index_entry *selected)
{
	bpm_copy_string(next->name, sizeof(next->name), selected->name);
	bpm_copy_string(next->version, sizeof(next->version), selected->version);
	bpm_copy_string(next->source, sizeof(next->source), source);
	return strsprintf(next->path, sizeof(next->path), "%s/%s/%s",
			  BPM_PACKAGES_DIR, next->name, next->version) < 0 ?
		-ENAMETOOLONG : 0;
}

static int bpm_install(const char *ref, struct bpm_tables *t)
{
	char source[BPM_MAX_NAME], name[BPM_MAX_NAME], version[BPM_MAX_NAME];
	struct bpm_index_entry *entries = t->entries;
	struct bpm_state_entry *state = t->state;
	bool direct = str_has_prefix(ref, "oci://");
	struct bpm_index_entry selected;
	struct bpm_state_entry next;
	struct bpm_source source_cfg;
	int n_entries, n_state, lock, ret, i;

	ret = bpm_needs_enforcement("install");
	if (ret)
		return ret;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	lock = with_bpm_lock();
	if (lock < 0)
		return bpm_finish(-1, lock, "lock");
	ret = bpm_state_read(state, &n_state);
	if (!ret)
		ret = package_resume(state, &n_state, NULL);
	if (ret)
		return bpm_finish(lock, ret, "resume package change");
	if (direct) {
		ret = prepare_direct_install(ref, &source_cfg, &selected);
	} else {
		ret = parse_package_ref(ref, source, sizeof(source), name,
					sizeof(name), version, sizeof(version));
	}
	if (ret)
		return bpm_finish(lock, ret, "install");
	for (i = 0; i < n_state; i++) {
		if (!strcmp(state[i].name, direct ? selected.name : name))
			/*
			 * Installation is idempotent by package name.
			 * This also avoids contacting the repository
			 * for a package that is already active.  Use
			 * `bpm upgrade` to change versions.
			 */
		{
			pr_info("bpm install: %s %s is already installed",
				state[i].name, state[i].version);
			return bpm_finish(lock, 0, "install");
		}
	}
	if (!direct) {
		ret = load_source(source, &source_cfg);
		if (!ret)
			ret = load_cached_index(source, entries, &n_entries);
		if (!ret)
			ret = find_entry(entries, n_entries, name,
					 version[0] ? version : NULL, &selected);
	}
	if (ret)
		return bpm_finish(lock, ret, "install");
	if (n_state >= BPM_MAX_STATE)
		return bpm_finish(lock, -E2BIG, "install");
	ret = package_next(&next, direct ? "direct" : source, &selected);
	if (!ret)
		ret = package_install(&source_cfg, &selected, &next);
	if (!ret)
		ret = package_resume(state, &n_state, NULL);
	if (!ret)
		pr_audit("bpm install: %s %s installed from %s", next.name,
			 next.version, direct ? ref : next.source);
	return bpm_finish(lock, ret, "install");
}

static int bpm_upgrade(const char *unused, struct bpm_tables *t)
{
	struct bpm_state_entry *state = t->state;
	int n_state, lock, ret, i;

	ret = bpm_needs_enforcement("upgrade");
	if (ret)
		return ret;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	lock = with_bpm_lock();
	if (lock < 0)
		return bpm_finish(-1, lock, "lock");
	ret = bpm_state_read(state, &n_state);
	if (!ret)
		ret = package_resume(state, &n_state, NULL);
	if (ret)
		return bpm_finish(lock, ret, "resume package change");
	for (i = 0; i < n_state; i++) {
		struct bpm_index_entry *entries = t->entries, selected;
		char old[BPM_MAX_NAME];
		struct bpm_source source_cfg;
		struct bpm_state_entry next;
		int n_entries;

		if (!strcmp(state[i].source, "direct"))
			continue;
		ret = load_source(state[i].source, &source_cfg);
		if (!ret)
			ret = load_cached_index(state[i].source, entries, &n_entries);
		if (!ret)
			ret = find_entry(entries, n_entries, state[i].name, NULL,
					 &selected);
		if (ret == -ENOENT) {
			ret = 0;
			continue;
		}
		if (ret)
			break;
		if (bpm_semver_compare(selected.version, state[i].version) <= 0)
			continue;
		bpm_copy_string(old, sizeof(old), state[i].version);
		ret = package_next(&next, state[i].source, &selected);
		if (!ret)
			ret = package_install(&source_cfg, &selected, &next);
		if (!ret)
			ret = package_resume(state, &n_state, NULL);
		if (ret)
			break;
		pr_audit("bpm upgrade: %s upgraded from %s to %s", next.name,
			 old, next.version);
	}
	return bpm_finish(lock, ret, "upgrade");
}

enum bpm_info_opt {
	INFO_ALL,
	INFO_JSON,
};

static const struct opt_spec bpm_info_opts[] = {
	[INFO_ALL] = { "--all", 0, 0, NULL,
		"with upatches: the .unload.upatch directives too" },
	[INFO_JSON] = { "--json", 0, 0, NULL,
		"with data: print one JSON document" },
};

static const struct help_section bpm_info_sections[] = {
	HELP_OPTIONS("options:", bpm_info_opts),
};

static const struct help bpm_info_help = {
	.usage	    = "shirudo bpm info <package>\n"
		      "       shirudo bpm info upatches <package> [--all]\n"
		      "       shirudo bpm info data <package> <upatch-member> "
		      "[--json]",
	.summary    = "Print a package's README.md, list its upatches, or "
		      "decode the BPF\n.rodata initial data through its BTF "
		      "types. A package is a local .bee\nfile or an oci:// "
		      "reference.",
	.sections   = bpm_info_sections,
	.n_sections = ARRAY_SIZE(bpm_info_sections),
	.footer     = "Examples:\n"
		      "  shirudo bpm info ./kernel-obs-1.0.0.bee\n"
		      "  shirudo bpm info upatches ./kernel-obs-1.0.0.bee --all\n"
		      "  shirudo bpm info data ./kernel-obs-1.0.0.bee "
		      "upatches/kernel-obs.upatch --json",
};

enum bpm_tree_sync_opt {
	TREE_SYNC_DRY_RUN,
	TREE_SYNC_REPORT,
};

static const struct opt_spec bpm_tree_sync_opts[] = {
	[TREE_SYNC_DRY_RUN] = { "--dry-run", 0, 0, NULL,
		"say what would change without changing it" },
	[TREE_SYNC_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report there; - is standard output" },
};

static const struct help_item bpm_tree_subcmds[] = {
	{ "sync", "apply the configured tree (target)" },
	{ "create", "publish a tree without operations (operator)" },
	{ "append", "publish a package's tree entries (operator)" },
	{ "merge", "copy what a merged tree's sources published (operator)" },
	{ "show", "print a verified publication (operator)" },
};

static const struct help_item bpm_tree_target_subcmds[] = {
	{ "sync", "apply the configured tree" },
};

static const struct help bpm_tree_help = {
	.usage	    = "shirudo bpm tree <subcommand> [<args>...]",
	.summary    = "Apply the signed upatch tree on a target, or publish "
		      "and read it on the\noperator host. create, append, "
		      "merge and show run in the shirudo-build\nhelper.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_tree_subcmds),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree sync --dry-run\n"
		      "  shirudo help bpm tree append",
};

static const struct help bpm_tree_target_help = {
	.usage	    = "shirudo bpm tree <subcommand> [<args>...]",
	.summary    = "Apply the signed upatch tree.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_tree_target_subcmds),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree sync --dry-run",
};

static const struct help bpm_tree_sync_help = {
	.usage	    = "shirudo bpm tree sync [--dry-run] [--report <path>]",
	.summary    = "Apply the operations of the configured upatch tree "
		      "that this target has\nnot applied yet: load and unload "
		      "its upatches. Runs on a target.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", bpm_tree_sync_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm tree sync --dry-run\n"
		      "  shirudo bpm tree sync --report /run/shirudo/tree-sync.json",
};

static const struct help bpm_pull_help = {
	.usage	 = "shirudo bpm pull oci://<registry>/<repository>:<tag>",
	.summary = "Download a package into the current directory.",
	.footer	 = "Examples:\n"
		   "  shirudo bpm pull oci://quay.io/namespace/kernel-obs:1.0.0",
};

static const struct help_item bpm_repo_subcmds[] = {
	{ "update", "refresh the signed index of a source, or of all" },
};

static const struct help bpm_repo_help = {
	.usage	    = "shirudo bpm repo <subcommand> [<args>...]",
	.summary    = "Refresh the signed indexes of the registered sources.",
	.sections   = (const struct help_section[]) {
		HELP_ITEMS("subcommands:", bpm_repo_subcmds),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo bpm repo update",
};

static const struct help bpm_repo_update_help = {
	.usage	    = "shirudo bpm repo update [<source>]",
	.summary    = "Refresh the signed index of one registered source, or "
		      "of all of them.\nRuns on a target.",
	.footer	    = "Examples:\n"
		      "  shirudo bpm repo update\n"
		      "  shirudo bpm repo update upstream",
};

static const struct help bpm_install_help = {
	.usage	 = "shirudo bpm install <source>/<name>[@<version>]\n"
		   "       shirudo bpm install oci://<registry>/<repository>:<tag>",
	.summary = "Download a package from a registered source or a "
		   "registry, verify it\nand load its upatches. Runs on a "
		   "target.",
	.footer	 = "Examples:\n"
		   "  shirudo bpm install upstream/kernel-obs\n"
		   "  shirudo bpm install upstream/kernel-obs@1.0.0",
};

enum bpm_list_opt {
	LIST_JSON,
};

static const struct opt_spec bpm_list_opts[] = {
	[LIST_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section bpm_list_sections[] = {
	HELP_OPTIONS("options:", bpm_list_opts),
};

static const struct help bpm_list_help = {
	.usage	    = "shirudo bpm list [--json]",
	.summary    = "List the installed packages. Runs on a target.",
	.sections   = bpm_list_sections,
	.n_sections = ARRAY_SIZE(bpm_list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo bpm list\n"
		      "  shirudo bpm list --json",
};

static const struct help bpm_uninstall_help = {
	.usage	 = "shirudo bpm uninstall <name>",
	.summary = "Unload the upatches of an installed package and remove "
		   "it. Runs on a\ntarget.",
	.footer	 = "Examples:\n"
		   "  shirudo bpm uninstall kernel-obs",
};

static const struct help bpm_upgrade_help = {
	.usage	 = "shirudo bpm upgrade",
	.summary = "Activate the newer package versions the cached indexes "
		   "offer. Runs on a\ntarget.",
	.footer	 = "Examples:\n"
		   "  shirudo bpm repo update && shirudo bpm upgrade",
};

enum bpm_info_show {
	INFO_SHOW_README,	/* <package> */
	INFO_SHOW_UPATCHES,	/* upatches <package> */
	INFO_SHOW_DATA,		/* data <package> <upatch-member> */
};

static enum bpm_info_show bpm_info_show(const char *word)
{
	if (!strcmp(word, "upatches"))
		return INFO_SHOW_UPATCHES;
	if (!strcmp(word, "data"))
		return INFO_SHOW_DATA;
	return INFO_SHOW_README;
}

/* Whether the words and options of bpm info go together, saying why not. */
static bool bpm_info_usage_ok(const struct opt_parser *p,
			      enum bpm_info_show show, const char **args,
			      size_t n)
{
	if (show == INFO_SHOW_UPATCHES && n != 2)
		opt_usage(p, "upatches takes <package>");
	else if (show == INFO_SHOW_DATA && n != 3)
		opt_usage(p, "data takes <package> <upatch-member>");
	else if (show == INFO_SHOW_README && n != 1)
		opt_usage(p, "unexpected argument '%s'", args[1]);
	else if (opt_given(p, INFO_ALL) && show != INFO_SHOW_UPATCHES)
		opt_usage(p, "--all goes with upatches alone");
	else if (opt_given(p, INFO_JSON) && show != INFO_SHOW_DATA)
		opt_usage(p, "--json goes with data alone");
	else
		return true;
	return false;
}

static int bpm_info_cmd(int argc, const char **argv)
{
	const char *args[3] = {};
	enum bpm_info_show show;
	struct opt_parser p;
	size_t n;
	int ret;

	OPT_INIT(&p, "bpm info", bpm_info_opts, &bpm_info_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, args, 1, 3, "a package", &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	show = bpm_info_show(args[0]);
	if (!bpm_info_usage_ok(&p, show, args, n))
		return EXIT_USAGE;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	switch (show) {
	case INFO_SHOW_UPATCHES:
		ret = print_package_upatches(args[1],
					     opt_given(&p, INFO_ALL));
		break;
	case INFO_SHOW_DATA:
		ret = print_package_upatch_data(args[1], args[2],
						opt_given(&p, INFO_JSON));
		break;
	default:
		ret = print_package_readme(args[0]);
		break;
	}
	return bpm_finish(-1, ret, "info");
}

/*
 * Leaving a tree. A node told to follow another tree than the one its
 * state names takes away what the old tree loaded, measures that it left
 * and drops the old tree's state, so that the sync after it joins the new
 * tree as a node without a state does. BPM_TREE_LEAVING_PATH records the
 * leave before the first of these steps, once a scan has shown that the
 * node can tell what the tree loaded, and goes after the last, and a
 * sync that finds it finishes that leave before anything else, whatever
 * the node is told to follow by then.
 */
struct tree_leave_item {
	char name[UPATCH_NAME_MAX + 1];
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	__u32 type;
};

static int tree_leave_item_cmp(const void *a, const void *b)
{
	const struct tree_leave_item *x = a, *y = b;

	return strcmp(x->name, y->name);
}

/* Whether blob is still what the cache fetched under the name file. */
static bool tree_artifact_intact(const char *file, const void *blob, size_t len)
{
	char hex[65];

	return !bpm_sha256_hex(blob, len, hex, sizeof(hex)) &&
	       strlen(file) == strlen(hex) + strlen(".upatch") &&
	       !memcmp(file, hex, strlen(hex));
}

/*
 * Whether the upatch item names is the tree's to take away: loaded as the
 * tree loaded it, or archived as it without being loaded, which the next
 * boot would restore.
 */
static int tree_leave_item_held(const struct tree_leave_item *item)
{
	int ret;

	if (!upatch_name_valid(item->name))
		return 0;
	ret = upatch_loaded_as(item->name, item->type, item->payload);
	return ret ? ret : upatch_archived_as(item->name, item->payload);
}

/*
 * 1 when blob is a upatch the tree loaded that is still loaded as the
 * tree loaded it, or still archived as it, which item then names, 0 when
 * it is neither, -errno when what its name holds cannot be read.
 */
static int tree_leave_item_parse(const void *blob, size_t len,
				 struct tree_leave_item *item)
{
	struct upatch u;
	int ret = 0;

	if (len > UPATCH_FILE_MAX || upatch_open_memory(blob, len, &u))
		return 0;
	if (!upatch_is_unload(&u)) {
		upatch_header_name(&u, item->name);
		memcpy(item->payload, u.hdr.payload_sha256,
		       sizeof(item->payload));
		item->type = u.hdr.type;
		ret = tree_leave_item_held(item);
	}
	upatch_close(&u);
	return ret;
}

/*
 * tree_leave_item_parse() of the artifact the cache holds as file. What
 * the tree fetched names what it may have loaded, and upatch_leave()
 * takes away only what the archive records as that tree's. An artifact
 * that cannot be read, or is no longer the bytes its name addresses, may
 * name such a upatch: it fails the leave and sets *damaged, for a repair
 * of the cache. One that is intact and no upatch never loaded: the cache
 * takes a blob before it is checked.
 */
static int tree_leave_item_of(const char *file, struct tree_leave_item *item,
			      bool *damaged)
{
	char path[PATH_MAX];
	size_t len;
	__u8 *blob;
	int ret;

	if (strsprintf(path, sizeof(path), "%s/%s", BPM_TREE_ARTIFACTS_DIR,
		       file) < 0)
		return -ENAMETOOLONG;
	ret = read_file(path, BPM_MAX_PACKAGE_BYTES, &blob, &len);
	if (ret) {
		*damaged = true;
	} else {
		if (tree_artifact_intact(file, blob, len)) {
			ret = tree_leave_item_parse(blob, len, item);
		} else {
			*damaged = true;
			ret = -EKEYREJECTED;
		}
		xfree(blob, len + 1);
	}
	if (ret < 0)
		bpm_err("bpm tree sync: cannot tell whether cached artifact %s is loaded: %s",
			path, strerror(-ret));
	return ret;
}

/*
 * The upatches a leave unloads, sorted by name, each once. *damaged is set
 * when the pass failed on an artifact the cache no longer holds whole.
 */
static int tree_leave_items(struct tree_leave_item **out, size_t *n_out,
			    bool *damaged)
{
	struct tree_leave_item *items, item;
	struct dirent *entry;
	size_t n = 0, i, len;
	int ret = 0, loaded;
	DIR *dir;

	*out = NULL;
	*n_out = 0;
	*damaged = false;
	dir = opendir(BPM_TREE_ARTIFACTS_DIR);
	if (!dir)
		return errno == ENOENT ? 0 : -errno;
	items = xcalloc(MEASURED_MAX, sizeof(*items));
	if (!items) {
		closedir(dir);
		return -ENOMEM;
	}
	while (!ret) {
		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			ret = -errno;
			break;
		}
		len = strlen(entry->d_name);
		if (len <= strlen(".upatch") ||
		    strcmp(entry->d_name + len - strlen(".upatch"), ".upatch"))
			continue;
		loaded = tree_leave_item_of(entry->d_name, &item, damaged);
		if (loaded < 0)
			ret = loaded;
		if (loaded != 1)
			continue;
		/* A upatch the tree fetched under two digests is one upatch. */
		for (i = 0; i < n && strcmp(items[i].name, item.name); i++)
			;
		if (i < n)
			continue;
		if (n == MEASURED_MAX)
			ret = -E2BIG;
		else
			items[n++] = item;
	}
	closedir(dir);
	if (ret) {
		xfree(items, MEASURED_MAX * sizeof(*items));
		return ret;
	}
	qsort(items, n, sizeof(*items), tree_leave_item_cmp);
	*out = items;
	*n_out = n;
	return 0;
}

/*
 * Fetch the artifact a names again when the cache holds a file under its
 * name that is no longer what was fetched. An artifact the cache does not
 * hold is none the tree loaded.
 */
static int tree_artifact_repair(const struct tree_artifact *a)
{
	char cache[PATH_MAX];
	const char *layer;

	if (tree_artifact_path(a, cache, sizeof(cache), &layer) ||
	    access(cache, F_OK) || tree_artifact_cached(cache, layer))
		return 0;
	return tree_artifact_fetch(a, cache);
}

static int tree_segment_repair(const struct tree_publication *pub)
{
	int ret = 0;

	for (int i = 0; i < pub->n_operations && !ret; i++)
		ret = tree_artifact_repair(&pub->operations[i].artifact);
	return ret;
}

/*
 * The artifacts of the snapshot that first names, the segment a repair
 * walked back to: what a node that joined there fetched in place of the
 * segments before it. The first segment of a tree names none.
 */
static int tree_snapshot_repair(struct tree_source *src,
				const struct tree_publication *first)
{
	struct tree_publication snap = {};
	int ret;

	if (!tree_names_snapshot(first))
		return 0;
	ret = tree_snapshot_fetch(src, first, &snap);
	if (!ret)
		ret = tree_segment_repair(&snap);
	tree_publication_free(&snap);
	return ret;
}

/*
 * A cached artifact that is no longer the bytes its name addresses tells
 * a leave nothing about what the tree loaded, and no sync fetches the
 * artifact of an applied operation again. The operations of the tree name
 * each artifact with its repository, so the node reads the tree again
 * where its state says it last synced it, from where it joined, and
 * fetches such a file from there: from the first segment, or from the
 * segment its join point lies in, with the snapshot that segment names
 * for the segments before it, which the node never read. What is in
 * effect at the join point was in effect at that segment's base or is one
 * of its operations, so the two hold every artifact the join applied.
 * A newer snapshot cannot stand for the segments since, because the cache
 * keeps the artifact of an operation that is no longer in effect and a
 * snapshot leaves that operation out. The publication at the tag is held
 * to its signature and the others to their chain alone: what is fetched
 * is held to the digest in its name, whichever publication named it.
 */
static int tree_cache_repair(void)
{
	char digest[BPM_MAX_DIGEST], seg_digest[BPM_MAX_DIGEST];
	struct tree_publication pub = {};
	struct tree_source src = {};
	struct tree_walk walk = {};
	struct tree_state state;
	int ret;

	ret = tree_state_read(&state);
	if (ret)
		return ret;
	if (!state.endpoint[0])
		return -ENOENT;
	pr_warn("bpm tree sync: reading tree %s again at %s for the artifacts its cache no longer holds whole",
		state.tree_id, state.endpoint);
	ret = tree_source_open(state.endpoint, &src);
	if (!ret)
		ret = tree_fetch_signed(&src, state.reference, &pub, digest,
					sizeof(digest));
	if (!ret)
		ret = tree_publication_expected(&pub, state.tree_id);
	if (!ret)
		ret = tree_walk_back(&src, &pub, digest, state.join_seq,
				     state.join_seq, &walk);
	for (size_t i = walk.n; !ret && i-- > 0;) {
		const struct tree_publication *at = &pub;
		struct tree_publication seg = {};

		if (i) {
			ret = tree_walk_segment(&src, &walk.segments[i], &seg,
						seg_digest, sizeof(seg_digest));
			at = &seg;
		}
		if (!ret && i == walk.n - 1)
			ret = tree_snapshot_repair(&src, at);
		if (!ret)
			ret = tree_segment_repair(at);
		tree_publication_free(&seg);
	}
	tree_walk_free(&walk);
	tree_publication_free(&pub);
	tree_source_clear(&src);
	return ret;
}

/*
 * tree_leave_items(), with a repair of the cache and a second pass when
 * the first one failed on a damaged artifact. The second pass decides: a
 * repair that stopped early may have fetched what the leave needs.
 */
static int tree_leave_items_repaired(struct tree_leave_item **out,
				     size_t *n_out)
{
	bool damaged;
	int ret;

	ret = tree_leave_items(out, n_out, &damaged);
	if (!ret || !damaged)
		return ret;
	ret = tree_cache_repair();
	if (ret)
		pr_warn("bpm tree sync: the artifact cache was not repaired: %s",
			strerror(-ret));
	return tree_leave_items(out, n_out, &damaged);
}

static bool tree_leave_item_is_config(const struct tree_leave_item *item)
{
	struct upatch_config config;

	return item->type != UPATCH_TYPE_JAVA &&
	       !upatch_pin_config(item->name, &config);
}

static int tree_leave_unload(const char *tree)
{
	bool config[MEASURED_MAX];
	struct tree_leave_item *items;
	size_t n, i;
	int pass, ret;

	ret = tree_leave_items_repaired(&items, &n);
	if (ret)
		return ret;
	/*
	 * A base is refused while a config upatch of its is loaded: the
	 * tree's configs leave first. Which items are configs is read
	 * before either pass, as a config that left has no binding left.
	 */
	for (i = 0; i < n; i++)
		config[i] = tree_leave_item_is_config(&items[i]);
	for (pass = 0; pass < 2 && ret >= 0; pass++)
		for (i = 0; i < n && ret >= 0; i++)
			if (config[i] == !pass)
				ret = upatch_leave(tree, items[i].name,
						   items[i].type,
						   items[i].payload);
	xfree(items, MEASURED_MAX * sizeof(*items));
	return min(ret, 0);
}

/*
 * event = SHA256("shirudo-tree-leave\0" || last_seq || projection_root ||
 * tree_id). Measured once for a leave: a run that finds it as this boot's
 * last tree record has made the extend already. After a reboot the leave
 * is measured again, in a register that started from the old tree's root.
 */
static int tree_leave_measure_locked(const struct tree_leaving *l)
{
	__u8 root[32], event[32];
	struct json_emit e;
	char line[4096];
	int ret;

	ret = eventlog_tree_leave_last(l->tree_id, l->last_seq,
				       l->projection_root);
	if (ret)
		return min(ret, 0);
	if (hex_decode(l->projection_root, root, sizeof(root)))
		return -EINVAL;
	ret = chain_tree_leave_event(l->tree_id, l->last_seq, root, event);
	if (ret)
		return ret;
	e = (struct json_emit){ .buf = line, .cap = sizeof(line) };
	eventlog_record_open(&e, "tree_leave", event);
	json_obj_open_key(&e, "leave");
	json_kv_string(&e, "tree_id", l->tree_id);
	json_kv_int(&e, "last_seq", l->last_seq);
	json_kv_string(&e, "projection_root", l->projection_root);
	json_obj_close(&e);
	return tree_record_measure(&e, event);
}

static int tree_leave_measure(const struct tree_leaving *l)
{
	int lock, ret;

	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = tree_leave_measure_locked(l);
	eventlog_unlock(lock);
	return ret;
}

/* The mark that refuses an older publication of l's tree to a rejoin. */
static int tree_leave_mark(const struct tree_leaving *l)
{
	struct tree_left_mark dropped;
	struct tree_left *left;
	int ret;

	ret = tree_left_load(&left);
	if (ret)
		return ret;
	ret = tree_left_add(left, l, &dropped);
	if (!ret)
		ret = tree_left_write(left);
	if (!ret && dropped.tree_id[0])
		pr_warn("bpm tree sync: the node has left %d other trees since tree %s, so it no longer keeps that tree's mark: a rejoin of tree %s is not refused a publication older than generation %lld and seq %lld",
			TREE_LEFT_MAX, dropped.tree_id, dropped.tree_id,
			(__s64)dropped.generation, (__s64)dropped.last_seq);
	xfree(left, sizeof(*left));
	return ret;
}

static int tree_bpm_dir_open(void)
{
	int state, bpm;

	state = state_root_open();
	if (state < 0)
		return state;
	bpm = seal_open_child(state, "bpm", O_RDONLY | O_DIRECTORY);
	close(state);
	return bpm;
}

/*
 * The state of a node on the tree l joins, before its first operation:
 * the one a sync of that tree leaves when it stops there, which for a
 * join through a snapshot names the snapshot, so that the next sync goes
 * on with it as with any join that stopped.
 */
static int tree_leave_join(const struct tree_leaving *l)
{
	struct tree_state st;

	tree_state_start(&st, l->to);
	st.generation = l->join_generation;
	st.head_seq = l->join_head_seq;
	st.segment_base_seq = l->join_seq;
	bpm_copy_string(st.manifest_digest, sizeof(st.manifest_digest),
			l->join_manifest_digest);
	st.join_seq = l->join_seq;
	bpm_copy_string(st.join_history_root, sizeof(st.join_history_root),
			l->join_history_root);
	bpm_copy_string(st.join_manifest_digest,
			sizeof(st.join_manifest_digest),
			l->join_snapshot_digest);
	return tree_state_write(&st, &(struct tree_adds){});
}

/*
 * The rename takes the whole of the tree's state away at once, and the
 * state written after it names the tree the node joins, at the segment
 * the leave checked its join to start at: a sync finds the node on one
 * tree or the other, never on none, and a reboot starts from a zero tree
 * root.
 */
static int tree_leave_commit(const struct tree_leaving *l)
{
	int bpm, ret;

	bpm = tree_bpm_dir_open();
	if (bpm < 0)
		return bpm;
	ret = bpm_pkg_remove_at(bpm, BPM_TREE_LEFT_DIR_NAME);
	if (ret == -ENOENT)
		ret = 0;
	if (!ret && renameat(bpm, BPM_TREE_DIR_NAME, bpm,
			     BPM_TREE_LEFT_DIR_NAME) && errno != ENOENT)
		ret = -errno;
	if (!ret && fsync(bpm))
		ret = -errno;
	if (!ret) {
		ret = bpm_pkg_remove_at(bpm, BPM_TREE_LEFT_DIR_NAME);
		if (ret == -ENOENT)
			ret = 0;
	}
	close(bpm);
	return ret ? ret : tree_leave_join(l);
}

/* Whether the state is already the one tree_leave_join() writes for l. */
static bool tree_leave_joined(const struct tree_leaving *l)
{
	struct tree_state st;

	return !tree_state_read(&st) && !strcmp(st.tree_id, l->to);
}

static int tree_leave_forget(void)
{
	int bpm, ret = 0;

	bpm = tree_bpm_dir_open();
	if (bpm < 0)
		return bpm;
	if (unlinkat(bpm, BPM_TREE_LEAVING_NAME, 0) && errno != ENOENT)
		ret = -errno;
	if (!ret && fsync(bpm))
		ret = -errno;
	close(bpm);
	return ret;
}

/* The steps of a leave up to the state of the tree joined. */
static int tree_leave_steps(const struct tree_leaving *l, const char **phase)
{
	int ret = 0;

	if (!access(BPM_TREE_VAR_DIR, F_OK)) {
		*phase = "leave_unload";
		ret = tree_leave_unload(l->tree_id);
		if (!ret) {
			*phase = "leave_measure";
			ret = tree_leave_measure(l);
		}
		if (!ret) {
			*phase = "leave_mark";
			ret = tree_leave_mark(l);
		}
		if (!ret)
			*phase = "leave_commit";
	} else if (errno != ENOENT) {
		ret = -errno;
	}
	return ret ? ret : tree_leave_commit(l);
}

/*
 * Make, or finish, the leave l. A run that stops leaves l in place, and
 * the next one makes every step again: an unload finds nothing loaded, the
 * measurement finds its record, the mark is the same and the commit takes
 * away what is left. Once the tree's directory is gone only the commit
 * remains, and once the state names the tree joined only l is left to
 * remove: that state's directory is not the left tree's to take away.
 */
static int tree_leave_run(const struct tree_leaving *l)
{
	const char *phase = "leave_commit";
	int ret = 0;

	if (!tree_leave_joined(l))
		ret = tree_leave_steps(l, &phase);
	if (!ret)
		ret = tree_leave_forget();
	if (ret) {
		tree_sync_report_error(phase, NULL, ret);
		return ret;
	}
	pr_audit("bpm tree sync: left tree %s at seq %lld for tree %s",
		 l->tree_id, (__s64)l->last_seq, l->to);
	return 0;
}

/*
 * Where the node leaves its tree: at its state, or past an operation a
 * sync left in flight when that one counts as applied, which it does
 * with its line in the tree eventlog or its tree_op among this boot's
 * records. The leave then measures the cursor and the root the log holds.
 *
 * During a join that is not finished the cursor a sync moves is
 * join_cursor and last_seq stays 0, as tree_recover_pending() has it.
 * The state's root holds every operation up to join_cursor, the one a
 * kill between the state's write and the removal of pending.json left
 * in flight among them, and an operation past it moves the root and not
 * last_seq.
 */
static int tree_leave_point(const struct tree_state *state,
			    struct tree_leaving *l)
{
	__u8 digest[32], previous[32], next[32], replay[32];
	bool joining = tree_state_joining(state);
	struct tree_pending pending;
	bool applied = false;
	int ret;

	bpm_copy_string(l->tree_id, sizeof(l->tree_id), state->tree_id);
	bpm_copy_string(l->projection_root, sizeof(l->projection_root),
			state->projection_root);
	l->generation = state->generation;
	l->last_seq = state->last_seq;
	ret = tree_pending_read(&pending);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	if (pending.seq <= (joining ? state->join_cursor : state->last_seq))
		return 0;
	if (sha256_digest_decode(pending.operation_digest, digest) ||
	    hex_decode(state->projection_root, previous, sizeof(previous)))
		return -EINVAL;
	ret = sha256_2(previous, sizeof(previous), digest, sizeof(digest),
		       next);
	if (ret)
		return ret;
	ret = tree_event_replay(replay);
	if (!ret) {
		if (!memcmp(replay, next, sizeof(replay)))
			applied = true;
		else if (memcmp(replay, previous, sizeof(replay)))
			return -EKEYREJECTED;
	} else if (ret == -EINVAL) {
		return -EKEYREJECTED;
	} else if (ret != -ENOENT) {
		return ret;
	}
	if (!applied) {
		ret = eventlog_tree_op_measured(pending.seq,
						pending.operation_digest);
		if (ret < 0)
			return -EKEYREJECTED;
		applied = ret;
	}
	if (applied) {
		if (!joining)
			l->last_seq = pending.seq;
		hex_encode(next, sizeof(next), l->projection_root);
	}
	return 0;
}

/*
 * Where a join of a tree starts: the segment the node's state names
 * first and, for a join through a snapshot, the history root at that
 * segment's base and the digest of the snapshot's manifest.
 */
struct tree_join_point {
	struct tree_segment segment;
	char history_root[65];
	char snapshot_digest[SHA256_DIGEST_STR_SIZE];
};

/*
 * What a node that has applied nothing of a tree fetches before it joins
 * at tag: the snapshot of the publication tree_join_find() gives, or
 * without one every sealed segment back to seq 1. *at is where that join
 * starts, the publication with its snapshot or the tree's first segment.
 */
static int tree_join_check(struct tree_source *src,
			   const struct tree_publication *tag,
			   const char *tag_digest,
			   struct tree_join_point *at)
{
	const struct tree_publication *pub = tag;
	struct tree_publication snap = {}, found = {};
	char found_digest[BPM_MAX_DIGEST];
	struct tree_walk walk = {};
	int ret;

	*at = (struct tree_join_point){};
	ret = tree_join_find(src, tag, tag_digest, &walk, &found,
			     found_digest, sizeof(found_digest));
	if (ret < 0)
		goto out;
	if (!ret)
		pub = &found;
	ret = 0;
	if (tree_names_snapshot(pub)) {
		ret = tree_snapshot_fetch(src, pub, &snap);
		tree_publication_free(&snap);
		if (!ret) {
			bpm_copy_string(at->history_root,
					sizeof(at->history_root),
					pub->history_root);
			bpm_copy_string(at->snapshot_digest,
					sizeof(at->snapshot_digest),
					pub->snapshot_manifest_digest);
		}
	}
	if (!ret)
		at->segment = walk.segments[walk.n - 1];
out:
	tree_walk_free(&walk);
	tree_publication_free(&found);
	return ret;
}

/*
 * The node can join the tree it is told to follow, checked before it
 * leaves anything: a leave that could not be followed by a join would
 * end with the node's upatches gone and none in their place. *at is
 * where that join starts, as tree_join_check() gives it.
 */
static int tree_leave_check(const struct bpm_tree_config *cfg,
			    const struct tree_state *state,
			    struct tree_join_point *at)
{
	struct tree_publication pub = {};
	char digest[BPM_MAX_DIGEST];
	struct tree_source src = {};
	struct tree_left *left = NULL;
	int ret;

	ret = tree_source_open(cfg->endpoint, &src);
	if (!ret)
		ret = tree_fetch_signed(&src, cfg->reference, &pub, digest,
					sizeof(digest));
	if (!ret)
		ret = tree_expected_check(&pub, cfg);
	/* A config that names the tree is signed; a service's answer is not. */
	if (!ret && cfg->answer == TREE_ASSIGNED &&
	    !tree_publication_accepts(&pub, state->tree_id)) {
		bpm_err("bpm tree sync: tree %s does not accept nodes from tree %s",
			pub.tree_id, state->tree_id);
		ret = -EPERM;
	}
	if (!ret)
		ret = tree_left_load(&left);
	if (!ret)
		ret = tree_left_allows(left, &pub);
	if (!ret)
		ret = tree_join_check(&src, &pub, digest, at);
	xfree(left, sizeof(*left));
	tree_publication_free(&pub);
	tree_source_clear(&src);
	return ret;
}

/*
 * Whether the leave can tell what the tree loaded. Asked before the leave
 * is recorded: a recorded leave is finished before anything else, so one
 * whose scan fails would keep the node from its tree and from any other.
 * A dry run fetches nothing, so it reports a cache the leave would repair
 * as one it cannot read.
 */
static int tree_leave_scan(bool dry_run)
{
	struct tree_leave_item *items;
	bool damaged;
	size_t n;
	int ret;

	ret = dry_run ? tree_leave_items(&items, &n, &damaged) :
	      tree_leave_items_repaired(&items, &n);
	if (!ret)
		xfree(items, MEASURED_MAX * sizeof(*items));
	return ret;
}

/* The leave a dry run found to make, which it reports and does not make. */
struct tree_leave_due {
	bool found;
	struct tree_leaving leaving;
};

/*
 * Leave the tree of state for the one cfg names. A dry run that finds the
 * leave to make makes none and gives it in *due: its sync then has no
 * tree to sync.
 */
static int tree_leave(const struct bpm_tree_config *cfg,
		      const struct tree_state *state, bool dry_run,
		      struct tree_leave_due *due)
{
	struct tree_leaving l = {};
	struct tree_join_point at;
	int ret;

	ret = tree_leave_check(cfg, state, &at);
	if (ret) {
		bpm_err("bpm tree sync: the node follows tree %s and cannot join tree %s; it stays",
			state->tree_id, cfg->tree_id);
		tree_sync_report_error("leave_check", NULL, ret);
		return ret;
	}
	ret = tree_leave_point(state, &l);
	if (ret) {
		tree_sync_report_error("leave_pending", NULL, ret);
		return ret;
	}
	ret = tree_leave_scan(dry_run);
	if (ret) {
		bpm_err("bpm tree sync: cannot tell what tree %s loaded; the node stays on it",
			state->tree_id);
		tree_sync_report_error("leave_unload", NULL, ret);
		return ret;
	}
	bpm_copy_string(l.to, sizeof(l.to), cfg->tree_id);
	l.join_generation = at.segment.generation;
	l.join_head_seq = at.segment.head_seq;
	sha256_digest_encode(at.segment.manifest_digest,
			     l.join_manifest_digest);
	/* 0 after a walk, which ends at the segment that starts the tree. */
	l.join_seq = at.segment.base_seq;
	bpm_copy_string(l.join_history_root, sizeof(l.join_history_root),
			at.history_root);
	bpm_copy_string(l.join_snapshot_digest, sizeof(l.join_snapshot_digest),
			at.snapshot_digest);
	if (dry_run) {
		pr_info("bpm tree sync: would leave tree %s at seq %lld for tree %s",
			l.tree_id, (__s64)l.last_seq, l.to);
		*due = (struct tree_leave_due){ .found = true, .leaving = l };
		return 0;
	}
	ret = tree_leaving_write(&l);
	if (ret) {
		tree_sync_report_error("leave_record", NULL, ret);
		return ret;
	}
	return tree_leave_run(&l);
}

/*
 * Finish a leave an earlier sync recorded and did not finish. A dry run
 * finishes none and gives it in *due.
 */
static int tree_leave_resume(bool dry_run, struct tree_leave_due *due)
{
	struct tree_leaving l;
	int ret;

	ret = tree_leaving_read(&l);
	if (ret == -ENOENT)
		return 0;
	if (ret) {
		tree_sync_report_error("leave_record", NULL, ret);
		return ret;
	}
	if (dry_run) {
		pr_info("bpm tree sync: would finish leaving tree %s for tree %s",
			l.tree_id, l.to);
		*due = (struct tree_leave_due){ .found = true, .leaving = l };
		return 0;
	}
	return tree_leave_run(&l);
}

/*
 * Leave the tree the node follows when the subscription names another,
 * as tree_leave() does.
 */
static int tree_leave_told(const struct bpm_tree_config *cfg, bool dry_run,
			   struct tree_leave_due *due)
{
	struct tree_state state;
	int ret;

	if (!cfg->tree_id[0])
		return 0;
	ret = tree_state_read(&state);
	if (ret == -ENOENT)
		return 0;
	if (ret) {
		tree_sync_report_error("tree_state_read", NULL, ret);
		return ret;
	}
	if (!strcmp(state.tree_id, cfg->tree_id))
		return 0;
	return tree_leave(cfg, &state, dry_run, due);
}

/* The name of this node's attestation key, which a tree service knows it by. */
static int tree_node_name(__u8 ak_name[TPM_NAME_LEN])
{
	struct tpm *tpm;
	int ret;

	ret = tpm_open(&tpm);
	if (ret)
		return ret;
	ret = tpm_ak_name(tpm, ak_name);
	tpm_close(tpm);
	return ret;
}

/*
 * The token of this node's tenant, from the file tenant.token_file of
 * shirudo.conf names: a tree service answers a node only with it.
 */
static int tree_tenant_token(char token[TENANT_TOKEN_SIZE])
{
	struct config cfg __cleanup(config_clear);
	int ret;

	ret = config_load(&cfg);
	if (ret) {
		bpm_err("bpm tree sync: settings: %s", strerror(-ret));
		return ret;
	}
	if (!cfg.tenant_valid || !cfg.tenant_token_file[0]) {
		bpm_err("bpm tree sync: tenant.token_file is %s; a tree service answers a node only with its tenant's token",
			cfg.tenant_valid ? "not set" : "invalid");
		return -EINVAL;
	}
	ret = tenant_token_read(cfg.tenant_token_file, token);
	if (ret)
		bpm_err("bpm tree sync: tenant.token_file %s cannot be read%s: %s",
			cfg.tenant_token_file,
			image_config_active() ? " from the config image" : "",
			ret == -EINVAL ? "it holds no tenant token" :
			strerror(-ret));
	return ret;
}

/* The query of this node: the name of its key and its tenant's token. */
static int tree_query(char query[TREE_QUERY_MAX], size_t *len)
{
	char token[TENANT_TOKEN_SIZE] __sensitive;
	__u8 ak_name[TPM_NAME_LEN];
	int ret;

	ret = tree_node_name(ak_name);
	if (!ret)
		ret = tree_tenant_token(token);
	if (!ret)
		ret = tree_query_emit(ak_name, token, query, TREE_QUERY_MAX,
				      len);
	memzero_explicit(token, sizeof(token));
	return ret;
}

/* One query of the service at url: its answer, parsed. */
static int tree_assignment_query(const char *url, struct tls_ca *ca,
				 struct tree_assignment *out)
{
	struct http_reply reply = {};
	char query[TREE_QUERY_MAX] __sensitive;
	size_t len;
	int ret;

	ret = tree_query(query, &len);
	if (ret) {
		tls_ca_cleanup(ca);
		tree_sync_report_error("assignment_identity", NULL, ret);
		return ret;
	}
	ret = http_post_json(url, ca, query, len, TREE_ASSIGNMENT_MAX, &reply);
	memzero_explicit(query, sizeof(query));
	tls_ca_cleanup(ca);
	if (!ret && reply.status != 200) {
		bpm_err("bpm tree sync: %s answered HTTP %d", url, reply.status);
		ret = -EPROTO;
	}
	if (ret) {
		tree_sync_report_error("assignment_fetch", NULL, ret);
	} else {
		ret = tree_assignment_parse(reply.body, reply.len, out);
		if (ret)
			tree_sync_report_error("assignment_parse", NULL, ret);
	}
	http_reply_free(&reply);
	return ret;
}

/*
 * The query under the authority ca_file names, or the system's alone. With
 * a config image active that authority is read from the image: the image
 * is signed, and a path is root's to mount over.
 */
static int tree_assignment_ask(const char *url, const char *ca_file,
			       struct tree_assignment *out)
{
	struct cert authority = {};
	struct tls_ca ca = { .cert = &authority };
	int ret;

	if (!ca_file[0])
		return tree_assignment_query(url, NULL, out);
	ret = keys_read_authority(ca_file, &authority);
	if (ret) {
		bpm_err("bpm tree sync: ca_file %s cannot be read%s: %s", ca_file,
			image_config_active() ? " from the config image" : "",
			strerror(-ret));
		return ret;
	}
	ret = tree_assignment_query(url, &ca, out);
	cert_free(&authority);
	return ret;
}

/*
 * Ask the tree service cfg names which tree the node follows, and put its
 * answer in the subscription's place. The service chooses the tree and no
 * more: its repository and reference take the checks a subscription of
 * the config takes, the tree is fetched and verified as any is, and a
 * node that follows another tree leaves it only for one that accepts it.
 * cfg->answer says whether the service assigns the node a tree.
 */
static int tree_assignment_fetch(struct bpm_tree_config *cfg)
{
	struct bpm_oci_client c __cleanup(bpm_oci_client_clear) = {};
	char repository[BPM_MAX_ENDPOINT], url[TREE_SERVICE_URL_MAX];
	struct tree_assignment a;
	int ret;

	ret = tree_service_url(cfg->endpoint, url, sizeof(url));
	if (!ret)
		ret = tree_assignment_ask(url, cfg->ca_file, &a);
	if (ret)
		return ret;
	if (!a.assigned) {
		cfg->answer = TREE_UNASSIGNED;
		return 0;
	}
	ret = bpm_oci_parse_tree_repo(a.endpoint, &c, repository,
				      sizeof(repository));
	if (ret) {
		tree_sync_report_error("assignment_check", NULL, ret);
		return ret;
	}
	bpm_copy_string(cfg->endpoint, sizeof(cfg->endpoint), a.endpoint);
	bpm_copy_string(cfg->reference, sizeof(cfg->reference), a.reference);
	bpm_copy_string(cfg->tree_id, sizeof(cfg->tree_id), a.tree_id);
	cfg->answer = TREE_ASSIGNED;
	return 0;
}

/*
 * A sync of the tree the node is told to follow: a leave an earlier sync
 * recorded first, with or without a subscription by now, then the leave
 * the subscription or the tree service asks for, then the sync.
 */
static int tree_follow(bool dry_run, const char *report_path)
{
	struct tree_leave_due due = {};
	struct bpm_tree_config cfg;
	int ret;

	ret = tree_leave_resume(dry_run, &due);
	if (ret)
		return tree_follow_failed(report_path, dry_run, TREE_NOT_ASKED,
					  ret);
	if (due.found)
		return tree_report_idle(report_path, dry_run, TREE_NOT_ASKED,
					&due.leaving);
	ret = load_tree_config(&cfg);
	/* Optional integration: manual `shirudo upatch` remains valid. */
	if (ret == -ENOENT)
		return 0;
	if (ret)
		tree_sync_report_error("tree_config", NULL, ret);
	else if (tree_service_named(cfg.endpoint))
		ret = tree_assignment_fetch(&cfg);
	if (!ret && cfg.answer == TREE_UNASSIGNED) {
		pr_info("bpm tree sync: the tree service assigns this node no tree; nothing is synced");
		return tree_report_idle(report_path, dry_run, cfg.answer, NULL);
	}
	if (!ret)
		ret = tree_leave_told(&cfg, dry_run, &due);
	if (ret)
		return tree_follow_failed(report_path, dry_run, cfg.answer, ret);
	if (due.found)
		return tree_report_idle(report_path, dry_run, cfg.answer,
					&due.leaving);
	return cmd_bpm_tree_sync(&cfg, dry_run, report_path);
}

/* Whether a sync recorded a leave, which it finishes without a tree. */
static bool tree_leave_recorded(void)
{
	struct tree_leaving l;

	return tree_leaving_read(&l) != -ENOENT;
}

static int bpm_tree_cmd(int argc, const char **argv)
{
	const char *values[ARRAY_SIZE(bpm_tree_sync_opts)] = {};
	struct opt_parser p;
	const char *sub;
	int lock, ret;
	bool dry_run;
	size_t n;

	if (argc < 3 || is_help(argv[2])) {
		print_help(build_available() ? &bpm_tree_help :
			   &bpm_tree_target_help);
		return argc < 3 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[2])) {
		if (build_available())
			print_subcmd_list(bpm_tree_subcmds,
					  ARRAY_SIZE(bpm_tree_subcmds));
		else
			print_subcmd_list(bpm_tree_target_subcmds,
					  ARRAY_SIZE(bpm_tree_target_subcmds));
		return 0;
	}
	if (is_list_opts(argv[2]))
		return 0;
	sub = resolve_subcommand("bpm tree", argv[2], bpm_tree_subcmds,
				 ARRAY_SIZE(bpm_tree_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argv[2] = sub;
	if (!strcmp(sub, "create") || !strcmp(sub, "append") ||
	    !strcmp(sub, "merge") || !strcmp(sub, "show"))
		return bpm_exec_operator("tree", argc, argv);
	OPT_INIT(&p, "bpm tree sync", bpm_tree_sync_opts, &bpm_tree_sync_help,
		 argc, argv, 3);
	ret = bpm_args(&p, values, NULL, 0, 0, NULL, &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (values[TREE_SYNC_REPORT] &&
	    strlen(values[TREE_SYNC_REPORT]) >= PATH_MAX) {
		bpm_err("bpm tree sync: the --report path is too long");
		return EXIT_USAGE;
	}
	/*
	 * The tree is optional. Avoid taking the BPM lock (and avoid
	 * requiring writable state directories) when it is not configured
	 * and the node has no leave to finish.
	 */
	if (!tree_configured() && !tree_leave_recorded())
		return 0;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	lock = with_bpm_lock();
	if (lock < 0)
		return bpm_finish(-1, lock, "lock");
	dry_run = opt_given(&p, TREE_SYNC_DRY_RUN);
	ret = enforcement_active();
	if (ret > 0 && !dry_run) {
		enum bpm_pending_phase phase;
		struct bpm_state_entry entry;

		ret = bpm_pending_read(&entry, &phase);
		if (ret > 0) {
			bpm_err("bpm tree sync: %s has a pending package change; retry a package command first",
				entry.name);
			ret = -EINPROGRESS;
		}
	}
	if (ret >= 0)
		ret = tree_follow(dry_run, values[TREE_SYNC_REPORT]);
	return bpm_finish(lock, ret, "tree sync");
}

static int bpm_pull_cmd(int argc, const char **argv)
{
	struct opt_parser p;
	const char *ref;
	size_t n;
	int ret;

	opt_init(&p, "bpm pull", NULL, 0, &bpm_pull_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, &ref, 1, 1,
		       "a package reference starting with oci://, such as "
		       "oci://quay.io/namespace/package:tag", &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	return bpm_finish(-1, pull_package(ref), "pull");
}

static int bpm_repo_cmd(int argc, const char **argv)
{
	const char *named = NULL;
	struct opt_parser p;
	int lock, ret = 0;
	size_t n;

	if (argc < 3 || is_help(argv[2])) {
		print_help(&bpm_repo_help);
		return argc < 3 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[2])) {
		print_subcmd_list(bpm_repo_subcmds, ARRAY_SIZE(bpm_repo_subcmds));
		return 0;
	}
	if (is_list_opts(argv[2]))
		return 0;
	if (!resolve_subcommand("bpm repo", argv[2], bpm_repo_subcmds,
				ARRAY_SIZE(bpm_repo_subcmds)))
		return EXIT_USAGE;
	opt_init(&p, "bpm repo update", NULL, 0, &bpm_repo_update_help, argc,
		 argv, 3);
	ret = bpm_args(&p, NULL, &named, 0, 1, NULL, &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	ret = 0;
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		return bpm_fail("initialize curl", -EIO);
	lock = with_bpm_lock();
	if (lock < 0)
		return bpm_finish(-1, lock, "lock");
	if (!named) {
		DIR *d = registries_opendir();
		struct dirent *entry;

		if (!d && errno != ENOENT)
			ret = -errno;
		/* One unreachable registry must not hold back the others. */
		while (d && (entry = readdir(d))) {
			size_t len = strlen(entry->d_name);
			char source[BPM_MAX_NAME];
			bool said = bpm_said;
			int err;

			if (!name_has_suffix(entry->d_name, len, ".conf"))
				continue;
			if (strsprintf(source, sizeof(source), "%.*s",
				       (int)(len - 5), entry->d_name) < 0) {
				ret = -ENAMETOOLONG;
				continue;
			}
			bpm_said = false;
			err = repo_update_one(source);
			if (err && !bpm_said)
				bpm_err("bpm repo update: source %s: %s", source,
					strerror(-err));
			bpm_said = bpm_said || said;
			if (err)
				ret = -EIO;
		}
		if (d)
			closedir(d);
	} else {
		ret = repo_update_one(named);
	}
	return bpm_finish(lock, ret, "repo update");
}

static int bpm_install_cmd(int argc, const char **argv)
{
	struct opt_parser p;
	const char *package;
	size_t n;
	int ret;

	opt_init(&p, "bpm install", NULL, 0, &bpm_install_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, &package, 1, 1, "<package>", &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	return with_tables(bpm_install, package, "install");
}

static int bpm_list_cmd(int argc, const char **argv)
{
	enum bpm_pending_phase phase;
	struct bpm_state_entry pending;
	struct bpm_state_entry *state;
	struct opt_parser p;
	int n_state, ret, have_pending = 0;
	bool json;
	size_t n;

	OPT_INIT(&p, "bpm list", bpm_list_opts, &bpm_list_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, NULL, 0, 0, NULL, &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	json = opt_given(&p, LIST_JSON);
	state = xcalloc(BPM_MAX_STATE, sizeof(*state));
	if (!state)
		return bpm_fail("list", -ENOMEM);
	ret = bpm_state_read(state, &n_state);
	if (!ret && enforcement_active() > 0) {
		have_pending = bpm_pending_read(&pending, &phase);
		if (have_pending < 0)
			ret = have_pending;
	}
	if (!ret && json) {
		struct json_emit e = { .max = JSON_MAX_BYTES };

		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_arr_open(&e, "packages");
		for (int i = 0; i < n_state; i++) {
			json_obj_open(&e);
			json_kv_string(&e, "name", state[i].name);
			json_kv_string(&e, "version", state[i].version);
			json_kv_string(&e, "source", state[i].source);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		if (have_pending) {
			json_obj_open_key(&e, "pending");
			json_kv_string(&e, "name", pending.name);
			json_kv_string(&e, "version", pending.version);
			json_kv_string(&e, "operation",
				       phase == BPM_PENDING_REMOVE ?
				       "uninstall" : "install");
			json_obj_close(&e);
		} else {
			json_kv_null(&e, "pending");
		}
		json_obj_close(&e);
		if (e.err)
			ret = e.err;
		else
			puts(e.buf);
		xfree(e.buf, e.cap);
	} else if (!ret) {
		size_t width = NAME_COLUMN_MIN;

		printf("Installed packages (%d):\n", n_state);
		for (int i = 0; i < n_state; i++)
			width = max(width, strlen(state[i].name));
		if (!n_state)
			printf("  none\n");
		else
			printf("  %-*s  %-12s  %s\n", (int)width, "NAME",
			       "VERSION", "SOURCE");
		for (int i = 0; i < n_state; i++)
			printf("  %-*s  %-12s  %s\n", (int)width, state[i].name,
			       state[i].version, state[i].source);
		if (have_pending)
			printf("\nPending package: %s %s (%s)\n", pending.name,
			       pending.version, phase == BPM_PENDING_REMOVE ?
			       "uninstall" : "install");
	}
	xfree(state, BPM_MAX_STATE * sizeof(*state));
	return ret ? bpm_fail("list", ret) : 0;
}

static int bpm_uninstall_cmd(int argc, const char **argv)
{
	struct bpm_state_entry *state;
	char version[BPM_MAX_NAME];
	int n_state, lock, ret, i;
	struct opt_parser p;
	const char *package;
	size_t n;

	opt_init(&p, "bpm uninstall", NULL, 0, &bpm_uninstall_help, argc, argv,
		 2);
	ret = bpm_args(&p, NULL, &package, 1, 1, "<package>", &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	if (!bpm_name_ok(package)) {
		bpm_err("bpm uninstall: %s is not a package name", package);
		return 1;
	}
	ret = bpm_needs_enforcement("uninstall");
	if (ret)
		return ret;
	state = xcalloc(BPM_MAX_STATE, sizeof(*state));
	if (!state)
		return bpm_fail("uninstall", -ENOMEM);
	lock = with_bpm_lock();
	if (lock < 0) {
		xfree(state, BPM_MAX_STATE * sizeof(*state));
		return bpm_finish(-1, lock, "lock");
	}
	ret = bpm_state_read(state, &n_state);
	if (!ret)
		ret = package_resume(state, &n_state, package);
	if (ret > 0) {
		ret = 0;
		goto out;
	}
	for (i = 0; !ret && i < n_state; i++) {
		if (!strcmp(state[i].name, package))
			break;
	}
	if (!ret && i == n_state) {
		bpm_err("bpm uninstall: %s is not installed", package);
		ret = -ENOENT;
	}
	if (!ret) {
		bpm_copy_string(version, sizeof(version), state[i].version);
		ret = bpm_pending_write(&state[i], BPM_PENDING_REMOVE);
	}
	if (!ret)
		ret = package_resume(state, &n_state, NULL);
	if (!ret)
		pr_audit("bpm uninstall: %s %s removed", package, version);
out:
	xfree(state, BPM_MAX_STATE * sizeof(*state));
	return bpm_finish(lock, ret, "uninstall");
}

static int bpm_upgrade_cmd(int argc, const char **argv)
{
	struct opt_parser p;
	size_t n;
	int ret;

	opt_init(&p, "bpm upgrade", NULL, 0, &bpm_upgrade_help, argc, argv, 2);
	ret = bpm_args(&p, NULL, NULL, 0, 0, NULL, &n);
	if (ret != OPT_END)
		return bpm_exit(ret);
	return with_tables(bpm_upgrade, NULL, "upgrade");
}

/*
 * Help and --list-cmds list only the subcommands that run on this host,
 * but every host takes the same words, so that a word means one thing
 * everywhere and an operator subcommand on a host without the helper
 * reaches build_exec(), which says that the helper is missing.
 */
int cmd_bpm(int argc, const char **argv)
{
	const char *sub;

	if (argc < 2 || is_help(argv[1])) {
		print_help(build_available() ? &bpm_operator_help :
			   &bpm_target_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		if (build_available())
			print_subcmd_list(bpm_subcmds, ARRAY_SIZE(bpm_subcmds));
		else
			print_subcmd_list(bpm_target_subcmds,
					  ARRAY_SIZE(bpm_target_subcmds));
		return 0;
	}
	if (is_list_opts(argv[1]))
		return 0;
	sub = resolve_subcommand("bpm", argv[1], bpm_subcmds,
				 ARRAY_SIZE(bpm_subcmds));
	if (!sub)
		return EXIT_USAGE;
	if (!strcmp(sub, "config") && argc >= 3 && argv[2][0] != '-' &&
	    !is_help(argv[2])) {
		argv[2] = resolve_subcommand("bpm config", argv[2],
					     bpm_config_subcmds,
					     ARRAY_SIZE(bpm_config_subcmds));
		if (!argv[2])
			return EXIT_USAGE;
		if (!strcmp(argv[2], "update"))
			return bpm_exec_operator("config", argc, argv);
	}
	if (!strcmp(sub, "config"))
		return cmd_bpm_config(argc - 1, argv + 1);
	if (!strcmp(sub, "build") || !strcmp(sub, "push") ||
	    !strcmp(sub, "import") || !strcmp(sub, "index"))
		return bpm_exec_operator(sub, argc, argv);
	if (!strcmp(sub, "key"))
		return cmd_bpm_key(argc - 1, argv + 1);
	if (!strcmp(sub, "info"))
		return bpm_info_cmd(argc, argv);
	if (!strcmp(sub, "tree"))
		return bpm_tree_cmd(argc, argv);
	if (!strcmp(sub, "pull"))
		return bpm_pull_cmd(argc, argv);
	if (!strcmp(sub, "repo"))
		return bpm_repo_cmd(argc, argv);
	if (!strcmp(sub, "install"))
		return bpm_install_cmd(argc, argv);
	if (!strcmp(sub, "list"))
		return bpm_list_cmd(argc, argv);
	if (!strcmp(sub, "uninstall"))
		return bpm_uninstall_cmd(argc, argv);
	return bpm_upgrade_cmd(argc, argv);
}
