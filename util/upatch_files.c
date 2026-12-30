// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the files a loaded upatch labels or probes still carry its
 * label or its probes, and the mark boot restore leaves for a upatch
 * whose file it did not find as built.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/enforcement.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "elf_target.h"
#include "paths.h"
#include "upatch.h"
#include "upatch_files.h"

int upatch_pin_probed(const char *name, struct upatch_probed *out, size_t max)
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_PROBED, out, size_mul(max, sizeof(*out)));
	if (n < 0)
		return errno == ENODATA ? 0 : -errno;
	if ((size_t)n % sizeof(*out))
		return -EINVAL;
	return (int)((size_t)n / sizeof(*out));
}

/*
 * 1 when the file at the path of spec is the build spec was made for, 0
 * when it is another or no build ID can be read from it, or the -errno
 * of its open. Read, never mapped: elf_build_id_fd() says why.
 */
static int build_matches(const struct prog_spec *spec)
{
	__u8 build_id[UPATCH_BUILD_ID_MAX];
	struct stat st;
	bool matches;
	__u32 len = 0;
	int fd;

	fd = open(spec->uprobe_path,
		  O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	matches = !fstat(fd, &st) && S_ISREG(st.st_mode) &&
		  !elf_build_id_fd(fd, build_id, &len) &&
		  len == spec->build_id_len &&
		  !memcmp(build_id, spec->build_id, len);
	close(fd);
	return matches;
}

static bool path_of_earlier_spec(const struct prog_spec *specs, __u32 i)
{
	__u32 j;

	for (j = 0; j < i; j++) {
		if (kind_has_uprobe_target(specs[j].kind) &&
		    !strcmp(specs[j].uprobe_path, specs[i].uprobe_path))
			return true;
	}
	return false;
}

static bool no_file(int err)
{
	return err == -ENOENT || err == -ENOTDIR;
}

/*
 * Sets why for a file to report and leaves it NULL for none; -errno
 * when the file cannot be checked. The probes are in the inode the load
 * found, at the offsets of its build: another inode at the path has
 * none, and other bytes in that inode have them where that build had
 * its functions.
 */
static int probed_changed(const struct prog_spec *spec,
			  const struct upatch_probed *file, const char **why)
{
	int same_build = 0;
	struct stat st;

	*why = NULL;
	if (stat(spec->uprobe_path, &st))
		return no_file(-errno) ? 0 : -errno;
	if (S_ISREG(st.st_mode))
		same_build = build_matches(spec);
	if (same_build < 0)
		return no_file(same_build) ? 0 : same_build;
	if (st.st_dev != file->dev || st.st_ino != file->ino)
		*why = same_build ? "replaced by a copy of the same build" :
				    "replaced by another build";
	else if (!same_build)
		*why = "rewritten in place";
	return 0;
}

static int each_probed_changed(const struct upatch_files *files,
			       upatch_file_cb cb, void *ctx)
{
	const struct prog_spec *specs = files->specs;
	size_t nr_seen = 0;
	const char *why;
	__u32 i;
	int ret;

	for (i = 0; i < files->nr_progs; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		if (nr_seen == files->nr_probed)
			return -ENODATA;
		why = NULL;
		ret = path_of_earlier_spec(specs, i) ? 0 :
		      probed_changed(&specs[i], &files->probed[nr_seen], &why);
		nr_seen++;
		if (why)
			ret = cb(specs[i].uprobe_path, why, ctx);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Whether each_probed_changed() reports path: the inode that took the
 * place of a probed one has no label either, and one line says so.
 */
static bool reported_as_probed(const struct upatch_files *files,
			       const char *path)
{
	const struct prog_spec *specs = files->specs;
	size_t nr_seen = 0;
	const char *why;
	__u32 i;

	for (i = 0; i < files->nr_progs && nr_seen < files->nr_probed; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		if (!strcmp(specs[i].uprobe_path, path))
			return !probed_changed(&specs[i],
					       &files->probed[nr_seen],
					       &why) && why;
		nr_seen++;
	}
	return false;
}

struct label_walk {
	const struct upatch_files	*files;
	upatch_file_cb			cb;
	void				*ctx;
};

/*
 * 1 when the file at path lacks bit in slot, 0 when it has it or is not
 * there.
 */
static int label_missing(const char *path, __u64 bit, __u32 slot,
			 bool follow)
{
	__u64 label[POLICY_SLOTS] = {};
	ssize_t n;

	if (slot >= POLICY_SLOTS)
		return -EINVAL;
	n = follow ? getxattr(path, XATTR_POLICY, label, sizeof(label)) :
		     lgetxattr(path, XATTR_POLICY, label, sizeof(label));
	if (n < 0 && no_file(-errno))
		return 0;
	if (n < 0 && errno != ENODATA && errno != EOPNOTSUPP && errno != ERANGE)
		return -errno;
	return n < 0 || n % sizeof(label[0]) ||
	       (size_t)n <= slot * sizeof(label[0]) || !(label[slot] & bit);
}

static int label_one(const struct label_walk *w, const char *path, __u64 bit,
		     bool follow)
{
	int ret = label_missing(path, bit, w->files->policy_slot, follow);

	if (ret != 1 || reported_as_probed(w->files, path))
		return min(ret, 0);
	return w->cb(path, "no policy label", w->ctx);
}

/* As a load labels them: the regular files of the directory itself. */
static int label_matches(const struct label_walk *w, DIR *dir,
			 const char *dir_path, const char *pattern, __u64 bit)
{
	char path[PATH_MAX];
	struct dirent *de;
	struct stat st;
	int dfd, ret;

	dfd = dirfd(dir);
	if (dfd < 0)
		return -errno;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de)
			return errno ? -errno : 0;
		if (!name_glob_match(pattern, de->d_name, strlen(de->d_name)) ||
		    fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) ||
		    !S_ISREG(st.st_mode))
			continue;
		if (strsprintf(path, sizeof(path), "%s%s", dir_path,
			       de->d_name) < 0)
			return -ENAMETOOLONG;
		ret = label_one(w, path, bit, false);
		if (ret)
			return ret;
	}
}

static int label_pattern(const struct label_walk *w,
			 const struct upatch_policy_label_entry *entry,
			 const char *pattern)
{
	char dir_path[UPATCH_POLICY_PATH_MAX];
	DIR *dir;
	int ret;

	/* The directory with its '/', which a pattern in the root keeps. */
	memcpy(dir_path, entry->path, pattern - entry->path);
	dir_path[pattern - entry->path] = '\0';
	dir = opendir(dir_path);
	if (!dir)
		return no_file(-errno) ? 0 : -errno;
	ret = label_matches(w, dir, dir_path, pattern,
			    le64_to_cpu(entry->bit));
	closedir(dir);
	return ret;
}

static int each_label_missing(const struct label_walk *w)
{
	struct upatch_policy_label_header header;
	struct upatch_policy_label_entry entry;
	const __u8 *entries = w->files->labels;
	__u32 len = w->files->labels_len;
	const char *pattern;
	__u32 i, count;
	int ret;

	if (!entries)
		return 0;
	if (len < sizeof(header))
		return -EINVAL;
	memcpy(&header, entries, sizeof(header));
	count = le32_to_cpu(header.count);
	if (size_add(sizeof(header), size_mul(count, sizeof(entry))) != len)
		return -EINVAL;
	entries += sizeof(header);
	for (i = 0; i < count; i++) {
		memcpy(&entry, entries + (size_t)i * sizeof(entry),
		       sizeof(entry));
		if (!policy_path_valid(entry.path, sizeof(entry.path)))
			return -EINVAL;
		pattern = policy_path_pattern(entry.path);
		if (pattern)
			ret = label_pattern(w, &entry, pattern);
		else
			ret = label_one(w, entry.path, le64_to_cpu(entry.bit),
					true);
		if (ret)
			return ret;
	}
	return 0;
}

int upatch_files_each_uncovered(const struct upatch_files *files,
				upatch_file_cb cb, void *ctx)
{
	struct label_walk w = { .files = files, .cb = cb, .ctx = ctx };
	int probed, labels;

	probed = each_probed_changed(files, cb, ctx);
	if (probed > 0)
		return probed;
	labels = each_label_missing(&w);
	return labels > 0 || !probed ? labels : probed;
}

#define WHY_MAX	64

static int unrestored_dir(char *out, size_t cap, const char *name)
{
	char bpffs_name[UPATCH_BPFFS_NAME_MAX + 1];

	if (upatch_bpffs_name(bpffs_name, sizeof(bpffs_name), name))
		return -ENAMETOOLONG;
	return path_join(out, cap, BPFFS_UNRESTORED_DIR, bpffs_name);
}

bool upatch_unrestored_marked(const char *name)
{
	char dir[PATH_MAX];

	return !unrestored_dir(dir, sizeof(dir), name) &&
	       getxattr(dir, XATTR_UNRESTORED_WHY, NULL, 0) >= 0;
}

/* The reason is the mark, so it goes on last. */
int upatch_unrestored_note(const char *name, const char *path,
			   const char *why)
{
	char dir[PATH_MAX];
	int ret;

	ret = unrestored_dir(dir, sizeof(dir), name);
	if (ret)
		return ret;
	if (mkdir(BPFFS_UNRESTORED_DIR, 0700) && errno != EEXIST)
		return -errno;
	if (mkdir(dir, 0700) && errno != EEXIST)
		return -errno;
	if (setxattr(dir, XATTR_UNRESTORED_TARGET, path, strlen(path), 0) ||
	    setxattr(dir, XATTR_UNRESTORED_WHY, why, strlen(why), 0))
		return -errno;
	return 0;
}

/*
 * The directory stays: the bpffs guards let one go only with the pins
 * of a upatch, under a grant for its pin directory.
 */
int upatch_unrestored_clear(const char *name)
{
	char dir[PATH_MAX];
	int ret;

	ret = unrestored_dir(dir, sizeof(dir), name);
	if (ret)
		return ret;
	if (removexattr(dir, XATTR_UNRESTORED_WHY) && errno != ENODATA &&
	    errno != ENOENT)
		return -errno;
	return 0;
}

/* The value of xattr on dir, a string of at most cap - 1 bytes. */
static int mark_text(const char *dir, const char *xattr, char *out,
		     size_t cap)
{
	ssize_t n = getxattr(dir, xattr, out, cap - 1);

	if (n < 0)
		return -errno;
	return span_to_str(out, cap, out, (size_t)n);
}

static int unrestored_one(const char *entry,
			  int (*cb)(const char *name, const char *path,
				    const char *why, void *ctx),
			  void *ctx)
{
	char path[UPATCH_UPROBE_PATH_MAX], why[WHY_MAX];
	char name[UPATCH_NAME_MAX + 1];
	char dir[PATH_MAX];
	int ret;

	ret = upatch_name_from_bpffs(name, sizeof(name), entry);
	if (!ret)
		ret = path_join(dir, sizeof(dir), BPFFS_UNRESTORED_DIR, entry);
	if (!ret)
		ret = mark_text(dir, XATTR_UNRESTORED_WHY, why, sizeof(why));
	if (ret == -ENODATA)
		return 0;
	if (!ret)
		ret = mark_text(dir, XATTR_UNRESTORED_TARGET, path,
				sizeof(path));
	return ret ? ret : cb(name, path, why, ctx);
}

int upatch_each_unrestored(int (*cb)(const char *name, const char *path,
				     const char *why, void *ctx),
			   void *ctx)
{
	struct dirent *de;
	int ret = 0;
	DIR *dir;

	dir = opendir(BPFFS_UNRESTORED_DIR);
	if (!dir)
		return errno == ENOENT ? 0 : -errno;
	while (!ret) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			ret = -errno;
			break;
		}
		if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
			ret = unrestored_one(de->d_name, cb, ctx);
	}
	closedir(dir);
	return ret;
}
