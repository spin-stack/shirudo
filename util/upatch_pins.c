// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "paths.h"
#include "upatch.h"
#include "upatch_pins.h"

static bool pin_index(const char *entry, const char *prefix, __u32 *out)
{
	__u64 value;

	entry = str_after_prefix(entry, prefix);
	if (!entry)
		return false;
	if (entry[0] == '0' && entry[1])
		return false;
	if (parse_u64(entry, strlen(entry), UINT32_MAX, &value))
		return false;
	*out = (__u32)value;
	return true;
}

static void note_device_prog(struct upatch_pins *pins, const char *prefix,
			     __u32 index)
{
	if (!pins->nr_device_progs || index < pins->first_device_prog) {
		pins->first_device_prog = index;
		pins->first_device_prefix = prefix;
	}
	pins->nr_device_progs++;
}

void upatch_pins_note(struct upatch_pins *pins, const char *entry)
{
	__u32 index;

	if (!strcmp(entry, "link")) {
		pins->has_link = true;
	} else if (!strcmp(entry, CONFIG_PIN)) {
		pins->has_config = true;
	} else if (pin_index(entry, LINK_PIN_PREFIX, &index)) {
		if (!pins->nr_links || index < pins->first_link)
			pins->first_link = index;
		if (!pins->nr_links || index > pins->last_link)
			pins->last_link = index;
		pins->nr_links++;
	} else if (pin_index(entry, XDP_PROG_PIN_PREFIX, &index)) {
		note_device_prog(pins, XDP_PROG_PIN_PREFIX, index);
	} else if (pin_index(entry, TCX_PROG_PIN_PREFIX, &index)) {
		note_device_prog(pins, TCX_PROG_PIN_PREFIX, index);
	}
}

/*
 * Only link_0 stands for the numbered links: an upatch without device
 * programs that has lost it must still read as not loaded, where restore
 * calls that tampering. XDP and tcx link pins come and go with devices,
 * so a device program pin says it is loaded.
 */
bool upatch_pins_loaded(const struct upatch_pins *pins)
{
	return pins->has_link || (pins->nr_links && !pins->first_link) ||
	       pins->nr_device_progs || pins->has_config;
}

bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach)
{
	if (!nr_attach)
		return true;
	if (nr_attach == 1)
		return pins->has_link;
	return pins->nr_links == nr_attach && !pins->first_link &&
	       pins->last_link == nr_attach - 1;
}

int upatch_pins_read(const char *name, struct upatch_pins *out)
{
	struct upatch_pins pins = {};
	char dir[PATH_MAX];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	memset(out, 0, sizeof(*out));
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while ((e = readdir(d))) {
		upatch_pins_note(&pins, e->d_name);
		errno = 0;
	}
	if (errno)
		ret = -errno;
	else
		*out = pins;
	closedir(d);
	return ret;
}

int upatch_loaded_pins(const char *name)
{
	struct upatch_pins pins;
	int ret;

	ret = upatch_pins_read(name, &pins);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	return upatch_pins_loaded(&pins);
}

int upatch_pinned(const char *name)
{
	char dir[PATH_MAX];
	struct stat st;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (stat(dir, &st) == 0)
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

int upatch_pin_config(const char *name, struct upatch_config *out)
{
	struct upatch_config_binding binding;
	char dir[PATH_MAX];
	ssize_t len;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	len = getxattr(dir, XATTR_CONFIG, &binding, sizeof(binding));
	if (len < 0)
		return errno == ERANGE ? -EINVAL : -errno;
	if (!upatch_config_parse(&binding, (size_t)len, out))
		return -EINVAL;
	return 0;
}

int upatch_pins_open(const char *name)
{
	char dir[PATH_MAX];
	int fd;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	return fd < 0 ? -errno : fd;
}

bool upatch_pins_same(int dir, const char *name)
{
	struct stat held, now;
	char path[PATH_MAX];

	return !upatch_pin_path(path, sizeof(path), name, NULL) &&
	       !fstat(dir, &held) && !stat(path, &now) &&
	       held.st_dev == now.st_dev && held.st_ino == now.st_ino;
}

int upatch_pins_confidential(int dir)
{
	if (fgetxattr(dir, XATTR_CONFIDENTIAL, NULL, 0) >= 0)
		return 1;
	return errno == ENODATA ? 0 : -errno;
}

static int config_of(const char *entry, const char *base, char *first,
		     size_t cap, int count)
{
	char name[UPATCH_NAME_MAX];
	struct upatch_config config;
	int ret;

	if (upatch_name_from_bpffs(name, sizeof(name), entry) ||
	    !upatch_name_valid(name))
		return count;
	ret = upatch_pin_config(name, &config);
	if (ret == -ENODATA || ret == -ENOENT)
		return count;
	if (ret)
		return ret;
	if (strcmp(config.base, base))
		return count;
	ret = upatch_loaded_pins(name);
	if (ret <= 0)
		return ret < 0 ? ret : count;
	if (!count && strscpy(first, name, cap) < 0)
		return -ENAMETOOLONG;
	return count + 1;
}

int upatch_configs_of(const char *base, char *first, size_t cap)
{
	struct dirent *e;
	int count = 0;
	DIR *d;

	d = opendir(BPFFS_UPATCHES_DIR);
	if (!d)
		return errno == ENOENT ? 0 : -errno;
	errno = 0;
	while (count >= 0 && (e = readdir(d))) {
		if (e->d_name[0] != '.')
			count = config_of(e->d_name, base, first, cap, count);
		errno = 0;
	}
	if (count >= 0 && errno)
		count = -errno;
	closedir(d);
	return count;
}

int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx)
{
	char dir[PATH_MAX], pin[PATH_MAX + NAME_MAX + 2];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		__u32 index;

		if (!pin_index(e->d_name, LINK_PIN_PREFIX, &index))
			continue;
		if (strsprintf(pin, sizeof(pin), "%s/%s", dir, e->d_name) < 0)
			ret = -ENAMETOOLONG;
		else
			ret = cb(index, pin, ctx);
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	return ret;
}

int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index)
{
	return strsprintf(out, cap, "%s/" LINK_PIN_PREFIX "%u", dir, index) < 0 ?
	       -ENAMETOOLONG : 0;
}

const char *upatch_device_prog_prefix(__u32 kind)
{
	return kind_is_tcx(kind) ? TCX_PROG_PIN_PREFIX : XDP_PROG_PIN_PREFIX;
}

int upatch_device_prog_pin(char *out, size_t cap, const char *name,
			   const char *prefix, __u32 index)
{
	char entry[32];

	if (strsprintf(entry, sizeof(entry), "%s%u", prefix, index) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

int upatch_device_prog_open(const char *name, const char *prefix,
			    __u32 index, __u32 *id)
{
	__u32 type = strcmp(prefix, TCX_PROG_PIN_PREFIX) ?
		     BPF_PROG_TYPE_XDP : BPF_PROG_TYPE_SCHED_CLS;
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	char pin[PATH_MAX];
	int fd, ret;

	if (upatch_device_prog_pin(pin, sizeof(pin), name, prefix, index))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_prog_get_info_by_fd(fd, &info, &len);
	if (!ret && info.type != type)
		ret = -ESTALE;
	if (ret) {
		close(fd);
		return ret;
	}
	*id = info.id;
	return fd;
}

int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_PAYLOAD, out, UPATCH_PAYLOAD_HASH_LEN);
	if (n < 0)
		return -errno;
	return n == UPATCH_PAYLOAD_HASH_LEN ? 0 : -EINVAL;
}

int upatch_pin_uprobe_path(const char *name, char *out, size_t cap)
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_UPROBE_PATH, out, cap - 1);
	if (n < 0)
		return -errno;
	return span_to_str(out, cap, out, (size_t)n);
}

int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct dirent *e;
	int ret = 0;
	DIR *d;

	d = opendir(BPFFS_UPATCHES_DIR);
	if (!d)
		return errno == ENOENT ? 0 : -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		char name[UPATCH_NAME_MAX + 1];

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
		    upatch_name_from_bpffs(name, sizeof(name), e->d_name))
			continue;
		ret = cb(name, ctx);
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	return ret;
}
