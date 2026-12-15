// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo-usr-init: the /init of an initrd that shirudo-gen-initrd split
 * with --usr-image. It maps the virtio disk of serial "usr" through
 * dm-verity with the parameters of /usr.verity, mounts the mapping on
 * /usr and executes the initrd's systemd.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "hex.h"

#define USR_VERITY_PATH		"/usr.verity"
#define USR_VERITY_MAX		128
#define USR_DM_NAME		"initrd-usr"
#define SYSTEMD_PATH		"/usr/lib/systemd/systemd"
#define VERITY_BLOCK_SIZE	4096
#define SECTORS_PER_BLOCK	(VERITY_BLOCK_SIZE / 512)
#define ROOT_HASH_HEX		64
/* A disk name of /sys/block, "vd" and up to 29 more letters. */
#define DISK_NAME_MAX		32
/* How many times the disks are looked through, a millisecond apart. */
#define USR_DISK_POLLS		5000
#define DM_BUFFER_SIZE		4096

struct usr_verity {
	__u64 data_blocks;
	char root_hash[ROOT_HASH_HEX + 1];
};

union dm_buffer {
	struct dm_ioctl io;
	__u8 bytes[DM_BUFFER_SIZE];
};

/*
 * The kernel panics as soon as init exits, and the panic skips what the
 * console driver still holds, so fail() waits until the line is sent.
 */
static int fail(const char *what, int ret)
{
	fprintf(stderr, "shirudo-usr-init: %s: %s\n", what, strerror(-ret));
	tcdrain(STDERR_FILENO);
	return 1;
}

/*
 * The value of the line "<key><value>\n" that *s starts with, *s moved
 * past it; NULL when the line has another key or no end.
 */
static const char *line_value(const char **s, const char *end,
			      const char *key, size_t *len)
{
	size_t key_len = strlen(key);
	const char *value, *eol;

	if ((size_t)(end - *s) < key_len || memcmp(*s, key, key_len))
		return NULL;
	value = *s + key_len;
	eol = memchr(value, '\n', end - value);
	if (!eol)
		return NULL;
	*len = eol - value;
	*s = eol + 1;
	return value;
}

static int parse_usr_verity(const char *text, size_t len,
			    struct usr_verity *out)
{
	const char *s = text, *end = text + len, *blocks, *hash = NULL;
	size_t blocks_len, hash_len;
	struct usr_verity v = {};

	blocks = line_value(&s, end, "data_blocks=", &blocks_len);
	if (blocks)
		hash = line_value(&s, end, "root_hash=", &hash_len);
	if (!hash || s != end)
		return -EINVAL;
	if (parse_u64(blocks, blocks_len, ~0ULL / SECTORS_PER_BLOCK,
		      &v.data_blocks) || !v.data_blocks)
		return -EINVAL;
	if (hash_len != ROOT_HASH_HEX || !hex_is_lower(hash, hash_len))
		return -EINVAL;
	memcpy(v.root_hash, hash, hash_len);
	*out = v;
	return 0;
}

static int read_usr_verity(struct usr_verity *out)
{
	char text[USR_VERITY_MAX];
	ssize_t len;
	int fd;

	fd = open(USR_VERITY_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	len = read(fd, text, sizeof(text));
	if (len < 0)
		len = -errno;
	close(fd);
	if (len < 0)
		return len;
	if ((size_t)len == sizeof(text))
		return -EFBIG;
	return parse_usr_verity(text, len, out);
}

static int mount_api(const char *type, const char *target, __u64 flags,
		     const char *data)
{
	return mount(type, target, type, flags, data) ? -errno : 0;
}

/*
 * Whether the disk name of /sys/block is the one of serial "usr", which
 * virtio-blk reports without a newline: 0 when it is, -ENODEV when it
 * is not.
 */
static int usr_disk_check(int block_dir, const char *name)
{
	char path[DISK_NAME_MAX + sizeof("/serial")], serial[32];
	ssize_t len;
	int fd;

	if (strsprintf(path, sizeof(path), "%s/serial", name) < 0)
		return -ENODEV;
	fd = openat(block_dir, path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -ENODEV;
	len = read(fd, serial, sizeof(serial));
	close(fd);
	if (len > 0 && serial[len - 1] == '\n')
		len--;
	return len >= 0 && span_equals(serial, (size_t)len, "usr") ? 0
								    : -ENODEV;
}

static int find_usr_disk(char name[DISK_NAME_MAX])
{
	struct dirent *entry;
	int fd, ret = -ENODEV;
	DIR *dir;

	dir = opendir("/sys/block");
	if (!dir)
		return -errno;
	fd = dirfd(dir);
	if (fd < 0) {
		ret = -errno;
		closedir(dir);
		return ret;
	}
	while (ret == -ENODEV && (entry = readdir(dir))) {
		if (!str_has_prefix(entry->d_name, "vd"))
			continue;
		ret = usr_disk_check(fd, entry->d_name);
		if (!ret && strscpy(name, entry->d_name, DISK_NAME_MAX) < 0)
			ret = -ENAMETOOLONG;
	}
	closedir(dir);
	return ret;
}

static int wait_usr_disk(char name[DISK_NAME_MAX])
{
	const struct timespec poll = { .tv_nsec = 1000000 };
	__u32 polls;
	int ret;

	for (polls = 1;; polls++) {
		ret = find_usr_disk(name);
		if (ret != -ENODEV || polls == USR_DISK_POLLS)
			return ret;
		nanosleep(&poll, NULL);
	}
}

static void dm_header(union dm_buffer *buf, __u32 flags)
{
	memset(buf, 0, sizeof(*buf));
	buf->io.version[0] = DM_VERSION_MAJOR;
	buf->io.data_size = sizeof(*buf);
	buf->io.data_start = sizeof(buf->io);
	buf->io.flags = flags;
	strscpy_literal(buf->io.name, USR_DM_NAME);
}

static int dm_run(int control, __u64 command, union dm_buffer *buf)
{
	return ioctl(control, command, &buf->io) ? -errno : 0;
}

/*
 * The table of a verity target over the whole disk, its data blocks
 * first and its hash tree right after them: format 1, sha256, blocks of
 * 4096 bytes, no salt and the default answer to a corrupt block, EIO.
 */
static int verity_table(union dm_buffer *buf, const struct usr_verity *v,
			const char *disk)
{
	struct dm_target_spec *target;
	size_t room;
	int len;

	dm_header(buf, DM_READONLY_FLAG);
	buf->io.target_count = 1;
	target = (void *)(buf->bytes + buf->io.data_start);
	target->length = v->data_blocks * SECTORS_PER_BLOCK;
	strscpy_literal(target->target_type, "verity");
	room = sizeof(buf->bytes) - buf->io.data_start - sizeof(*target);
	len = strsprintf((char *)(target + 1), room,
			 "1 /dev/%s /dev/%s %u %u %llu %llu sha256 %s -",
			 disk, disk, VERITY_BLOCK_SIZE, VERITY_BLOCK_SIZE,
			 v->data_blocks, v->data_blocks, v->root_hash);
	if (len < 0)
		return len;
	target->next = DIV_ROUND_UP(sizeof(*target) + len + 1, 8) * 8;
	buf->io.data_size = buf->io.data_start + target->next;
	return 0;
}

static int map_usr(const struct usr_verity *v, const char *disk, dev_t *out)
{
	union dm_buffer buf;
	int control, ret;

	control = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
	if (control < 0)
		return -errno;
	dm_header(&buf, 0);
	ret = dm_run(control, DM_DEV_CREATE, &buf);
	if (!ret)
		ret = verity_table(&buf, v, disk);
	if (!ret)
		ret = dm_run(control, DM_TABLE_LOAD, &buf);
	if (!ret) {
		dm_header(&buf, 0);
		ret = dm_run(control, DM_DEV_SUSPEND, &buf);
	}
	if (!ret)
		*out = (dev_t)buf.io.dev;
	close(control);
	return ret;
}

static int mount_usr(dev_t usr)
{
	char path[sizeof("/dev/dm-4294967295")];

	if (strsprintf(path, sizeof(path), "/dev/dm-%u", minor(usr)) < 0)
		return -ENAMETOOLONG;
	return mount(path, "/usr", "erofs", MS_RDONLY | MS_NODEV, NULL) ?
		-errno : 0;
}

int main(int argc, char **argv)
{
	char disk[DISK_NAME_MAX];
	struct usr_verity v;
	dev_t usr;
	int ret;

	ret = read_usr_verity(&v);
	if (ret)
		return fail("reading " USR_VERITY_PATH, ret);
	ret = mount_api("sysfs", "/sys", MS_NOSUID | MS_NODEV | MS_NOEXEC,
			NULL);
	if (ret)
		return fail("mounting /sys", ret);
	ret = mount_api("devtmpfs", "/dev", MS_NOSUID, "mode=0755");
	if (ret)
		return fail("mounting /dev", ret);
	ret = wait_usr_disk(disk);
	if (ret)
		return fail("finding the disk of serial usr", ret);
	ret = map_usr(&v, disk, &usr);
	if (ret)
		return fail("mapping /usr through dm-verity", ret);
	ret = mount_usr(usr);
	if (ret)
		return fail("mounting /usr", ret);
	execv(SYSTEMD_PATH, argv);
	return fail("executing " SYSTEMD_PATH, -errno);
}
