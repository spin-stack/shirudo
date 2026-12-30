// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Parsing the kernel's BTF costs milliseconds, and init needs it for the
 * preflight, the ABI check, each object it loads and the guard check.
 * Read it once per process, by ID rather than from sysfs, which root can
 * mount over: an ID names the object the kernel attaches programs to.
 */

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/misc.h>

#include "kernel_btf.h"

static struct btf *vmlinux;
static __u32 vmlinux_id;

/* 1 for the kernel's own BTF, 0 for a module's or a program's. */
static int is_vmlinux(__u32 id)
{
	struct bpf_btf_info info = {};
	__u32 length = sizeof(info);
	char name[16] = {};
	int fd, ret;

	fd = bpf_btf_get_fd_by_id(id);
	if (fd < 0)
		return errno == ENOENT ? 0 : -errno;
	info.name = ptr_to_u64(name);
	info.name_len = sizeof(name);
	ret = bpf_btf_get_info_by_fd(fd, &info, &length);
	/* ENOSPC is a name longer than the buffer, which "vmlinux" fits. */
	if (ret)
		ret = errno == ENOSPC ? 0 : -errno;
	else
		ret = info.kernel_btf && memchr(name, '\0', sizeof(name)) &&
		      !strcmp(name, "vmlinux");
	close(fd);
	return ret;
}

static int vmlinux_find(__u32 *found)
{
	__u32 id = 0;
	int ret;

	for (;;) {
		if (bpf_btf_get_next_id(id, &id))
			return errno == ENOENT ? -ENOENT : -errno;
		ret = is_vmlinux(id);
		if (ret < 0)
			return ret;
		if (ret) {
			*found = id;
			return 0;
		}
	}
}

int kernel_btf_vmlinux(const struct btf **btf, __u32 *id)
{
	struct btf *loaded;
	__u32 found = 0;
	int ret;

	if (!vmlinux) {
		ret = vmlinux_find(&found);
		if (ret)
			return ret;
		/*
		 * The descriptor that showed this ID is the kernel's own BTF
		 * is closed, and the ID is opened again. The kernel never
		 * frees its own BTF, so the ID still names it. A module's
		 * BTF is split on it and has a base: refuse one.
		 */
		loaded = btf__load_from_kernel_by_id(found);
		ret = libbpf_get_error(loaded);
		if (ret)
			return ret;
		if (btf__base_btf(loaded)) {
			btf__free(loaded);
			return -EPROTO;
		}
		vmlinux = loaded;
		vmlinux_id = found;
	}
	*btf = vmlinux;
	if (id)
		*id = vmlinux_id;
	return 0;
}

/* Only root reads BTF by ID, where anyone reads it from sysfs. */
const char *kernel_btf_error(int err)
{
	if (err == -EPERM)
		return "only root can read it (needs CAP_SYS_ADMIN)";
	return strerror(-err);
}
