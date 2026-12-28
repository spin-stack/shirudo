// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "io.h"
#include "kallsyms.h"
#include "malloc.h"

/* Above the longest line of either file, whose symbol has up to 511 bytes. */
#define KERNEL_LINE_MAX	1024

struct symbol {
	const char	*name;
	char		type;
	bool		in_module;
};

/* "<address> <type> <name>", then "\t[<module>]" for a module's symbol. */
static int parse_symbol(char *line, struct symbol *out)
{
	size_t len = span_until(line, strlen(line), "\n");
	size_t addr_len = span_until(line, len, " ");
	char *name, *module;
	__u64 addr;

	line[len] = '\0';
	if (len - addr_len <= strlen(" t ") || line[addr_len + 2] != ' ' ||
	    parse_x64(line, addr_len, UINT64_MAX, &addr))
		return -EINVAL;
	out->type = line[addr_len + 1];
	name = line + addr_len + strlen(" t ");
	module = strchr(name, '\t');
	out->name = name;
	out->in_module = module;
	if (module)
		*module = '\0';
	return 0;
}

static bool is_function(const struct symbol *symbol)
{
	return strchr("tTwW", symbol->type);
}

static int name_compare(const void *name, const void *entry)
{
	return strcmp(name, *(const char *const *)entry);
}

int kallsyms_count_in(FILE *table, const char *const *names, __u32 nr)
{
	bool *found = xcalloc(nr, sizeof(*found));
	const char *const *entry;
	struct symbol symbol;
	size_t capacity = 0;
	bool any = false;
	char *line = NULL;
	int ret = 0;
	__u32 n = 0;

	if (!found)
		return -ENOMEM;
	while (n < nr &&
	       (ret = read_text_line(table, &line, &capacity, KERNEL_LINE_MAX)) > 0) {
		ret = parse_symbol(line, &symbol);
		/* The kernel's own come first, and an unload moves only the others. */
		if (ret || symbol.in_module)
			break;
		if (!is_function(&symbol))
			continue;
		any = true;
		entry = bsearch(symbol.name, names, nr, sizeof(*names), name_compare);
		if (entry && !found[entry - names]) {
			found[entry - names] = true;
			n++;
		}
	}
	libc_free(line);
	xfree(found, nr * sizeof(*found));
	if (ret < 0)
		return ret;
	/* A kernel has functions, so a table without one says nothing of it. */
	return any ? (int)n : -EINVAL;
}

/* "<cookie>\t <symbol>+<offset>/<size>", then " [<module>]" for a module's. */
static int is_kernel_function(const char *line)
{
	const char *func = strchr(line, '\t');

	/* No '+' for an address that no symbol is found for. */
	if (!func || !strchr(func, '+'))
		return -EINVAL;
	return !strchr(func, '[');
}

int kprobe_multi_count_in(FILE *fdinfo, __u32 nr)
{
	bool in_list = false;
	size_t capacity = 0;
	char *line = NULL;
	__u32 listed = 0;
	int ret, n = 0;

	while ((ret = read_text_line(fdinfo, &line, &capacity, KERNEL_LINE_MAX)) > 0) {
		if (!in_list) {
			in_list = str_has_prefix(line, "cookie\t");
			continue;
		}
		ret = is_kernel_function(line);
		if (ret < 0)
			break;
		n += ret;
		listed++;
	}
	libc_free(line);
	if (ret < 0)
		return ret;
	return listed == nr ? n : -EINVAL;
}

/*
 * From a new procfs mount, which has no path: root can mount another file
 * over one in /proc.
 */
static FILE *open_in_procfs(const char *path)
{
	int fs, mnt, fd = -1, err;
	FILE *file = NULL;

	fs = fsopen("proc", FSOPEN_CLOEXEC);
	if (fs < 0)
		return NULL;
	mnt = fsconfig(fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0) ? -1 :
	      fsmount(fs, FSMOUNT_CLOEXEC, MOUNT_ATTR_RDONLY);
	if (mnt >= 0)
		fd = openat(mnt, path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0)
		file = fdopen(fd, "r");
	err = errno;
	if (fd >= 0 && !file)
		close(fd);
	if (mnt >= 0)
		close(mnt);
	close(fs);
	errno = err;
	return file;
}

int kallsyms_count(const char *const *names, __u32 nr)
{
	FILE *table = open_in_procfs("kallsyms");
	int ret;

	if (!table)
		return -errno;
	ret = kallsyms_count_in(table, names, nr);
	fclose(table);
	return ret;
}

int kprobe_multi_count(int link_fd, __u32 nr)
{
	char path[32];
	FILE *fdinfo;
	int ret;

	if (strsprintf(path, sizeof(path), "self/fdinfo/%d", link_fd) < 0)
		return -E2BIG;
	fdinfo = open_in_procfs(path);
	if (!fdinfo)
		return -errno;
	ret = kprobe_multi_count_in(fdinfo, nr);
	fclose(fdinfo);
	return ret;
}
