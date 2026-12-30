// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The local readiness and state report, safe before `init`.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <limits.h>
#include <linux/bpf.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include <time.h>

#include "builtin.h"
#include "util/chain.h"
#include "util/bpm_tree.h"
#include "util/conditions.h"
#include "util/measured.h"
#include "util/config.h"
#include "util/crypto.h"
#include "util/eventlog.h"

#include "util/enroll.h"
#include "util/help.h"
#include "util/io.h"
#include "util/java_agent.h"
#include "util/json.h"
#include "util/identity.h"
#include "util/keepalive.h"
#include "util/kernel_btf.h"
#include "util/keepalive_quote.h"
#include "util/image_bootstrap.h"
#include "util/image_runtime.h"
#include "util/keyring.h"
#include "util/keys.h"
#include "util/log.h"
#include "util/options.h"
#include "util/malloc.h"
#include "util/paths.h"
#include "util/integrity.h"
#include "util/format.h"
#include "util/sysinfo.h"
#include "util/timefmt.h"
#include "util/tpm.h"
#include "util/upatch.h"
#include "util/upatch_maps.h"
#include "util/upatch_maps_otel.h"
#include "util/tamper.h"
#include "util/upatch_resolve.h"
#include "util/upatch_table.h"
#include "util/upatch_verify.h"
#include "util/version.h"
#include "util/xdp.h"

#define UNMEASURED_NAMES	256

static int note_unmeasured(const char *name, void *ctx)
{
	char *names = ctx;
	size_t used = strlen(names);

	if (used >= 3 && !strcmp(names + used - 3, "..."))
		return 0;
	if (strsprintf(names + used, UNMEASURED_NAMES - used, "%s%s",
		       used ? ", " : "", name) >= 0 || !used)
		return 0;
	if (strscpy(names + used, ", ...", UNMEASURED_NAMES - used) < 0)
		memcpy(names + UNMEASURED_NAMES - 4, "...", 4);
	return 0;
}

static int note_unmeasured_archive(const char *name, const char *path,
				   void *ctx)
{
	return note_unmeasured(name, ctx);
}

static int note_uncovered(const char *name, const char *dev, const char *why,
			  void *ctx)
{
	char entry[UPATCH_NAME_MAX + XDP_IFNAME_MAX + 64];

	if (strsprintf(entry, sizeof(entry), "%s on %s (%s)", name, dev,
		       why) < 0)
		return note_unmeasured(name, ctx);
	return note_unmeasured(entry, ctx);
}

/* A path too long for the detail leaves the name of its upatch. */
static int note_uncovered_binary(const char *name, const char *path,
				 const char *why, void *ctx)
{
	char entry[UNMEASURED_NAMES / 2];

	if (strsprintf(entry, sizeof(entry), "%s on %s (%s)", name, path,
		       why) < 0)
		return note_unmeasured(name, ctx);
	return note_unmeasured(entry, ctx);
}

static int notdot(const struct dirent *e)
{
	return strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
}

static noinline_for_stack int count_eventlog(long *entries, long *bytes)
{
	char buf[65536];
	int fd, ret = 0;
	struct stat st;
	long lines = 0;
	ssize_t n;

	fd = open(eventlog_path(), O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) != 0) {
		ret = -errno;
		goto out;
	}
	while ((n = read(fd, buf, sizeof(buf))) > 0) {
		ssize_t i;

		for (i = 0; i < n; i++) {
			if (buf[i] == '\n')
				lines++;
		}
	}
	if (n < 0) {
		ret = -errno;
		goto out;
	}
	*bytes = (long)st.st_size;
	*entries = lines;
out:
	close(fd);
	return ret;
}

struct asset_view {
	long eventlog_bytes;
	int n_upatches;
	bool cert;
	bool signing_key;
	bool eventlog;
	bool bpffs_mounted;
};

static int count_upatches(const char *dir)
{
	struct dirent **list = NULL;
	int n, i, count = 0;

	n = scandir(dir, &list, notdot, alphasort);
	if (n < 0)
		return -1;	/* directory absent */
	for (i = 0; i < n; i++) {
		if (upatch_select(list[i]))
			count++;
		libc_free(list[i]);
	}
	libc_free(list);
	return count;
}

static void gather_assets(struct asset_view *a)
{
	struct stat st;

	*a = (struct asset_view){};
	a->cert = access(RUNTIME_CERT_PATH, F_OK) == 0;
	a->signing_key = access(SIGNING_KEY_PATH, F_OK) == 0;
	if (stat(eventlog_path(), &st) == 0) {
		a->eventlog = true;
		a->eventlog_bytes = (long)st.st_size;
	}
	a->n_upatches = count_upatches(UPATCHES_DIR);
	a->bpffs_mounted = bpffs_mounted_at(BPFFS_DIR) > 0;
}

/*
 * Enough of a record for the table and events[]; the log itself stays
 * the authoritative copy.
 */
struct ev_proj {
	char ts[40];
	char type[24];
	char digest[65];
	char set_digest[65];
	char boot_id[40];
	char up_name[UPATCH_NAME_MAX + 1];
	char up_payload[65];
	char key_fp[65];
	char tree_id[UPATCH_NAME_MAX + 1];
};

static int parse_event_line(const char *line, size_t len, struct ev_proj *ev)
{
	struct json_field up[] = {
		{ "name", JSON_T_STRING, ev->up_name,
		  sizeof(ev->up_name), 0, NULL, 0 },
		{ "payload_sha256", JSON_T_STRING, ev->up_payload,
		  sizeof(ev->up_payload), 0, NULL, 0 },
	};
	struct json_field key[] = {
		{ "fingerprint", JSON_T_STRING, ev->key_fp,
		  sizeof(ev->key_fp), 0, NULL, 0 },
	};
	struct json_field tree[] = {
		{ "id", JSON_T_STRING, ev->tree_id,
		  sizeof(ev->tree_id), 0, NULL, 0 },
	};
	struct json_field f[] = {
		{ "ts", JSON_T_STRING, ev->ts, sizeof(ev->ts),
		  0, NULL, 0 },
		{ "type", JSON_T_STRING, ev->type, sizeof(ev->type),
		  0, NULL, 0 },
		{ "digest", JSON_T_STRING, ev->digest,
		  sizeof(ev->digest), 0, NULL, 0 },
		{ "set_digest", JSON_T_STRING, ev->set_digest,
		  sizeof(ev->set_digest), 0, NULL, 0 },
		{ "boot_id", JSON_T_STRING, ev->boot_id,
		  sizeof(ev->boot_id), 0, NULL, 0 },
		{ "upatch", JSON_T_OBJECT, NULL, 0, 0, up, 2 },
		{ "key", JSON_T_OBJECT, NULL, 0, 0, key, 1 },
		{ "tree", JSON_T_OBJECT, NULL, 0, 0, tree, 1 },
	};

	*ev = (struct ev_proj){};
	return json_parse(line, len, f, ARRAY_SIZE(f));
}

/*
 * Each line of the len bytes of the log at buf that ends in its newline
 * to cb, as it parses or NULL where it does not. The lines are taken by
 * their length: read as one string the log would end at its first NUL,
 * and the records behind one would not be listed.
 */
static void eventlog_each(const char *buf, size_t len,
			  void (*cb)(const struct ev_proj *ev, void *ctx),
			  void *ctx)
{
	const char *line, *nl, *end = buf + len;
	struct ev_proj ev;

	for (line = buf; (nl = memchr(line, '\n', (size_t)(end - line)));
	     line = nl + 1) {
		bool parsed = !parse_event_line(line, (size_t)(nl - line),
						&ev);

		cb(parsed ? &ev : NULL, ctx);
	}
}

static void emit_event(const struct ev_proj *ev, void *ctx)
{
	struct json_emit *e = ctx;

	json_obj_open(e);
	if (!ev) {
		json_kv_string(e, "type", "unparseable");
		json_obj_close(e);
		return;
	}
	json_kv_string(e, "ts", ev->ts);
	json_kv_string(e, "type", ev->type);
	json_kv_string(e, "digest", ev->digest);
	if (ev->set_digest[0])
		json_kv_string(e, "set_digest", ev->set_digest);
	if (ev->up_name[0]) {
		json_obj_open_key(e, "upatch");
		json_kv_string(e, "name", ev->up_name);
		json_kv_string(e, "payload_sha256", ev->up_payload);
		json_obj_close(e);
	}
	json_obj_close(e);
}

static void emit_eventlog_events(struct json_emit *e)
{
	size_t len;
	char *buf;

	json_arr_open(e, "events");
	if (!read_file(eventlog_path(), JSON_MAX_BYTES, &buf, &len)) {
		eventlog_each(buf, len, emit_event, e);
		xfree(buf, len + 1);
	}
	json_arr_close(e);
}

/* The rows the report shows: this boot's last EVENTS_SHOWN, or all. */
#define EVENTS_SHOWN	10

struct event_table {
	char	boot_id[64];
	bool	all;
	size_t	n;		/* rows of the section */
	size_t	seen;
	size_t	skip;		/* rows before the last EVENTS_SHOWN */
	int	name_w;
};

/* What the event is about: the upatch, the key or the tree entry. */
static const char *event_name(const struct ev_proj *ev, char *buf,
			      size_t cap)
{
	if (ev->up_name[0])
		return ev->up_name;
	if (ev->tree_id[0])
		return ev->tree_id;
	if (ev->key_fp[0] &&
	    strsprintf(buf, cap, "%.16s..", ev->key_fp) >= 0)
		return buf;
	return "-";
}

static bool event_shown(const struct event_table *t,
			const struct ev_proj *ev)
{
	return t->all || (ev && !strcmp(ev->boot_id, t->boot_id));
}

static void count_event(const struct ev_proj *ev, void *ctx)
{
	struct event_table *t = ctx;
	char buf[24];
	int w;

	if (!event_shown(t, ev))
		return;
	t->n++;
	w = ev ? (int)strlen(event_name(ev, buf, sizeof(buf))) : 1;
	t->name_w = max(t->name_w, w);
}

static void print_event(const struct ev_proj *ev, void *ctx)
{
	struct event_table *t = ctx;
	char buf[24];

	if (!event_shown(t, ev) || t->seen++ < t->skip)
		return;
	if (!ev) {
		printf("  %-20s  %-13s  %-*s  %s\n", "?", "unparseable",
		       t->name_w, "-", "-");
		return;
	}
	printf("  %-20s  %-13s  %-*s  ", ev->ts, ev->type, t->name_w,
	       event_name(ev, buf, sizeof(buf)));
	if (ev->digest[0])
		printf("%.16s..\n", ev->digest);
	else
		printf("-\n");
}

/*
 * This boot's last events, or with all every record of every boot. A
 * host without an eventlog, an operator's or one before init, has no
 * section.
 */
static void print_events(bool all)
{
	struct event_table t = { .all = all, .name_w = 4 };
	size_t len;
	char *buf;

	if (read_file(eventlog_path(), JSON_MAX_BYTES, &buf, &len))
		return;
	eventlog_boot_id(t.boot_id, sizeof(t.boot_id));
	eventlog_each(buf, len, count_event, &t);
	if (all)
		printf("\nEventlog (%zu):\n", t.n);
	else if (t.n > EVENTS_SHOWN)
		printf("\nEvents (this boot, %zu, last %d shown):\n", t.n,
		       EVENTS_SHOWN);
	else
		printf("\nEvents (this boot, %zu):\n", t.n);
	if (!t.n) {
		printf("  none\n");
	} else {
		if (!all && t.n > EVENTS_SHOWN)
			t.skip = t.n - EVENTS_SHOWN;
		printf("  %-20s  %-13s  %-*s  %s\n", "TIME", "TYPE", t.name_w,
		       "NAME", "DIGEST");
		eventlog_each(buf, len, print_event, &t);
	}
	xfree(buf, len + 1);
}

static void print_counters(int rc, __u64 total, const __u64 *count,
			   __u32 n, const char *(*name)(__u32),
			   const char *(*meaning)(__u32))
{
	__u32 i;

	if (rc == -ENOENT)
		printf("  none recorded before init\n");
	else if (rc)
		printf("  unavailable: %s\n", strerror(-rc));
	else if (total == 0)
		printf("  none\n");
	else
		printf("  %-20s %6s  %s\n", "COUNTER", "COUNT", "MEANING");
	for (i = 0; rc == 0 && i < n; i++) {
		if (count[i])
			printf("  %-20s %6llu  %s\n", name(i),
			       (__u64)count[i], meaning(i));
	}
}

/*
 * A line whose value the system wrote, not shirudo: the host name is
 * whatever bytes root gave sethostname(), and the rest comes from files
 * and from the kernel's build. None of it may reach a terminal as
 * control characters, which could rewrite the lines around it.
 */
static void print_system_text(const char *indent, const char *label,
			      const char *text)
{
	printf("%s%-22s ", indent, label);
	fputs_sanitized(text, stdout);
	putchar('\n');
}

static void print_system_human(const struct sysinfo *si)
{
	printf("\nSystem:\n");
	print_system_text("  ", "OS:", si->os_pretty);
	print_system_text("  ", "Kernel:", si->kernel_release);
	if (si->kernel_version[0])
		print_system_text("  ", "Kernel version:", si->kernel_version);
	if (si->kernel_build_id[0])
		printf("  %-22s %s\n", "Kernel build ID:",
		       si->kernel_build_id);
	print_system_text("  ", "Architecture:", si->machine);
	if (si->nproc > 0)
		printf("  %-22s %ld\n", "CPUs:", si->nproc);
	if (si->mem_total_kb > 0) {
		char tot[16], used[16];

		human_size((__u64)si->mem_total_kb * 1024,
			   tot, sizeof(tot));
		if (si->mem_avail_kb >= 0 &&
		    si->mem_avail_kb <= si->mem_total_kb) {
			human_size((__u64)(si->mem_total_kb -
					   si->mem_avail_kb) * 1024,
				   used, sizeof(used));
			printf("  %-22s %s/%s\n", "Memory:", used, tot);
		} else {
			printf("  %-22s %s\n", "Memory:", tot);
		}
	}
	if (si->disk_total_kb > 0) {
		char tot[16], used[16];

		human_size((__u64)si->disk_total_kb * 1024,
			   tot, sizeof(tot));
		human_size((__u64)si->disk_used_kb * 1024,
			   used, sizeof(used));
		printf("  %-22s %s/%s\n", "Disk:", used, tot);
	}
	if (si->uptime_sec >= 0)
		printf("  %-22s %ldd %ldh %ldm\n", "Uptime:",
		       si->uptime_sec / 86400,
		       (si->uptime_sec % 86400) / 3600,
		       (si->uptime_sec % 3600) / 60);
	if (si->machine_id[0])
		print_system_text("  ", "Machine ID:", si->machine_id);
	if (si->boot_id[0])
		print_system_text("  ", "Boot ID:", si->boot_id);
}

enum status_opt {
	STATUS_JSON,
	STATUS_OTEL,
	STATUS_KEEPALIVE,
	STATUS_CHECK,
	STATUS_SHOW_FULL,
	STATUS_INCLUDE_SYSTEM,
	STATUS_INCLUDE_EVENTLOG,
};

static const struct opt_spec status_opts[] = {
	[STATUS_JSON] = { "--json", 0, 0, NULL,
		"print the report as one JSON document" },
	[STATUS_OTEL] = { "--otel", 0, 0, NULL,
		"quote the keepalive body with the TPM and send it as an OTLP log" },
	[STATUS_KEEPALIVE] = { "--keepalive", 0, 0, NULL,
		"print the keepalive body, unquoted and unsent" },
	[STATUS_CHECK] = { "--check", 0, 0, NULL,
		"exit 1 when the verdict is tampered" },
	[STATUS_SHOW_FULL] = { "--show-full", 0, 0, NULL,
		"print every section, folded or not, and the system and eventlog sections" },
	[STATUS_INCLUDE_SYSTEM] = { "--include-system", 0, 0, NULL,
		"add the system section: OS, kernel, machine, memory, disk, uptime" },
	[STATUS_INCLUDE_EVENTLOG] = { "--include-eventlog", 0, 0, NULL,
		"list the eventlog records of every boot, not this boot's last 10" },
};

static const struct help_section status_help_sections[] = {
	HELP_OPTIONS("options:", status_opts),
};

static const struct help status_help = {
	.usage      = "shirudo status [--json | --otel | --keepalive] "
		      "[--check]\n"
		      "                       [--show-full] [--include-system] "
		      "[--include-eventlog]",
	.summary    = "Report the state of this host: the verdict, the "
		      "conditions behind it, the\ntamper counters and the "
		      "loaded upatches. A section whose condition is not OK\n"
		      "unfolds below them. Safe to run before init, on a target "
		      "or an operator host.",
	.sections   = status_help_sections,
	.n_sections = ARRAY_SIZE(status_help_sections),
	.footer	    = "Examples:\n"
		      "  shirudo status\n"
		      "  shirudo status --show-full\n"
		      "  shirudo status --json | jq -r .status\n"
		      "  shirudo status --check",
};

struct java_rows {
	struct upatch_table_row	*rows;
	size_t			n;
};

/* A Java agent has no pin: its jar's change time is when it was loaded. */
static int java_row(const char *name,
		    const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], void *ctx)
{
	struct java_rows *j = ctx;
	struct upatch_table_row *r;
	char path[PATH_MAX];
	struct stat st;

	r = xreallocarray(j->rows, j->n, j->n + 1, sizeof(*r));
	if (!r)
		return -ENOMEM;
	j->rows = r;
	r = &j->rows[j->n++];
	memset(r, 0, sizeof(*r));
	if (strscpy(r->name, name, sizeof(r->name)) < 0)
		strscpy_literal(r->name, "?");
	strscpy_literal(r->location, "java");
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, r->payload_sha256);
	if (!java_agent_path(name, path, sizeof(path)) && !stat(path, &st))
		iso8601(st.st_ctim.tv_sec, r->loaded_at, sizeof(r->loaded_at));
	r->age_sec = upatch_age_sec(r->loaded_at);
	return 0;
}

static const char *roles_str(int is_target, int is_operator)
{
	if (is_target && is_operator)
		return "target, operator";
	if (is_operator)
		return "operator";
	if (is_target)
		return "target";
	return "none";
}

/*
 * Unlike the general OTLP exporter, the periodic status keepalive must not
 * silently turn an absent configuration into a request to localhost. Keep
 * the exporter fallback unchanged for map commands, but make status export
 * conditional on an explicitly configured endpoint.
 */
static bool status_otel_endpoint_configured(const struct config *cfg)
{
	const char *endpoint;

	if (cfg->map_export_otel_endpoint[0])
		return true;
	endpoint = getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT");
	if (endpoint && endpoint[0])
		return true;
	endpoint = getenv("OTEL_EXPORTER_OTLP_ENDPOINT");
	return endpoint && endpoint[0];
}

/* What a keepalive snapshot reads past the tree state, for one try. */
struct keepalive_view {
	__s64	base_seq;
	bool	joining;
	int	outcomes_rc;
	__u8	codes[KEEPALIVE_MASK_OPS];
	char	base_root[2 * CHAIN_DIGEST_LEN + 1];
	char	mask[KEEPALIVE_MASK_B64_MAX];
	bool	log_mismatch;
	char	set_sha256[2 * CHAIN_DIGEST_LEN + 1];
	__u64	count;
	__u64	not_ok;
};

static int keepalive_read_state(void *ctx, struct tree_state *state)
{
	return tree_state_read(state);
}

static bool keepalive_pending(void *ctx)
{
	return tree_pending_found();
}

static bool keepalive_leaving(void *ctx)
{
	return access(BPM_TREE_LEAVING_PATH, F_OK) == 0;
}

/*
 * The window reaches past the recorded segment's base into the segments
 * before it, whose outcomes the record keeps from seq 1, and on a node
 * that joined through a snapshot into the operations of the snapshot,
 * which the record keeps before the ones past the join. A join that is
 * not finished has no window yet: last_seq stays 0 until it is, as
 * tree_state_joining() of builtin-bpm.c has it. base_seq is then, and
 * with a record that cannot be read, where the window would start in
 * the operations past the join.
 */
static void keepalive_window(struct keepalive_view *v,
			     const struct tree_state *s)
{
	struct tree_window w;

	v->joining = false;
	v->outcomes_rc = 0;
	if (s->last_seq < 0 || s->last_seq > s->head_seq) {
		v->outcomes_rc = -EBADMSG;
		return;
	}
	v->base_seq = max_t(__s64, s->head_seq - KEEPALIVE_WINDOW_OPS,
			    s->join_seq);
	if (s->join_seq && s->last_seq < s->join_seq) {
		v->joining = true;
		return;
	}
	v->outcomes_rc = tree_outcomes_window(s->join_seq, s->last_seq,
					      s->head_seq,
					      KEEPALIVE_WINDOW_OPS, v->codes,
					      &w);
	if (!v->outcomes_rc)
		v->outcomes_rc = keepalive_mask(v->codes, w.n, v->mask,
						sizeof(v->mask));
	if (v->outcomes_rc)
		return;
	v->base_seq = w.base_seq;
	hex_encode(w.base_root, sizeof(w.base_root), v->base_root);
}

/* eventlog_matches_state of the status document, false only. */
static bool keepalive_log_mismatch(const struct tree_state *s, int state_rc)
{
	__u8 replay[CHAIN_DIGEST_LEN];
	bool matches;

	if (tree_eventlog_matches(s, state_rc, replay, &matches))
		return false;
	return !matches;
}

/* A tree status file says why the tree left the upatch not loaded. */
static bool keepalive_upatch_not_ok(const char *name)
{
	char path[PATH_MAX];

	if (strsprintf(path, sizeof(path), "%s/%s", BPM_TREE_STATUS_DIR,
		       name) < 0)
		return false;
	return access(path, F_OK) == 0;
}

struct loaded_set {
	struct measured_upatch	*set;
	size_t			n;
	size_t			cap;
	__u64			not_ok;
};

static struct measured_upatch *loaded_set_next(struct loaded_set *l)
{
	size_t cap = l->cap ? 2 * l->cap : 16;
	struct measured_upatch *set;

	if (l->n == l->cap) {
		set = xreallocarray(l->set, l->cap, cap, sizeof(*set));
		if (!set)
			return NULL;
		l->set = set;
		l->cap = cap;
	}
	return &l->set[l->n];
}

static void loaded_set_take(struct loaded_set *l)
{
	if (keepalive_upatch_not_ok(l->set[l->n].name))
		l->not_ok++;
	l->n++;
}

static int loaded_set_pins(struct loaded_set *l)
{
	struct dirent **ups = NULL;
	int n, i, ret = 0;

	n = scandir(BPFFS_UPATCHES_DIR, &ups, notdot, alphasort);
	for (i = 0; i < n; i++) {
		struct measured_upatch *u = ret ? NULL : loaded_set_next(l);

		if (!u) {
			ret = -ENOMEM;
		} else if (!upatch_name_from_bpffs(u->name, sizeof(u->name),
						   ups[i]->d_name)) {
			upatch_payload_sha256(u->name, u->payload_hex,
					      sizeof(u->payload_hex));
			loaded_set_take(l);
		}
		libc_free(ups[i]);
	}
	libc_free(ups);
	return ret;
}

/*
 * The member carries no type: the tree operation a collector compares the
 * set with names a upatch and its payload, not what kind it is.
 */
static int loaded_set_java(const char *name,
			   const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			   void *ctx)
{
	struct loaded_set *l = ctx;
	struct measured_upatch *u = loaded_set_next(l);

	if (!u)
		return -ENOMEM;
	if (strscpy(u->name, name, sizeof(u->name)) < 0)
		return -ENAMETOOLONG;
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, u->payload_hex);
	loaded_set_take(l);
	return 0;
}

/*
 * The set_digest form of an init event, over every upatch loaded now:
 * the pinned ones and the Java agents installed as archived.
 */
static int keepalive_loaded_set(struct keepalive_view *v)
{
	__u8 none[CHAIN_DIGEST_LEN] = {}, digest[CHAIN_DIGEST_LEN];
	__u8 event[CHAIN_DIGEST_LEN];
	struct loaded_set l = {};
	int ret;

	v->not_ok = 0;
	ret = loaded_set_pins(&l);
	if (!ret)
		ret = java_agents_each_loaded(loaded_set_java, &l);
	if (!ret)
		ret = chain_init_event(none, l.set, l.n, none, digest, event);
	if (!ret) {
		hex_encode(digest, sizeof(digest), v->set_sha256);
		v->count = l.n;
		v->not_ok = l.not_ok;
	}
	xfree(l.set, l.cap * sizeof(*l.set));
	return ret;
}

static int keepalive_collect(void *ctx, const struct tree_state *state,
			     int state_rc)
{
	struct keepalive_view *v = ctx;

	if (!state_rc)
		keepalive_window(v, state);
	v->log_mismatch = keepalive_log_mismatch(state, state_rc);
	return keepalive_loaded_set(v);
}

static const struct keepalive_snapshot_ops keepalive_ops = {
	.read_state	= keepalive_read_state,
	.pending	= keepalive_pending,
	.leaving	= keepalive_leaving,
	.collect	= keepalive_collect,
};

/* What the guards counted this boot, and each set's read error. */
struct guard_counts {
	struct tamper_counts	tamper;
	struct integrity_counts	integrity;
	int			tamper_rc;
	int			integrity_rc;
};

static __u32 keepalive_flags(const struct chain_status *cst,
			     const struct guard_counts *counts,
			     const struct keepalive_view *v, int state_rc)
{
	__u32 flags = 0;

	if (cst->rebound)
		flags |= KEEPALIVE_REGISTER_REBOUND;
	if (cst->logged && !cst->init.initrd)
		flags |= KEEPALIVE_BOUND_LATE;
	if (v->log_mismatch || (!state_rc && v->outcomes_rc))
		flags |= KEEPALIVE_TREE_LOG_MISMATCH;
	if (counts->tamper_rc)
		flags |= KEEPALIVE_TAMPER_UNAVAILABLE;
	if (counts->integrity_rc)
		flags |= KEEPALIVE_INTEGRITY_UNAVAILABLE;
	return flags;
}

/* A tree state that cannot be read is a node that follows no tree. */
static noinline_for_stack int
keepalive_body(const struct conditions_input *cin,
	       const struct chain_status *cst,
	       const struct guard_counts *counts,
	       const char *config_root_hex, char body[KEEPALIVE_BODY_MAX],
	       size_t *len)
{
	struct condition conds[CONDITIONS_MAX];
	struct keepalive_input in = {};
	struct keepalive_view v = {};
	struct sysinfo_image img;
	struct tree_state state;
	struct sysinfo si = {};
	int state_rc, ret;
	__u32 flags = 0;
	size_t nc;

	ret = keepalive_snapshot(&keepalive_ops, &v, &state, &state_rc,
				 &flags);
	if (ret) {
		pr_err("status: read the keepalive inputs: %s", strerror(-ret));
		return ret;
	}
	sysinfo_gather(&si);
	sysinfo_image_read(&img);
	nc = conditions(cin, conds, ARRAY_SIZE(conds));
	in = (struct keepalive_input){
		.boot_id		= si.boot_id,
		.version_id		= shirudo_version_id,
		.config_root		= config_root_hex,
		.kernel_release		= si.kernel_release,
		.image_id		= img.id,
		.image_version		= img.version,
		.image_root		= img.root,
		.verdict		= status_verdict(cin),
		.cond			= keepalive_cond(conds, nc),
		.flags			= flags | keepalive_flags(cst, counts,
								  &v, state_rc),
		.tamper			= counts->tamper_rc ? NULL :
					  counts->tamper.count,
		.integrity		= counts->integrity_rc ? NULL :
					  counts->integrity.count,
		.set_sha256		= v.set_sha256,
		.count			= v.count,
		.not_ok			= v.not_ok,
	};
	if (!state_rc) {
		in.tree = true;
		in.tree_id = state.tree_id;
		in.generation = (__u64)state.generation;
		in.base_seq = (__u64)v.base_seq;
		in.last_seq = (__u64)state.last_seq;
		in.base_root = v.outcomes_rc || v.joining ? NULL : v.base_root;
		in.projection_root = state.projection_root;
		in.mask = v.outcomes_rc || v.joining ? NULL : v.mask;
		in.join_seq = (__u64)state.join_seq;
	}
	ret = keepalive_emit(&in, body, KEEPALIVE_BODY_MAX, len);
	if (ret)
		pr_err("status: build the keepalive body: %s", strerror(-ret));
	return ret;
}

/*
 * One OTLP log: the body as a string and its quote as the one attribute.
 * Without a quote nothing is sent: the backend has no use for a
 * keepalive it cannot check.
 */
static int send_keepalive(const struct otel_opts *opts, const char *verdict,
			  const char *body, size_t len)
{
	char quote[KEEPALIVE_QUOTE_MAX];
	const char *severity_text;
	int severity, ret;

	ret = keepalive_quote(body, len, quote, sizeof(quote));
	if (ret) {
		pr_err("status: quote the keepalive: %s; nothing is sent",
		       strerror(-ret));
		return ret;
	}
	severity = status_otel_severity(verdict, &severity_text);
	ret = otel_send_log_string(opts, "shirudo.keepalive",
				   "shirudo.keepalive", severity,
				   severity_text, body, len, "shirudo.quote",
				   quote);
	if (ret)
		pr_err("status: send the keepalive: %s", strerror(-ret));
	return ret;
}

/* Prints the body, or with opts quotes it and sends it there. */
static noinline_for_stack int
status_keepalive(const struct conditions_input *cin,
		 const struct chain_status *cst,
		 const struct guard_counts *counts,
		 const char *config_root_hex, const struct otel_opts *opts)
{
	char body[KEEPALIVE_BODY_MAX];
	size_t len;

	if (keepalive_body(cin, cst, counts, config_root_hex, body, &len))
		return 1;
	if (!opts) {
		printf("%s\n", body);
		return 0;
	}
	return send_keepalive(opts, status_verdict(cin), body, len) ? 1 : 0;
}

#define STATUS_SUBJECT_MAX	256

/* A certificate a keyring should hold, and the link that holds it. */
struct status_cert {
	__u8	sha256[32];
	__u8	fingerprint[32];
	bool	primary;
	const struct key_scope	*scope;	/* of a trusted set member */
	int	info_rc;
	char	subject[STATUS_SUBJECT_MAX];
	char	algorithm[32];
	char	not_before[CERT_TIME_SIZE];
	long	link;			/* into the keyring's links, or -1 */
};

struct status_link {
	bool	frozen;
	bool	cert;			/* holds one of the certificates */
};

/*
 * A keyring init froze: its live and frozen serials, every link it holds
 * and which of those init froze, and the certificates it should hold.
 */
struct status_keyring {
	key_serial_t		serial;		/* live, or -errno */
	key_serial_t		pinned;		/* frozen, 0 for none, -errno */
	struct keyring_link	*links;
	struct status_link	*state;
	size_t			n_links;
	int			links_rc;
	struct status_cert	certs[KEYS_MAX];
	size_t			n_certs;
	int			certs_rc;
	size_t			n_unfrozen;
	size_t			n_asymmetric;
	bool			key_missing;
	bool			members;	/* certs are the trusted set */
};

static void keyring_view_links(struct status_keyring *k,
			       const __s32 *frozen, size_t n_frozen)
{
	size_t i, j;

	k->links_rc = k->serial >= 0 ?
		      keyring_links(k->serial, &k->links, &k->n_links) :
		      k->serial;
	if (k->links_rc || !k->n_links)
		return;
	k->state = xcalloc(k->n_links, sizeof(*k->state));
	if (!k->state) {
		xfree(k->links, k->n_links * sizeof(*k->links));
		k->links = NULL;
		k->n_links = 0;
		k->links_rc = -ENOMEM;
		return;
	}
	for (i = 0; i < k->n_links; i++) {
		for (j = 0; j < n_frozen; j++)
			if (k->links[i].serial == frozen[j])
				k->state[i].frozen = true;
		if (!k->state[i].frozen)
			k->n_unfrozen++;
		if (!k->links[i].err &&
		    !strcmp(k->links[i].type, "asymmetric"))
			k->n_asymmetric++;
	}
}

static void keyring_view_free(struct status_keyring *k)
{
	xfree(k->links, k->n_links * sizeof(*k->links));
	xfree(k->state, k->n_links * sizeof(*k->state));
}

/* Its subject, key and dates, and the link whose key it is. */
static void keyring_view_cert(struct status_keyring *k, struct status_cert *c,
			      const __u8 *der, size_t len)
{
	struct cert cert = {};
	char desc[KEYRING_DESC_MAX];
	size_t i;

	c->link = -1;
	c->info_rc = cert_read_der(der, len, &cert);
	if (!c->info_rc) {
		c->info_rc = cert_subject(&cert, c->subject,
					  sizeof(c->subject));
		if (!c->info_rc)
			c->info_rc = cert_key_algorithm(&cert, c->algorithm,
							sizeof(c->algorithm));
		if (!c->info_rc)
			c->info_rc = cert_not_before(&cert, c->not_before);
		cert_free(&cert);
	}
	if (k->links_rc || keyring_cert_description(der, len, desc))
		return;
	for (i = 0; i < k->n_links; i++) {
		if (k->links[i].err || k->state[i].cert ||
		    strcmp(k->links[i].type, "asymmetric") ||
		    strcmp(k->links[i].description, desc))
			continue;
		k->state[i].cert = true;
		c->link = (long)i;
		break;
	}
}

static void keyring_view_bpf(struct status_keyring *k,
			     const struct identity *ident,
			     const struct trusted_set *certs,
			     int certs_rc)
{
	size_t i, n_frozen = 0;

	if (k->pinned >= 1)
		n_frozen = min(ident->n_keys, IDENTITY_KEYS_MAX);
	keyring_view_links(k, ident->key_serials, n_frozen);
	k->certs_rc = certs_rc;
	k->members = true;
	for (i = 0; certs_rc == 0 && i < certs->n; i++) {
		struct status_cert *c = &k->certs[k->n_certs++];
		const __u8 *der;
		size_t len;

		memcpy(c->sha256, certs->certs[i].sha256, 32);
		memcpy(c->fingerprint, certs->certs[i].fingerprint, 32);
		c->primary = certs->certs[i].primary;
		c->scope = certs->certs[i].scope;
		c->link = -1;
		c->info_rc = keys_cert_der(&certs->certs[i], &der, &len);
		if (!c->info_rc)
			keyring_view_cert(k, c, der, len);
	}
}

/* The config certificates come from the runtime image's bootstrap. */
static noinline_for_stack void
keyring_view_dm_verity(struct status_keyring *k,
		       const struct identity *ident)
{
	struct image_bootstrap boot = {};
	size_t i, j, n_frozen = 0;

	if (k->pinned >= 1)
		n_frozen = min(ident->n_dm_verity_keys, IDENTITY_KEYS_MAX);
	keyring_view_links(k, ident->dm_verity_keys, n_frozen);
	for (i = 0; !k->links_rc && i < n_frozen; i++) {
		for (j = 0; j < k->n_links; j++)
			if (k->links[j].serial == ident->dm_verity_keys[i])
				break;
		if (j == k->n_links)
			k->key_missing = true;
	}
	k->certs_rc = image_bootstrap_read(RUNTIME_CONF_PATH,
					   &boot, false);
	if (!k->certs_rc && !boot.n_certificates)
		k->certs_rc = -ENOENT;
	for (i = 0; !k->certs_rc && i < boot.n_certificates; i++) {
		struct status_cert *c = &k->certs[k->n_certs];
		__u8 *der = NULL;
		size_t len = 0;

		k->certs_rc = keys_read_der(boot.certificates[i], &der, &len);
		if (!k->certs_rc)
			k->certs_rc = keys_digest_der(der, len, c->sha256,
						      c->fingerprint);
		if (!k->certs_rc) {
			c->primary = true;
			keyring_view_cert(k, c, der, len);
			k->n_certs++;
		}
		xfree(der, len);
	}
}

static void keyring_cond_input(struct conditions_input *in,
			       const struct status_keyring *bpf,
			       const struct status_keyring *dmv)
{
	in->bpf_unfrozen = (int)bpf->n_unfrozen;
	in->dmv_present = dmv->serial >= 0;
	in->dmv_serial = dmv->serial;
	in->dmvp_seen = dmv->pinned >= 1;
	in->dmv_serial_pinned = in->dmvp_seen ? dmv->pinned : 0;
	in->dmvm_seen = in->dmv_present && in->dmvp_seen;
	in->dmv_serial_matches = in->dmvm_seen && dmv->serial == dmv->pinned;
	in->dmv_unfrozen = (int)dmv->n_unfrozen;
	in->dmv_key_missing = dmv->key_missing;
}

static void keyring_emit_json(struct json_emit *e, const char *key,
			      const struct status_keyring *k,
			      const char *role)
{
	size_t i;

	json_obj_open_key(e, key);
	json_kv_bool(e, "present", k->serial >= 0);
	if (k->serial >= 0)
		json_kv_int(e, "serial", k->serial);
	else
		json_kv_null(e, "serial");
	if (k->pinned >= 1)
		json_kv_int(e, "frozen_serial", k->pinned);
	else
		json_kv_null(e, "frozen_serial");
	if (k->serial >= 0 && k->pinned >= 1)
		json_kv_bool(e, "serial_matches", k->serial == k->pinned);
	else
		json_kv_null(e, "serial_matches");
	json_arr_open(e, "certs");
	for (i = 0; i < k->n_certs; i++) {
		const struct status_cert *c = &k->certs[i];
		char sha_hex[65], fp_hex[65];

		hex_encode(c->sha256, 32, sha_hex);
		hex_encode(c->fingerprint, 32, fp_hex);
		json_obj_open(e);
		json_kv_string(e, "fingerprint", fp_hex);
		json_kv_string(e, "cert_sha256", sha_hex);
		json_kv_bool(e, role, c->primary);
		if (k->members)
			keys_scope_json(e, c->scope);
		if (c->info_rc) {
			json_kv_null(e, "subject");
			json_kv_null(e, "algorithm");
			json_kv_null(e, "not_before");
		} else {
			json_kv_string(e, "subject", c->subject);
			json_kv_string(e, "algorithm", c->algorithm);
			json_kv_string(e, "not_before", c->not_before);
		}
		if (c->link >= 0) {
			const struct keyring_link *l = &k->links[c->link];

			json_kv_int(e, "key_serial", l->serial);
			json_kv_string(e, "key_description", l->description);
			json_kv_bool(e, "frozen", k->state[c->link].frozen);
		} else {
			json_kv_null(e, "key_serial");
			json_kv_null(e, "key_description");
			json_kv_null(e, "frozen");
		}
		json_obj_close(e);
	}
	json_arr_close(e);
	json_arr_open(e, "other_links");
	for (i = 0; i < k->n_links; i++) {
		const struct keyring_link *l = &k->links[i];

		if (k->state[i].cert)
			continue;
		json_obj_open(e);
		json_kv_int(e, "serial", l->serial);
		if (l->err) {
			json_kv_null(e, "type");
			json_kv_null(e, "description");
		} else {
			json_kv_string(e, "type", l->type);
			json_kv_string(e, "description", l->description);
		}
		json_kv_bool(e, "frozen", k->state[i].frozen);
		json_obj_close(e);
	}
	json_arr_close(e);
	json_obj_close(e);
}

static void print_link(const struct status_keyring *k, size_t i,
		       const char *indent)
{
	const struct keyring_link *l = &k->links[i];

	if (l->err) {
		printf("%slink %d  (cannot describe: %s)", indent,
		       (int)l->serial, strerror(-l->err));
	} else {
		printf("%s%s %d  ", indent,
		       strcmp(l->type, "asymmetric") ? l->type : "key",
		       (int)l->serial);
		fputs_sanitized(l->description, stdout);
	}
	printf("  (%s)\n", k->state[i].frozen ? "frozen" : "not frozen");
}

static void print_keyring_certs(const struct status_keyring *k,
				const char *role, const char *unlinked)
{
	size_t i;

	for (i = 0; i < k->n_certs; i++) {
		const struct status_cert *c = &k->certs[i];
		char fp_hex[65];

		hex_encode(c->fingerprint, 32, fp_hex);
		printf("    %s%s%s%s\n", fp_hex, c->primary ? "  (" : "",
		       c->primary ? role : "", c->primary ? ")" : "");
		if (c->info_rc)
			printf("      (details unreadable: %s)\n",
			       strerror(-c->info_rc));
		else
			printf("      %s, %s, not before %.*s\n", c->subject,
			       c->algorithm, (int)CERT_DATE_LEN, c->not_before);
		if (k->members && !c->primary)
			keys_scope_print("      ", c->scope);
		if (c->link >= 0)
			print_link(k, (size_t)c->link, "      ");
		else if (!k->links_rc)
			printf("      not in the keyring  (%s)\n", unlinked);
	}
}

static void print_other_links(const struct status_keyring *k)
{
	size_t i, n = 0;

	for (i = 0; i < k->n_links; i++)
		n += !k->state[i].cert;
	if (!n)
		return;
	printf("  Other links (%zu):\n", n);
	printf("    %-10s  %-10s  %-6s  %s\n", "SERIAL", "TYPE", "FROZEN",
	       "DESCRIPTION");
	for (i = 0; i < k->n_links; i++) {
		const struct keyring_link *l = &k->links[i];

		if (k->state[i].cert)
			continue;
		printf("    %-10d  %-10s  %-6s  ", (int)l->serial,
		       l->err ? "?" : l->type,
		       k->state[i].frozen ? "yes" : "no");
		if (l->err)
			printf("? (cannot describe: %s)", strerror(-l->err));
		else
			fputs_sanitized(l->description, stdout);
		putchar('\n');
	}
}

static void print_keyring_serials(const struct status_keyring *k)
{
	if (k->serial >= 0)
		printf("  %-22s %lld\n", "Serial:", (__s64)k->serial);
	else if (k->pinned == -ENOENT)
		printf("  %-22s %s\n", "Serial:", "absent before init");
	else if (k->serial == -ENOKEY)
		printf("  %-22s %s\n", "Serial:", "absent");
	else
		printf("  %-22s lookup error: %s\n", "Serial:",
		       strerror(-k->serial));
	if (k->pinned == -ENOENT || k->pinned == 0)
		printf("  %-22s %s\n", "Frozen serial:", "none this boot");
	else if (k->pinned < 0)
		printf("  %-22s unreadable: %s\n", "Frozen serial:",
		       strerror(-k->pinned));
	else
		printf("  %-22s %lld%s\n", "Frozen serial:",
		       (__s64)k->pinned, k->serial < 0 ? "  (gone)" :
		       k->serial == k->pinned ? "  (matches)" : "  (swapped)");
	if (k->links_rc && k->serial >= 0)
		printf("  %-22s unreadable: %s\n", "Links:",
		       strerror(-k->links_rc));
}

/* The options of one status run. */
struct status_args {
	bool	json_stdout;
	bool	otel;
	bool	keepalive;
	bool	check;
	bool	show_full;
	bool	include_system;
	bool	include_eventlog;
};

/* What the checks of the pins against the records found, or -errno. */
struct status_pins {
	char	unmeasured_names[UNMEASURED_NAMES];
	char	xdp_tampered_names[UNMEASURED_NAMES];
	char	links_lost_names[UNMEASURED_NAMES];
	char	xdp_uncovered_names[UNMEASURED_NAMES];
	char	binaries_uncovered_names[UNMEASURED_NAMES];
	struct measured_set	*measured;	/* NULL when unmeasured < 0 */
	size_t	deferred;
	int	unmeasured;
	int	xdp_tampered;
	int	links_lost;
	int	xdp_uncovered;
	int	binaries_uncovered;
	int	checks_rc;
	int	xdp_coverage_rc;
	int	binaries_coverage_rc;
};

/* The measurement register and the eventlog it must match. */
struct status_tpm {
	struct chain_status	cst;
	char			tcti[TPM_TCTI_MAX];
	char			nv_index[16];
	char			chain_hex[2 * CHAIN_DIGEST_LEN + 1];
	char			name_hex[2 * TPM_NAME_LEN + 1];
	char			pcr_before_hex[2 * CHAIN_DIGEST_LEN + 1];
	char			phase_before_hex[2 * CHAIN_DIGEST_LEN + 1];
	int			chain_rc;
	int			ev_rc;
	long			ev_entries;
	long			ev_bytes;
	int			match;	/* -1 unknown, 0 mismatch, 1 match */
};

enum enrollment_state {
	ENROLLMENT_NOT_CONFIGURED,
	ENROLLMENT_NOT_ENROLLED,
	ENROLLMENT_ENROLLED,
	ENROLLMENT_UNCONFIRMED,	/* the TPM cannot say whose key it names */
};

static const char *const enrollment_names[] = {
	[ENROLLMENT_NOT_CONFIGURED]	= "not_configured",
	[ENROLLMENT_NOT_ENROLLED]	= "not_enrolled",
	[ENROLLMENT_ENROLLED]		= "enrolled",
	[ENROLLMENT_UNCONFIRMED]	= "unconfirmed",
};

/* What the enrollment service told this target, never a check of it. */
struct status_enrollment {
	enum enrollment_state	state;
	struct enroll_marker	marker;
};

/*
 * What one report reads of the host. cin points into the names, the NV
 * index and the config root, so the view lives as long as cin is used.
 * At over 80 KB it goes by pointer only.
 */
struct status_view {
	struct conditions_input	cin;
	char			hostname[256];
	bool			lsm_attached;
	bool			is_operator;
	bool			cert_present;
	bool			is_target;
	key_serial_t		keyring_serial;
	key_serial_t		keyring_pinned;
	const char		*keyring_mode;
	bool			keyring_present;
	struct trusted_set	certs;
	int			certs_rc;
	int			certs_enrolled;	/* -1 when unread */
	struct status_keyring	bpf;
	struct status_keyring	dmv;
	struct dirent		**ups;
	int			n_ups;
	struct java_rows	java;
	struct status_pins	pins;
	struct asset_view	assets;
	struct guard_counts	counts;
	int			config_state;
	char			config_root_hex[65];
	int			next_boot_rc;	/* 1, 0 or -errno */
	char			next_boot_hex[65];
	/* The time of this boot's init event, "" without one. */
	char			init_ts[40];
	struct status_enrollment	enrollment;
	struct status_tpm	tpm;
	bool			tree_configured;
	bool			tree_pending;
	struct tree_state	tree;
	int			tree_state_rc;
	struct tree_pending	tree_op;
	int			tree_op_rc;
	/* NULL unless rc 0. */
	struct tree_leaving	*tree_leaving;
	int			tree_leaving_rc;
	struct sysinfo		sysi;
};

/* 0 to go on, OPT_DONE once help is printed, or OPT_USAGE, reported. */
static int status_parse_args(struct status_args *a, int argc,
			     const char **argv)
{
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "status", status_opts, &status_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case STATUS_JSON:
			a->json_stdout = true;
			break;
		case STATUS_OTEL:
			a->otel = true;
			break;
		case STATUS_KEEPALIVE:
			a->keepalive = true;
			break;
		case STATUS_CHECK:
			a->check = true;
			break;
		case STATUS_SHOW_FULL:
			a->show_full = true;
			break;
		case STATUS_INCLUDE_SYSTEM:
			a->include_system = true;
			break;
		case STATUS_INCLUDE_EVENTLOG:
			a->include_eventlog = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return OPT_USAGE;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return OPT_USAGE;
		}
	}
	if (a->keepalive && (a->json_stdout || a->otel)) {
		opt_usage(&p, "--keepalive goes without --json and --otel");
		return OPT_USAGE;
	}
	if (a->show_full) {
		a->include_system = true;
		a->include_eventlog = true;
	}
	return 0;
}

/* 0, or the exit status for a configuration that cannot be used. */
/* opts points into *out, which the caller frees with xfree(). */
static int status_otel_load(struct config **out, struct otel_opts *opts,
			    char token[TENANT_TOKEN_SIZE])
{
	struct config *cfg = xmalloc(sizeof(*cfg));
	int err = cfg ? config_load(cfg) : -ENOMEM;

	*out = cfg;
	if (err) {
		pr_err("status: load OTEL configuration: %s", strerror(-err));
		return 1;
	}
	if (!cfg->map_export_valid) {
		pr_err("status: invalid map_export configuration");
		return 1;
	}
	opts->endpoint = cfg->map_export_otel_endpoint[0] ?
		cfg->map_export_otel_endpoint : NULL;
	opts->allow_insecure = cfg->map_export_otel_insecure;
	opts->retries = cfg->map_export_otel_retries;
	opts->otlp_max_bytes = cfg->map_export_otlp_max_bytes;
	if (!status_otel_endpoint_configured(cfg))
		return 0;
	if (otel_tenant_token_load(cfg, "status", token))
		return 1;
	opts->tenant_token = token[0] ? token : NULL;
	return 0;
}

static bool lsm_link_pinned(void)
{
	int fd = bpf_obj_get(LSM_LINK_PIN);

	if (fd >= 0)
		close(fd);
	return fd >= 0;
}

static void status_read_keyrings(struct status_view *v)
{
	struct identity ident = {};

	/*
	 * The anchor init froze is the kernel's record; the live keyring
	 * of that kind is what a load would name, and the two must agree.
	 */
	v->keyring_pinned = identity_read(&ident);
	if (!v->keyring_pinned)
		v->keyring_pinned = ident.keyring_serial;
	v->keyring_serial = v->keyring_pinned >= 1 ? keyring_bpf_serial() :
			    -ENOKEY;
	v->keyring_mode = v->keyring_serial >= 0 ? "bpf" : "none";
	v->keyring_present = v->keyring_serial >= 0;
	/*
	 * The set a load would be checked against, and how many keys the
	 * bpf keyring holds right now: the two part when a signed config
	 * added or revoked a certificate since the boot. Reading the
	 * writable copy under /var/lib/shirudo/keys instead would report
	 * members and scopes no check enforces.
	 */
	v->certs_rc = keys_load_enforced(!strcmp(v->keyring_mode, "bpf"),
					 &v->certs);
	v->bpf.serial = v->keyring_serial;
	v->bpf.pinned = v->keyring_pinned;
	keyring_view_bpf(&v->bpf, &ident, &v->certs, v->certs_rc);
	v->certs_enrolled = -1;
	if (!v->bpf.links_rc)
		v->certs_enrolled = (int)v->bpf.n_asymmetric;
	v->dmv.pinned = v->keyring_pinned < 0 ? v->keyring_pinned :
			ident.dm_verity_ring;
	v->dmv.serial = v->dmv.pinned >= 1 ? keyring_dm_verity_serial() :
			-ENOKEY;
	keyring_view_dm_verity(&v->dmv, &ident);
}

static int count_unmeasured(const struct measured_set *mset, char *names)
{
	int unmeasured;

	unmeasured = measured_unmeasured_pins(mset, note_unmeasured, names);
	if (unmeasured >= 0) {
		int archived;

		archived = measured_unmeasured_archives(mset,
							note_unmeasured_archive,
							names);
		unmeasured = archived < 0 ? archived :
			     unmeasured + archived;
	}
	if (unmeasured >= 0) {
		int jars = java_agents_unbacked(note_unmeasured, names);

		unmeasured = jars < 0 ? jars : unmeasured + jars;
	}
	return unmeasured;
}

static int count_deferred(const char *name, const char *payload_hex, void *ctx)
{
	size_t *n = ctx;

	(*n)++;
	return 0;
}

static void status_check_pins(struct status_pins *pins)
{
	struct upatch_checks checks = {
		.changed = note_unmeasured,
		.changed_ctx = pins->xdp_tampered_names,
		.lost = note_unmeasured,
		.lost_ctx = pins->links_lost_names,
		.uncovered = note_uncovered,
		.uncovered_ctx = pins->xdp_uncovered_names,
		.uncovered_binary = note_uncovered_binary,
		.uncovered_binary_ctx = pins->binaries_uncovered_names,
	};
	struct measured_set *mset = NULL;
	int lock;

	lock = eventlog_lock();
	pins->unmeasured = lock < 0 ? lock : measured_set_boot(&mset);
	if (!pins->unmeasured) {
		pins->unmeasured = count_unmeasured(mset,
						    pins->unmeasured_names);
		upatch_checks_run(mset, &checks);
		pins->xdp_tampered = checks.nr_changed;
		pins->links_lost = upatch_unpinned(mset, note_unmeasured,
						   pins->links_lost_names);
		pins->links_lost = pins->links_lost < 0 ? pins->links_lost :
				   pins->links_lost + checks.nr_lost;
		pins->xdp_uncovered = checks.nr_uncovered;
		pins->binaries_uncovered = checks.nr_uncovered_binaries;
		pins->checks_rc = checks.check_err;
		pins->xdp_coverage_rc = checks.coverage_err;
		pins->binaries_coverage_rc = checks.binary_coverage_err;
		pins->measured = mset;
		measured_each_deferred(mset, count_deferred, &pins->deferred);
	}
	eventlog_unlock(lock);
}

static void status_read_config(struct status_view *v)
{
	__u8 config_root[32];

	v->config_state = image_config_state(config_root);
	if (v->config_state != -ENODEV)
		hex_encode(config_root, sizeof(config_root),
			   v->config_root_hex);
	v->next_boot_rc = image_config_next_boot(config_root);
	if (v->next_boot_rc == 1)
		hex_encode(config_root, sizeof(config_root),
			   v->next_boot_hex);
}

struct init_event {
	char	boot_id[64];
	char	ts[40];
};

static void find_init(const struct ev_proj *ev, void *ctx)
{
	struct init_event *i = ctx;

	if (!i->ts[0] && ev && !strcmp(ev->type, "init") &&
	    !strcmp(ev->boot_id, i->boot_id))
		memcpy(i->ts, ev->ts, sizeof(i->ts));
}

/* When init recorded this boot, from its event; "" when it did not. */
static void status_read_init(struct status_view *v)
{
	struct init_event i = {};
	size_t len;
	char *buf;

	BUILD_BUG_ON(sizeof(i.ts) != sizeof(v->init_ts) ||
		     sizeof(i.ts) != sizeof(((struct ev_proj *)0)->ts));
	if (read_file(eventlog_path(), JSON_MAX_BYTES, &buf, &len))
		return;
	eventlog_boot_id(i.boot_id, sizeof(i.boot_id));
	eventlog_each(buf, len, find_init, &i);
	xfree(buf, len + 1);
	memcpy(v->init_ts, i.ts, sizeof(v->init_ts));
}

/*
 * Every target command holds the config operation lock, a tree sync
 * included, so pending.json here is an operation a sync did not finish.
 */
static void status_read_tree(struct status_view *v)
{
	int ret;

	v->tree_configured = tree_configured();
	ret = tree_pending_read(&v->tree_op);
	/* As tree_pending_found(): only -ENOENT says nothing is pending. */
	v->tree_pending = ret != -ENOENT;
	v->tree_op_rc = v->tree_pending ? ret : 0;
}

static void status_read_tree_state(struct status_view *v)
{
	v->tree_state_rc = tree_state_read(&v->tree);
}

static void status_read_tree_leaving(struct status_view *v)
{
	struct tree_leaving *l = xmalloc(sizeof(*l));

	if (!l) {
		v->tree_leaving_rc = -ENOMEM;
		return;
	}
	v->tree_leaving_rc = tree_leaving_read(l);
	if (v->tree_leaving_rc)
		xfree(l, sizeof(*l));
	else
		v->tree_leaving = l;
}

/*
 * Whether marker names the attestation key of this TPM: ENROLLED, or
 * NOT_ENROLLED for a marker that came with a disk image or outlived its
 * TPM. A TPM that does not answer leaves it UNCONFIRMED, never enrolled,
 * so that a copied marker does not count while the TPM is away.
 */
static enum enrollment_state enroll_marker_state(const struct enroll_marker *marker)
{
	__u8 ak_name[TPM_NAME_LEN];
	struct tpm *tpm;
	int ret;

	if (tpm_open(&tpm))
		return ENROLLMENT_UNCONFIRMED;
	ret = tpm_ak_name(tpm, ak_name);
	tpm_close(tpm);
	if (ret)
		return ENROLLMENT_UNCONFIRMED;
	return memcmp(marker->ak_name, ak_name, sizeof(ak_name)) ?
	       ENROLLMENT_NOT_ENROLLED : ENROLLMENT_ENROLLED;
}

/*
 * Whether marker names the token tenant.token_file holds, or no token
 * while it is unset: for another token attest enroll enrolls again. A
 * file that cannot be read, as the secret it is by anyone but root,
 * leaves the marker as it reads; one that holds no token does not.
 */
static bool enroll_marker_of_this_token(const struct config *cfg,
					const struct enroll_marker *marker)
{
	char token[TENANT_TOKEN_SIZE] __sensitive = {};
	__u8 digest[ENROLL_TENANT_DIGEST_LEN];
	bool same;
	int ret;

	if (!cfg->tenant_valid)
		return false;
	if (cfg->tenant_token_file[0]) {
		ret = tenant_token_read(cfg->tenant_token_file, token);
		if (ret)
			return ret != -EINVAL;
	}
	same = !enroll_tenant_digest(token, digest) &&
	       !memneq_explicit(marker->tenant_digest, digest, sizeof(digest));
	memzero_explicit(token, sizeof(token));
	return same;
}

static noinline_for_stack void
status_read_enrollment(struct status_enrollment *enrollment)
{
	struct config cfg __cleanup(config_clear);

	enrollment->state = ENROLLMENT_NOT_CONFIGURED;
	if (config_load(&cfg) || !cfg.enroll_valid || !cfg.enroll_url[0])
		return;
	enrollment->state = ENROLLMENT_NOT_ENROLLED;
	if (!enroll_marker_read(&enrollment->marker) &&
	    !strcmp(enrollment->marker.url, cfg.enroll_url) &&
	    enroll_marker_of_this_token(&cfg, &enrollment->marker))
		enrollment->state = enroll_marker_state(&enrollment->marker);
}

/*
 * Tamper check: the live register must be the index init
 * bound this boot and equal this boot's eventlog records
 * replayed from zero. A replay failure (malformed log, or
 * no init record while a register exists) is a mismatch.
 */
static int chain_matches_eventlog(const struct status_tpm *t)
{
	__u8 replay[CHAIN_DIGEST_LEN];

	if (t->chain_rc)
		return -1;
	return t->cst.anchored && !t->cst.rebound &&
	       eventlog_replay(replay) == 0 &&
	       !memneq_explicit(t->cst.value, replay, sizeof(replay));
}

static void status_read_tpm(struct status_tpm *t)
{
	if (strsprintf(t->nv_index, sizeof(t->nv_index), "0x%08X",
		       NV_INDEX) < 0)
		strscpy_literal(t->nv_index, "?");
	if (tpm_tcti(t->tcti, sizeof(t->tcti)))
		strscpy_literal(t->tcti, "?");
	t->chain_rc = chain_status(&t->cst);
	if (t->chain_rc == 0 && !(t->cst.defined && t->cst.written))
		t->chain_rc = -ENODEV;
	if (t->chain_rc == 0) {
		hex_encode(t->cst.value, sizeof(t->cst.value), t->chain_hex);
		hex_encode(t->cst.name, t->cst.name_len, t->name_hex);
	}
	if (t->cst.logged) {
		hex_encode(t->cst.init.pcr_before,
			   sizeof(t->cst.init.pcr_before),
			   t->pcr_before_hex);
		hex_encode(t->cst.init.phase_before,
			   sizeof(t->cst.init.phase_before),
			   t->phase_before_hex);
	}
	t->ev_rc = count_eventlog(&t->ev_entries, &t->ev_bytes);
	t->match = chain_matches_eventlog(t);
}

/* Status runs on the host: reachable and parsed are trivially true. */
static void status_cond_input(struct status_view *v)
{
	const struct status_pins *pins = &v->pins;
	const struct status_tpm *t = &v->tpm;

	v->cin = (struct conditions_input){
		.reachable		= true,
		.parsed			= true,
		.lsm_attached		= v->lsm_attached,
		.keyring_present	= v->keyring_present,
		.keyring_mode		= v->keyring_mode,
		.keyring_serial		= v->keyring_serial,
		.keyring_serial_pinned	= v->keyring_pinned >= 1 ?
					  v->keyring_pinned : 0,
		.keyring_serial_matches	= v->keyring_present &&
					  v->keyring_pinned >= 1 &&
					  v->keyring_serial == v->keyring_pinned,
		.tpm_reachable		= t->cst.tpm,
		.ksp_seen		= v->keyring_pinned >= 1,
		.ksm_seen		= v->keyring_present &&
					  v->keyring_pinned >= 1,
		.chain_seen		= t->chain_rc == 0,
		.chain_matches		= t->match == 1,
		.cm_seen		= t->match >= 0,
		.nv_index		= t->nv_index,
		.config_seen		= v->config_state != -ENODEV,
		.config_state		= v->config_state,
		.config_root		= v->config_root_hex,
		.pins_rc		= min(pins->unmeasured, 0),
		.pins_unmeasured	= max(pins->unmeasured, 0),
		.pins_detail		= pins->unmeasured_names,
		.xdp_tampered		= max(pins->xdp_tampered, 0),
		.xdp_tampered_detail	= pins->xdp_tampered_names,
		.links_lost		= max(pins->links_lost, 0),
		.links_lost_detail	= pins->links_lost_names,
		.checks_rc		= pins->checks_rc,
		.xdp_uncovered		= max(pins->xdp_uncovered, 0),
		.xdp_uncovered_detail	= pins->xdp_uncovered_names,
		.xdp_coverage_rc	= pins->xdp_coverage_rc,
		.binaries_uncovered	= max(pins->binaries_uncovered, 0),
		.binaries_uncovered_detail = pins->binaries_uncovered_names,
		.binaries_coverage_rc	= pins->binaries_coverage_rc,
		.tree_configured	= v->tree_configured,
		.tree_pending		= v->tree_pending,
		.tree_pending_seq	= v->tree_op.seq,
		.tree_pending_id	= v->tree_pending && !v->tree_op_rc ?
					  v->tree_op.id : NULL,
		.tree_pending_rc	= v->tree_op_rc,
	};
	keyring_cond_input(&v->cin, &v->bpf, &v->dmv);
}

static void status_gather(struct status_view *v, bool include_system)
{
	if (include_system)
		sysinfo_gather(&v->sysi);
	if (gethostname(v->hostname, sizeof(v->hostname)))
		strscpy_literal(v->hostname, "?");
	v->hostname[sizeof(v->hostname) - 1] = '\0';
	v->lsm_attached = lsm_link_pinned();
	status_read_keyrings(v);
	v->is_operator = access(SIGNING_KEY_PATH, F_OK) == 0;
	/*
	 * The primary of keys_load_enforced(), the set reported beside it,
	 * in every state status runs in. get_cert_path() is init's
	 * pre-flight path: with no config root open it names the writable
	 * copy under /var/lib/shirudo/keys, which no load is checked against.
	 */
	v->cert_present = access(RUNTIME_CERT_PATH, F_OK) == 0;
	v->is_target = v->cert_present || v->lsm_attached || v->keyring_present;
	v->n_ups = scandir(BPFFS_UPATCHES_DIR, &v->ups, notdot, alphasort);
	if (v->n_ups < 0)
		v->n_ups = 0;
	if (java_agents_each_loaded(java_row, &v->java))
		pr_warn("status: the Java agents could not all be read");
	status_check_pins(&v->pins);
	gather_assets(&v->assets);
	v->counts.tamper_rc = tamper_read(&v->counts.tamper);
	v->counts.integrity_rc = integrity_read(&v->counts.integrity);
	status_read_config(v);
	status_read_enrollment(&v->enrollment);
	status_read_tpm(&v->tpm);
	status_read_tree(v);
	status_read_tree_state(v);
	status_read_tree_leaving(v);
	status_read_init(v);
	status_cond_input(v);
}

static void status_view_free(struct status_view *v)
{
	int i;

	keyring_view_free(&v->bpf);
	keyring_view_free(&v->dmv);
	for (i = 0; i < v->n_ups; i++)
		libc_free(v->ups[i]);
	libc_free(v->ups);
	xfree(v->java.rows, v->java.n * sizeof(*v->java.rows));
	xfree(v->tree_leaving, sizeof(*v->tree_leaving));
	measured_set_free(v->pins.measured);
	xfree(v, sizeof(*v));
}

static void status_config_free(struct config **cfg)
{
	xfree(*cfg, sizeof(**cfg));
}

static void emit_verdict_json(struct json_emit *e,
			      const struct conditions_input *cin)
{
	struct condition conds[CONDITIONS_MAX];
	const char *reason;
	size_t nc, ci;

	json_kv_string(e, "status", status_verdict(cin));
	reason = status_reason(cin);
	if (reason[0])
		json_kv_string(e, "reason", reason);
	else
		json_kv_null(e, "reason");
	nc = conditions(cin, conds, ARRAY_SIZE(conds));
	json_arr_open(e, "conditions");
	for (ci = 0; ci < nc; ci++) {
		json_obj_open(e);
		json_kv_string(e, "type", conds[ci].type);
		json_kv_string(e, "status", conds[ci].status);
		json_kv_string(e, "detail", conds[ci].detail);
		json_obj_close(e);
	}
	json_arr_close(e);
}


static void emit_certs_json(struct json_emit *e, const struct status_view *v)
{
	json_kv_int(e, "certs_revoked",
		    v->certs_rc == 0 ? (int)v->certs.n_revoked : 0);
	json_kv_int(e, "certs_unvouched",
		    v->certs_rc == 0 ? (int)v->certs.n_unvouched : 0);
	if (v->certs_enrolled >= 0)
		json_kv_int(e, "certs_enrolled", v->certs_enrolled);
	else
		json_kv_null(e, "certs_enrolled");
}

/* The rows of the pinned upatches, then those of the Java agents. */
static size_t build_upatches_table(const struct status_view *v,
				   struct upatch_table_row **out)
{
	size_t n_rows = (size_t)v->n_ups + v->java.n;
	struct dirent **ups = v->ups;
	struct upatch_table_row *rows;
	int n_ups = v->n_ups;
	const struct btf *vbtf;
	int i;

	*out = NULL;
	if (!n_rows)
		return 0;
	rows = xcalloc(n_rows, sizeof(*rows));
	if (!rows)
		return 0;
	if (v->java.n)
		memcpy(&rows[n_ups], v->java.rows,
		       v->java.n * sizeof(*rows));
	if (kernel_btf_vmlinux(&vbtf, NULL))
		vbtf = NULL;
	for (i = 0; i < n_ups; i++) {
		struct upatch_table_row *r = &rows[i];
		struct map_summary *list = NULL;
		char raw_name[UPATCH_NAME_MAX + 1];
		size_t nm = 0;
		const char *name = ups[i]->d_name;

		if (upatch_name_from_bpffs(raw_name, sizeof(raw_name),
					   ups[i]->d_name) == 0)
			name = raw_name;

		if (strscpy(r->name, name, sizeof(r->name)) < 0)
			strscpy_literal(r->name, "?");
		if (upatch_resolve_location(vbtf, name, r->location,
					    sizeof(r->location)))
			r->location[0] = '\0';
		upatch_loaded_at(name, r->loaded_at,
				 sizeof(r->loaded_at));
		upatch_payload_sha256(name,
				      r->payload_sha256,
				      sizeof(r->payload_sha256));
		upatch_maps_list_one(name, &list, &nm);
		r->n_maps = (__u32)nm;
		map_summary_free(list, nm);
		r->missed_ret = upatch_missed_runs(name, &r->missed_counted,
						   &r->missed_runs);
		r->age_sec = upatch_age_sec(r->loaded_at);
	}
	*out = rows;
	return n_rows;
}

static void emit_upatches_json(struct json_emit *e,
			       const struct status_view *v)
{
	struct upatch_table_row *rows = NULL;
	size_t n_rows = build_upatches_table(v, &rows);

	upatch_table_emit_json(e, rows, n_rows);
	xfree(rows, n_rows * sizeof(*rows));
}

static int emit_deferred_one(const char *name, const char *payload_hex,
			     void *ctx)
{
	struct json_emit *e = ctx;

	json_obj_open(e);
	json_kv_string(e, "name", name);
	json_kv_string(e, "payload_sha256", payload_hex);
	json_obj_close(e);
	return 0;
}

/*
 * What boot restore left for the tree's sync and no sync has loaded, as
 * the records the TPM vouches for say; null when they cannot be read.
 */
static void emit_deferred_json(struct json_emit *e,
			       const struct status_pins *pins)
{
	if (!pins->measured) {
		json_kv_null(e, "deferred");
		return;
	}
	json_arr_open(e, "deferred");
	measured_each_deferred(pins->measured, emit_deferred_one, e);
	json_arr_close(e);
}

static int print_deferred_one(const char *name, const char *payload_hex,
			      void *ctx)
{
	printf("  %-22s %s\n", name, payload_hex);
	return 0;
}

static void print_deferred(const struct status_pins *pins)
{
	if (!pins->deferred)
		return;
	printf("\nDeferred to the next tree sync:\n");
	measured_each_deferred(pins->measured, print_deferred_one, NULL);
}

static void emit_assets_json(struct json_emit *e,
			     const struct asset_view *assets)
{
	json_obj_open_key(e, "assets");
	json_kv_string(e, "root", VAR_LIB);
	json_kv_bool(e, "cert", assets->cert);
	json_kv_bool(e, "signing_key", assets->signing_key);
	json_kv_bool(e, "eventlog", assets->eventlog);
	json_kv_int(e, "eventlog_bytes", assets->eventlog_bytes);
	if (assets->n_upatches >= 0)
		json_kv_int(e, "upatches", assets->n_upatches);
	else
		json_kv_null(e, "upatches");
	json_kv_bool(e, "bpffs_mounted", assets->bpffs_mounted);
	json_obj_close(e);
}

/*
 * What the guards counted this boot, every counter by name
 * so a collector's keys stay the same from one record to
 * the next; null until init has pinned the map.
 */
static void emit_guard_counts_json(struct json_emit *e,
				   const struct guard_counts *counts)
{
	int i;

	if (counts->tamper_rc == 0) {
		json_obj_open_key(e, "tamper_attempts");
		json_kv_int(e, "total", (__s64)counts->tamper.total);
		json_obj_open_key(e, "counters");
		for (i = 0; i < TAMPER_MAX; i++)
			json_kv_int(e, tamper_name(i),
				    (__s64)counts->tamper.count[i]);
		json_obj_close(e);
		json_obj_close(e);
	} else {
		json_kv_null(e, "tamper_attempts");
	}
	if (counts->integrity_rc == 0) {
		json_obj_open_key(e, "integrity_attempts");
		json_kv_int(e, "total", (__s64)counts->integrity.total);
		json_obj_open_key(e, "counters");
		for (i = 0; i < INTEGRITY_MAX; i++)
			json_kv_int(e, integrity_name(i),
				    (__s64)counts->integrity.count[i]);
		json_obj_close(e);
		json_obj_close(e);
	} else {
		json_kv_null(e, "integrity_attempts");
	}
}

static void emit_config_json(struct json_emit *e, const struct status_view *v)
{
	int config_state = v->config_state;

	if (config_state != -ENODEV) {
		json_obj_open_key(e, "config");
		json_kv_string(e, "root_hash", v->config_root_hex);
		if (v->next_boot_rc == 1)
			json_kv_string(e, "next_boot_root_hash",
				       v->next_boot_hex);
		else
			json_kv_null(e, "next_boot_root_hash");
		json_kv_bool(e, "activation_pending",
			     config_state == -EINPROGRESS);
		if (config_state && config_state != -EINPROGRESS)
			json_kv_string(e, "error", strerror(-config_state));
		else
			json_kv_null(e, "error");
		json_obj_close(e);
	} else {
		json_kv_null(e, "config");
	}
}

static void emit_enrollment_json(struct json_emit *e,
				 const struct status_enrollment *enrollment)
{
	char ak_name[2 * TPM_NAME_LEN + 1];

	json_obj_open_key(e, "enrollment");
	json_kv_string(e, "state", enrollment_names[enrollment->state]);
	if (enrollment->state == ENROLLMENT_ENROLLED) {
		hex_encode(enrollment->marker.ak_name,
			   sizeof(enrollment->marker.ak_name), ak_name);
		json_kv_string_lossy(e, "node_id", enrollment->marker.node_id);
		json_kv_string(e, "ak_name", ak_name);
		json_kv_string_lossy(e, "service", enrollment->marker.url);
	}
	json_obj_close(e);
}

/* Why the register has no value, as text and JSON say it. */
static const char *chain_error(const struct status_tpm *t, char *buf,
			       size_t size)
{
	if (!t->cst.tpm)
		return "no TPM answered";
	if (t->chain_rc == -ENODEV)
		return "register not bound this boot";
	if (strsprintf(buf, size, "TPM error: %s",
		       strerror(-t->chain_rc)) < 0)
		return "TPM error";
	return buf;
}

static void emit_tpm_json(struct json_emit *e, const struct status_tpm *t,
			  bool include_eventlog)
{
	char err[96];

	json_obj_open_key(e, "tpm");
	json_kv_bool(e, "reachable", t->cst.tpm);
	json_kv_string_lossy(e, "tcti", t->tcti);
	json_kv_string(e, "nv_index", t->nv_index);
	if (t->chain_rc == 0) {
		json_kv_string(e, "chain", t->chain_hex);
		json_kv_null(e, "chain_error");
	} else {
		json_kv_null(e, "chain");
		json_kv_string(e, "chain_error",
			       chain_error(t, err, sizeof(err)));
	}
	if (t->chain_rc == 0)
		json_kv_string(e, "nv_name", t->name_hex);
	else
		json_kv_null(e, "nv_name");
	json_kv_bool(e, "register_bound", t->chain_rc == 0);
	json_kv_bool(e, "register_anchored", t->cst.anchored);
	json_kv_int(e, "init_records",
		    t->cst.logged ? (int)t->cst.init.records : 0);
	json_kv_bool(e, "register_rebound", t->cst.rebound);
	json_kv_int(e, "pcr", CHAIN_PCR);
	json_kv_int(e, "phase_pcr", CHAIN_PHASE_PCR);
	if (t->cst.logged) {
		json_kv_string(e, "pcr_before", t->pcr_before_hex);
		json_kv_string(e, "phase_before", t->phase_before_hex);
		json_kv_string(e, "bound_in",
			       t->cst.init.initrd ? "initrd" : "root");
	} else {
		json_kv_null(e, "pcr_before");
		json_kv_null(e, "phase_before");
		json_kv_null(e, "bound_in");
	}
	if (t->match < 0)
		json_kv_null(e, "chain_matches_eventlog");
	else
		json_kv_bool(e, "chain_matches_eventlog", t->match);
	json_obj_open_key(e, "eventlog");
	json_kv_string(e, "path", eventlog_path());
	json_kv_bool(e, "present", t->ev_rc == 0);
	json_kv_int(e, "entries", t->ev_rc == 0 ? t->ev_entries : 0);
	json_kv_int(e, "bytes", t->ev_rc == 0 ? t->ev_bytes : 0);
	if (include_eventlog)
		emit_eventlog_events(e);
	json_obj_close(e);
	json_obj_close(e);
}

static void status_emit_json(struct json_emit *e, const struct status_view *v,
			     const struct status_args *a)
{
	struct sysinfo_image img;

	sysinfo_image_read(&img);
	json_obj_open(e);
	json_kv_int(e, "schema", 1);
	json_kv_string(e, "version_id", shirudo_version_id);
	json_kv_string_lossy(e, "host", v->hostname);
	if (img.id[0])
		json_kv_string_lossy(e, "image_id", img.id);
	else
		json_kv_null(e, "image_id");
	if (img.version[0])
		json_kv_string_lossy(e, "image_version", img.version);
	else
		json_kv_null(e, "image_version");
	if (v->init_ts[0])
		json_kv_string(e, "initialized", v->init_ts);
	else
		json_kv_null(e, "initialized");
	json_kv_bool(e, "is_target", v->is_target);
	json_kv_bool(e, "is_operator", v->is_operator);
	emit_verdict_json(e, &v->cin);
	json_kv_bool(e, "lsm_attached", v->lsm_attached);
	emit_certs_json(e, v);
	keyring_emit_json(e, "bpf_keyring", &v->bpf, "primary");
	keyring_emit_json(e, "dm_verity_keyring", &v->dmv, "config");
	emit_upatches_json(e, v);
	emit_deferred_json(e, &v->pins);
	emit_assets_json(e, &v->assets);
	emit_guard_counts_json(e, &v->counts);
	emit_config_json(e, v);
	if (a->include_system)
		sysinfo_emit_json(e, &v->sysi);
	emit_tpm_json(e, &v->tpm, a->include_eventlog);
	tree_emit_status(e);
	emit_enrollment_json(e, &v->enrollment);
	json_obj_close(e);
}

/*
 * Every loaded upatch adds a row, every certificate and link
 * of the keyrings an entry, whose strings JSON escaping can
 * grow sixfold, and the events[] dump re-emits the log. The
 * clamp below keeps it under JSON_MAX_BYTES.
 */
static size_t status_json_cap(const struct status_view *v,
			      const struct status_args *a)
{
	size_t json_cap;

	json_cap = 16384 + 6 * sizeof(struct enroll_marker) +
		   ((size_t)v->n_ups + v->java.n) *
		   (6 * sizeof(struct upatch_table_row) + 256) +
		   v->pins.deferred * (UPATCH_NAME_MAX + 256);
	json_cap += (v->bpf.n_certs + v->bpf.n_links + v->dmv.n_certs +
		     v->dmv.n_links) *
		    (6 * (KEYRING_DESC_MAX + STATUS_SUBJECT_MAX) + 512);
	if (a->include_eventlog && v->tpm.ev_rc == 0)
		json_cap += 65536 + 3 * (size_t)v->tpm.ev_bytes;
	if (a->include_system)
		json_cap += 1024 * 1024;
	if (json_cap > JSON_MAX_BYTES)
		json_cap = JSON_MAX_BYTES;
	return json_cap;
}

/* 0, or 1 when the document could not be built. */
static int status_print_json(const struct status_view *v,
			     const struct status_args *a)
{
	size_t json_cap = status_json_cap(v, a);
	struct json_emit e;
	char *json_buf;
	int ret = 0;

	json_buf = xmalloc(json_cap);
	if (!json_buf) {
		fprintf(stderr, "status: out of memory\n");
		return 1;
	}
	e = (struct json_emit){ .buf = json_buf, .cap = json_cap };
	status_emit_json(&e, v, a);
	if (e.err) {
		fprintf(stderr, "status: json encode failed: %s\n",
			strerror(-e.err));
		ret = 1;
	} else {
		printf("%s\n", json_buf);
	}
	xfree(json_buf, json_cap);
	return ret;
}

/* The sections a condition vouches for, which fold while it is OK. */
struct status_open {
	bool	keyrings;
	bool	tpm;
	bool	config;
	bool	tree;
};

static void unfold_sections(const struct condition *conds, size_t nc,
			    struct status_open *open)
{
	size_t ci;

	for (ci = 0; ci < nc; ci++) {
		if (!strcmp(conds[ci].status, "OK"))
			continue;
		if (!strcmp(conds[ci].type, "KeyringSealed"))
			open->keyrings = true;
		else if (!strcmp(conds[ci].type, "ChainIntact") ||
			 !strcmp(conds[ci].type, "TpmMeasured"))
			open->tpm = true;
		else if (!strcmp(conds[ci].type, "ConfigActive"))
			open->config = true;
		else if (!strcmp(conds[ci].type, "TreeApplied"))
			open->tree = true;
	}
}

/* The service's word for it, which the line says. */
static void print_enrollment(const struct status_enrollment *enrollment)
{
	char ak_name[2 * TPM_NAME_LEN + 1];

	printf("%-22s ", "Enrollment:");
	if (enrollment->state == ENROLLMENT_UNCONFIRMED) {
		puts("unconfirmed, the TPM did not answer for its attestation key");
		return;
	}
	if (enrollment->state != ENROLLMENT_ENROLLED) {
		puts("not enrolled");
		return;
	}
	fputs("enrolled as ", stdout);
	fputs_sanitized(enrollment->marker.node_id, stdout);
	fputs(", as reported by ", stdout);
	fputs_sanitized(enrollment->marker.url, stdout);
	putchar('\n');
	hex_encode(enrollment->marker.ak_name,
		   sizeof(enrollment->marker.ak_name), ak_name);
	printf("%-22s %s\n", "AK name:", ak_name);
}

static void print_summary(const struct status_view *v, const char *verdict,
			  const char *reason)
{
	print_system_text("", "Host:", v->hostname);
	printf("%-22s %s\n", "Roles:",
	       roles_str(v->is_target, v->is_operator));
	if (reason[0])
		printf("%-22s %s  (%s)\n", "Status:", verdict, reason);
	else
		printf("%-22s %s\n", "Status:", verdict);
	printf("%-22s %s\n", "Version ID:", shirudo_version_id);
	if (v->is_target && !v->init_ts[0])
		printf("%-22s %s\n", "Initialized:", "not this boot");
	else if (v->is_target && v->tpm.cst.logged)
		printf("%-22s %s, in the %s\n", "Initialized:", v->init_ts,
		       v->tpm.cst.init.initrd ? "initrd" : "root file system");
	else if (v->is_target)
		printf("%-22s %s\n", "Initialized:", v->init_ts);
	if (v->enrollment.state != ENROLLMENT_NOT_CONFIGURED)
		print_enrollment(&v->enrollment);
	printf("\n");
}

static void print_guard_counts(const struct guard_counts *counts)
{
	printf("\nTamper attempts (this boot):\n");
	print_counters(counts->tamper_rc, counts->tamper.total,
		       counts->tamper.count, TAMPER_MAX, tamper_name,
		       tamper_meaning);
	printf("\nIntegrity attempts (this boot):\n");
	print_counters(counts->integrity_rc, counts->integrity.total,
		       counts->integrity.count, INTEGRITY_MAX,
		       integrity_name, integrity_meaning);
}

static void print_keyrings(const struct status_view *v)
{
	printf("\nKeyring (.bpf):\n");
	print_keyring_serials(&v->bpf);
	if (v->certs_rc == 0) {
		printf("  %-22s %zu trusted, %zu revoked, %zu "
		       "unvouched", "Certificates:", v->certs.n,
		       v->certs.n_revoked, v->certs.n_unvouched);
		if (v->certs_enrolled >= 0)
			printf(", %d in the bpf keyring", v->certs_enrolled);
		printf("\n");
		print_keyring_certs(&v->bpf, "primary",
				    "enrolled at the next boot");
	}
	print_other_links(&v->bpf);
	printf("\nKeyring (.dm-verity):\n");
	print_keyring_serials(&v->dmv);
	if (v->dmv.certs_rc == 0) {
		printf("  %-22s %zu trusted", "Certificates:",
		       v->dmv.n_certs);
		if (!v->dmv.links_rc)
			printf(", %zu in the dm-verity keyring",
			       v->dmv.n_asymmetric);
		printf("\n");
		print_keyring_certs(&v->dmv, "config", "missing");
	} else if (v->dmv.certs_rc != -ENOENT) {
		printf("  %-22s unreadable: %s\n", "Certificates:",
		       strerror(-v->dmv.certs_rc));
	}
	print_other_links(&v->dmv);
}

static void print_tpm(const struct status_tpm *t)
{
	char err[96];

	printf("\nTPM measurement:\n");
	printf("  %-22s %s (%s)\n", "TPM:",
	       t->cst.tpm ? "reachable" : "not reachable", t->tcti);
	printf("  %-22s %s (anchored in PCR %u)\n", "NV index:",
	       t->nv_index, CHAIN_PCR);
	if (t->chain_rc == 0) {
		printf("  %-22s %s\n", "Chain:", t->chain_hex);
		printf("  %-22s %s\n", "NV name:", t->name_hex);
		printf("  %-22s %s\n", "Anchored:",
		       t->cst.anchored ? "yes, name on record" :
		       "no, the index is not the one init bound");
	} else {
		printf("  %-22s unavailable, %s\n", "Chain:",
		       chain_error(t, err, sizeof(err)));
	}
	if (t->cst.logged) {
		printf("  %-22s %s\n", "PCR before init:",
		       t->pcr_before_hex);
		printf("  %-22s %s (PCR %u)\n", "Phase at init:",
		       t->phase_before_hex, CHAIN_PHASE_PCR);
		printf("  %-22s %s\n", "Bound in:",
		       t->cst.init.initrd ? "initrd" :
		       "root file system");
	}
	if (t->cst.rebound)
		printf("  %-22s %u for this TPM reset, "
		       "rebound after init\n",
		       "Init records:",
		       t->cst.init.records_epoch);
	printf("  %-22s %s\n", "Chain vs eventlog:",
	       t->match < 0 ? "not evaluated" :
	       t->match ? "matches" : "mismatch");
	if (t->ev_rc == 0)
		printf("  %-22s %s  (%ld %s, %ld %s)\n",
		       "Eventlog:", eventlog_path(), t->ev_entries,
		       t->ev_entries == 1 ? "entry" : "entries", t->ev_bytes,
		       t->ev_bytes == 1 ? "byte" : "bytes");
	else
		printf("  %-22s absent\n", "Eventlog:");
}

static void print_assets(const struct asset_view *assets)
{
	printf("\nAssets (%s):\n", VAR_LIB);
	printf("  %-22s %s  (" RUNTIME_CERT_PATH ")\n", "Certificate:",
	       assets->cert ? "present" : "absent");
	printf("  %-22s %s  (keys/signing_key.pem)\n", "Signing key:",
	       assets->signing_key ? "present" : "absent");
	if (assets->eventlog)
		printf("  %-22s present, %ld %s  (eventlog)\n", "Eventlog:",
		       assets->eventlog_bytes,
		       assets->eventlog_bytes == 1 ? "byte" : "bytes");
	else
		printf("  %-22s absent  (eventlog)\n", "Eventlog:");
	if (assets->n_upatches < 0)
		printf("  %-22s absent  (upatches/)\n", "Archive:");
	else
		printf("  %-22s %d %s  (upatches/)\n", "Archive:",
		       assets->n_upatches,
		       assets->n_upatches == 1 ? "upatch" : "upatches");
	printf("  %-22s %s  (%s)\n", "bpffs:",
	       assets->bpffs_mounted ? "mounted" : "not mounted", BPFFS_DIR);
}

static void print_config(const struct status_view *v)
{
	printf("\nConfig:\n");
	printf("  %-22s %s\n", "Root hash:", v->config_root_hex);
	if (v->next_boot_rc == 1)
		printf("  %-22s %s\n", "Next boot root hash:",
		       v->next_boot_hex);
	else if (!v->next_boot_rc)
		printf("  %-22s %s\n", "Next boot root hash:", "none");
	else
		printf("  %-22s ?  (%s)\n", "Next boot root hash:",
		       strerror(-v->next_boot_rc));
	printf("  %-22s %s\n", "Activation pending:",
	       v->config_state == -EINPROGRESS ?
	       "yes, until the next reboot" : "no");
	if (v->config_state && v->config_state != -EINPROGRESS)
		printf("  %-22s %s\n", "Error:", strerror(-v->config_state));
}

static void print_tree(const struct status_view *v)
{
	const struct tree_leaving *l = v->tree_leaving;
	const struct tree_state *s = &v->tree;

	printf("\nupatch tree:\n");
	printf("  %-22s %s\n", "Configured:",
	       v->tree_configured ? "yes" : "no");
	if (v->tree_state_rc) {
		printf("  %-22s %s\n", "State:", v->tree_state_rc == -ENOENT ?
		       "none" : strerror(-v->tree_state_rc));
	} else {
		print_system_text("  ", "Tree ID:", s->tree_id);
		printf("  %-22s %lld\n", "Generation:",
		       (long long)s->generation);
		printf("  %-22s %lld\n", "Last seq:", (long long)s->last_seq);
		printf("  %-22s %s\n", "Projection root:", s->projection_root);
	}
	printf("  %-22s %s\n", "Pending:", v->tree_pending ? "yes" : "no");
	if (v->tree_leaving_rc == -ENOENT)
		printf("  %-22s %s\n", "Leaving:", "none");
	else if (v->tree_leaving_rc)
		printf("  %-22s ?  (%s)\n", "Leaving:",
		       strerror(-v->tree_leaving_rc));
	else
		printf("  %-22s %s at seq %lld, for %s\n", "Leaving:",
		       l->tree_id, (long long)l->last_seq, l->to);
}

static void print_folded(const char *const *folded, size_t nf)
{
	size_t i;

	printf("\nFolded:");
	for (i = 0; i < nf; i++)
		printf("%s %s", i ? "," : "", folded[i]);
	printf(" (--show-full)\n");
}

static void status_print_text(const struct status_view *v,
			      const struct status_args *a)
{
	struct condition conds[CONDITIONS_MAX];
	struct upatch_table_row *rows = NULL;
	struct status_open open;
	bool has_tree;
	const char *folded[5];
	size_t n_rows = 0;
	size_t nc, nf = 0;
	const char *verdict, *reason;

	verdict = status_verdict(&v->cin);
	reason = status_reason(&v->cin);
	nc = conditions(&v->cin, conds, ARRAY_SIZE(conds));
	n_rows = build_upatches_table(v, &rows);
	/*
	 * A section a condition vouches for says nothing the
	 * condition did not: it unfolds when that condition is not
	 * OK on a target, or on request.
	 */
	open = (struct status_open){ a->show_full, a->show_full, a->show_full,
				     a->show_full };
	if (v->is_target)
		unfold_sections(conds, nc, &open);
	has_tree = v->tree_configured || v->tree_state_rc != -ENOENT ||
		   v->tree_leaving_rc != -ENOENT;
	print_summary(v, verdict, reason);
	conditions_print(conds, nc);
	print_guard_counts(&v->counts);
	upatch_table_print(rows, n_rows);
	xfree(rows, n_rows * sizeof(*rows));
	rows = NULL;
	print_deferred(&v->pins);
	print_events(a->include_eventlog);
	if (open.keyrings)
		print_keyrings(v);
	else
		folded[nf++] = "keyrings";
	if (open.tpm)
		print_tpm(&v->tpm);
	else
		folded[nf++] = "TPM measurement";
	if (v->config_state != -ENODEV && open.config)
		print_config(v);
	else if (v->config_state != -ENODEV)
		folded[nf++] = "config";
	if (has_tree && open.tree)
		print_tree(v);
	else if (has_tree)
		folded[nf++] = "upatch tree";
	if (a->show_full)
		print_assets(&v->assets);
	else
		folded[nf++] = "assets";
	if (a->include_system)
		print_system_human(&v->sysi);
	if (nf)
		print_folded(folded, nf);
}

int cmd_status(int argc, const char **argv)
{
	struct config *otel_cfg __cleanup(status_config_free) = NULL;
	bool otel_endpoint_configured = false;
	char tenant_token[TENANT_TOKEN_SIZE] __sensitive
		__cleanup(otel_tenant_token_wipe) = {};
	struct otel_opts otel_opts = {};
	struct status_args a = {};
	struct status_view *v;
	int ret;

	ret = status_parse_args(&a, argc, argv);
	if (ret)
		return ret == OPT_DONE ? 0 : EXIT_USAGE;
	if (a.otel) {
		ret = status_otel_load(&otel_cfg, &otel_opts, tenant_token);
		if (ret)
			return ret;
		otel_endpoint_configured =
			status_otel_endpoint_configured(otel_cfg);
	}

	v = xmalloc(sizeof(*v));
	if (!v) {
		pr_err("status: %s", strerror(ENOMEM));
		return 1;
	}
	status_gather(v, a.include_system);
	if (a.keepalive || (a.otel && otel_endpoint_configured))
		ret = status_keepalive(&v->cin, &v->tpm.cst, &v->counts,
				       v->config_state ? NULL :
				       v->config_root_hex,
				       a.otel ? &otel_opts : NULL);
	if (a.otel && !otel_endpoint_configured && v->config_state &&
	    v->config_state != -ENODEV)
		pr_warn("status: no keepalive is sent: with the config activation %s, no export endpoint is known, since a config image is used only when its activation record vouches for it; OTEL_EXPORTER_OTLP_ENDPOINT in the config image's map-export.env still names one",
			v->config_state == -EINPROGRESS ? "pending" :
			"unverifiable");
	if (a.json_stdout) {
		if (status_print_json(v, &a))
			ret = 1;
	} else if (!a.keepalive && !a.otel) {
		status_print_text(v, &a);
	}
	if (a.check && !ret && !strcmp(status_verdict(&v->cin), "tampered"))
		ret = 1;
	status_view_free(v);
	return ret;
}
