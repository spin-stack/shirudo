// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the archive of a loaded upatch is still what was loaded.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "chain.h"
#include "crypto.h"
#include "hex.h"
#include "identity.h"
#include "java_agent.h"
#include "keyring.h"
#include "keys.h"
#include "malloc.h"
#include "measured.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_files.h"
#include "upatch_pins.h"
#include "upatch_resolve.h"
#include "tcx.h"
#include "upatch_verify.h"
#include "xdp.h"

/*
 * A check that could not run is not an archive gone stale: no memory or
 * descriptors, or a mount over the archives, which a caller then refuses
 * rather than takes for no archive at all.
 */
static int stale_unless_resources(int err)
{
	return err == -ENOMEM || err == -EMFILE || err == -ENFILE ||
	       err == -EXDEV ? err : -ESTALE;
}

int upatch_payload_digest(const struct upatch *u,
			  __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	return sha256_2(upatch_loader(u), u->hdr.loader_insns_len,
			upatch_data(u), u->hdr.data_len, out);
}

static bool java_sections_complete(const struct upatch *u)
{
	__u32 len;

	if (u->hdr.type != UPATCH_TYPE_JAVA ||
	    upatch_signed_type(u) != UPATCH_TYPE_JAVA || !upatch_name_signed(u))
		return false;
	if (upatch_is_unload(u))
		return upatch_signed_unload_payload(u);
	return upatch_signed_jar(u, &len);
}

/*
 * The kernel trusts a BPF signer only through the .bpf keyring, so a
 * Java signer has to be there too. Activation already refuses a set the
 * ring does not hold; this keeps the Java check from resting on that.
 */
static int signer_enrolled(const struct trusted_set *set,
			   const __u8 fingerprint[32])
{
	const struct trusted_cert *member;
	key_serial_t ring;
	const __u8 *der;
	size_t len;
	int ret;

	ring = keyring_bpf_serial();
	if (ring < 0)
		return ring;
	member = keys_member(set, fingerprint);
	if (!member)
		return -EKEYREJECTED;
	ret = keys_cert_der(member, &der, &len);
	if (!ret)
		ret = keyring_holds_cert(ring, der, len);
	if (ret < 0)
		return ret;
	return ret ? 0 : -EKEYREJECTED;
}

int upatch_same_signer(const struct upatch *a, const struct upatch *b)
{
	return cms_same_signer(upatch_signature(a), a->hdr.signature_len,
			       upatch_signature(b), b->hdr.signature_len);
}

static int java_signature_verify(const struct upatch *u)
{
	struct trusted_set *set;
	__u8 signer[32];
	int ret;

	set = xcalloc(1, sizeof(*set));
	if (!set)
		return -ENOMEM;
	ret = keys_load_enforced(true, set);
	if (!ret && !set->n)
		ret = -EKEYREJECTED;
	if (!ret)
		ret = keys_verify_signature(set, upatch_data(u),
					    u->hdr.data_len,
					    upatch_signature(u),
					    u->hdr.signature_len, signer);
	if (!ret)
		ret = signer_enrolled(set, signer);
	xfree(set, sizeof(*set));
	return ret;
}

int java_upatch_verify(const struct upatch *u)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	if (!java_sections_complete(u))
		return -EBADMSG;
	ret = upatch_payload_digest(u, digest);
	if (ret)
		return ret;
	if (memneq_explicit(digest, u->hdr.payload_sha256, sizeof(digest)))
		return -EBADMSG;
	return java_signature_verify(u);
}

/* The bytes the signature covers, loader and data, in one buffer. */
static int signed_bytes(const struct upatch *u, __u8 **out, size_t *len)
{
	size_t loader_len = u->hdr.loader_insns_len;

	*len = size_add(loader_len, u->hdr.data_len);
	*out = xmalloc(*len);
	if (!*out)
		return -ENOMEM;
	memcpy(*out, upatch_loader(u), loader_len);
	memcpy(*out + loader_len, upatch_data(u), u->hdr.data_len);
	return 0;
}

int upatch_signer_scope(const struct upatch *u, const char *name,
			__u8 signer[32], int *slot)
{
	const struct trusted_cert *member;
	struct trusted_set *set;
	__u8 *bytes = NULL;
	size_t len = 0;
	int ret;

	*slot = -ENOENT;
	set = xcalloc(1, sizeof(*set));
	if (!set)
		return -ENOMEM;
	ret = keys_load_enforced(true, set);
	if (ret)
		goto out;
	if (!keys_set_scoped(set)) {
		*slot = 0;
		goto out;
	}
	ret = signed_bytes(u, &bytes, &len);
	if (!ret)
		ret = keys_verify_signature(set, bytes, len,
					    upatch_signature(u),
					    u->hdr.signature_len, signer);
	member = ret ? NULL : keys_member(set, signer);
	if (!ret && !keys_may_sign_name(member, name))
		ret = -EACCES;
	if (!ret)
		*slot = keys_policy_slot(member);
	xfree(bytes, len);
out:
	xfree(set, sizeof(*set));
	return ret;
}

int upatch_verify_fd(int fd, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		     struct upatch *out)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	ret = upatch_open_fd(fd, out);
	if (ret)
		return stale_unless_resources(ret);
	ret = upatch_payload_digest(out, digest);
	if (!ret && (memneq_explicit(digest, payload, sizeof(digest)) ||
		     memneq_explicit(out->hdr.payload_sha256, payload,
				     sizeof(digest))))
		ret = -ESTALE;
	if (ret)
		upatch_close(out);
	return ret;
}

int upatch_archives_open(bool create)
{
	return state_dir_open("upatches", create);
}

int upatch_archive_entry(char *out, size_t cap, const char *name, bool held)
{
	return strsprintf(out, cap, "%s%s", name,
			  held ? UPATCH_HELD_SUFFIX : ".upatch") < 0 ?
	       -ENAMETOOLONG : 0;
}

int upatch_archive_open_at(int dir, const char *name, bool held)
{
	char entry[NAME_MAX + 1];
	int ret;

	ret = upatch_archive_entry(entry, sizeof(entry), name, held);
	return ret ? ret : seal_open_child(dir, entry, O_RDONLY | O_NONBLOCK);
}

int upatch_archive_verify_at(int dir, const char *name,
			     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			     struct upatch *out)
{
	char header_name[UPATCH_NAME_MAX + 1];
	int fd, ret;

	fd = upatch_archive_open_at(dir, name, false);
	if (fd < 0)
		return stale_unless_resources(fd);
	ret = upatch_verify_fd(fd, payload, out);
	close(fd);
	if (ret)
		return ret;
	upatch_header_name(out, header_name);
	if (strcmp(header_name, name) || !upatch_name_signed(out)) {
		upatch_close(out);
		return -ESTALE;
	}
	return 0;
}

int upatch_archive_verify(const char *name,
			  const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			  struct upatch *out)
{
	int dir, ret;

	dir = upatch_archives_open(false);
	if (dir < 0)
		return stale_unless_resources(dir);
	ret = upatch_archive_verify_at(dir, name, payload, out);
	close(dir);
	return ret;
}

static int count_non_device_link(__u32 index, const char *pin,
				 const struct bpf_link_info *info, void *ctx)
{
	__u32 *found = ctx;

	if (info->type != BPF_LINK_TYPE_XDP && info->type != BPF_LINK_TYPE_TCX)
		(*found)++;
	return 0;
}

/*
 * XDP and tcx links come and go with devices, so their number says
 * nothing. What cannot change is a program pin for each device program
 * and a link for each other attach program. Link numbers are shared and
 * shift with the devices, so the kernel says which links are which.
 */
static int device_upatch_complete(const char *name,
				  const struct prog_spec *specs,
				  __u32 nr_progs, __u32 nr_attach)
{
	__u32 i, nr_device = 0, found = 0;
	char pin[PATH_MAX];
	struct stat st;
	int ret;

	for (i = 0; i < nr_progs; i++) {
		if (!kind_on_device(specs[i].kind))
			continue;
		nr_device++;
		if (upatch_device_prog_pin(pin, sizeof(pin), name,
					   upatch_device_prog_prefix(specs[i].kind),
					   i))
			return -ENAMETOOLONG;
		if (stat(pin, &st))
			return errno == ENOENT ? 0 : -errno;
	}
	if (nr_attach == nr_device)
		return 1;
	ret = upatch_each_link_info(name, count_non_device_link, &found);
	if (ret)
		return ret;
	return found == nr_attach - nr_device;
}

static int links_complete_specs(const char *name,
				const struct prog_spec *specs, __u32 nr_progs)
{
	struct upatch_pins pins;
	__u32 i, nr_attach = 0;
	bool has_device = false;
	int ret;

	for (i = 0; i < nr_progs; i++) {
		if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
			nr_attach++;
		if (kind_on_device(specs[i].kind))
			has_device = true;
	}
	if (has_device)
		return device_upatch_complete(name, specs, nr_progs, nr_attach);
	ret = upatch_pins_read(name, &pins);
	return ret ? ret : upatch_pins_complete(&pins, nr_attach);
}

int upatch_links_complete(const char *name, const char *path)
{
	struct prog_spec *specs = NULL;
	const void *attach;
	struct upatch u;
	__u32 len;
	int ret;

	ret = upatch_open(path, &u);
	if (ret)
		return stale_unless_resources(ret);
	attach = upatch_signed_attach(&u, &len);
	ret = attach ? prog_specs_parse(attach, len, u.hdr.nr_maps,
					u.hdr.nr_progs, &specs) : -ESTALE;
	if (ret) {
		ret = stale_unless_resources(ret);
		goto out;
	}
	ret = links_complete_specs(name, specs, u.hdr.nr_progs);
	prog_specs_free(specs, u.hdr.nr_progs);
out:
	upatch_close(&u);
	return ret;
}

/* -ESTALE for metadata that does not parse, -ENOMEM; u stays open. */
static int upatch_verified_specs(const struct upatch *u,
				 struct prog_spec **specs)
{
	const void *attach;
	__u32 len;
	int ret;

	attach = upatch_signed_attach(u, &len);
	ret = attach ? prog_specs_parse(attach, len, u->hdr.nr_maps,
					u->hdr.nr_progs, specs) : -ESTALE;
	return !ret || ret == -ENOMEM ? ret : -ESTALE;
}

int upatch_archive_specs(const char *name,
			 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			 struct upatch *u, struct prog_spec **specs)
{
	int ret;

	ret = upatch_archive_verify(name, payload, u);
	if (ret)
		return ret;
	ret = upatch_verified_specs(u, specs);
	if (ret)
		upatch_close(u);
	return ret;
}

/*
 * What runs on dev in the spot spec takes: the XDP program as the devices
 * were read, or for tcx, which runs several, prog_id while its chain holds
 * it and 0 otherwise.
 */
static int device_attached(const struct prog_spec *spec,
			   const struct xdp_device *dev, __u32 prog_id,
			   __u32 *attached)
{
	int ret;

	if (!kind_is_tcx(spec->kind)) {
		*attached = xdp_device_attached(dev);
		return 0;
	}
	ret = tcx_device_runs(dev->ifindex, tcx_attach_type(spec->kind),
			      prog_id);
	if (ret < 0)
		return ret;
	*attached = ret ? prog_id : 0;
	return 0;
}

int upatch_device_each_uncovered(const char *name,
				 const struct prog_spec *specs, __u32 nr_progs,
				 const struct xdp_device *devices, size_t count,
				 int (*cb)(int prog_fd,
					   const struct prog_spec *spec,
					   const struct xdp_device *dev,
					   __u32 attached, int query_err,
					   void *ctx),
				 void *ctx)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		__u32 prog_id = 0;
		size_t j;
		int fd;

		if (!kind_on_device(specs[i].kind))
			continue;
		fd = upatch_device_prog_open(name,
					     upatch_device_prog_prefix(specs[i].kind),
					     i, &prog_id);
		if (fd < 0)
			return fd;
		for (j = 0; j < count; j++) {
			__u32 attached = 0;
			int query_err, ret;

			if (!xdp_device_selected(devices, count, j,
						 specs[i].device_classes))
				continue;
			query_err = device_attached(&specs[i], &devices[j],
						    prog_id, &attached);
			if (!query_err &&
			    xdp_reconcile_action(true, attached, prog_id) ==
			    XDP_RECONCILE_COVERED)
				continue;
			ret = cb(fd, &specs[i], &devices[j], attached, query_err,
				 ctx);
			if (ret) {
				close(fd);
				return ret;
			}
		}
		close(fd);
	}
	return 0;
}

int upatch_loaded_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	if (!upatch_pin_payload(name, payload))
		return 0;
	return java_agent_payload(name, payload);
}

int upatch_loaded_as(const char *name, __u32 type,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	__u8 loaded[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	ret = type == UPATCH_TYPE_JAVA ? java_agent_payload(name, loaded) :
					 upatch_pin_payload(name, loaded);
	if (ret == -ENOENT || ret == -ENODATA || ret == -ESTALE)
		return 0;
	if (ret)
		return ret;
	return !memcmp(loaded, payload, sizeof(loaded));
}

int upatch_archived_as(const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	struct upatch u;
	int ret;

	ret = upatch_archive_verify(name, payload, &u);
	if (ret == -ESTALE)
		return 0;
	if (ret)
		return ret;
	upatch_close(&u);
	return 1;
}

struct unpinned_walk {
	int	(*cb)(const char *name, void *ctx);
	void	*ctx;
	int	n;
};

static int unpinned_one(const char *name, const char *payload_hex,
			void *ctx)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct unpinned_walk *w = ctx;
	char dir[PATH_MAX];
	struct stat st;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL) < 0)
		return -ENAMETOOLONG;
	if (!lstat(dir, &st))
		return 0;
	if (errno != ENOENT)
		return -errno;
	if (!upatch_loaded_payload(name, payload)) {
		hex_encode(payload, sizeof(payload), hex);
		if (!strcmp(hex, payload_hex))
			return 0;
	}
	w->n++;
	return w->cb ? w->cb(name, w->ctx) : 0;
}

int upatch_unpinned(const struct measured_set *s,
		    int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct unpinned_walk w = { .cb = cb, .ctx = ctx };
	int ret = measured_each(s, unpinned_one, &w);

	return ret ? ret : w.n;
}

bool upatch_pin_measured(const struct measured_set *s, const char *name,
			 __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];

	if (upatch_pin_payload(name, payload))
		return false;
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, hex);
	return measured_holds(s, name, hex);
}

struct checks_walk {
	const struct measured_set	*s;
	struct upatch_checks		*c;
	struct xdp_device		*devices;
	size_t				count;
	bool				devices_tried;
	bool				devices_ok;
	const char			*name;
	char				why[128];
};

static void note_err(int *slot, int err)
{
	if (err < 0 && !*slot)
		*slot = err;
}

static int note_changed(struct checks_walk *w, const char *name)
{
	w->c->nr_changed++;
	return w->c->changed ? w->c->changed(name, w->c->changed_ctx) : 0;
}

/* complete is 1, 0 or -errno, as upatch_links_complete() returns. */
static int note_links(struct checks_walk *w, const char *name, int complete)
{
	if (complete == 1)
		return 0;
	if (complete < 0 && complete != -ESTALE) {
		note_err(&w->c->check_err, complete);
		return 0;
	}
	w->c->nr_lost++;
	return w->c->lost ? w->c->lost(name, w->c->lost_ctx) : 0;
}

/* Read from the archive as it is, for a upatch the hash does not vouch for. */
static int note_links_unverified(struct checks_walk *w, const char *name)
{
	char path[PATH_MAX];

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0) {
		note_err(&w->c->check_err, -ENAMETOOLONG);
		return 0;
	}
	return note_links(w, name, upatch_links_complete(name, path));
}

static int note_uncovered(int prog_fd, const struct prog_spec *spec,
			  const struct xdp_device *dev, __u32 attached,
			  int query_err, void *ctx)
{
	struct checks_walk *w = ctx;
	__u64 features = 0;
	int err = 0;

	if (query_err) {
		if (strsprintf(w->why, sizeof(w->why), "tcx chain not read: %s",
			       strerror(-query_err)) < 0)
			return -E2BIG;
		w->c->nr_uncovered++;
		return w->c->uncovered(w->name, dev->name, w->why,
				       w->c->uncovered_ctx);
	}
	if (!attached) {
		err = xdp_device_verify(dev);
		/* The read finds nothing, not an error, for a device gone since. */
		if (err == -ENODEV || err == -EXDEV)
			return 0;
		if (kind_is_tcx(spec->kind)) {
			w->c->nr_uncovered++;
			return w->c->uncovered(w->name, dev->name, "not attached",
					       w->c->uncovered_ctx);
		}
		err = xdp_device_features(dev->ifindex, &features);
	}
	w->c->nr_uncovered++;
	return w->c->uncovered(w->name, dev->name,
			       xdp_uncovered_reason(attached, err, features),
			       w->c->uncovered_ctx);
}

static bool runs_program_of(const char *name, const struct prog_spec *specs,
			    __u32 nr_progs, const struct xdp_device *dev)
{
	__u32 i, id, attached;
	int fd;

	for (i = 0; i < nr_progs; i++) {
		if (!kind_on_device(specs[i].kind))
			continue;
		fd = upatch_device_prog_open(name,
					     upatch_device_prog_prefix(specs[i].kind),
					     i, &id);
		if (fd < 0)
			continue;
		close(fd);
		if (!device_attached(&specs[i], dev, id, &attached) &&
		    attached == id)
			return true;
	}
	return false;
}

/*
 * Whether name selects it is not known, so unless it runs name's program
 * it may run without it.
 */
static int note_unclassified(struct checks_walk *w, const char *name,
			     const struct prog_spec *specs, __u32 nr_progs)
{
	size_t i;
	int ret;

	for (i = 0; i < w->count; i++) {
		const struct xdp_device *dev = &w->devices[i];

		if (!dev->unclassified_err ||
		    runs_program_of(name, specs, nr_progs, dev))
			continue;
		if (strsprintf(w->why, sizeof(w->why), "not classified: %s",
			       strerror(-dev->unclassified_err)) < 0)
			return -E2BIG;
		w->c->nr_uncovered++;
		ret = w->c->uncovered(name, dev->name, w->why,
				      w->c->uncovered_ctx);
		if (ret)
			return ret;
	}
	return 0;
}

static int check_coverage(struct checks_walk *w, const char *name,
			  const struct prog_spec *specs, __u32 nr_progs)
{
	int ret;

	if (!w->c->uncovered)
		return 0;
	/*
	 * Under the lock, as the pins are: a load that attaches between the
	 * two reads would otherwise show its device as not attached.
	 */
	if (!w->devices_tried) {
		w->devices_tried = true;
		ret = xdp_devices_read(&w->devices, &w->count);
		note_err(&w->c->coverage_err, ret);
		w->devices_ok = !ret;
	}
	if (!w->devices_ok)
		return 0;
	w->name = name;
	ret = upatch_device_each_uncovered(name, specs, nr_progs, w->devices,
					   w->count, note_uncovered, w);
	if (!ret)
		ret = note_unclassified(w, name, specs, nr_progs);
	if (ret < 0) {
		note_err(&w->c->coverage_err, ret);
		return 0;
	}
	return ret;
}

static int note_uncovered_binary(const char *path, const char *why, void *ctx)
{
	struct checks_walk *w = ctx;

	w->c->nr_uncovered_binaries++;
	return w->c->uncovered_binary(w->name, path, why,
				      w->c->uncovered_binary_ctx);
}

/* The slot a load of u labels in, from the scope of its signer now. */
static int labels_slot(const struct upatch *u, const char *name, __u32 *slot)
{
	__u8 signer[32];
	int ret, signer_slot;

	ret = upatch_signer_scope(u, name, signer, &signer_slot);
	if (!ret && signer_slot < 0)
		ret = -EACCES;
	if (!ret)
		*slot = (__u32)signer_slot;
	return ret;
}

/* The files u probes and labels, against what its load recorded. */
static int check_binaries(struct checks_walk *w, const char *name,
			  const struct upatch *u, const struct prog_spec *specs)
{
	struct upatch_files files = {
		.specs = specs,
		.nr_progs = u->hdr.nr_progs,
	};
	struct upatch_probed *probed;
	int ret;

	if (!w->c->uncovered_binary)
		return 0;
	probed = xcalloc(files.nr_progs, sizeof(*probed));
	if (!probed) {
		note_err(&w->c->binary_coverage_err, -ENOMEM);
		return 0;
	}
	w->name = name;
	ret = upatch_pin_probed(name, probed, files.nr_progs);
	if (ret >= 0) {
		files.probed = probed;
		files.nr_probed = (size_t)ret;
		files.labels = upatch_signed_policy_labels(u,
							   &files.labels_len);
		ret = files.labels ? labels_slot(u, name, &files.policy_slot) :
				     0;
		if (!ret)
			ret = upatch_files_each_uncovered(&files,
							  note_uncovered_binary,
							  w);
	}
	xfree(probed, size_mul(files.nr_progs, sizeof(*probed)));
	note_err(&w->c->binary_coverage_err, ret);
	return max(ret, 0);
}

/*
 * One verified read of a upatch's archive serves the checks: its hash
 * and the devices it selects where it has XDP or tcx programs, the links
 * its metadata implies, and the files it labels or probes.
 */
static int check_one(const char *name, void *ctx)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct checks_walk *w = ctx;
	struct prog_spec *specs = NULL;
	struct upatch_pins pins;
	struct upatch u;
	bool xdp;
	int ret;

	if (!upatch_pin_measured(w->s, name, payload))
		return 0;
	ret = upatch_pins_read(name, &pins);
	if (ret && ret != -ENOENT) {
		note_err(&w->c->check_err, ret);
		note_err(&w->c->coverage_err, ret);
		note_err(&w->c->binary_coverage_err, ret);
	}
	if (ret)
		return note_links_unverified(w, name);
	xdp = pins.nr_device_progs;
	ret = upatch_archive_verify(name, payload, &u);
	if (ret == -ESTALE && xdp) {
		ret = note_changed(w, name);
		return ret ? ret : note_links_unverified(w, name);
	}
	if (ret) {
		if (xdp) {
			note_err(&w->c->check_err, ret);
			note_err(&w->c->coverage_err, ret);
		}
		note_err(&w->c->binary_coverage_err, ret);
		return note_links_unverified(w, name);
	}
	/* The bytes are what was loaded; metadata it cannot parse is a lost link. */
	ret = upatch_verified_specs(&u, &specs);
	if (ret) {
		upatch_close(&u);
		if (ret != -ESTALE) {
			note_err(&w->c->check_err, ret);
			if (xdp)
				note_err(&w->c->coverage_err, ret);
			note_err(&w->c->binary_coverage_err, ret);
			return 0;
		}
		return note_links(w, name, ret);
	}
	ret = note_links(w, name, links_complete_specs(name, specs,
						       u.hdr.nr_progs));
	if (!ret && xdp)
		ret = check_coverage(w, name, specs, u.hdr.nr_progs);
	if (!ret)
		ret = check_binaries(w, name, &u, specs);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
	return ret;
}

static int note_unrestored(const char *name, const char *path,
			   const char *why, void *ctx)
{
	struct upatch_checks *c = ctx;

	c->nr_uncovered_binaries++;
	return c->uncovered_binary(name, path, why, c->uncovered_binary_ctx);
}

void upatch_checks_run(const struct measured_set *s, struct upatch_checks *c)
{
	struct checks_walk w = { .s = s, .c = c };
	int ret;

	/*
	 * Elsewhere the devices are another namespace's, whether or not a
	 * device upatch is found to check them against.
	 */
	if (c->uncovered) {
		ret = netns_initial();
		note_err(&c->coverage_err, ret);
		w.devices_tried = ret != 0;
	}
	ret = upatch_each_pinned(check_one, &w);
	/* Nothing walked is nothing checked, coverage included. */
	if (ret < 0) {
		note_err(&c->check_err, ret);
		note_err(&c->coverage_err, ret);
		note_err(&c->binary_coverage_err, ret);
	}
	if (!ret && c->uncovered_binary)
		note_err(&c->binary_coverage_err,
			 upatch_each_unrestored(note_unrestored, c));
	xfree(w.devices, size_mul(w.count, sizeof(*w.devices)));
}
