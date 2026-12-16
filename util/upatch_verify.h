/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the archive of a loaded upatch is still what was loaded.
 */

#ifndef SHIRUDO_UTIL_UPATCH_VERIFY_H
#define SHIRUDO_UTIL_UPATCH_VERIFY_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

struct prog_spec;
struct upatch;
struct xdp_device;

/*
 * SHA-256 of the loader's instructions, then the data: what a header's
 * payload_sha256 claims and the pin directory, the register and an
 * unload directive record. 0, or a negative errno with out zeroed.
 */
int upatch_payload_digest(const struct upatch *u,
			  __u8 out[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * What the kernel checks of a BPF upatch, checked in userspace for a Java
 * one, which has no loader: the signed type and name, the section its
 * direction needs, the payload digest, and the signature over the data
 * under a certificate of the runtime's set that the .bpf keyring still
 * holds. -EBADMSG for a malformed or mismatched upatch, -EKEYREJECTED
 * for a signature no such certificate made, or another negative errno
 * when the check could not run.
 */
int java_upatch_verify(const struct upatch *u) __must_check;

/*
 * Whether the member of the runtime's set that signed u may sign under
 * name, the signed name the caller checked: 0 when it may or when no
 * member has a scope, -EACCES with its fingerprint in signer when its
 * scope leaves name out, -EKEYREJECTED when no member's signature over
 * the loader and data verifies, or another negative errno when the set
 * cannot be read. On 0, *slot is the member's policy slot as
 * keys_policy_slot() gives it, 0 when no member has a scope; on an
 * error it is -ENOENT, no slot.
 */
int upatch_signer_scope(const struct upatch *u, const char *name,
			__u8 signer[32], int *slot) __must_check;

/*
 * 0 with the artifact open in *out, -ESTALE when it is not what payload
 * names, or another negative errno when the check itself could not run.
 * The bytes are hashed, not the header's claim about them.
 */
int upatch_verify_fd(int fd, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		     struct upatch *out);
int upatch_archive_verify(const char *name,
			  const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			  struct upatch *out);
/* The same in the archive directory dir. */
int upatch_archive_verify_at(int dir, const char *name,
			     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			     struct upatch *out);

/*
 * The archive directory, UPATCHES_DIR as state_dir_open() opens it, and
 * the entry of name there: its archive, or with held the one boot
 * restore holds. upatch_archive_open_at() opens that entry read-only as
 * shirudo's own, on the mount of dir: -ENOENT only when dir holds no
 * such entry, -EXDEV for a mount over it, -EPERM for a foreign one.
 */
int upatch_archives_open(bool create);
int upatch_archive_entry(char *out, size_t cap, const char *name, bool held);
int upatch_archive_open_at(int dir, const char *name, bool held);

/*
 * 1 when every link the signed metadata of the archive at path implies is
 * pinned for name, 0 when one is missing, -ESTALE when the archive is gone
 * or unusable, or another negative errno when that cannot be told.
 */
int upatch_links_complete(const char *name, const char *path);

/*
 * 1 when a and b name a signer with the same key, 0 when not, -EINVAL
 * for a signature that does not parse. Does not verify the signatures;
 * the kernel does.
 */
int upatch_same_signer(const struct upatch *a, const struct upatch *b);

/*
 * As upatch_archive_verify(), with the signed attach metadata of every
 * program in *specs, which prog_specs_free() releases.
 */
int upatch_archive_specs(const char *name,
			 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			 struct upatch *u, struct prog_spec **specs);

/*
 * Calls cb for each device an XDP or tcx program of name selects and that
 * does not run it, with what the device runs instead, 0 for nothing: for
 * XDP as devices were read, for tcx always 0, as its chain is asked now
 * and holds several programs. A tcx chain that cannot be read is that
 * device's alone: cb gets its -errno as query_err, with attached 0, and
 * the walk goes on. A non-zero return of cb ends the walk with that value,
 * and a program pin that cannot be opened ends it with its -errno.
 */
int upatch_device_each_uncovered(const char *name,
				 const struct prog_spec *specs, __u32 nr_progs,
				 const struct xdp_device *devices, size_t count,
				 int (*cb)(int prog_fd,
					   const struct prog_spec *spec,
					   const struct xdp_device *dev,
					   __u32 attached, int query_err,
					   void *ctx),
				 void *ctx);

struct measured_set;

/*
 * The payload loaded under name: the one its pins record, else the
 * archived one of a Java upatch whose jar is installed as archived.
 * -ENOENT when neither, -ESTALE for a Java load whose jar is missing or
 * another, or another negative errno when that cannot be told.
 */
int upatch_loaded_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * 1 when a upatch of this type is loaded under name with this payload, 0
 * when the name holds another payload or nothing of that type, -errno
 * when that cannot be told.
 */
int upatch_loaded_as(const char *name, __u32 type,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * 1 when the archive of name holds this payload, as
 * upatch_archive_verify() checks it, 0 when it holds another or there is
 * none, -errno when that cannot be told.
 */
int upatch_archived_as(const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * The upatches the set holds that do not run: no pin directory, and for a
 * Java one no jar installed as archived; a BPF one is detached with no
 * unload of record, which only a task with runtime authority does. cb runs
 * for each; the number found, or -errno when a pin cannot be looked up.
 */
int upatch_unpinned(const struct measured_set *s,
		    int (*cb)(const char *name, void *ctx), void *ctx);

/*
 * Whether the set holds name with the payload its pin directory records,
 * which is left in payload when the directory records one.
 */
bool upatch_pin_measured(const struct measured_set *s, const char *name,
			 __u8 payload[UPATCH_PAYLOAD_HASH_LEN]);

/*
 * The checks status makes of the upatches the set holds, in one walk that
 * reads and hashes each archive once. Each callback that is not NULL
 * runs for a hit, and a non-zero return ends the walk.
 * changed: an XDP or tcx upatch whose archive is not what was loaded.
 * lost: a upatch missing a link, or whose archive is gone or unusable.
 * uncovered: a device an XDP or tcx upatch selects that does not run it,
 * and why.
 * uncovered_binary: a file a upatch labels or probes that runs without
 * it, and why, a upatch boot restore left out for its file included.
 */
struct upatch_checks {
	int			(*changed)(const char *name, void *ctx);
	void			*changed_ctx;
	int			(*lost)(const char *name, void *ctx);
	void			*lost_ctx;
	int			(*uncovered)(const char *name, const char *dev,
					     const char *why, void *ctx);
	void			*uncovered_ctx;
	int			(*uncovered_binary)(const char *name,
						    const char *path,
						    const char *why, void *ctx);
	void			*uncovered_binary_ctx;
	int			nr_changed;
	int			nr_lost;
	int			nr_uncovered;
	int			nr_uncovered_binaries;
	/* The first changed or lost check that could not run. */
	int			check_err;
	/* The first coverage check that could not run. */
	int			coverage_err;
	/* The first check of a labeled or probed file that could not run. */
	int			binary_coverage_err;
};

/* The counts hold what was found even when a callback ends the walk. */
void upatch_checks_run(const struct measured_set *s, struct upatch_checks *c);

#endif /* SHIRUDO_UTIL_UPATCH_VERIFY_H */
