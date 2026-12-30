// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_parse() on a upatch tree publication, the canonical
 * digest of every operation it accepts and the publication emitted again,
 * bare and with the publisher's fixes, which must read back with the same
 * base, operations and digests and pass tree_publication_check() exactly
 * when the first did. A segment the check passes names its predecessor
 * when it starts past 0, a snapshot only then, and never precedes itself. tree_publication_verify()
 * passes only what the check passes and names the operation that failed.
 *
 * And tree_snapshot_parse() on the same bytes as a snapshot of a tree,
 * which emitted again must read back with the same tree, seq, history
 * root, operations and digests. tree_snapshot_verify() passes only
 * operations in rising order up to the snapshot's seq, and names the one
 * that failed.
 */

#include <stdlib.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "json.h"
#include "malloc.h"

static int emit_fixes(struct json_emit *e, int index, void *ctx)
{
	if (index % 2)
		return 0;
	json_arr_open(e, "fixes");
	json_str(e, "EXAMPLE-0101");
	json_str(e, ((const struct tree_publication *)ctx)->tree_id);
	json_arr_close(e);
	return 0;
}

static void read_back(const struct tree_publication *pub,
		      const struct tree_emit_extra *extra)
{
	char digest[72], back[72], *out;
	struct tree_publication again;
	size_t len;

	if (tree_emit_publication(pub, extra, &out, &len))
		return;
	if (tree_parse(out, len, &again) ||
	    again.n_operations != pub->n_operations ||
	    strcmp(again.tree_id, pub->tree_id) ||
	    again.generation != pub->generation ||
	    again.base_seq != pub->base_seq ||
	    strcmp(again.segment_manifest_digest,
		   pub->segment_manifest_digest) ||
	    strcmp(again.history_root, pub->history_root) ||
	    strcmp(again.snapshot_manifest_digest,
		   pub->snapshot_manifest_digest) ||
	    again.snapshot_operations != pub->snapshot_operations ||
	    again.head_seq != pub->head_seq ||
	    again.n_accepts != pub->n_accepts ||
	    strcmp(again.node, pub->node) ||
	    !tree_publication_check(&again) != !tree_publication_check(pub))
		abort();
	for (int i = 0; i < pub->n_accepts; i++) {
		if (strcmp(again.accepts[i], pub->accepts[i]))
			abort();
	}
	for (int i = 0; i < pub->n_operations; i++) {
		if (tree_operation_digest(&pub->operations[i], digest) !=
		    tree_operation_digest(&again.operations[i], back) ||
		    strcmp(digest, back) ||
		    strcmp(again.operations[i].operation_digest,
			   pub->operations[i].operation_digest))
			abort();
	}
	tree_publication_free(&again);
	xfree(out, len);
}

static void verify_names_its_failure(const struct tree_publication *pub)
{
	int bad_op, ret;

	ret = tree_publication_verify(pub, &bad_op);
	if (bad_op < -1 || bad_op >= pub->n_operations ||
	    (!ret && (bad_op != -1 || tree_publication_check(pub))) ||
	    (bad_op >= 0 &&
	     tree_operation_validate(&pub->operations[bad_op]) != ret))
		abort();
}

static void snapshot_reads_back(const struct tree_publication *snap)
{
	struct tree_publication again;
	size_t len;
	char *out;

	if (tree_snapshot_emit(snap, NULL, &out, &len))
		return;
	if (tree_snapshot_parse(out, len, &again) ||
	    again.n_operations != snap->n_operations ||
	    strcmp(again.tree_id, snap->tree_id) ||
	    again.base_seq != snap->base_seq ||
	    again.head_seq != snap->base_seq ||
	    strcmp(again.history_root, snap->history_root))
		abort();
	for (int i = 0; i < snap->n_operations; i++) {
		if (again.operations[i].seq != snap->operations[i].seq ||
		    strcmp(again.operations[i].operation_digest,
			   snap->operations[i].operation_digest))
			abort();
	}
	tree_publication_free(&again);
	xfree(out, len);
}

static void snapshot(const __u8 *data, size_t size)
{
	struct tree_publication snap;
	__s64 before = 0;
	int bad_op, ret;

	if (tree_snapshot_parse((const char *)data, size, &snap))
		return;
	if (snap.base_seq <= 0 || snap.head_seq != snap.base_seq)
		abort();
	ret = tree_snapshot_verify(&snap, &bad_op);
	if (bad_op < -1 || bad_op >= snap.n_operations || (!ret && bad_op != -1))
		abort();
	for (int i = 0; !ret && i < snap.n_operations; i++) {
		if (snap.operations[i].seq <= before ||
		    snap.operations[i].seq > snap.base_seq)
			abort();
		before = snap.operations[i].seq;
	}
	snapshot_reads_back(&snap);
	tree_publication_free(&snap);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct tree_publication pub;
	struct tree_emit_extra extra = { .operation = emit_fixes, .ctx = &pub };

	snapshot(data, size);
	if (tree_parse((const char *)data, size, &pub))
		return 0;
	if (!tree_publication_check(&pub) &&
	    (!pub.segment_manifest_digest[0] != !pub.base_seq ||
	     !pub.history_root[0] != !pub.base_seq ||
	     (pub.snapshot_manifest_digest[0] && !pub.base_seq) ||
	     !tree_segment_precedes(&pub, pub.segment_manifest_digest, &pub)))
		abort();
	verify_names_its_failure(&pub);
	read_back(&pub, NULL);
	read_back(&pub, &extra);
	tree_publication_free(&pub);
	return 0;
}
