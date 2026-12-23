# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""The head of a upatch tree in the files of helper/test-oci-registry.py,
checked against the segment it names, for the tests that read what bpm
tree append published.

    tree_head.py <repository directory> [<reference>]

prints the path of the manifest of the segment the publication at
<reference>, stable by default, names, or of that publication itself when
it is its own segment: one with operations, or the first one, at seq 0."""

import hashlib
import json
import pathlib
import sys

DOC = "application/vnd.shirudo.upatch.tree.v1+json"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def publication(repo, ref):
    """The publication whose manifest is at ref, a tag or a digest."""
    manifest = (repo / "manifests" / ref).read_bytes()
    layer = [l for l in json.loads(manifest)["layers"]
             if l["mediaType"] == DOC][0]
    document = (repo / "blobs" / layer["digest"]).read_bytes()
    return {"digest": sha(manifest), "manifest": manifest,
            "document": document, "doc": json.loads(document)}


def history(root, ops):
    """The history root after ops, from root in hex."""
    node = bytes.fromhex(root)
    for op in ops:
        step = b"shirudo-tree-history\0" + node
        node = hashlib.sha256(
            step + bytes.fromhex(op["operation_digest"][7:])).digest()
    return node.hex()


def is_head(doc):
    return not doc["operations"] and doc["base"]["seq"] > 0


def check(repo, head, segment):
    """head is the head bpm tree append signs after segment."""
    doc, seg = head["doc"], segment["doc"]
    base = doc["base"]
    assert doc["operations"] == [] and doc["head"]["seq"] == base["seq"], doc
    assert base["seq"] == seg["head"]["seq"], (base, seg["head"])
    assert base["segment_manifest_digest"] == segment["digest"], base
    assert doc["parent_manifest_digest"] == segment["digest"], doc
    assert doc["generation"] == seg["generation"] + 1, doc
    assert doc["tree_id"] == seg["tree_id"], doc
    for key in ("accepts", "node", "merge"):
        assert doc.get(key) == seg.get(key), (key, doc, seg)
    seg_root = seg["base"].get("history_root", "0" * 64)
    assert base["history_root"] == history(seg_root, seg["operations"]), base
    tag = "segment-" + segment["digest"][len("sha256:"):]
    assert segment["manifest"] == (repo / "manifests" / tag).read_bytes(), tag


def segment_at(repo, ref="stable"):
    """The segment the publication at ref names, with that publication as
    its "head" when it is a head, checked against it."""
    pub = publication(repo, ref)
    if not is_head(pub["doc"]):
        pub["head"] = None
        return pub
    segment = publication(repo, pub["doc"]["base"]["segment_manifest_digest"])
    check(repo, pub, segment)
    segment["head"] = pub
    return segment


def main():
    repo = pathlib.Path(sys.argv[1])
    ref = sys.argv[2] if len(sys.argv) > 2 else "stable"
    segment = segment_at(repo, ref)
    tag = ref
    if segment["head"]:
        tag = "segment-" + segment["digest"][len("sha256:"):]
    print(repo / "manifests" / tag)


if __name__ == "__main__":
    main()
