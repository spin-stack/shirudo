#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""The receiver's check of the records chain, for the tests.

  records_check.py <certified value> <envelope>...

folds the envelopes, in the order they came, to the value the TPM
certified, and prints a line for each thing it finds:

  lost <n>    interval n was opened and never sealed: its records are lost
  reset <n>   interval n is the first after a TPM reset cleared the index
  forks <n>   interval n was opened again where it had been opened before:
              the machine went back to a checkpoint
  holds <n>   the envelopes up to interval n are the ones exported
  cut <n>     interval n is missing, altered, repeated or foreign

An envelope with number 0 is a look at a map, outside the chain, and left
out. The records are not opened here: an envelope of root's making does
not fold to the certified value.
"""

import hashlib
import struct
import sys

ZERO = bytes(32)
# The runs stopped after their drain, one after another, to look for.
LOST_MAX = 64


def fold(value, tag, data):
    event = hashlib.sha256(tag + b"\0" + data).digest()
    return hashlib.sha256(value + event).digest()


def opened(value, seq):
    return fold(value, b"shirudo-records-open-v1", struct.pack(">Q", seq))


def sealed(value, envelope):
    return fold(value, b"shirudo-records-seal-v1", hashlib.sha256(envelope).digest())


class Chain:
    def __init__(self):
        # The next interval, the value it opens at, and that value had
        # the interval before it not been sealed.
        self.next, self.value, self.unsealed = 1, ZERO, None
        self.places = {(1, ZERO)}
        self.seen = set()

    def starts(self):
        """Where the next interval may open, and what is lost there."""
        yield self.value, []
        if self.unsealed is not None:
            yield self.unsealed, [self.next - 1]

    def lost_before(self, seq, before):
        for value, lost in self.starts():
            for n in range(self.next, min(seq, self.next + LOST_MAX)):
                value = opened(value, n)
                lost = lost + [n]
            if value == before:
                return lost
        return None

    def take(self, envelope):
        """What to report of the envelope; None when the chain is cut."""
        magic, seq, before = struct.unpack(">4sQ32s", envelope[:44])
        if magic != b"SRR1" or envelope in self.seen:
            return None
        if not seq:
            return []
        found = []
        lost = self.lost_before(seq, before) if seq >= self.next else None
        if lost is not None:
            found = [("lost", n) for n in lost]
        elif (seq, before) in self.places:
            found = [("forks", seq)]
        elif seq == self.next and before == ZERO:
            found = [("reset", seq)]
        else:
            return None
        self.seen.add(envelope)
        self.unsealed = opened(before, seq)
        self.value = sealed(self.unsealed, envelope)
        self.next = seq + 1
        self.places |= {(self.next, self.value), (self.next, self.unsealed)}
        return found

    def ends_at(self, certified):
        """What is lost when the index holds certified now, or None."""
        for value, lost in self.starts():
            for n in range(self.next, self.next + LOST_MAX):
                if value == certified:
                    return lost
                value = opened(value, n)
                lost = lost + [n]
        return None


def main():
    certified = bytes.fromhex(sys.argv[1])
    chain = Chain()
    holds = 0 if certified == ZERO else None
    for path in sys.argv[2:]:
        with open(path, "rb") as stream:
            found = chain.take(stream.read())
        if found is None:
            print("cut", chain.next)
            return 1
        for what, n in found:
            print(what, n)
        if chain.value == certified:
            holds = chain.next - 1
    if holds is None:
        lost = chain.ends_at(certified)
        if lost is None:
            print("cut", chain.next)
            return 1
        for n in lost:
            print("lost", n)
        holds = chain.next - 1
    print("holds", holds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
