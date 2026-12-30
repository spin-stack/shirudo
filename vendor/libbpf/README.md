# vendor/libbpf

Vendored copy of libbpf and the BPF UAPI headers shirudo builds against.
Normal builds use only this directory; no kernel tree or submodule is
needed. Refresh it on demand with

    make bpf-deps                       # clones bpf-next
    make bpf-deps KERNEL_SRC=/path/to/linux

which overwrites the copied files from `tools/lib/bpf/` and
`tools/include/uapi/linux/` of that tree, regenerates
`bpf/bpf_helper_defs.h` with the tree's `scripts/bpf_doc.py`, records the
source commit in `COMMIT`, and rebuilds `libbpf.a` as a check.

| Path | Origin | License |
|---|---|---|
| `bpf/*.c`, `bpf/*.h` | `tools/lib/bpf/` (verbatim, but see below) | `LGPL-2.1 OR BSD-2-Clause`; shirudo consumes the BSD branch |
| `bpf/bpf_helper_defs.h` | generated from `bpf.h` by `scripts/bpf_doc.py` | as libbpf |
| `include/uapi/linux/*.h` | `tools/include/uapi/linux/` (verbatim, but see below) | `GPL-2.0 WITH Linux-syscall-note`, `netdev.h` also `OR BSD-3-Clause`: the syscall note permits user programs to include them |
| `include/linux/*.h`, `include/asm/*.h` | shirudo-owned shims replacing the kernel's `tools/include` internals | BSD-2-Clause |
| `Makefile`, `README.md` | shirudo-owned | BSD-2-Clause |

The shims are the reason this copy builds outside the kernel tree: libbpf
reaches for a handful of `tools/include/linux` helpers (`ARRAY_SIZE`,
error pointers, byte-order conversion, the eBPF instruction constructors,
acquire/release ring-buffer accessors), all GPL-2.0-only in the kernel, so
shirudo provides its own definitions of exactly that surface. When an
update makes libbpf need a new helper, the `libbpf.a` rebuild at the end
of `bpf-deps` fails on the missing symbol; extend the shim.

`bpf/gen_loader.c` carries one local change on top of the recorded
commit: `MAX_USED_PROGS` is 64 instead of 32, as required by the
kernel-obs package. In addition `gen_loader.c` also supports reusing a
signer-selected map FD supplied through the loader context, and looks up
`<module>:<function>` by the function alone, where upstream's loader looks
the whole text up and finds nothing.
In `bpf/libbpf.c`, loader generation skips the userspace arena mapping:
only the target has the arena FD. It rejects global arena variables
because the generated loader cannot copy their initial values.
`bpf_object__set_vmlinux_btf()` gives an object the kernel BTF its
caller already holds, so a process that loads several objects reads and
parses that BTF once; the object does not free it.
CO-RE relocation finds the vmlinux candidates of all of an object's
local types in one pass over the kernel BTF, `bpf_core_add_cands_all()`,
where upstream makes one pass for each type; the candidate lists are the
same, which the `libbpf_core` unit suite checks.
`bpf/btf_dump.c` preserves complete native GNU attribute spellings without
wrapping them twice, and reads an enum value at an address its size does
not divide by copying it to an aligned buffer, as it reads such an int,
where upstream reads it as a bitfield of no bits and shifts a `__u64` by
64. It also prints a `char` array that holds a string, with
`emit_strings`, as it prints any other member: without a second indent,
followed by a comma and a line feed, and with `"` and `\` escaped, where
upstream runs the next member on to the same line.
`include/uapi/linux/types.h` defines `__s128` and
`__u128` as the kernel's own `include/uapi/linux/types.h` does: it
shadows the system's copy, and the arm64 `asm/sigcontext.h` of current
kernel headers, which `<signal.h>` pulls in, uses `__u128`. In the
kernel tree `tools/include/linux/types.h` defines them first, which the
shims do not stand in for. `bpf-deps` overwrites these files, so
re-apply those changes after a refresh until they are upstream.

`.github/scripts/check-spdx.sh` holds every vendored `.c` and `.h` to
the licences in this table, so a refresh that brings in a file under
any other licence fails CI.
