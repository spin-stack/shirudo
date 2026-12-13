// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach metadata proof for tcx sections of either direction, a first
 * digit and any TAIL bytes behind it, one program or two and beside XDP:
 * the writer takes a mask only of the device classes the reader knows,
 * signs the direction the section names, and refuses a section without
 * a mask.
 */

#define TCX_OBJECTS
#include "upatch-writer-prog-specs.c"
