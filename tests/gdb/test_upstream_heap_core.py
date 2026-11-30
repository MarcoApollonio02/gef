#!/usr/bin/env python3
"""Focused upstream heap helper checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_heap_core.py
"""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import heap, runtime  # noqa: E402
from gef.core.heap import GlibcHeapBinsDump, uClibcNgHeap  # noqa: E402

Gef.main()


class _Dumper(GlibcHeapBinsDump):
    def __init__(self):
        self.out = []
        self.warnings = []

    def warn_add_out(self, message):
        self.warnings.append(message)


class _Arena:
    def __init__(self, fw, bk, bins_addr=0x5000):
        self.fw = fw
        self.bk = bk
        self.bins_addr = bins_addr

    def get_bins_i(self, _index):
        return self.fw, self.bk

    def addrof_bins_i(self, _index):
        return self.bins_addr


def test_glibc_bin_traversal_handles_null_and_one_sided_head():
    dumper = _Dumper()
    assert dumper.pprint_bin(_Arena(0, 0), 1, "small_bins") == 0
    assert dumper.warnings == [
        "small_bins[idx=1]: Invalid backward and forward bin pointers(fd==bk==NULL)"
    ]

    original_arch = runtime.current_arch
    runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
    head = 0x5000 - runtime.current_arch.ptrsize * 2
    arena = _Arena(head, 0x6000)

    class _Chunk:
        address = 0x6010
        chunk_base_address = 0x6000
        fwd = None
        bck = None

    original_chunk = heap.GlibcHeap.GlibcChunk
    original_table = heap.GlibcHeap.get_binsize_table
    original_lookup = heap.ProcessMap.lookup
    try:
        heap.GlibcHeap.GlibcChunk = lambda *_args, **_kwargs: _Chunk()
        heap.GlibcHeap.get_binsize_table = lambda: {
            "small_bins": {1: {"size": 0x30}}
        }
        heap.ProcessMap.lookup = lambda address: "@{:#x}".format(address)
        assert dumper.pprint_bin(arena, 1, "small_bins") == 0
    finally:
        runtime.current_arch = original_arch
        heap.GlibcHeap.GlibcChunk = original_chunk
        heap.GlibcHeap.get_binsize_table = original_table
        heap.ProcessMap.lookup = original_lookup

    rendered = "\n".join(dumper.out)
    assert "[Corrupted]" in rendered
    assert "[Corrupted chunk]" in rendered
    assert "fd=@{:#x}".format(head) in rendered
    assert "bk=@0x6000" in rendered


def test_uclibc_malformed_chunk_uses_safe_read_and_page_shift():
    chunk = uClibcNgHeap.uClibcChunk.__new__(uClibcNgHeap.uClibcChunk)
    chunk.ptrsize = 8
    chunk.chunk_base_address = 0x4000
    chunk.address = 0x4010
    chunk.size_addr = 0x4008
    calls = []
    original_read = heap.read_int_from_memory
    original_shift = uClibcNgHeap.get_page_shift if hasattr(uClibcNgHeap, "get_page_shift") else None
    try:
        def unreadable(address, safe=False):
            calls.append((address, safe))
            if safe:
                return None
            raise gdb.MemoryError("unreadable")

        heap.read_int_from_memory = unreadable
        assert chunk.get_fwd_ptr(safe_linking=True) is None
        assert calls == [(chunk.address, True)]

        heap.read_int_from_memory = lambda _address, safe=False: 0x123456
        uClibcNgHeap.get_page_shift = staticmethod(lambda: 13)
        assert chunk.get_fwd_ptr(safe_linking=True) == (0x123456 ^ (chunk.address >> 13))
    finally:
        heap.read_int_from_memory = original_read
        if original_shift is None:
            delattr(uClibcNgHeap, "get_page_shift")
        else:
            uClibcNgHeap.get_page_shift = original_shift


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM HEAP CORE PASS")
