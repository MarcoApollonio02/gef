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
        self.infos = []
        self.printed = []

    def warn_add_out(self, message):
        self.warnings.append(message)

    def info_add_out(self, message):
        self.infos.append(message)

    def print_output(self, **kwargs):
        self.printed.append(kwargs)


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


def test_glibc_walks_bound_distinct_readable_chunks():
    original_arch = runtime.current_arch
    original_limit = getattr(GlibcHeapBinsDump, "MAX_BIN_NODES", None)
    original_chunk = heap.GlibcHeap.GlibcChunk
    original_table = heap.GlibcHeap.get_binsize_table
    original_alignment = heap.GlibcHeap.HeapInfo.MALLOC_ALIGNMENT
    original_lookup = heap.ProcessMap.lookup
    original_read = heap.read_int_from_memory
    original_libc = heap.get_libc_version
    runtime.current_arch = type("Arch", (), {"ptrsize": 8})()

    class _Chunk:
        def __init__(self, address):
            self.address = address + 0x10
            self.chunk_base_address = address
            self.fwd = address + 0x10
            self.bck = address + 0x10

        def __str__(self):
            return "chunk-{:#x}".format(self.chunk_base_address)

        def get_chunk_size(self):
            return 0x20

        def get_fwd_ptr(self, _safe_linking):
            return self.chunk_base_address + 0x10

    class _FastArena:
        def get_fastbins_i(self, index):
            return _Chunk(0x6000) if index == 0 else None

        def addrof_fastbins_i(self, index):
            return 0x7000 + index * 8

    try:
        GlibcHeapBinsDump.MAX_BIN_NODES = 3
        heap.GlibcHeap.GlibcChunk = lambda _arena, address, **_kwargs: _Chunk(address)
        heap.GlibcHeap.get_binsize_table = lambda: {
            "fastbins": {0: {"size": 0x20}},
            "small_bins": {1: {"size": 0x30}},
        }
        heap.GlibcHeap.HeapInfo.MALLOC_ALIGNMENT = staticmethod(lambda: 16)
        heap.ProcessMap.lookup = lambda address: type(
            "Mapped", (), {"value": address, "__str__": lambda self: "@{:#x}".format(self.value)}
        )()
        heap.read_int_from_memory = lambda _address, **_kwargs: 0
        heap.get_libc_version = lambda: (2, 42)

        fast_dumper = _Dumper()
        fast_dumper.print_fastbin(_FastArena(), index_filter=0)
        assert "[Traversal truncated after 3 chunks] [Corrupted]" in "\n".join(fast_dumper.out)
        assert "Found 3 valid chunks" in fast_dumper.infos[-1]

        head = 0x5000 - 16
        bin_dumper = _Dumper()
        assert bin_dumper.pprint_bin(_Arena(head, 0x6000), 1, "small_bins") == 3
        assert "[Traversal truncated after 3 chunks] [Corrupted]" in "\n".join(bin_dumper.out)

        forward_dumper = _Dumper()
        assert forward_dumper.pprint_bin(_Arena(0x8000, head), 1, "small_bins") == 0
        assert "[Traversal truncated after 3 chunks] [Corrupted]" in "\n".join(forward_dumper.out)
    finally:
        runtime.current_arch = original_arch
        if original_limit is None:
            delattr(GlibcHeapBinsDump, "MAX_BIN_NODES")
        else:
            GlibcHeapBinsDump.MAX_BIN_NODES = original_limit
        heap.GlibcHeap.GlibcChunk = original_chunk
        heap.GlibcHeap.get_binsize_table = original_table
        heap.GlibcHeap.HeapInfo.MALLOC_ALIGNMENT = original_alignment
        heap.ProcessMap.lookup = original_lookup
        heap.read_int_from_memory = original_read
        heap.get_libc_version = original_libc


def test_dump_indexed_bins_filters_and_summarizes():
    dumper = _Dumper()
    arena = type("Arena", (), {"addr": 0x1234, "heap_base": 0x4000})()
    args = type("Args", (), {
        "arena_addr": None, "all": False, "index_filter": 2, "verbose": True,
    })()
    calls = []
    original_arena = heap.GlibcHeap.get_arena
    original_valid = heap.is_valid_addr
    original_format = heap.Symbol.format
    try:
        heap.GlibcHeap.get_arena = lambda _address: arena
        heap.is_valid_addr = lambda address: address == 0x4000
        heap.Symbol.format = lambda address, **_kwargs: "arena-{:#x}".format(address)
        dumper.pprint_bin = lambda selected, index, name, verbose: (
            calls.append((selected, index, name, verbose)) or 2
        )
        dumper.dump_indexed_bins(args, "small_bins", range(1, 4))
    finally:
        heap.GlibcHeap.get_arena = original_arena
        heap.is_valid_addr = original_valid
        heap.Symbol.format = original_format

    assert calls == [(arena, 2, "small_bins", True)]
    assert dumper.infos == ["Found 2 valid chunks in 1 small bins (when traced from `bk`)"]
    assert dumper.printed == [{"check_terminal_size": True}]


def _chunk_without_init():
    chunk = uClibcNgHeap.uClibcChunk.__new__(uClibcNgHeap.uClibcChunk)
    chunk.ptrsize = 8
    chunk.chunk_base_address = 0x4000
    chunk.address = 0x4010
    chunk.size_addr = 0x4008
    return chunk


def test_uclibc_malformed_chunk_uses_safe_read_and_page_shift():
    chunk = _chunk_without_init()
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


def test_uclibc_chunk_rendering_detail_and_previous_size():
    chunk = _chunk_without_init()
    values = {0x4000: 0x88, 0x4008: 0x43, 0x4010: 0x5000, 0x4018: 0x6000}
    original_read = heap.read_int_from_memory
    original_lookup = heap.ProcessMap.lookup
    try:
        heap.read_int_from_memory = lambda address, safe=False: values[address]
        heap.ProcessMap.lookup = lambda address: "mapped-{:#x}".format(address)

        assert chunk.get_prev_chunk_size() == 0x88
        used = chunk.to_str(is_used=True)
        top = chunk.to_str(is_top=True)
        fast = chunk.to_str(is_fastbin=True, safe_linking=False)
        normal = chunk.to_str()
        assert "fd=" not in used and "bk=" not in used
        assert "fd=" not in top and "bk=" not in top
        assert "fd=0x5000(=mapped-0x5000)" in fast
        assert "fd=mapped-0x5000, bk=mapped-0x6000" in normal

        detail = chunk.str_detail(is_freed=True)
        assert "Chunk size: 0x40" in detail
        assert "Previous chunk size: ??? (PREV_INUSE flag: On)" in detail
        assert "Forward pointer: 0x5000" in detail
        assert "Backward pointer: 0x6000" in detail

        values[0x4008] = 0x42
        assert "Previous chunk size: 0x88" in chunk.str_detail(is_freed=False)
    finally:
        heap.read_int_from_memory = original_read
        heap.ProcessMap.lookup = original_lookup


def test_uclibc_page_shift_architecture_branches():
    predicate_names = ("is_alpha", "is_cris", "is_or1k", "is_sparc64", "is_arm64", "is_arc32", "is_arc64")
    originals = {name: getattr(heap, name) for name in predicate_names}
    original_pagesize = heap.get_pagesize
    try:
        for name in predicate_names:
            setattr(heap, name, lambda: False)
        assert uClibcNgHeap.get_page_shift() == 12

        for name in ("is_alpha", "is_cris", "is_or1k", "is_sparc64"):
            setattr(heap, name, lambda: True)
            assert uClibcNgHeap.get_page_shift() == 13
            setattr(heap, name, lambda: False)

        for name, pagesize, shift in (
            ("is_arm64", 16384, 14),
            ("is_arc32", 65536, 16),
            ("is_arc64", 8192, 13),
        ):
            setattr(heap, name, lambda: True)
            heap.get_pagesize = lambda value=pagesize: value
            assert uClibcNgHeap.get_page_shift() == shift
            setattr(heap, name, lambda: False)
    finally:
        for name, value in originals.items():
            setattr(heap, name, value)
        heap.get_pagesize = original_pagesize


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
