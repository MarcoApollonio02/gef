#!/usr/bin/env python3
"""Focused parity checks for mozjemalloc, bmalloc, and libpas dumpers."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import allocators_b  # noqa: E402
from gef.commands.heap.allocators_b import (  # noqa: E402
    BmallocHeapDumpCommand,
    LibpasHeapDumpCommand,
    MozjemallocHeapDumpCommand,
)
from gef.core import runtime  # noqa: E402

Gef.main()


def test_commands_are_registered():
    registered = {cls._cmdline_ for cls in runtime.CommandRegistry.registered}
    assert {
        "mozjemalloc-heap-dump",
        "bmalloc-heap-dump",
        "libpas-heap-dump",
    } <= registered


class WritableSection:
    page_end = 0x3000

    @staticmethod
    def is_writable():
        return True


def test_mozjemalloc_rejects_malformed_arena_metadata():
    command = MozjemallocHeapDumpCommand.__new__(MozjemallocHeapDumpCommand)
    command.ptrsize = 8
    command.bins_cache = {}
    original_lookup = allocators_b.ProcessMap.process_lookup_address
    original_maps = allocators_b.ProcessMap.get_process_maps
    original_read = allocators_b.read_memory
    reads = []
    try:
        allocators_b.ProcessMap.process_lookup_address = staticmethod(lambda _addr: WritableSection())
        allocators_b.ProcessMap.get_process_maps = staticmethod(lambda: [])

        def read_malformed_arena(addr, size, safe=False):
            reads.append((addr, size, safe))
            return bytes(size)

        allocators_b.read_memory = read_malformed_arena
        assert command.find_bins(0x1000) is None
        assert reads == [(0x1000, command.ARENA_SCAN_SIZE, True)]
    finally:
        allocators_b.ProcessMap.process_lookup_address = original_lookup
        allocators_b.ProcessMap.get_process_maps = original_maps
        allocators_b.read_memory = original_read


def test_bmalloc_rejects_malformed_heap_metadata():
    command = BmallocHeapDumpCommand.__new__(BmallocHeapDumpCommand)
    command.ptrsize = 8
    original_core = allocators_b.is_core_file
    original_lookup = allocators_b.ProcessMap.process_lookup_address
    original_read = allocators_b.read_int32_from_memory
    reads = []
    try:
        allocators_b.is_core_file = lambda: False
        allocators_b.ProcessMap.process_lookup_address = staticmethod(lambda _addr: WritableSection())

        def read_invalid_heap_kind(addr, safe=False):
            reads.append((addr, safe))
            return command.NUM_HEAPS_MAX

        allocators_b.read_int32_from_memory = read_invalid_heap_kind
        assert command.is_heap(0x1000) is False
        assert reads == [(0x1000, True)]
    finally:
        allocators_b.is_core_file = original_core
        allocators_b.ProcessMap.process_lookup_address = original_lookup
        allocators_b.read_int32_from_memory = original_read


def test_libpas_rejects_malformed_cache_metadata():
    command = LibpasHeapDumpCommand.__new__(LibpasHeapDumpCommand)
    command.ptrsize = 8
    command.c_node = 816
    tlc = 0x1000
    node = 0x2000
    original_read = allocators_b.read_int_from_memory
    original_valid = allocators_b.is_valid_addr
    reads = []
    try:
        allocators_b.is_valid_addr = lambda addr: addr == node

        def read_broken_back_pointer(addr, safe=False):
            reads.append((addr, safe))
            return {tlc + command.c_node: node, node + 24: 0x3000}[addr]

        allocators_b.read_int_from_memory = read_broken_back_pointer
        assert command.is_tlc(tlc) is False
        assert reads == [(tlc + command.c_node, True), (node + 24, True)]
    finally:
        allocators_b.read_int_from_memory = original_read
        allocators_b.is_valid_addr = original_valid


failed = False
for test in (
    test_commands_are_registered,
    test_mozjemalloc_rejects_malformed_arena_metadata,
    test_bmalloc_rejects_malformed_heap_metadata,
    test_libpas_rejects_malformed_cache_metadata,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 16B PASS")
