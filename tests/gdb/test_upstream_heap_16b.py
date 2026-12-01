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


def test_mozjemalloc_rejects_malformed_arena_metadata_without_target_reads():
    command = MozjemallocHeapDumpCommand.__new__(MozjemallocHeapDumpCommand)
    command.ptrsize = 8
    command.bins_cache = {}
    original_lookup = allocators_b.ProcessMap.process_lookup_address
    try:
        allocators_b.ProcessMap.process_lookup_address = staticmethod(lambda _addr: None)
        assert command.find_bins(8) is None
    finally:
        allocators_b.ProcessMap.process_lookup_address = original_lookup


def test_bmalloc_rejects_malformed_heap_metadata_without_target_reads():
    command = BmallocHeapDumpCommand.__new__(BmallocHeapDumpCommand)
    command.ptrsize = 8
    assert command.is_heap(1) is False


def test_libpas_rejects_malformed_cache_metadata_without_target_reads():
    command = LibpasHeapDumpCommand.__new__(LibpasHeapDumpCommand)
    command.ptrsize = 8
    assert command.is_tlc(1) is False


failed = False
for test in (
    test_commands_are_registered,
    test_mozjemalloc_rejects_malformed_arena_metadata_without_target_reads,
    test_bmalloc_rejects_malformed_heap_metadata_without_target_reads,
    test_libpas_rejects_malformed_cache_metadata_without_target_reads,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 16B PASS")
