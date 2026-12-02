#!/usr/bin/env python3
"""Focused parity checks for supermalloc, dlmalloc, and Scudo dumpers."""

import os
import struct
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import allocators_b  # noqa: E402
from gef.commands.heap.allocators_b import (  # noqa: E402
    DlmallocHeapDumpCommand,
    ScudoHeapDumpCommand,
    SupermallocHeapDumpCommand,
)
from gef.core import runtime  # noqa: E402

Gef.main()


def test_commands_are_registered():
    registered = {cls._cmdline_ for cls in runtime.CommandRegistry.registered}
    assert {
        "supermalloc-heap-dump",
        "dlmalloc-heap-dump",
        "scudo-heap-dump",
    } <= registered


def test_supermalloc_rejects_malformed_cached_object_metadata():
    command = SupermallocHeapDumpCommand.__new__(SupermallocHeapDumpCommand)
    command.static_bin_info = [(8, 0x1000, 1, 1, 1)]
    assert command.is_cached_objects(0, 3, 0x1000, 0x1000) is False


def test_dlmalloc_rejects_malformed_arena_metadata_without_target_reads():
    command = DlmallocHeapDumpCommand.__new__(DlmallocHeapDumpCommand)
    malformed = {"seg": None, "magic": 8, "dv": 0, "dvsize": 0}
    assert command.is_mstate(malformed) is False


def test_scudo_rejects_malformed_cache_metadata():
    command = ScudoHeapDumpCommand.__new__(ScudoHeapDumpCommand)
    malformed = struct.pack("<II", 2, command.MAX_NUM_CACHED_HINT * 2 + 1)
    original_endian = allocators_b.Endian.arrow_str
    try:
        allocators_b.Endian.arrow_str = staticmethod(lambda: "<")
        assert command.is_cache_head(malformed) is False
    finally:
        allocators_b.Endian.arrow_str = original_endian


failed = False
for test in (
    test_commands_are_registered,
    test_supermalloc_rejects_malformed_cached_object_metadata,
    test_dlmalloc_rejects_malformed_arena_metadata_without_target_reads,
    test_scudo_rejects_malformed_cache_metadata,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 16A PASS")
