#!/usr/bin/env python3
"""Focused parity checks for Zend, obmalloc, and newlib dumpers."""

import os
import struct
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import allocators_b  # noqa: E402
from gef.core import runtime  # noqa: E402

Gef.main()


def test_commands_are_registered():
    registered = {cls._cmdline_ for cls in runtime.CommandRegistry.registered}
    assert {
        "zend-heap-dump",
        "obmalloc-heap-dump",
        "newlib-heap-dump",
    } <= registered


def test_zend_rejects_malformed_run_metadata():
    command = allocators_b.ZendHeapDumpCommand.__new__(allocators_b.ZendHeapDumpCommand)
    command.ptrsize = 8
    map_offset = 0
    data = bytearray(64 + command.PAGES * 4)
    data[0] = 1
    data[64:68] = (command.IS_SRUN | len(command.BINS)).to_bytes(4, "little")
    assert command.decode_runs(bytes(data), map_offset) is None


def test_obmalloc_rejects_malformed_arena_metadata():
    command = allocators_b.ObmallocHeapDumpCommand.__new__(allocators_b.ObmallocHeapDumpCommand)
    command.ptrsize = 8
    original_read = allocators_b.read_memory
    reads = []
    try:
        malformed = struct.pack("<QQIIQQQ", 0x2000, 0x3000, 0, 1, 0, 0, 0)
        malformed += bytes((command.INITIAL_ARENA_OBJECTS - 1) * len(malformed))

        def read_malformed_arenas(addr, size, safe=False):
            reads.append((addr, size, safe))
            return malformed[:size]

        allocators_b.read_memory = read_malformed_arenas
        assert command.read_arenas(0x1000, 0x1000, 0x40000) is None
        assert reads == [(0x1000, len(malformed), True)]
    finally:
        allocators_b.read_memory = original_read


def test_newlib_rejects_malformed_av_metadata():
    command = allocators_b.NewlibHeapDumpCommand.__new__(allocators_b.NewlibHeapDumpCommand)
    words = [0] * (command.NAV * 2 + 2)
    words[3] = 0xDEADBEEF
    original_arch = runtime.current_arch
    try:
        runtime.current_arch = type("TestArch", (), {"ptrsize": 8})()
        assert command.parse_av(0x1000, words) is None
    finally:
        runtime.current_arch = original_arch


failed = False
for test in (
    test_commands_are_registered,
    test_zend_rejects_malformed_run_metadata,
    test_obmalloc_rejects_malformed_arena_metadata,
    test_newlib_rejects_malformed_av_metadata,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 16C PASS")
