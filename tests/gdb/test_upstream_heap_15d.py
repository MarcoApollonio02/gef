#!/usr/bin/env python3
"""Focused parity checks for Zig, sfmalloc, and rpmalloc heap dumpers."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import allocators_a  # noqa: E402
from gef.commands.heap.allocators_a import (  # noqa: E402
    RpmallocHeapDumpCommand,
    SfmallocHeapDumpCommand,
    ZigHeapDumpCommand,
)
from gef.core import runtime  # noqa: E402

Gef.main()


def test_commands_are_registered():
    registered = {command._cmdline_ for command in runtime.CommandRegistry.registered}
    assert "zig-heap-dump" in registered
    assert "sfmalloc-heap-dump" in registered
    assert "rpmalloc-heap-dump" in registered


def test_invalid_heap_addresses_are_rejected():
    original_valid = allocators_a.is_valid_addr
    original_err = allocators_a.err
    try:
        allocators_a.is_valid_addr = lambda _address: False

        cases = []
        zig = ZigHeapDumpCommand.__new__(ZigHeapDumpCommand)
        zig.get_raw_config = lambda _address: None
        cases.append((
            zig,
            {"allocator": "0x123", "size_class": None, "force_heuristic": False},
            "Cannot read Zig allocator: Could not detect the allocator layout",
        ))

        sfmalloc = SfmallocHeapDumpCommand.__new__(SfmallocHeapDumpCommand)
        sfmalloc.get_tlh_list = lambda: (_ for _ in ()).throw(gdb.error("unreadable"))
        cases.append((sfmalloc, {"tlh": 0x123}, "Cannot read l_tlh at 0x123"))

        rpmalloc = RpmallocHeapDumpCommand.__new__(RpmallocHeapDumpCommand)
        rpmalloc.read_heap = lambda _address, strict=True: None
        cases.append((rpmalloc, {"heap": 0x123}, "Cannot read heap_t at 0x123"))

        for command, values, expected in cases:
            messages = []
            allocators_a.err = messages.append
            args = type("Args", (), values)()
            invoke = command.do_invoke
            while hasattr(invoke, "__wrapped__"):
                invoke = invoke.__wrapped__
            invoke(command, args)
            assert messages == [expected]
    finally:
        allocators_a.is_valid_addr = original_valid
        allocators_a.err = original_err


failed = False
for test in (
    test_commands_are_registered,
    test_invalid_heap_addresses_are_rejected,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 15D PASS")
