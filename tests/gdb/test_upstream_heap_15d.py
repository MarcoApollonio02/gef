#!/usr/bin/env python3
"""Focused parity checks for Zig, sfmalloc, and rpmalloc heap dumpers."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402

Gef.main()
gdb.execute("gef config context.enable false")
gdb.execute("file /bin/true")
gdb.execute("starti", to_string=True)


def test_commands_are_registered():
    registered = {command._cmdline_ for command in runtime.CommandRegistry.registered}
    assert "zig-heap-dump" in registered
    assert "sfmalloc-heap-dump" in registered
    assert "rpmalloc-heap-dump" in registered


def test_invalid_heap_addresses_are_rejected():
    cases = (
        ("zig-heap-dump --allocator 0x123", "Cannot read Zig allocator: Could not detect the allocator layout"),
        ("sfmalloc-heap-dump --tlh 0x123", "Cannot read l_tlh at 0x123"),
        ("rpmalloc-heap-dump --heap 0x123", "Cannot read heap_t at 0x123"),
    )
    for command, expected in cases:
        output = gdb.execute(command, to_string=True)
        assert expected in output, (command, output)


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
gdb.execute("kill", to_string=True)
