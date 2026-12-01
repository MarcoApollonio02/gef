#!/usr/bin/env python3
"""Focused parity checks for Mesh, StreamFlow, and tbbmalloc heap dumpers."""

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
    assert "mesh-heap-dump" in registered
    assert "streamflow-heap-dump" in registered
    assert "tbbmalloc-heap-dump" in registered


def test_malformed_allocator_state_is_rejected():
    cases = (
        ("mesh-heap-dump --heap 0x123", "Cannot read ThreadLocalHeap at 0x123"),
        ("streamflow-heap-dump --heap 0x123", "Cannot read local_heap at 0x123"),
        ("tbbmalloc-heap-dump --tls 0x123", "Cannot read TLSData at 0x123"),
    )
    for command, expected in cases:
        output = gdb.execute(command, to_string=True)
        assert expected in output, (command, output)


failed = False
for test in (
    test_commands_are_registered,
    test_malformed_allocator_state_is_rejected,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 15E PASS")
gdb.execute("kill", to_string=True)
