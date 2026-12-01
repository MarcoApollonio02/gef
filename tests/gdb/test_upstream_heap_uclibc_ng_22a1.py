#!/usr/bin/env python3
"""Regression checks for the complete uClibc-ng visual heap command."""

import os
import sys
import traceback
from contextlib import ExitStack
from unittest.mock import patch

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import uclibc_ng  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.color import Color  # noqa: E402

Gef.main()


def test_registered_command_rejects_non_positive_max_count():
    assert runtime.CommandRegistry.instances.get("uclibc-ng-visual-heap") is not None
    gdb.execute("file /bin/true", to_string=True)
    gdb.execute("starti", to_string=True)
    try:
        output = Color.remove_color(
            gdb.execute("uclibc-ng-visual-heap -c 0", to_string=True)
        )
        assert "Invalid maximum count" in output
    finally:
        gdb.execute("kill", to_string=True)


def test_visual_chunk_renders_synthetic_bounded_data():
    command = runtime.CommandRegistry.instances["uclibc-ng-visual-heap"]
    malloc_state = type("MallocState", (), {"heap_base": 0x1000, "top": 0x1000})()
    chunk = type("Chunk", (), {
        "address": 0x1000,
        "chunk_base_address": 0x1000,
        "data": bytes.fromhex(
            "0100000000000000 0200000000000000 "
            "0300000000000000 0400000000000000"
        ),
        "has_m_bit": lambda self: False,
    })()
    original_arch = uclibc_ng.runtime.current_arch
    try:
        uclibc_ng.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        command.args = type("Args", (), {
            "dark_color": False,
            "full": True,
            "safe_linking_decode": False,
        })()
        command.bins_dict_for_address = {}
        command.out = []
        command.generate_visual_chunk(malloc_state, chunk, 0)
    finally:
        uclibc_ng.runtime.current_arch = original_arch

    rendered = Color.remove_color("\n".join(command.out))
    assert "0x1000|+0x00000|+0x00000: 0x0000000000000001 0x0000000000000002" in rendered
    assert "0x1010|+0x00010|+0x00010: 0x0000000000000003 0x0000000000000004" in rendered


def test_visual_heap_walk_stops_at_synthetic_top_chunk():
    command = runtime.CommandRegistry.instances["uclibc-ng-visual-heap"]
    malloc_state = type("MallocState", (), {"heap_base": 0x1000, "top": 0x1020})()
    rendered = []
    original_arch = uclibc_ng.runtime.current_arch

    class FakeChunk:
        def __init__(self, address, from_base=False):
            assert from_base is True
            self.address = address
            self.chunk_base_address = address
            self.size = 0x20
            self.data = b""

    mapping = type("Mapping", (), {"page_end": 0x1040})()
    try:
        uclibc_ng.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        with ExitStack() as stack:
            stack.enter_context(patch.object(uclibc_ng.ProcessMap, "process_lookup_address", return_value=mapping))
            stack.enter_context(patch.object(uclibc_ng.ProcessMap, "get_process_maps", return_value=[]))
            stack.enter_context(patch.object(uclibc_ng.uClibcNgHeap, "uClibcChunk", FakeChunk))
            stack.enter_context(patch.object(uclibc_ng, "read_memory", return_value=b"\0" * 0x20))
            stack.enter_context(patch.object(command, "is_fencepost", return_value=False))
            stack.enter_context(patch.object(
                command,
                "generate_visual_chunk",
                side_effect=lambda _state, chunk, idx: rendered.append((chunk.address, len(chunk.data), idx)),
            ))
            command.out = []
            command.generate_visual_heap(malloc_state, 0x1000, None)
    finally:
        uclibc_ng.runtime.current_arch = original_arch

    assert rendered == [(0x1000, 0x20, 0), (0x1020, 0x20, 1)]


failed = False
for test in (
    test_registered_command_rejects_non_positive_max_count,
    test_visual_chunk_renders_synthetic_bounded_data,
    test_visual_heap_walk_stops_at_synthetic_top_chunk,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP UCLIBC-NG 22A1 PASS")
