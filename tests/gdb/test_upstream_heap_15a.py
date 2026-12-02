#!/usr/bin/env python3
"""Focused parity checks for Go, Hoard, and jemalloc heap dumpers.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_heap_15a.py
"""

import collections
import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import other  # noqa: E402
from gef.commands.heap.other import GoHeapDumpCommand, JemallocV5  # noqa: E402

Gef.main()


def test_go_span_output_uses_unambiguous_field_separators():
    command = GoHeapDumpCommand.__new__(GoHeapDumpCommand)
    command.out = []
    command.args = type("Args", (), {"dump": False})()
    span_type = collections.namedtuple(
        "Mspan",
        ["address", "next", "prev", "start_addr", "end_addr", "npages", "chunk_size", "nelems", "alloc_bits", "state"],
    )
    span = span_type(0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 2, 0x20, 8, [], 1)

    original_lookup = other.ProcessMap.lookup
    original_colorify = other.Color.colorify_hex
    original_get = other.Config.get
    try:
        other.ProcessMap.lookup = lambda address: "@{:#x}".format(address)
        other.Color.colorify_hex = lambda value, _color: "{:#x}".format(value)
        other.Config.get = lambda _name: ""
        command.dump_mspans([span])
    finally:
        other.ProcessMap.lookup = original_lookup
        other.Color.colorify_hex = original_colorify
        other.Config.get = original_get

    rendered = "\n".join(command.out)
    assert "next=@0x2000 prev=@0x3000 state=1" in rendered
    assert "next=@0x2000, prev:@0x3000" not in rendered


def test_jemalloc_rejects_malformed_user_supplied_arena_entry():
    heap = JemallocV5.__new__(JemallocV5)
    heap.ptrsize = 8
    heap.messages = []
    heap.arenas = {}
    heap.from_types = True
    heap.off = {"bins": 0x100}
    heap.sz_index2size = 0x9000
    heap.resolve_layout = lambda: None
    heap.resolve_narenas = lambda _address: 1
    heap.arena_index = lambda _arena, _bins, min_count=3: 7

    original_valid = other.is_valid_addr
    original_read = other.read_int_from_memory
    try:
        other.is_valid_addr = lambda _address: True
        other.read_int_from_memory = lambda address, safe=False: 0x8000 if address == 0x7000 else 0
        error = heap.parse(0x7000)
    finally:
        other.is_valid_addr = original_valid
        other.read_int_from_memory = original_read

    assert error == "Invalid je_arenas: 0x7000 (invalid arena[0])"
    assert heap.arenas == {}


failed = False
for test in (
    test_go_span_output_uses_unambiguous_field_separators,
    test_jemalloc_rejects_malformed_user_supplied_arena_entry,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 15A PASS")
