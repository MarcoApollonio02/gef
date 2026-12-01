#!/usr/bin/env python3
"""Focused parity checks for mimalloc, musl, scalloc, and snmalloc dumpers."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import other  # noqa: E402
from gef.commands.heap.other import MimallocHeapDumpCommand, ScallocHeapDumpCommand, SnmallocHeapDumpCommand  # noqa: E402

Gef.main()


def test_mimalloc_owner_scan_stops_at_first_matching_page_owner():
    command = MimallocHeapDumpCommand.__new__(MimallocHeapDumpCommand)
    original_valid = other.is_valid_addr
    original_read = other.read_int_from_memory
    original_arch = other.runtime.current_arch
    try:
        other.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        other.is_valid_addr = lambda _address: True
        other.read_int_from_memory = lambda address, safe=False: 0x7000 if address in (0x6010, 0x6020) else 0
        offsets = command.find_page_owner_offsets(0x6000, 0x7000)
    finally:
        other.is_valid_addr = original_valid
        other.read_int_from_memory = original_read
        other.runtime.current_arch = original_arch

    assert offsets == [0x10]


def test_scalloc_rejects_invalid_object_space_before_reading_spans():
    command = ScallocHeapDumpCommand.__new__(ScallocHeapDumpCommand)
    command.out = []
    command.span_pool_offsets = {"limit_": 4, "spans_": 0x40}
    arena = type("Arena", (), {
        "name": "object_space", "name_": "object", "addr": 0x1000,
        "start": 0x5000, "current": 0x4000, "end": 0x6000, "len": 0x1000,
    })()

    command.dump_spans(arena)

    assert any("Corrupted Arena at 0x1000" in line for line in command.out)


def test_snmalloc_invalid_next_pointer_is_reported_as_corruption():
    command = SnmallocHeapDumpCommand.__new__(SnmallocHeapDumpCommand)
    original_valid = other.is_valid_addr
    original_read = other.read_int_from_memory
    try:
        other.is_valid_addr = lambda address: address == 0x1000
        other.read_int_from_memory = lambda address, safe=False: None if safe else (_ for _ in ()).throw(gdb.MemoryError())
        entries, error = command.parse_single_link_list(0x1000)
    finally:
        other.is_valid_addr = original_valid
        other.read_int_from_memory = original_read

    assert entries == [0x1000]
    assert "corrupted" in error


failed = False
for test in (
    test_mimalloc_owner_scan_stops_at_first_matching_page_owner,
    test_scalloc_rejects_invalid_object_space_before_reading_spans,
    test_snmalloc_invalid_next_pointer_is_reported_as_corruption,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 15B PASS")
