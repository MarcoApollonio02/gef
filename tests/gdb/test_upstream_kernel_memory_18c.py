#!/usr/bin/env python3
"""Focused parity checks for kernel allocator commands and trace helpers."""

import inspect
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.kernel import allocator as command  # noqa: E402

Gef.main()


def test_bulk_page_array_rejects_malformed_input_without_reading_target_memory():
    reads = []
    saved_valid = command.is_valid_addr
    saved_read = command.read_memory
    try:
        command.is_valid_addr = lambda _address: False
        command.read_memory = lambda address, size: reads.append((address, size))
        assert command.AllocPagesBulkBreakpoint.get_pages(0, 0xDEADBEEF, 32) == []
    finally:
        command.is_valid_addr = saved_valid
        command.read_memory = saved_read
    assert reads == []


def test_bulk_page_list_walk_is_bounded_on_a_cycle():
    saved_layout = command.KernelPage.get_page_layout
    saved_read = command.read_int_from_memory
    saved_valid = command.is_valid_addr
    try:
        command.KernelPage.get_page_layout = staticmethod(lambda: {"lru": 0x20})
        command.read_int_from_memory = lambda address: 0x2000 if address in (0x1000, 0x2000) else 0
        command.is_valid_addr = lambda address: address == 0x2000
        pages = command.AllocPagesBulkBreakpoint.get_pages(0x1000, 0, 0)
    finally:
        command.KernelPage.get_page_layout = saved_layout
        command.read_int_from_memory = saved_read
        command.is_valid_addr = saved_valid
    assert len(pages) == 4096
    assert set(pages) == {0x1FE0}


def test_buddy_contains_reports_malformed_target_without_parsing():
    errors = []
    parsed = []
    instance = command.BuddyContainsCommand.__new__(command.BuddyContainsCommand)
    instance.args = SimpleNamespace(address=0xDEADBEEF, page=False, skip_free_list=True)
    instance.kcontains = SimpleNamespace(
        get_page_block=lambda _address, _is_page: {
            "error": "Invalid or unaligned struct page address"
        }
    )
    instance.quiet_err = errors.append
    instance.parse_page = parsed.append

    instance.buddy_contains()

    assert errors == ["Invalid or unaligned struct page address"]
    assert parsed == []


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM KERNEL MEMORY 18C PASS")
gdb.execute("quit 0")
