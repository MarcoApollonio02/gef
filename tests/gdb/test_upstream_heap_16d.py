#!/usr/bin/env python3
"""Focused parity checks for the uClibc-ng command suite."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import uclibc_ng  # noqa: E402
from gef.core import runtime  # noqa: E402

Gef.main()


def test_commands_are_registered():
    registered = {cls._cmdline_ for cls in runtime.CommandRegistry.registered}
    assert {
        "uclibc-ng-arena",
        "uclibc-ng-bins-simple",
        "uclibc-ng-chunk",
        "uclibc-ng-chunks",
        "uclibc-ng-dump-image",
        "uclibc-ng-parse",
        "uclibc-ng-snapshot",
        "uclibc-ng-snapshot-compare",
        "uclibc-ng-top",
    } <= registered


def test_arena_rejects_malformed_bin_links_after_address_validation():
    command = uclibc_ng.UclibcNgArenaCommand.__new__(uclibc_ng.UclibcNgArenaCommand)
    original_arch = runtime.current_arch
    original_read_memory = uclibc_ng.read_memory
    original_is_valid_addr = uclibc_ng.is_valid_addr
    original_read_int = uclibc_ng.read_int_from_memory
    try:
        runtime.current_arch = type("TestArch", (), {"ptrsize": 8})()
        words = [0] * (14 + 96 * 2)
        words[0] = 0x20
        words[12] = 0x4000
        words[14] = 0
        words[15] = 0
        head = 0x1000 + (14 + 2 - 2) * 8
        words[16] = 0x2000
        words[17] = 0x3000
        data = b"".join(word.to_bytes(8, "little") for word in words)

        uclibc_ng.read_memory = lambda address, size, safe=False: data[:size]
        uclibc_ng.is_valid_addr = lambda address: True
        uclibc_ng.read_int_from_memory = lambda address, safe=False: head + 8

        assert command.is_malloc_state(0x1000) is False
    finally:
        runtime.current_arch = original_arch
        uclibc_ng.read_memory = original_read_memory
        uclibc_ng.is_valid_addr = original_is_valid_addr
        uclibc_ng.read_int_from_memory = original_read_int


failed = False
for test in (
    test_commands_are_registered,
    test_arena_rejects_malformed_bin_links_after_address_validation,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 16D PASS")
