#!/usr/bin/env python3
"""Focused parity checks for tcmalloc and uClibc-ng heap dumpers."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.heap import other  # noqa: E402
from gef.commands.heap import uclibc_ng  # noqa: E402
from gef.commands.heap.other import TcmallocHeapDumpCommand  # noqa: E402
from gef.commands.heap.uclibc_ng import UclibcNgHeapDumpCommand  # noqa: E402

Gef.main()


def test_tcmalloc_layout_candidates_cover_legacy_and_current_freelists():
    command = TcmallocHeapDumpCommand.__new__(TcmallocHeapDumpCommand)
    original_arch = other.runtime.current_arch
    try:
        other.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86", "mode": "64"})()
        command.legacy_layout = False
        current_layouts = command.get_thread_cache_layouts(86)
        command.legacy_layout = True
        command.kMaxSize = 32768
        legacy_layouts = command.get_thread_cache_layouts(68)
    finally:
        other.runtime.current_arch = original_arch

    assert len(current_layouts) > 1
    assert all(layout.has_object_size for layout in current_layouts)
    assert all(not layout.has_object_size for layout in legacy_layouts)


def test_uclibc_heap_base_rejects_corrupt_chunk_before_unbounded_walk():
    command = UclibcNgHeapDumpCommand.__new__(UclibcNgHeapDumpCommand)
    original_valid = uclibc_ng.is_valid_addr
    original_err = uclibc_ng.err
    try:
        uclibc_ng.is_valid_addr = lambda _address: False
        uclibc_ng.err = lambda _message: None
        malloc_state = type("MallocState", (), {
            "top": 0x5000,
            "smallbins": ((0x6000, 0x6000),),
            "sbrked_mem": 0x1000,
            "morecore_properties": 1,
            "heap_base": 0x4000,
        })()
        assert command.check_heap_base(malloc_state) is False
    finally:
        uclibc_ng.is_valid_addr = original_valid
        uclibc_ng.err = original_err


failed = False
for test in (
    test_tcmalloc_layout_candidates_cover_legacy_and_current_freelists,
    test_uclibc_heap_base_rejects_corrupt_chunk_before_unbounded_walk,
):
    try:
        test()
    except Exception:
        failed = True
        traceback.print_exc()

if failed:
    gdb.execute("quit 1")

print("UPSTREAM HEAP 15C PASS")
