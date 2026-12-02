"""Focused parity checks for Task 14A glibc heap inspection commands."""

import sys
import traceback
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")
from gef import Gef

Gef.main()

from gef.commands.heap import glibc


@contextmanager
def captured_prints():
    lines = []
    sink = lambda value="": lines.append(str(value))
    with patch.object(glibc, "gef_print", side_effect=sink), patch.object(glibc, "err", side_effect=sink):
        yield lines


def undecorated(method):
    while hasattr(method, "__wrapped__"):
        method = method.__wrapped__
    return method


def test_arenas_stops_on_corrupt_cycle():
    arena = SimpleNamespace(addr=0x1000)
    arena.__str__ = lambda self: "arena"
    next_arenas = iter((arena, None))
    arena.get_next = lambda: next(next_arenas)
    with patch.object(glibc.GlibcHeap, "get_main_arena", return_value=arena), captured_prints() as lines:
        undecorated(glibc.GlibcHeapArenasCommand.do_invoke)(object(), SimpleNamespace())
    assert any("Loop detected" in line for line in lines), lines


def test_top_uses_arena_value_and_rejects_bad_target_read():
    arena = SimpleNamespace(addr=0x2000, heap_base=0x3000, top=0x4000)
    with ExitStack() as stack:
        stack.enter_context(patch.object(glibc.GlibcHeap, "get_arena", return_value=arena))
        stack.enter_context(patch.object(glibc, "is_valid_addr", return_value=True))
        stack.enter_context(patch.object(glibc.runtime, "current_arch", SimpleNamespace(ptrsize=8)))
        stack.enter_context(
            patch.object(glibc.GlibcHeap, "GlibcChunk", side_effect=gdb.MemoryError("bad top"))
        )
        lines = stack.enter_context(captured_prints())
        undecorated(glibc.GlibcHeapTopCommand.do_invoke)(object(), SimpleNamespace(arena_addr=None))
    assert any("Invalid address" in line for line in lines), lines


def test_chunk_reports_mmap_before_uninitialized_arena():
    chunk = SimpleNamespace(has_m_bit=lambda: True, psprint=lambda: "MMAP CHUNK")
    with ExitStack() as stack:
        stack.enter_context(patch.object(glibc.GlibcHeap, "GlibcChunk", return_value=chunk))
        stack.enter_context(
            patch.object(glibc.GlibcHeap, "get_arena", side_effect=AssertionError("arena must not be read"))
        )
        lines = stack.enter_context(captured_prints())
        undecorated(glibc.GlibcHeapChunkCommand.do_invoke)(
            object(), SimpleNamespace(location=0x5000, as_base=False, arena_addr=None)
        )
    assert "MMAP CHUNK" in lines, lines
    assert any("Found freelist/top: None" in line for line in lines), lines


def test_visual_heap_corrupt_read_is_safe_and_bounded():
    command = SimpleNamespace(
        out=[],
        args=SimpleNamespace(full=True, dark_color=False, safe_linking_decode=False),
        generate_visual_chunk=lambda *_args: None,
    )
    arena = SimpleNamespace(
        heap_base=0x1000,
        top=0x1000,
        get_bins_info=lambda _addr: [],
    )
    chunk = SimpleNamespace(size=0, arena=arena, address=0x1010, chunk_base_address=0x1000)
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(
                glibc.ProcessMap,
                "process_lookup_address",
                return_value=SimpleNamespace(page_end=0x1100),
            )
        )
        stack.enter_context(patch.object(glibc.GlibcHeap, "GlibcChunk", return_value=chunk))
        stack.enter_context(patch.object(glibc.runtime, "current_arch", SimpleNamespace(ptrsize=8)))
        read = stack.enter_context(patch.object(glibc, "read_memory", return_value=b""))
        render = stack.enter_context(patch.object(command, "generate_visual_chunk"))
        stack.enter_context(patch.object(glibc, "ProgressBar"))
        glibc.GlibcHeapVisualHeapCommand.generate_visual_heap(command, arena, 0x1000, 0x1000, None)
    read.assert_called_once_with(0x1000, 0x10, safe=True)
    render.assert_called_once_with(chunk, 0, 0x1000)


def run_checks():
    test_arenas_stops_on_corrupt_cycle()
    test_top_uses_arena_value_and_rejects_bad_target_read()
    test_chunk_reports_mmap_before_uninitialized_arena()
    test_visual_heap_corrupt_read_is_safe_and_bounded()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM HEAP 14A FAIL")
    gdb.execute("quit 1")

print("UPSTREAM HEAP 14A PASS")
gdb.execute("quit 0")
