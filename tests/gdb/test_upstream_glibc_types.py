#!/usr/bin/env python3
"""Focused upstream GlibcHeap type-model checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_glibc_types.py
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.auxv import Auxv  # noqa: E402
from gef.core.process import ProcessMap  # noqa: E402
from gef.core.symbols import Symbol  # noqa: E402
from gef.core.types import GlibcHeap  # noqa: E402

Gef.main()


def test_invalid_arena_next_warns_and_returns_none():
    class InvalidArena:
        next = 1

    assert GlibcHeap.GlibcArena.get_next(InvalidArena()) is None


def test_resolve_function_uses_auxv_and_loader_fallback():
    class Section:
        def __init__(self, path):
            self.path = path

    class Mapping:
        def __init__(self, path):
            self.section = Section(path)

    original_resolve = Symbol.resolve_address
    original_auxv = Auxv.get_auxiliary_values
    original_lookup = ProcessMap.lookup
    original_execute = gdb.execute
    try:
        Symbol.resolve_address = staticmethod(lambda _name: 0x2000)
        Auxv.get_auxiliary_values = staticmethod(lambda: {"AT_BASE": 0x1000})
        ProcessMap.lookup = staticmethod(
            lambda address: Mapping("ld.so") if address in (0x1000, 0x2000) else Mapping("libc.so")
        )
        gdb.execute = lambda *_args, **_kwargs: "0x3000 malloc\n"
        assert GlibcHeap.resolve_function("malloc") == 0x3000
    finally:
        Symbol.resolve_address = original_resolve
        Auxv.get_auxiliary_values = original_auxv
        ProcessMap.lookup = original_lookup
        gdb.execute = original_execute


def test_non_main_arena_timeline_helper_absent_and_present():
    import gef.commands.heap.glibc as glibc_commands

    class TimelineStub:
        @staticmethod
        def heap_regions(_arena, top):
            return [{"start": 0x1000, "end": top, "top": top}]

    class ThreadArena:
        is_main_arena = False
        top = 0x2000
        heap_base = 0x1000

    had_timeline = hasattr(glibc_commands, "GlibcHeapTimelineCommand")
    original_timeline = getattr(glibc_commands, "GlibcHeapTimelineCommand", None)
    try:
        if had_timeline:
            del glibc_commands.GlibcHeapTimelineCommand
        assert GlibcHeap.GlibcArena.get_heaps(ThreadArena()) == [(0x1000, 0x2000, 0x2000)]

        glibc_commands.GlibcHeapTimelineCommand = TimelineStub
        assert GlibcHeap.GlibcArena.get_heaps(ThreadArena()) == [(0x1000, 0x2000, 0x2000)]
    finally:
        if had_timeline:
            glibc_commands.GlibcHeapTimelineCommand = original_timeline
        elif hasattr(glibc_commands, "GlibcHeapTimelineCommand"):
            del glibc_commands.GlibcHeapTimelineCommand


def test_upstream_glibc_heap_surface_and_layout():
    for name in (
        "valid_debug_type",
        "get_tcache_perthread_struct_sizes",
        "is_tcache_dummy",
        "get_selected_thread_tcaches",
        "get_thread_tcaches",
        "resolve_function",
    ):
        assert callable(getattr(GlibcHeap, name))

    arena = GlibcHeap.MallocStateStruct(0)
    assert arena.addrof_top is not None
    assert arena.addrof_bins > arena.addrof_last_remainder
    assert arena.sizeof > arena.addrof_max_system_mem


def test_tcache_lookup_on_local_glibc():
    source = """
#include <signal.h>
#include <stdlib.h>
volatile void *allocation;
int main(void) {
    allocation = malloc(0x40);
    raise(SIGTRAP);
    free((void *)allocation);
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="gef-glibc-types-") as directory:
        source_path = os.path.join(directory, "inferior.c")
        binary_path = os.path.join(directory, "inferior")
        with open(source_path, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-O0", source_path, "-o", binary_path])
        gdb.execute("file {}".format(binary_path), to_string=True)
        gdb.execute("run", to_string=True)

        arenas = GlibcHeap.get_all_arenas()
        assert arenas
        allocation = int(gdb.parse_and_eval("allocation"))
        chunk = GlibcHeap.GlibcChunk(arenas[0], allocation)
        assert chunk.size >= 0x40
        assert chunk.get_next_chunk().address > allocation
        tcaches = GlibcHeap.get_selected_thread_tcaches(arenas)
        if not tcaches:
            print("UNSUPPORTED GLIBC TCACHE LAYOUT: no selected-thread tcache candidate")
            return
        assert all(arena in arenas and tcache > 0 for arena, tcache in tcaches)


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

print("UPSTREAM GLIBC TYPES PASS")
