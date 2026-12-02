#!/usr/bin/env python3
"""Focused upstream kernel and descriptor utility regression checks."""

import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import runtime, utils  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.elf import Elf  # noqa: E402
from gef.core.utils import GefUtil  # noqa: E402

Gef.main()


def test_create_blank_elf_sets_text_range():
    path = GefUtil.create_blank_elf(0x1234000, 0x1234321)
    assert path is not None
    try:
        text = Elf(path).get_shdr(".text")
        assert text is not None
        assert text.sh_addr == 0x1234000
        assert text.sh_size == 0x321
    finally:
        if path is not None and os.path.exists(path):
            os.unlink(path)


def test_get_libc_recognizes_loaded_glibc_and_musl_names():
    saved = gdb.objfiles
    try:
        gdb.objfiles = lambda: [SimpleNamespace(filename="/lib/libc.so.6.1")]
        assert GefUtil.get_libc() == "glibc"
        gdb.objfiles = lambda: [SimpleNamespace(filename="/lib/ld-musl-x86_64.so.1")]
        assert GefUtil.get_libc() == "musl"
    finally:
        gdb.objfiles = saved


def test_protected_descriptor_reads_high_linear_memory_from_inferior():
    saved = (GefUtil.get_x86_descriptor_mode, utils.AddressUtil.get_vmem_end,
             gdb.selected_inferior, utils.read_memory)
    calls = []
    try:
        GefUtil.get_x86_descriptor_mode = staticmethod(lambda: "protected")
        utils.AddressUtil.get_vmem_end = staticmethod(lambda: 0xffff)
        gdb.selected_inferior = lambda: SimpleNamespace(
            read_memory=lambda base, size: SimpleNamespace(tobytes=lambda: b"descriptor")
        )
        utils.read_memory = lambda base, size: calls.append((base, size))
        assert GefUtil.read_x86_descriptor_table(0x10000, 10) == b"descriptor"
        assert calls == []
    finally:
        GefUtil.get_x86_descriptor_mode = saved[0]
        utils.AddressUtil.get_vmem_end = saved[1]
        gdb.selected_inferior = saved[2]
        utils.read_memory = saved[3]


def test_malformed_kernel_node_slots_are_skipped_for_known_counts():
    saved = (utils.read_int_from_memory, utils.is_valid_addr, runtime.current_arch)
    slots = {0x1000: 0x1000, 0x1008: 0x2003, 0x1010: 0x3000, 0x1018: 0x4000}
    try:
        runtime.set_current_arch(SimpleNamespace(ptrsize=8))
        utils.read_int_from_memory = lambda addr, safe=False: slots.get(addr)
        utils.is_valid_addr = lambda addr: addr != 0x3000
        assert list(GefUtil.iter_kernel_node_pointers(0x1000, count=4)) == [(3, 0x4000)]
    finally:
        utils.read_int_from_memory = saved[0]
        utils.is_valid_addr = saved[1]
        runtime.set_current_arch(saved[2])


def test_kgdb_cache_node_count_uses_the_direct_cache_pointer():
    from gef.core.symbols import Symbol

    class Resolver:
        kmem_cache_offset_object_size = 0x20
        kmem_cache_offset_list = 0x10

        @staticmethod
        def get_name(cache):
            return "kmem_cache" if cache == 0x2000 else None

        @staticmethod
        def parse_kmem_caches_for_initialize():
            return ()

    resolver = Resolver()
    saved = (utils.is_kgdb, Symbol.resolve_address, utils.read_int_from_memory,
             utils.read_int32_from_memory)
    try:
        utils.is_kgdb = lambda: True
        Symbol.resolve_address = staticmethod(lambda name: 0x1000)
        utils.read_int_from_memory = lambda addr, safe=False: 0x2000
        utils.read_int32_from_memory = lambda addr, safe=False: 0x50
        Cache.reset_gef_caches()
        assert GefUtil.get_kernel_cache_node_count(resolver, 0x30, 8) == 4
    finally:
        utils.is_kgdb = saved[0]
        Symbol.resolve_address = saved[1]
        utils.read_int_from_memory = saved[2]
        utils.read_int32_from_memory = saved[3]
        Cache.reset_gef_caches()


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM UTILS KERNEL PASS")
