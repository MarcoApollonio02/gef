#!/usr/bin/env python3
"""Focused upstream slab-allocator family checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_common_allocator_traverses_forward_and_reverse():
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        allocator = object.__new__(kernel.KernelSlabAllocator)
        allocator.kmem_cache_offset_list = 0x20
        values = {0x1028: 0x2020, 0x1020: 0x3020}
        kernel.read_int_from_memory = lambda address: values[address]

        assert allocator.get_next_kmem_cache(0x1000) == 0x2000
        assert allocator.get_next_kmem_cache(0x1000, reverse_walk=True) == 0x3000
    finally:
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_slab_contains_rejects_invalid_page_metadata():
    original_type = kernel.Kernel.__dict__["get_slab_type"]
    original_pagesize = kernel.Kernel.__dict__["slab_page_size"]
    try:
        kernel.Kernel.get_slab_type = staticmethod(lambda: "SLUB")
        kernel.Kernel.slab_page_size = staticmethod(lambda: 0x1000)
        resolver = object.__new__(kernel.KernelSlabContains)
        resolver.initialize = lambda allocator: True
        resolver.virt2page_wrapper = lambda address: None

        result = resolver.get_slab_object(0x1234)
        assert result == {"pages": [], "error": "Invalid address"}
    finally:
        kernel.Kernel.get_slab_type = original_type
        kernel.Kernel.slab_page_size = original_pagesize


test_common_allocator_traverses_forward_and_reverse()
test_slab_contains_rejects_invalid_page_metadata()
print("UPSTREAM KERNEL 7F PASS")
gdb.execute("quit")
